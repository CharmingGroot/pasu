#![no_std]
#![no_main]

use aya_ebpf::{
    EbpfContext as _,
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_pid_tgid, bpf_ktime_get_boot_ns,
        bpf_ktime_get_ns, bpf_probe_read_kernel_str_bytes, bpf_probe_read_user_str_bytes,
    },
    macros::{cgroup_skb, cgroup_sock_addr, map, tracepoint},
    maps::{Array, HashMap, LruHashMap, PerCpuArray, RingBuf},
    programs::{SkBuffContext, SockAddrContext, TracePointContext},
};
use aya_log_ebpf::info;
use pasu_ebpf_common::{
    CFG_CGROUP, CFG_EXEC_FILENAME, CFG_FORK_CHILD_PID, CFG_OPENAT_FILENAME, CFG_OPENAT2_FILENAME,
    CFG_SLOTS, DropEvent, OBS_CONNECT, OBS_EXEC, OBS_OPEN, OBS_PATH_MAX, ObsEvent, ProcInfo,
    WATCH_PATHS_MAX, WATCH_PREFIX_MAX, WatchPath,
};

// default-deny allowlist. Destinations allowed to egress are injected from user
// space (control plane); anything else is dropped. IPv4 keys are host-order u32;
// IPv6 keys are the 16-byte address as a big-endian u128 (matches u128::from(Ipv6Addr)).
//
// Because unlisted traffic is dropped, this MUST be attached to a dedicated cgroup,
// NEVER the root cgroup (that would cut the host's own egress, including SSH).
#[map]
static ALLOW: HashMap<u32, u8> = HashMap::with_max_entries(1024, 0);
#[map]
static ALLOW6: HashMap<u128, u8> = HashMap::with_max_entries(1024, 0);

// 막은 egress 를 유저스페이스로 올린다. 감사(audit) 용도이며, 여기서 실패해도
// 차단 판정에는 영향이 없다 — 기록을 잃을지언정 통과시키지 않는다.
#[map]
static DROPS: RingBuf = RingBuf::with_byte_size(64 * 1024, 0);

// 목적지별 마지막 보고 시각(ns)과 그 뒤 억제한 건수.
//
// 드롭은 패킷마다 난다. 차단된 연결 하나가 SYN 을 재전송하면 같은 목적지로
// 수십 건이 쏟아진다. 목적지마다 짧은 창 안에서는 한 번만 올리고, 억제한
// 건수를 다음 이벤트에 실어 보낸다. LRU 라 맵이 가득 차도 오래된 항목이
// 밀려날 뿐 차단은 계속된다.
#[map]
static SEEN: LruHashMap<u64, SeenEntry> = LruHashMap::with_max_entries(1024, 0);

/// 목적지별 억제 상태.
#[repr(C)]
#[derive(Clone, Copy)]
struct SeenEntry {
    /// 마지막으로 유저스페이스에 올린 시각(ns).
    last_ns: u64,
    /// 그 뒤 억제한 건수.
    suppressed: u32,
    _pad: u32,
}

/// 같은 목적지를 다시 보고하기까지의 최소 간격. 5초.
const SUPPRESS_NS: u64 = 5_000_000_000;

#[cgroup_skb]
pub fn pasu_egress(ctx: SkBuffContext) -> i32 {
    match try_pasu_egress(ctx) {
        Ok(ret) => ret,
        Err(_) => 0, // parse failure → drop (default-deny: fail closed)
    }
}

fn try_pasu_egress(ctx: SkBuffContext) -> Result<i32, ()> {
    // cgroup_skb egress: the packet begins at the IPv4 header (L3, no ethernet frame).
    // byte 0 = version/IHL; bytes 16..20 = destination address.
    let version: u8 = ctx.load::<u8>(0).map_err(|_| ())? >> 4;
    match version {
        4 => try_v4(&ctx),
        6 => try_v6(&ctx),
        // Neither IPv4 nor IPv6 (ARP already handled below L3; anything else) →
        // drop under default-deny (fail-closed).
        _ => Ok(0),
    }
}

fn try_v4(ctx: &SkBuffContext) -> Result<i32, ()> {
    // IPv4 header (L3, no ethernet frame): bytes 16..20 = destination address.
    let dst_be: u32 = ctx.load(16).map_err(|_| ())?;
    let dst = u32::from_be(dst_be); // host byte order, matches u32::from(Ipv4Addr)

    // Loopback (127.0.0.0/8) always passes: never break localhost or the DNS
    // resolver, even under default-deny.
    if dst >> 24 == 127 {
        return Ok(1);
    }
    if unsafe { ALLOW.get(&dst) }.is_some() {
        return Ok(1); // allowlisted → pass
    }
    // IHL(하위 4비트)로 가변 길이 IPv4 헤더를 건너뛰어 L4 를 찾는다.
    let ihl = (ctx.load::<u8>(0).map_err(|_| ())? & 0x0f) as usize;
    let proto = ctx.load::<u8>(9).map_err(|_| ())?;
    let port = dst_port(ctx, proto, ihl * 4);

    let mut addr = [0u8; 16];
    let be = dst.to_be_bytes();
    addr[0] = be[0];
    addr[1] = be[1];
    addr[2] = be[2];
    addr[3] = be[3];
    report_drop(4, addr, proto, port);

    info!(ctx, "pasu: dropped IPv4 egress (dst not in ALLOW map)");
    Ok(0) // default-deny → drop
}

fn try_v6(ctx: &SkBuffContext) -> Result<i32, ()> {
    // IPv6 header (L3): bytes 24..40 = 16-byte destination address (network order).
    // Load as two u64 halves to keep the verifier happy (64-bit ops only).
    let hi = u64::from_be(ctx.load::<u64>(24).map_err(|_| ())?);
    let lo = u64::from_be(ctx.load::<u64>(32).map_err(|_| ())?);

    // Infrastructure prefixes always pass — dropping them breaks basic v6
    // operation (NDP, on-link), same spirit as the v4 loopback exception:
    //   ::1        loopback
    //   fe80::/10  link-local (NDP, router)
    //   ff00::/8   multicast (NDP solicitations, etc.)
    if (hi == 0 && lo == 1) || (hi >> 54 == 0x3FA) || (hi >> 56 == 0xff) {
        return Ok(1);
    }

    let key: u128 = ((hi as u128) << 64) | (lo as u128); // == u128::from(Ipv6Addr)
    if unsafe { ALLOW6.get(&key) }.is_some() {
        return Ok(1); // allowlisted → pass
    }
    // IPv6 기본 헤더는 40바이트 고정. 확장 헤더가 있으면 next header 가
    // TCP/UDP 가 아니므로 포트는 0 으로 남는다(잘못된 값을 싣지 않는다).
    let proto = ctx.load::<u8>(6).map_err(|_| ())?;
    let port = dst_port(ctx, proto, 40);

    let mut addr = [0u8; 16];
    let hi_be = hi.to_be_bytes();
    let lo_be = lo.to_be_bytes();
    let mut i = 0;
    while i < 8 {
        addr[i] = hi_be[i];
        addr[i + 8] = lo_be[i];
        i += 1;
    }
    report_drop(6, addr, proto, port);

    info!(ctx, "pasu: dropped IPv6 egress (dst not in ALLOW6 map)");
    Ok(0) // default-deny → drop
}

/// L4 목적지 포트를 읽는다. TCP/UDP 가 아니거나 헤더를 못 읽으면 `(proto, 0)`.
///
/// TCP·UDP 모두 헤더 앞 4바이트가 `src_port(2) + dst_port(2)` 라 오프셋이 같다.
fn dst_port(ctx: &SkBuffContext, proto: u8, l4_off: usize) -> u16 {
    if proto != 6 && proto != 17 {
        return 0;
    }
    match ctx.load::<u16>(l4_off + 2) {
        Ok(p) => u16::from_be(p),
        Err(_) => 0,
    }
}

/// 막은 egress 를 유저스페이스로 올린다. 같은 목적지의 반복은 억제한다.
///
/// 이 함수는 실패해도 조용히 넘어간다 — 감사 기록을 잃는 것이 차단을 놓치는
/// 것보다 낫고, 여기서 에러를 올리면 드롭 경로가 복잡해진다.
fn report_drop(family: u8, addr: [u8; 16], protocol: u8, port: u16) {
    // 목적지를 하나의 키로 접는다(주소 16바이트 → u64 두 개를 XOR).
    let mut hi: u64 = 0;
    let mut lo: u64 = 0;
    let mut i = 0;
    while i < 8 {
        hi = (hi << 8) | addr[i] as u64;
        lo = (lo << 8) | addr[i + 8] as u64;
        i += 1;
    }
    let key = hi ^ lo ^ (port as u64);

    let now = unsafe { bpf_ktime_get_ns() };
    let mut suppressed = 0u32;

    if let Some(prev) = unsafe { SEEN.get(&key) } {
        if now.wrapping_sub(prev.last_ns) < SUPPRESS_NS {
            // 창 안이다: 올리지 않고 건수만 센다.
            let entry = SeenEntry {
                last_ns: prev.last_ns,
                suppressed: prev.suppressed.saturating_add(1),
                _pad: 0,
            };
            let _ = SEEN.insert(&key, &entry, 0);
            return;
        }
        suppressed = prev.suppressed;
    }

    let entry = SeenEntry {
        last_ns: now,
        suppressed: 0,
        _pad: 0,
    };
    let _ = SEEN.insert(&key, &entry, 0);

    if let Some(mut slot) = DROPS.reserve::<DropEvent>(0) {
        slot.write(DropEvent {
            family,
            protocol,
            port,
            addr,
            suppressed,
        });
        slot.submit(0);
    }
}

// ---- Observation: what processes in the watched cgroup did. ----
//
// These programs decide nothing. A connect hook always returns 1 and the
// packet filter above still makes the verdict, so a fault here loses a record
// and never lets traffic through or holds it back.

/// Records for user space. Larger than DROPS: every exec and connect is here.
#[map]
static OBSERVED: RingBuf = RingBuf::with_byte_size(512 * 1024, 0);

/// Set by user space before the programs attach. See the `CFG_*` constants.
#[map]
static OBS_CONFIG: Array<u64> = Array::with_max_entries(CFG_SLOTS, 0);

/// Processes seen starting, by process id.
#[map]
static PROCS: LruHashMap<u32, ProcInfo> = LruHashMap::with_max_entries(8192, 0);

/// Records that did not fit in OBSERVED, per CPU.
#[map]
static OBS_LOST: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// Largest tracepoint field offset accepted from user space.
const MAX_FIELD_OFFSET: u64 = 512;

fn config(slot: u32) -> u64 {
    OBS_CONFIG.get(slot).copied().unwrap_or(0)
}

/// Whether the current task is in the watched cgroup, and that cgroup's id.
fn watched() -> Option<u64> {
    let cgroup = unsafe { bpf_get_current_cgroup_id() };
    (cgroup != 0 && cgroup == config(CFG_CGROUP)).then_some(cgroup)
}

fn count_lost() {
    if let Some(lost) = OBS_LOST.get_ptr_mut(0) {
        unsafe { *lost += 1 };
    }
}

/// A child was created by a watched process. Remember when, and by whom.
#[tracepoint]
pub fn pasu_fork(ctx: TracePointContext) -> u32 {
    if watched().is_none() {
        return 0;
    }
    let offset = config(CFG_FORK_CHILD_PID);
    if offset == 0 || offset > MAX_FIELD_OFFSET {
        return 0;
    }
    let Ok(child) = (unsafe { ctx.read_at::<i32>(offset as usize) }) else {
        return 0;
    };
    let parent = (bpf_get_current_pid_tgid() >> 32) as u32;
    let parent_start_ns = unsafe { PROCS.get(&parent) }.map_or(0, |p| p.start_ns);
    let info = ProcInfo {
        start_ns: unsafe { bpf_ktime_get_boot_ns() },
        parent_start_ns,
        ppid: parent,
        _pad: 0,
    };
    let _ = PROCS.insert(&(child as u32), &info, 0);
    0
}

/// A watched process executed a program.
#[tracepoint]
pub fn pasu_exec(ctx: TracePointContext) -> u32 {
    let Some(cgroup) = watched() else {
        return 0;
    };
    let now = unsafe { bpf_ktime_get_boot_ns() };
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    // A process that entered the cgroup after it was forked is first seen here.
    let info = match unsafe { PROCS.get(&pid) } {
        Some(info) => *info,
        None => {
            let info = ProcInfo {
                start_ns: now,
                parent_start_ns: 0,
                ppid: 0,
                _pad: 0,
            };
            let _ = PROCS.insert(&pid, &info, 0);
            info
        }
    };
    let Some(mut slot) = OBSERVED.reserve::<ObsEvent>(0) else {
        count_lost();
        return 0;
    };
    let event = slot.as_mut_ptr();
    unsafe {
        (*event).kind = OBS_EXEC;
        (*event).family = 0;
        (*event).port = 0;
        (*event).pid = pid;
        (*event).ppid = info.ppid;
        (*event).path_len = 0;
        (*event).cgroup = cgroup;
        (*event).at_ns = now;
        (*event).start_ns = info.start_ns;
        (*event).parent_start_ns = info.parent_start_ns;
        (*event).addr = [0; 16];
        // The record locates the filename by an offset in its low 16 bits.
        let field = config(CFG_EXEC_FILENAME);
        if field != 0 && field <= MAX_FIELD_OFFSET {
            if let Ok(locator) = ctx.read_at::<u32>(field as usize) {
                let source = (ctx.as_ptr() as *const u8).add((locator & 0xffff) as usize);
                if let Ok(path) = bpf_probe_read_kernel_str_bytes(source, &mut (*event).path) {
                    (*event).path_len = path.len() as u32;
                }
            }
        }
    }
    slot.submit(0);
    0
}

/// Path prefixes to report opens under. Set by user space.
#[map]
static WATCH_PATHS: Array<WatchPath> = Array::with_max_entries(WATCH_PATHS_MAX, 0);

/// Where a path is read before it is known to be watched. Most opens are not,
/// and they must not take space in OBSERVED.
#[map]
static PATH_SCRATCH: PerCpuArray<[u8; OBS_PATH_MAX]> = PerCpuArray::with_max_entries(1, 0);

/// Whether the first `len` bytes of `path` begin with a watched prefix.
fn is_watched(path: &[u8; OBS_PATH_MAX], len: usize) -> bool {
    let mut slot = 0;
    while slot < WATCH_PATHS_MAX {
        if let Some(watch) = WATCH_PATHS.get(slot) {
            let wanted = watch.len as usize;
            if wanted != 0 && wanted <= WATCH_PREFIX_MAX && wanted <= len {
                let mut same = true;
                let mut i = 0;
                while i < WATCH_PREFIX_MAX {
                    if i >= wanted {
                        break;
                    }
                    if path[i] != watch.prefix[i] {
                        same = false;
                        break;
                    }
                    i += 1;
                }
                if same {
                    return true;
                }
            }
        }
        slot += 1;
    }
    false
}

/// The path argument of an open that has started and not returned, by thread.
#[map]
static OPENING: HashMap<u64, u64> = HashMap::with_max_entries(4096, 0);

/// A watched process entered `openat` or `openat2`. Only the pointer is kept:
/// the string may not be readable yet, because a page that was never touched
/// since a fork is not mapped until the kernel itself reads it.
fn open_entered(ctx: &TracePointContext, field: u32) -> u32 {
    if watched().is_none() {
        return 0;
    }
    let offset = config(field);
    if offset == 0 || offset > MAX_FIELD_OFFSET {
        return 0;
    }
    let Ok(user_path) = (unsafe { ctx.read_at::<u64>(offset as usize) }) else {
        return 0;
    };
    let stored = OPENING
        .insert(&bpf_get_current_pid_tgid(), &user_path, 0)
        .is_ok();
    info!(
        ctx,
        "pasu-diag: open entered ptr={:x} stored={}", user_path, stored as u32
    );
    0
}

/// The open returned, so the kernel has read the path and it can be read here.
/// The path is the argument as the process wrote it: relative paths and links
/// are not resolved, and another thread may have changed it meanwhile.
fn open_returned(ctx: &TracePointContext) -> u32 {
    let thread = bpf_get_current_pid_tgid();
    let Some(user_path) = (unsafe { OPENING.get(&thread) }).copied() else {
        if watched().is_some() {
            info!(ctx, "pasu-diag: open returned without an entry");
        }
        return 0;
    };
    let _ = OPENING.remove(&thread);
    let Some(cgroup) = watched() else {
        return 0;
    };
    let Some(scratch) = PATH_SCRATCH.get_ptr_mut(0) else {
        return 0;
    };
    let scratch = unsafe { &mut *scratch };
    let Ok(read) = (unsafe { bpf_probe_read_user_str_bytes(user_path as *const u8, scratch) })
    else {
        // An open that cannot be named may have been a watched one.
        info!(ctx, "pasu-diag: path unreadable ptr={:x}", user_path);
        count_lost();
        return 0;
    };
    let len = read.len();
    let wanted = is_watched(scratch, len);
    info!(
        ctx,
        "pasu-diag: path read len={} first={} watched={}",
        len as u32,
        scratch[1] as u32,
        wanted as u32
    );
    if !wanted {
        return 0;
    }
    let pid = (thread >> 32) as u32;
    let info = unsafe { PROCS.get(&pid) };
    let Some(mut slot) = OBSERVED.reserve::<ObsEvent>(0) else {
        count_lost();
        return 0;
    };
    let event = slot.as_mut_ptr();
    unsafe {
        (*event).kind = OBS_OPEN;
        (*event).family = 0;
        (*event).port = 0;
        (*event).pid = pid;
        (*event).ppid = info.map_or(0, |p| p.ppid);
        (*event).path_len = len as u32;
        (*event).cgroup = cgroup;
        (*event).at_ns = bpf_ktime_get_boot_ns();
        (*event).start_ns = info.map_or(0, |p| p.start_ns);
        (*event).parent_start_ns = info.map_or(0, |p| p.parent_start_ns);
        (*event).addr = [0; 16];
        (*event).path = *scratch;
    }
    slot.submit(0);
    0
}

/// `openat(2)` entry.
#[tracepoint]
pub fn pasu_openat(ctx: TracePointContext) -> u32 {
    open_entered(&ctx, CFG_OPENAT_FILENAME)
}

/// `openat2(2)` entry.
#[tracepoint]
pub fn pasu_openat2(ctx: TracePointContext) -> u32 {
    open_entered(&ctx, CFG_OPENAT2_FILENAME)
}

/// `openat(2)` and `openat2(2)` exit.
#[tracepoint]
pub fn pasu_open_exit(ctx: TracePointContext) -> u32 {
    open_returned(&ctx)
}

fn observe_connect(family: u8, addr: [u8; 16], port: u16) {
    let cgroup = unsafe { bpf_get_current_cgroup_id() };
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let info = unsafe { PROCS.get(&pid) };
    let Some(mut slot) = OBSERVED.reserve::<ObsEvent>(0) else {
        count_lost();
        return;
    };
    let event = slot.as_mut_ptr();
    unsafe {
        (*event).kind = OBS_CONNECT;
        (*event).family = family;
        (*event).port = port;
        (*event).pid = pid;
        (*event).ppid = info.map_or(0, |p| p.ppid);
        (*event).path_len = 0;
        (*event).cgroup = cgroup;
        (*event).at_ns = bpf_ktime_get_boot_ns();
        (*event).start_ns = info.map_or(0, |p| p.start_ns);
        (*event).parent_start_ns = info.map_or(0, |p| p.parent_start_ns);
        (*event).addr = addr;
    }
    slot.submit(0);
}

/// An IPv4 connection attempt. Always permitted here: the packet filter decides.
#[cgroup_sock_addr(connect4)]
pub fn pasu_connect4(ctx: SockAddrContext) -> i32 {
    let (ip, port) = unsafe { ((*ctx.sock_addr).user_ip4, (*ctx.sock_addr).user_port) };
    let mut addr = [0u8; 16];
    let bytes = ip.to_ne_bytes();
    addr[0] = bytes[0];
    addr[1] = bytes[1];
    addr[2] = bytes[2];
    addr[3] = bytes[3];
    observe_connect(4, addr, u16::from_be(port as u16));
    1
}

/// An IPv6 connection attempt. Always permitted here: the packet filter decides.
#[cgroup_sock_addr(connect6)]
pub fn pasu_connect6(ctx: SockAddrContext) -> i32 {
    let mut addr = [0u8; 16];
    let mut word = 0;
    while word < 4 {
        let bytes = unsafe { (*ctx.sock_addr).user_ip6[word] }.to_ne_bytes();
        addr[word * 4] = bytes[0];
        addr[word * 4 + 1] = bytes[1];
        addr[word * 4 + 2] = bytes[2];
        addr[word * 4 + 3] = bytes[3];
        word += 1;
    }
    let port = unsafe { (*ctx.sock_addr).user_port };
    observe_connect(6, addr, u16::from_be(port as u16));
    1
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
