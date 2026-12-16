#![no_std]

//! 커널 프로그램과 유저스페이스가 공유하는 타입.

/// 커널이 막은 egress 한 건. ring buffer 로 유저스페이스에 올라간다.
///
/// `#[repr(C)]` 이며 포인터를 담지 않는다 — 커널이 쓴 바이트를 그대로 읽는다.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DropEvent {
    /// 주소 계열: 4 또는 6.
    pub family: u8,
    /// L4 프로토콜 번호(6=TCP, 17=UDP). 그 외는 0.
    pub protocol: u8,
    /// 목적지 포트. TCP/UDP 가 아니거나 헤더를 못 읽으면 0.
    pub port: u16,
    /// 목적지 주소. IPv4 는 앞 4바이트만 쓴다(네트워크 바이트 순서).
    pub addr: [u8; 16],
    /// 이 이벤트 직전, 같은 목적지로 억제된 드롭 수.
    ///
    /// 커널은 목적지마다 짧은 창 안의 반복을 억제한다(재전송 SYN 하나가
    /// 수십 건의 감사 로그가 되는 것을 막는다). 억제된 건수를 함께 실어
    /// "몇 건이 더 있었는지"를 잃지 않는다.
    pub suppressed: u32,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for DropEvent {}

/// Longest executable path an [`ObsEvent`] carries, in bytes.
pub const OBS_PATH_MAX: usize = 256;
/// [`ObsEvent::kind`]: a program was executed.
pub const OBS_EXEC: u8 = 1;
/// [`ObsEvent::kind`]: a connection was attempted.
pub const OBS_CONNECT: u8 = 2;
/// Index into the `OBS_CONFIG` map: the cgroup id to watch.
pub const CFG_CGROUP: u32 = 0;
/// Index into the `OBS_CONFIG` map: offset of `child_pid` in the
/// `sched_process_fork` record. It moved between kernel versions, so user
/// space reads it from tracefs.
pub const CFG_FORK_CHILD_PID: u32 = 1;
/// Index into the `OBS_CONFIG` map: offset of the `filename` locator in the
/// `sched_process_exec` record.
pub const CFG_EXEC_FILENAME: u32 = 2;
/// Index into the `OBS_CONFIG` map: the number of the `openat` system call,
/// plus one so that an unset slot matches nothing.
pub const CFG_NR_OPENAT: u32 = 3;
/// Index into the `OBS_CONFIG` map: the same for `openat2`.
pub const CFG_NR_OPENAT2: u32 = 4;
/// Index into the `OBS_CONFIG` map: offset of the system call number in the
/// saved user registers, plus one. Both offsets depend on the architecture,
/// so user space supplies them.
pub const CFG_REGS_NR: u32 = 5;
/// Index into the `OBS_CONFIG` map: offset of the second system call argument
/// in the saved user registers, plus one.
pub const CFG_REGS_ARG1: u32 = 6;
/// Number of `OBS_CONFIG` slots.
pub const CFG_SLOTS: u32 = 7;
/// [`ObsEvent::kind`]: a watched path was opened.
pub const OBS_OPEN: u8 = 3;
/// How many path prefixes can be watched.
pub const WATCH_PATHS_MAX: u32 = 8;
/// Longest watched prefix, in bytes.
pub const WATCH_PREFIX_MAX: usize = 60;

/// One path prefix the kernel program reports opens under.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WatchPath {
    /// Bytes of `prefix` in use. Zero leaves the slot empty.
    pub len: u32,
    /// The prefix, without a terminator.
    pub prefix: [u8; WATCH_PREFIX_MAX],
}

/// One thing a process in the watched cgroup did. Times are nanoseconds on
/// the boot clock, which keeps counting while the machine is suspended.
///
/// `#[repr(C)]`, no pointers, no implicit padding.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ObsEvent {
    /// [`OBS_EXEC`] or [`OBS_CONNECT`].
    pub kind: u8,
    /// Address family of `addr`: 4, 6, or 0 when there is none.
    pub family: u8,
    /// Destination port, host byte order.
    pub port: u16,
    /// Process id (thread group id).
    pub pid: u32,
    /// Parent process id, or 0 when the kernel program did not see the fork.
    pub ppid: u32,
    /// Bytes of `path` in use, without a terminator.
    pub path_len: u32,
    /// The cgroup id of the acting process.
    pub cgroup: u64,
    /// When it happened.
    pub at_ns: u64,
    /// When the process was first seen, or 0 when unknown.
    pub start_ns: u64,
    /// When the parent was first seen, or 0 when unknown.
    pub parent_start_ns: u64,
    /// Destination address, network byte order. IPv4 uses the first 4 bytes.
    pub addr: [u8; 16],
    /// The executed path, for [`OBS_EXEC`].
    pub path: [u8; OBS_PATH_MAX],
}

/// What the kernel program remembers about a process it saw start.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProcInfo {
    /// When the process was first seen.
    pub start_ns: u64,
    /// When its parent was first seen, or 0.
    pub parent_start_ns: u64,
    /// Parent process id, or 0.
    pub ppid: u32,
    /// Explicit padding.
    pub _pad: u32,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for ObsEvent {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for WatchPath {}
