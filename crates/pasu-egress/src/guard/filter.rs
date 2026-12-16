//! The egress filter's user-space side: the allowlist maps and the record of
//! what the kernel refused.
//!
//! The kernel enforces. Nothing here can let a packet through that the maps
//! do not allow, and a record that cannot be delivered changes no verdict.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::Context as _;
use aya::maps::{HashMap as AyaHashMap, MapData, RingBuf};
use log::warn;
use pasu_core::{AuditRecord, AuditSink, Event, EventKind, Verdict};
use pasu_ebpf_common::DropEvent;

/// Resolve a domain to its IP addresses (best-effort; empty on failure). Both
/// families — v4 goes to the ALLOW map, v6 to ALLOW6.
async fn resolve(domain: &str) -> Vec<IpAddr> {
    match tokio::net::lookup_host(format!("{domain}:443")).await {
        Ok(addrs) => addrs.map(|sa| sa.ip()).collect(),
        Err(e) => {
            warn!("resolve {domain} failed: {e}");
            Vec::new()
        }
    }
}

/// Resolve every domain and inject the resulting IPs into the ALLOW/ALLOW6 maps.
pub(super) async fn refresh_domains(
    ebpf: &mut aya::Ebpf,
    domains: &[String],
) -> anyhow::Result<()> {
    let mut ips = Vec::new();
    for d in domains {
        ips.extend(resolve(d).await);
    }
    for ip in ips {
        allow_insert(ebpf, ip)?;
    }
    Ok(())
}

pub(super) fn allow_insert(ebpf: &mut aya::Ebpf, ip: IpAddr) -> anyhow::Result<()> {
    match ip {
        IpAddr::V4(v4) => {
            let mut allow: AyaHashMap<_, u32, u8> =
                AyaHashMap::try_from(ebpf.map_mut("ALLOW").context("ALLOW map not found")?)?;
            allow.insert(u32::from(v4), 1u8, 0)?;
        }
        IpAddr::V6(v6) => {
            let mut allow: AyaHashMap<_, u128, u8> =
                AyaHashMap::try_from(ebpf.map_mut("ALLOW6").context("ALLOW6 map not found")?)?;
            allow.insert(u128::from(v6), 1u8, 0)?;
        }
    }
    Ok(())
}

pub(super) fn allow_remove(ebpf: &mut aya::Ebpf, ip: IpAddr) -> anyhow::Result<()> {
    match ip {
        IpAddr::V4(v4) => {
            let mut allow: AyaHashMap<_, u32, u8> =
                AyaHashMap::try_from(ebpf.map_mut("ALLOW").context("ALLOW map not found")?)?;
            allow.remove(&u32::from(v4))?;
        }
        IpAddr::V6(v6) => {
            let mut allow: AyaHashMap<_, u128, u8> =
                AyaHashMap::try_from(ebpf.map_mut("ALLOW6").context("ALLOW6 map not found")?)?;
            allow.remove(&u128::from(v6))?;
        }
    }
    Ok(())
}

/// Read the current ALLOW + ALLOW6 map keys as sorted IP strings.
pub(super) fn allow_list(ebpf: &aya::Ebpf) -> Vec<String> {
    let mut out: Vec<IpAddr> = Vec::new();
    if let Some(map) = ebpf.map("ALLOW") {
        if let Ok(allow) = <AyaHashMap<_, u32, u8>>::try_from(map) {
            out.extend(
                allow
                    .keys()
                    .filter_map(Result::ok)
                    .map(|k| IpAddr::from(Ipv4Addr::from(k))),
            );
        }
    }
    if let Some(map) = ebpf.map("ALLOW6") {
        if let Ok(allow) = <AyaHashMap<_, u128, u8>>::try_from(map) {
            out.extend(
                allow
                    .keys()
                    .filter_map(Result::ok)
                    .map(|k| IpAddr::from(Ipv6Addr::from(k))),
            );
        }
    }
    out.sort();
    out.into_iter().map(|ip| ip.to_string()).collect()
}

/// An attached guard: the eBPF program is loaded, populated, and attached to
/// the cgroup. Egress is enforced from the moment `attach` returns — callers
/// (`pasu-egress`, `pasu-daemon`, `pasu run`) then [`Guard::hold`] it for as
/// long as protection should last.
/// ring buffer 에서 읽은 바이트를 감사 레코드로 옮긴다.
///
/// 억제된 건수가 있으면 사유에 함께 적는다 — 커널이 창 안의 반복을 눌렀다는
/// 사실 자체가 운영 정보다.
fn record_drop(sink: &dyn AuditSink, ev: &DropEvent) {
    let host = match ev.family {
        4 => Ipv4Addr::new(ev.addr[0], ev.addr[1], ev.addr[2], ev.addr[3]).to_string(),
        6 => Ipv6Addr::from(ev.addr).to_string(),
        other => format!("unknown-family-{other}"),
    };
    let reason = if ev.suppressed > 0 {
        format!(
            "kernel egress drop (not in allowlist); {} more suppressed in the last window",
            ev.suppressed
        )
    } else {
        "kernel egress drop (not in allowlist)".to_string()
    };
    let event = Event {
        kind: EventKind::Egress {
            host,
            port: ev.port,
        },
    };
    sink.record(&AuditRecord::new(
        "ebpf-egress",
        &event,
        &Verdict::Deny(reason),
    ));
}

/// Record every waiting kernel drop.
pub(super) fn drain_drops(ring: &mut RingBuf<MapData>, sink: &dyn AuditSink) {
    while let Some(item) = ring.next() {
        if item.len() >= core::mem::size_of::<DropEvent>() {
            // SAFETY: 길이를 확인했고 DropEvent 는 repr(C) Pod 이라 커널이 쓴
            // 바이트를 그대로 읽어도 된다. 정렬은 read_unaligned 가 처리한다.
            let event: DropEvent = unsafe { core::ptr::read_unaligned(item.as_ptr().cast()) };
            record_drop(sink, &event);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use pasu_core::VerdictKind;

    use super::*;

    #[derive(Default)]
    struct Seen(Mutex<Vec<AuditRecord>>);

    impl AuditSink for Seen {
        fn record(&self, record: &AuditRecord) {
            self.0.lock().unwrap().push(record.clone());
        }
    }

    fn drop_of(family: u8, addr: [u8; 16], port: u16, suppressed: u32) -> DropEvent {
        // SAFETY: DropEvent is plain data, and all zeroes is a valid value.
        let mut event: DropEvent = unsafe { core::mem::zeroed() };
        event.family = family;
        event.addr = addr;
        event.port = port;
        event.suppressed = suppressed;
        event
    }

    #[test]
    fn a_refused_packet_becomes_one_deny_record_for_its_destination() {
        let sink = Seen::default();
        let mut v4 = [0u8; 16];
        v4[..4].copy_from_slice(&[203, 0, 113, 9]);
        record_drop(&sink, &drop_of(4, v4, 443, 0));
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets();
        record_drop(&sink, &drop_of(6, v6, 53, 3));
        record_drop(&sink, &drop_of(9, [0; 16], 1, 0));

        let seen = sink.0.lock().unwrap();
        let subjects: Vec<_> = seen.iter().map(|r| r.subject.as_str()).collect();
        assert_eq!(
            subjects,
            ["203.0.113.9:443", "2001:db8::1:53", "unknown-family-9:1"]
        );
        for record in seen.iter() {
            assert_eq!(record.layer, "ebpf-egress");
            assert_eq!(record.verdict, VerdictKind::Deny);
        }
        // Repeats the kernel suppressed are counted in the reason, not lost.
        assert_eq!(
            seen[0].reason.as_deref(),
            Some("kernel egress drop (not in allowlist)")
        );
        assert!(
            seen[1]
                .reason
                .as_deref()
                .unwrap()
                .ends_with("3 more suppressed in the last window")
        );
    }
}
