//! Test-only composition root, outside the guard and storage dependency graphs.
#[cfg(test)]
mod tests {
    use pasu_core::{AuditRecord, AuditSink, Event, EventKind, Guard, RuleEngine, Verdict};
    use pasu_journal::Journal;
    use std::sync::{mpsc, Arc};

    struct Policy;
    impl RuleEngine for Policy {
        fn evaluate(&self, event: &Event) -> Verdict {
            match &event.kind {
                EventKind::ToolCall { name, .. } if name == "read" => Verdict::Allow,
                _ => Verdict::Deny("policy".into()),
            }
        }
    }

    struct Handoff(mpsc::SyncSender<AuditRecord>);
    impl AuditSink for Handoff {
        fn record(&self, record: &AuditRecord) {
            let _ = self.0.try_send(record.clone());
        }
    }

    #[tokio::test]
    async fn storage_failure_preserves_guard_results_and_legacy_json() {
        let (send, recv) = mpsc::sync_channel(1);
        let guard = Guard::new(Policy, "proxy-tool").with_sink(Arc::new(Handoff(send)));
        let request = |name: &str| Event {
            kind: EventKind::ToolCall {
                name: name.into(),
                input: "private".into(),
            },
        };
        let denied = Verdict::Deny("policy".into());
        assert_eq!(guard.decide(&request("write")).await, denied);
        assert_eq!(guard.decide(&request("read")).await, Verdict::Allow);
        let record = recv.try_recv().unwrap();
        let line = serde_json::to_string(&record).unwrap();
        assert_eq!(
            line,
            r#"{"layer":"proxy-tool","subject":"write","verdict":"deny","reason":"policy"}"#
        );
        assert!(pasu_events::Event::decode(&line).is_err());
        let dir = tempfile::tempdir().unwrap();
        assert!(Journal::open(dir.path(), 1).is_err());
        let mut j = Journal::open_for_import(dir.path().join("replay.db"), 1).unwrap();
        assert_eq!(
            j.import_audit("audit01", line.as_bytes()).unwrap().stored,
            1
        );
        let page = j.replay(1).unwrap();
        let pasu_journal::Record::Legacy(row) = &page.records[0].1 else {
            panic!()
        };
        assert_eq!(row.verdict, pasu_events::Verdict::Deny);
        drop(recv);
        assert_eq!(guard.decide(&request("write")).await, denied);
        assert_eq!(guard.decide(&request("read")).await, Verdict::Allow);
    }
}
