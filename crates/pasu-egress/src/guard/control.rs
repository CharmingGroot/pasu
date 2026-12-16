//! The admin socket: one line of JSON in, one line out. Commands are handed
//! to the guard, which owns the maps.

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::{mpsc, oneshot};

use crate::admin::{self, Command};

/// Accept connections on the admin socket and forward parsed requests to the
/// guard loop over `tx`. One request/response per line.
pub(super) async fn serve_admin(listener: UnixListener, tx: mpsc::Sender<Command>) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let tx = tx.clone();
        tokio::spawn(async move {
            let (read, mut write) = stream.into_split();
            let mut lines = BufReader::new(read).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let reply = handle_line(&line, &tx).await;
                if write
                    .write_all(format!("{reply}\n").as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
    }
}

/// Turn one request line into a JSON reply (sending it through the guard loop).
async fn handle_line(line: &str, tx: &mpsc::Sender<Command>) -> String {
    let req = match admin::parse_request(line) {
        Ok(r) => r,
        Err(e) => return err_json(&e),
    };
    match req {
        admin::Request::Status => {
            let (rtx, rrx) = oneshot::channel();
            if tx.send(Command::Status(rtx)).await.is_err() {
                return err_json("guard is shutting down");
            }
            match rrx.await {
                Ok(status) => {
                    serde_json::to_string(&status).unwrap_or_else(|e| err_json(&e.to_string()))
                }
                Err(_) => err_json("no reply from guard"),
            }
        }
        admin::Request::Allow(ip) | admin::Request::Deny(ip) => {
            let (rtx, rrx) = oneshot::channel();
            let cmd = if matches!(req, admin::Request::Allow(_)) {
                Command::Allow(ip, rtx)
            } else {
                Command::Deny(ip, rtx)
            };
            if tx.send(cmd).await.is_err() {
                return err_json("guard is shutting down");
            }
            match rrx.await {
                Ok(Ok(())) => "{\"ok\":true}".to_string(),
                Ok(Err(e)) => err_json(&e),
                Err(_) => err_json("no reply from guard"),
            }
        }
    }
}

fn err_json(msg: &str) -> String {
    serde_json::json!({ "ok": false, "error": msg }).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(line: &str, answer: Option<Result<(), String>>) -> String {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (tx, mut rx) = mpsc::channel::<Command>(1);
            let guard = tokio::spawn(async move {
                // Without an answer the command is dropped unanswered.
                let command = rx.recv().await;
                if let (Some(Command::Allow(_, back) | Command::Deny(_, back)), Some(answer)) =
                    (command, answer)
                {
                    let _ = back.send(answer);
                }
            });
            let reply = handle_line(line, &tx).await;
            let _ = guard.await;
            reply
        })
    }

    #[test]
    fn a_request_that_cannot_be_parsed_never_reaches_the_guard() {
        for line in ["", "open 1.1.1.1", "allow", "allow not-an-address"] {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            let (tx, mut rx) = mpsc::channel::<Command>(1);
            let reply = runtime.block_on(handle_line(line, &tx));
            assert!(reply.contains("\"ok\":false"), "{line:?}: {reply}");
            assert!(rx.try_recv().is_err(), "{line:?}");
        }
    }

    #[test]
    fn the_reply_is_the_guards_answer() {
        assert_eq!(reply("allow 1.0.0.1", Some(Ok(()))), "{\"ok\":true}");
        let refused = reply("deny 2001:db8::1", Some(Err("map is full".into())));
        assert!(refused.contains("map is full") && refused.contains("\"ok\":false"));
        // A guard that stops before answering is reported, not waited for.
        assert!(reply("allow 1.0.0.1", None).contains("no reply from guard"));
    }

    #[test]
    fn a_guard_that_is_gone_is_reported() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let (tx, rx) = mpsc::channel::<Command>(1);
        drop(rx);
        let reply = runtime.block_on(handle_line("status", &tx));
        assert!(reply.contains("guard is shutting down"), "{reply}");
    }
}
