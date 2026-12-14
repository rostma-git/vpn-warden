//! Named-pipe IPC: one JSON request per line, one JSON response per line.
//! The default pipe DACL allows SYSTEM and Administrators full access, so only
//! elevated clients can control the service.
use crate::engine::Cmd;
use crate::paths::PIPE_NAME;
use crate::proto::{Request, Response};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::ServerOptions;
use tokio::sync::{mpsc::UnboundedSender, oneshot, watch};

pub async fn serve(tx: UnboundedSender<Cmd>, settings: watch::Receiver<crate::proto::Settings>) {
    let mut first = true;
    let mut server = loop {
        match ServerOptions::new().first_pipe_instance(first).create(PIPE_NAME) {
            Ok(s) => break s,
            Err(e) => {
                tracing::error!("cannot create pipe: {}", e);
                first = false;
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
        }
    };
    loop {
        if let Err(e) = server.connect().await {
            tracing::warn!("pipe connect error: {}", e);
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            continue;
        }
        let client = server;
        server = match ServerOptions::new().create(PIPE_NAME) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("cannot re-create pipe: {}", e);
                return;
            }
        };
        let tx = tx.clone();
        let settings = settings.clone();
        tokio::spawn(async move {
            let (r, mut w) = tokio::io::split(client);
            let mut lines = BufReader::new(r).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let resp = match serde_json::from_str::<Request>(&line) {
                    Ok(Request::TestMail) => {
                        let st = settings.borrow().clone();
                        let host = std::env::var("COMPUTERNAME").unwrap_or_default();
                        let subj = format!("{} test", st.mail.subject);
                        let body = format!("Test message from the VPN Warden service on {}.", host);
                        match crate::mail::send(st.mail, st.mail_password, subj, body).await {
                            Ok(()) => Response::done(),
                            Err(e) => Response::err(format!("{:#}", e)),
                        }
                    }
                    Ok(req) => {
                        let (otx, orx) = oneshot::channel();
                        if tx.send(Cmd::Request(req, otx)).is_err() {
                            Response::err("service is shutting down")
                        } else {
                            orx.await.unwrap_or_else(|_| Response::err("engine stopped"))
                        }
                    }
                    Err(e) => Response::err(format!("bad request: {}", e)),
                };
                let mut out = serde_json::to_vec(&resp).unwrap_or_default();
                out.push(b'\n');
                if w.write_all(&out).await.is_err() {
                    break;
                }
            }
        });
    }
}
