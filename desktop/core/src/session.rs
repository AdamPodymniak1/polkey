use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{sleep_until, timeout, Instant};

use crate::link::{Link, LinkKind};
use crate::tunnel::{Established, Handshake, Tunnel};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
const CANCEL_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_REQUEST: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CtapError {
    #[error("the key is busy with another operation")]
    Busy,
    #[error("the key does not allow this command over this connection")]
    NotAllowed,
    #[error("the request is too large for this connection")]
    TooLarge,
    #[error("the key rejected the request")]
    BadRequest,
    #[error("passkeys are not available on this key")]
    Unavailable,
    #[error("the firmware of the key does not support passkeys over this connection")]
    Unsupported,
    #[error("the key did not answer")]
    Timeout,
    #[error("the answer of the key arrived damaged")]
    Damaged,
    #[error("the connection to the key was closed")]
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum Status {
    Pairing { code: String, changed: bool },
    Ready { identity: String },
    Closed { reason: String },
}

#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    #[error("the key did not answer the handshake")]
    NoAnswer,
    #[error("the key is in use over the other connection")]
    Busy,
    #[error(transparent)]
    Handshake(#[from] crate::tunnel::HandshakeError),
    #[error("the connection to the key was closed")]
    Closed,
}

struct Call {
    data: Vec<u8>,
    keepalive: Option<mpsc::UnboundedSender<u8>>,
    reply: oneshot::Sender<Result<Vec<u8>, CtapError>>,
    cancel: Option<oneshot::Receiver<()>>,
}

enum Command {
    Confirm,
    Call(Call),
    Close,
}

#[derive(Clone)]
pub struct Session {
    commands: mpsc::Sender<Command>,
    status: watch::Receiver<Status>,
    pub kind: LinkKind,
    pub identity: String,
}

impl Session {
    pub async fn connect(mut link: Link, pinned: Option<&str>) -> Result<Session, ConnectError> {
        let (handshake, init) = Handshake::start();
        link.outgoing.send(init).await.map_err(|_| ConnectError::Closed)?;
        let answer = timeout(HANDSHAKE_TIMEOUT, async {
            loop {
                let line = link.incoming.recv().await.ok_or(ConnectError::Closed)?;
                if line.starts_with("DH_ACK:") {
                    return Ok(line);
                }
                if plain_error(&line).as_deref() == Some("SESSION_BUSY") {
                    return Err(ConnectError::Busy);
                }
            }
        })
        .await
        .map_err(|_| ConnectError::NoAnswer)??;
        let Established { tunnel, identity, pairing_code } = handshake.finish(&answer)?;
        let trusted = pinned == Some(identity.as_str());
        let first = if trusted {
            Status::Ready { identity: identity.clone() }
        } else {
            Status::Pairing { code: pairing_code, changed: pinned.is_some() }
        };
        let (status_sender, status) = watch::channel(first);
        let (commands, receiver) = mpsc::channel(8);
        let kind = link.kind;
        let actor = Actor {
            link,
            tunnel,
            identity: identity.clone(),
            trusted,
            status: status_sender,
            pending: None,
            counter: 0,
        };
        tokio::spawn(actor.run(receiver));
        Ok(Session { commands, status, kind, identity })
    }

    pub fn status(&self) -> Status {
        self.status.borrow().clone()
    }

    pub fn watch(&self) -> watch::Receiver<Status> {
        self.status.clone()
    }

    pub async fn confirm_pairing(&self) {
        let _ = self.commands.send(Command::Confirm).await;
        let mut status = self.status.clone();
        let _ = status.wait_for(|value| !matches!(value, Status::Pairing { .. })).await;
    }

    pub async fn close(&self) {
        let _ = self.commands.send(Command::Close).await;
        let mut status = self.status.clone();
        let _ = status.wait_for(|value| matches!(value, Status::Closed { .. })).await;
    }

    pub async fn ctap(
        &self,
        data: Vec<u8>,
        keepalive: Option<mpsc::UnboundedSender<u8>>,
        cancel: Option<oneshot::Receiver<()>>,
    ) -> Result<Vec<u8>, CtapError> {
        if data.len() > MAX_REQUEST {
            return Err(CtapError::TooLarge);
        }
        let (reply, answer) = oneshot::channel();
        self.commands
            .send(Command::Call(Call { data, keepalive, reply, cancel }))
            .await
            .map_err(|_| CtapError::Closed)?;
        answer.await.map_err(|_| CtapError::Closed)?
    }
}

struct Pending {
    id: u64,
    call: Call,
    deadline: Instant,
    chunks: Vec<u8>,
    next: u64,
}

struct Actor {
    link: Link,
    tunnel: Tunnel,
    identity: String,
    trusted: bool,
    status: watch::Sender<Status>,
    pending: Option<Pending>,
    counter: u64,
}

fn plain_error(line: &str) -> Option<String> {
    let message: Value = serde_json::from_str(line).ok()?;
    message.get("error_code")?.as_str().map(str::to_string)
}

fn failure(code: &str) -> Option<CtapError> {
    Some(match code {
        "BUSY" => CtapError::Busy,
        "NOT_ALLOWED" => CtapError::NotAllowed,
        "TOO_LARGE" => CtapError::TooLarge,
        "BAD_REQUEST" => CtapError::BadRequest,
        "UNAVAILABLE" => CtapError::Unavailable,
        _ => return None,
    })
}

async fn cancelled(pending: &mut Option<Pending>) {
    let receiver = pending.as_mut().and_then(|entry| entry.call.cancel.as_mut());
    match receiver {
        Some(receiver) => {
            if receiver.await.is_err() {
                if let Some(entry) = pending.as_mut() {
                    entry.call.cancel = None;
                }
                std::future::pending::<()>().await;
            }
        }
        None => std::future::pending().await,
    }
}

impl Actor {
    async fn run(mut self, mut commands: mpsc::Receiver<Command>) {
        let reason = loop {
            let deadline = self.pending.as_ref().map(|entry| entry.deadline);
            tokio::select! {
                command = commands.recv() => match command {
                    Some(Command::Confirm) => self.confirm(),
                    Some(Command::Call(call)) => {
                        if let Err(reason) = self.start(call).await { break reason }
                    }
                    Some(Command::Close) | None => {
                        if self.trusted {
                            let _ = self.send(json!({"cmd": "DISCONNECT"})).await;
                        }
                        break "disconnected".to_string();
                    }
                },
                line = self.link.incoming.recv() => match line {
                    Some(line) => {
                        if let Some(reason) = self.receive(&line) { break reason }
                    }
                    None => break "the connection was lost".to_string(),
                },
                _ = cancelled(&mut self.pending) => {
                    if let Some(entry) = self.pending.as_mut() {
                        entry.call.cancel = None;
                        entry.deadline = Instant::now() + CANCEL_TIMEOUT;
                        let id = entry.id;
                        if self.send(json!({"cmd": "CTAP_CANCEL", "id": id})).await.is_err() {
                            break "the connection was lost".to_string();
                        }
                    }
                }
                _ = sleep_until(deadline.unwrap_or_else(Instant::now)), if deadline.is_some() => {
                    self.finish(Err(CtapError::Timeout));
                }
            }
        };
        self.finish(Err(CtapError::Closed));
        self.status.send_replace(Status::Closed { reason });
    }

    fn confirm(&mut self) {
        if !self.trusted {
            self.trusted = true;
            self.status.send_replace(Status::Ready { identity: self.identity.clone() });
        }
    }

    async fn send(&mut self, message: Value) -> Result<(), ()> {
        let line = self.tunnel.seal(&message.to_string());
        self.link.outgoing.send(line).await.map_err(|_| ())
    }

    async fn start(&mut self, call: Call) -> Result<(), String> {
        if !self.trusted {
            let _ = call.reply.send(Err(CtapError::Closed));
            return Ok(());
        }
        if self.pending.is_some() {
            let _ = call.reply.send(Err(CtapError::Busy));
            return Ok(());
        }
        self.counter += 1;
        let id = self.counter;
        let message = json!({"cmd": "CTAP", "id": id, "data": STANDARD.encode(&call.data)});
        self.pending = Some(Pending {
            id,
            call,
            deadline: Instant::now() + REQUEST_TIMEOUT,
            chunks: Vec::new(),
            next: 0,
        });
        self.send(message).await.map_err(|_| "the connection was lost".to_string())
    }

    fn finish(&mut self, result: Result<Vec<u8>, CtapError>) {
        if let Some(entry) = self.pending.take() {
            let _ = entry.call.reply.send(result);
        }
    }

    fn receive(&mut self, line: &str) -> Option<String> {
        if !line.starts_with("ENC:") {
            return match plain_error(line).as_deref() {
                Some("SESSION_TAKEN") => Some("the session was taken over over the other connection".into()),
                Some("SESSION_BUSY") => Some("the key is in use over the other connection".into()),
                _ => None,
            };
        }
        let plain = self.tunnel.open(line)?;
        let message: Value = serde_json::from_str(&plain).ok()?;
        let kind = message["type"].as_str().unwrap_or_default();
        let module = message["module"].as_str().unwrap_or_default();
        let code = message["error_code"].as_str().unwrap_or_default();
        let event = message["event"].as_str().unwrap_or_default();
        if self.pending.is_some() && kind == "error" && matches!(code, "PIN_REQ" | "NEW_PIN_REQ" | "UNKNOWN_CMD") {
            self.finish(Err(CtapError::Unsupported));
            return None;
        }
        if module != "CTAP" {
            return None;
        }
        if kind == "error" {
            self.finish(Err(failure(code).unwrap_or(CtapError::BadRequest)));
            return None;
        }
        let data = &message["data"];
        let entry = self.pending.as_mut()?;
        if data["id"].as_u64() != Some(entry.id) {
            return None;
        }
        match event {
            "KEEPALIVE" => {
                if let (Some(sender), Some(status)) = (&entry.call.keepalive, data["status"].as_u64()) {
                    let _ = sender.send(status as u8);
                }
            }
            "RESPONSE" => {
                let chunk = data["data"].as_str().and_then(|text| STANDARD.decode(text).ok());
                match chunk {
                    Some(chunk) if data["seq"].as_u64() == Some(entry.next) && entry.chunks.len() < 65536 => {
                        entry.next += 1;
                        entry.chunks.extend(chunk);
                        if data["last"].as_bool() == Some(true) {
                            let response = std::mem::take(&mut entry.chunks);
                            self.finish(Ok(response));
                        }
                    }
                    _ => self.finish(Err(CtapError::Damaged)),
                }
            }
            other => {
                if let Some(error) = failure(other) {
                    self.finish(Err(error));
                }
            }
        }
        None
    }
}
