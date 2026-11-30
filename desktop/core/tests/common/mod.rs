#![allow(dead_code)]

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use polkey_core::link::{Link, LinkKind};
use polkey_core::tunnel::device::Device;
use serde_json::{json, Value};
use tokio::sync::mpsc;

#[derive(Debug)]
pub enum Reply {
    Event(Value),
    Plain(String),
    Close,
}

pub struct Key {
    pub identity: String,
    pub commands: mpsc::UnboundedReceiver<Value>,
    pub replies: mpsc::UnboundedSender<Reply>,
}

impl Key {
    pub async fn command(&mut self) -> Value {
        self.commands.recv().await.expect("the host closed the link")
    }

    pub fn event(&self, name: &str, data: Value) {
        let _ = self
            .replies
            .send(Reply::Event(json!({"type": "event", "module": "CTAP", "event": name, "data": data})));
    }

    pub fn respond(&self, id: u64, response: &[u8]) {
        let chunks: Vec<&[u8]> = response.chunks(768).collect();
        for (seq, chunk) in chunks.iter().enumerate() {
            self.event(
                "RESPONSE",
                json!({"id": id, "seq": seq, "last": seq + 1 == chunks.len(), "data": STANDARD.encode(chunk)}),
            );
        }
    }
}

pub fn link() -> (Link, Key) {
    link_with(Device::new())
}

pub fn link_with(device: Device) -> (Link, Key) {
    let identity = device.identity_hex();
    let (outgoing, mut from_host) = mpsc::channel::<String>(16);
    let (to_host, incoming) = mpsc::channel::<String>(256);
    let (command_sender, commands) = mpsc::unbounded_channel();
    let (replies, mut reply_receiver) = mpsc::unbounded_channel::<Reply>();
    tokio::spawn(async move {
        let init = from_host.recv().await.expect("no handshake");
        let (answer, mut tunnel) = device.answer(&init).expect("bad handshake");
        let _ = to_host.send("some boot text".into()).await;
        let _ = to_host.send(answer).await;
        loop {
            tokio::select! {
                line = from_host.recv() => {
                    let Some(line) = line else { break };
                    let plain = tunnel.open(&line).expect("the host sent an unreadable frame");
                    let _ = command_sender.send(serde_json::from_str(&plain).expect("invalid JSON"));
                }
                reply = reply_receiver.recv() => match reply {
                    Some(Reply::Event(value)) => {
                        let line = tunnel.seal(&value.to_string());
                        let _ = to_host.send(line).await;
                    }
                    Some(Reply::Plain(line)) => {
                        let _ = to_host.send(line).await;
                    }
                    Some(Reply::Close) | None => break,
                }
            }
        }
    });
    (
        Link { kind: LinkKind::Usb, outgoing, incoming },
        Key { identity, commands, replies },
    )
}

pub fn request_data(command: &Value) -> Vec<u8> {
    STANDARD.decode(command["data"].as_str().expect("no data")).expect("bad base64")
}
