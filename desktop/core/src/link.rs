use tokio::sync::mpsc;

pub const MAX_LINE: usize = 65536;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LinkKind {
    Usb,
    Bluetooth,
}

pub struct Link {
    pub kind: LinkKind,
    pub outgoing: mpsc::Sender<String>,
    pub incoming: mpsc::Receiver<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    #[error("{0}")]
    Failed(String),
    #[error("no Polkey device was found")]
    NotFound,
}

#[derive(Default)]
pub struct LineReader {
    buffer: Vec<u8>,
    overflow: bool,
}

impl LineReader {
    pub fn push(&mut self, data: &[u8]) -> Vec<String> {
        let mut lines = Vec::new();
        for &byte in data {
            if byte == b'\n' {
                if !self.overflow {
                    let line = String::from_utf8_lossy(&self.buffer).trim().to_string();
                    if !line.is_empty() {
                        lines.push(line);
                    }
                }
                self.buffer.clear();
                self.overflow = false;
            } else if !self.overflow {
                if self.buffer.len() >= MAX_LINE {
                    self.buffer.clear();
                    self.overflow = true;
                } else {
                    self.buffer.push(byte);
                }
            }
        }
        lines
    }
}
