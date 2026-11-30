use std::io::{Read, Write};
use std::time::Duration;

use tokio::sync::mpsc;

use crate::link::{LineReader, Link, LinkError, LinkKind};

const VENDOR: u16 = 0x303a;

#[derive(Debug, serde::Serialize)]
pub struct Port {
    pub path: String,
    pub description: String,
    pub likely: bool,
}

pub fn list() -> Vec<Port> {
    let mut ports: Vec<Port> = serialport::available_ports()
        .unwrap_or_default()
        .into_iter()
        .map(|port| {
            let (description, likely) = match &port.port_type {
                serialport::SerialPortType::UsbPort(usb) => (
                    format!(
                        "{:04x}:{:04x} {}",
                        usb.vid,
                        usb.pid,
                        usb.product.clone().unwrap_or_default()
                    ),
                    usb.vid == VENDOR,
                ),
                _ => (String::new(), false),
            };
            Port { path: port.port_name, description, likely }
        })
        .collect();
    ports.sort_by(|a, b| b.likely.cmp(&a.likely).then(a.path.cmp(&b.path)));
    ports
}

pub fn open(path: &str) -> Result<Link, LinkError> {
    let mut port = serialport::new(path, 115_200)
        .timeout(Duration::from_millis(50))
        .open()
        .map_err(|error| LinkError::Failed(error.to_string()))?;
    port.write_data_terminal_ready(true)
        .map_err(|error| LinkError::Failed(error.to_string()))?;
    let mut writer = port
        .try_clone()
        .map_err(|error| LinkError::Failed(error.to_string()))?;
    let (outgoing, mut to_write) = mpsc::channel::<String>(16);
    let (received, incoming) = mpsc::channel::<String>(256);
    let (stop, stopped) = std::sync::mpsc::channel::<()>();

    std::thread::spawn(move || {
        while let Some(line) = to_write.blocking_recv() {
            let data = format!("{line}\n");
            let mut rest = data.as_bytes();
            while !rest.is_empty() {
                match writer.write(rest) {
                    Ok(count) => rest = &rest[count..],
                    Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {}
                    Err(_) => return,
                }
            }
            if writer.flush().is_err() {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(150));
        drop(stop);
    });

    std::thread::spawn(move || {
        let mut reader = LineReader::default();
        let mut chunk = [0u8; 1024];
        loop {
            if matches!(stopped.try_recv(), Err(std::sync::mpsc::TryRecvError::Disconnected)) {
                break;
            }
            match port.read(&mut chunk) {
                Ok(0) => break,
                Ok(count) => {
                    for line in reader.push(&chunk[..count]) {
                        if received.blocking_send(line).is_err() {
                            return;
                        }
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                    if received.is_closed() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    Ok(Link { kind: LinkKind::Usb, outgoing, incoming })
}
