use std::fs::{File, OpenOptions};
use std::io::{Read, Write};

use tokio::sync::mpsc;

use crate::ctaphid::{Report, REPORT};

const DEVICE: &str = "/dev/uhid";
const EVENT_SIZE: usize = 4380;

const DESTROY: u32 = 1;
const OUTPUT: u32 = 6;
const GET_REPORT: u32 = 9;
const GET_REPORT_REPLY: u32 = 10;
const CREATE2: u32 = 11;
const INPUT2: u32 = 12;
const SET_REPORT: u32 = 13;
const SET_REPORT_REPLY: u32 = 14;

const BUS_USB: u16 = 0x03;
const VENDOR: u32 = 0x303a;
const PRODUCT: u32 = 0x50ce;
const NAME: &[u8] = b"Polkey tunnel security key";

const DESCRIPTOR: [u8; 34] = [
    0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x81, 0x02,
    0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91, 0x02, 0xc0,
];

pub fn create_event() -> Vec<u8> {
    let mut event = vec![0u8; 4 + 276];
    event[..4].copy_from_slice(&CREATE2.to_ne_bytes());
    event[4..4 + NAME.len()].copy_from_slice(NAME);
    let fields = 4 + 128 + 64 + 64;
    event[fields..fields + 2].copy_from_slice(&(DESCRIPTOR.len() as u16).to_ne_bytes());
    event[fields + 2..fields + 4].copy_from_slice(&BUS_USB.to_ne_bytes());
    event[fields + 4..fields + 8].copy_from_slice(&VENDOR.to_ne_bytes());
    event[fields + 8..fields + 12].copy_from_slice(&PRODUCT.to_ne_bytes());
    event.extend_from_slice(&DESCRIPTOR);
    event
}

pub fn input_event(report: &Report) -> Vec<u8> {
    let mut event = Vec::with_capacity(6 + REPORT);
    event.extend_from_slice(&INPUT2.to_ne_bytes());
    event.extend_from_slice(&(REPORT as u16).to_ne_bytes());
    event.extend_from_slice(report);
    event
}

pub fn output_report(event: &[u8]) -> Option<Vec<u8>> {
    if event.len() < 4 + 4096 + 2 || u32::from_ne_bytes(event[..4].try_into().ok()?) != OUTPUT {
        return None;
    }
    let size = u16::from_ne_bytes(event[4100..4102].try_into().ok()?) as usize;
    let data = &event[4..4 + size.min(4096)];
    match data.len() {
        REPORT => Some(data.to_vec()),
        length if length == REPORT + 1 && data[0] == 0 => Some(data[1..].to_vec()),
        _ => None,
    }
}

fn refusal(kind: u32, event: &[u8]) -> Option<Vec<u8>> {
    let reply = match kind {
        GET_REPORT => GET_REPORT_REPLY,
        SET_REPORT => SET_REPORT_REPLY,
        _ => return None,
    };
    let mut out = Vec::new();
    out.extend_from_slice(&reply.to_ne_bytes());
    out.extend_from_slice(event.get(4..8)?);
    out.extend_from_slice(&5u16.to_ne_bytes());
    if reply == GET_REPORT_REPLY {
        out.extend_from_slice(&0u16.to_ne_bytes());
    }
    Some(out)
}

struct Destroy(File);

impl Drop for Destroy {
    fn drop(&mut self) {
        let _ = self.0.write_all(&DESTROY.to_ne_bytes());
    }
}

pub fn open() -> std::io::Result<(mpsc::Receiver<Vec<u8>>, mpsc::Sender<Report>)> {
    let mut device = OpenOptions::new().read(true).write(true).open(DEVICE)?;
    device.write_all(&create_event())?;
    let mut reader = device.try_clone()?;
    let mut answering = device.try_clone()?;
    let (received, reports) = mpsc::channel::<Vec<u8>>(256);
    let (replies, mut to_send) = mpsc::channel::<Report>(256);

    std::thread::spawn(move || {
        let mut event = vec![0u8; EVENT_SIZE];
        while let Ok(count) = reader.read(&mut event) {
            if count < 4 || received.is_closed() {
                break;
            }
            let event_data = &event[..count];
            if let Some(report) = output_report(event_data) {
                if received.blocking_send(report).is_err() {
                    break;
                }
            } else if let Some(kind) = event_data.get(..4).and_then(|bytes| bytes.try_into().ok()) {
                if let Some(reply) = refusal(u32::from_ne_bytes(kind), event_data) {
                    if answering.write_all(&reply).is_err() {
                        break;
                    }
                }
            }
        }
    });

    std::thread::spawn(move || {
        let mut writer = Destroy(device);
        while let Some(report) = to_send.blocking_recv() {
            if writer.0.write_all(&input_event(&report)).is_err() {
                break;
            }
        }
    });

    Ok((reports, replies))
}
