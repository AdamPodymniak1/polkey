use std::time::{Duration, Instant};

pub const REPORT: usize = 64;
const BROADCAST: u32 = 0xffff_ffff;
const MAX_MESSAGE: usize = REPORT - 7 + 128 * (REPORT - 5);
const ASSEMBLY_TIMEOUT: Duration = Duration::from_millis(1500);
const MAX_CHANNELS: usize = 64;

pub const PING: u8 = 0x81;
pub const MSG: u8 = 0x83;
pub const INIT: u8 = 0x86;
pub const WINK: u8 = 0x88;
pub const CBOR: u8 = 0x90;
pub const CANCEL: u8 = 0x91;
pub const KEEPALIVE: u8 = 0xbb;
pub const ERROR: u8 = 0xbf;

pub const ERR_INVALID_CMD: u8 = 0x01;
pub const ERR_INVALID_LEN: u8 = 0x03;
pub const ERR_INVALID_SEQ: u8 = 0x04;
pub const ERR_TIMEOUT: u8 = 0x05;
pub const ERR_BUSY: u8 = 0x06;
pub const ERR_INVALID_CHANNEL: u8 = 0x0b;

const CAPABILITIES: u8 = 0x01 | 0x04 | 0x08;

pub type Report = [u8; REPORT];

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Send(Vec<Report>),
    Call { channel: u32, data: Vec<u8> },
    Cancel,
}

struct Assembly {
    channel: u32,
    command: u8,
    length: usize,
    data: Vec<u8>,
    sequence: u8,
    started: Instant,
}

#[derive(Default)]
pub struct Hid {
    channels: Vec<u32>,
    next_channel: u32,
    assembly: Option<Assembly>,
    active: Option<u32>,
}

pub fn packets(channel: u32, command: u8, data: &[u8]) -> Vec<Report> {
    let mut reports = Vec::new();
    let mut first = [0u8; REPORT];
    first[..4].copy_from_slice(&channel.to_be_bytes());
    first[4] = command;
    first[5..7].copy_from_slice(&(data.len() as u16).to_be_bytes());
    let head = data.len().min(REPORT - 7);
    first[7..7 + head].copy_from_slice(&data[..head]);
    reports.push(first);
    for (sequence, part) in data[head..].chunks(REPORT - 5).enumerate() {
        let mut report = [0u8; REPORT];
        report[..4].copy_from_slice(&channel.to_be_bytes());
        report[4] = sequence as u8;
        report[5..5 + part.len()].copy_from_slice(part);
        reports.push(report);
    }
    reports
}

fn error(channel: u32, code: u8) -> Action {
    Action::Send(packets(channel, ERROR, &[code]))
}

impl Hid {
    pub fn new() -> Self {
        Self { next_channel: 1, ..Self::default() }
    }

    pub fn active(&self) -> Option<u32> {
        self.active
    }

    pub fn finish(&mut self, channel: u32, result: Result<Vec<u8>, u8>) -> Vec<Report> {
        if self.active != Some(channel) {
            return Vec::new();
        }
        self.active = None;
        match result {
            Ok(data) if data.len() <= MAX_MESSAGE => packets(channel, CBOR, &data),
            Ok(_) => packets(channel, ERROR, &[ERR_INVALID_LEN]),
            Err(code) => packets(channel, ERROR, &[code]),
        }
    }

    pub fn expire(&mut self, now: Instant) -> Option<Action> {
        let stale = self
            .assembly
            .as_ref()
            .is_some_and(|assembly| now.duration_since(assembly.started) > ASSEMBLY_TIMEOUT);
        if !stale {
            return None;
        }
        self.assembly.take().map(|assembly| error(assembly.channel, ERR_TIMEOUT))
    }

    pub fn receive(&mut self, report: &[u8], now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();
        actions.extend(self.expire(now));
        if report.len() != REPORT {
            return actions;
        }
        let channel = u32::from_be_bytes([report[0], report[1], report[2], report[3]]);
        if report[4] & 0x80 != 0 {
            self.initial(channel, report, now, &mut actions);
        } else {
            self.continuation(channel, report, &mut actions);
        }
        actions
    }

    fn initial(&mut self, channel: u32, report: &[u8], now: Instant, actions: &mut Vec<Action>) {
        let command = report[4];
        let length = u16::from_be_bytes([report[5], report[6]]) as usize;
        if channel == 0 || (channel == BROADCAST && command != INIT) {
            actions.push(error(channel, ERR_INVALID_CHANNEL));
            return;
        }
        if command == INIT {
            self.init(channel, report, length, actions);
            return;
        }
        if !self.channels.contains(&channel) {
            actions.push(error(channel, ERR_INVALID_CHANNEL));
            return;
        }
        if command == CANCEL {
            if self.active == Some(channel) {
                actions.push(Action::Cancel);
            }
            return;
        }
        if self.active.is_some() || self.assembly.as_ref().is_some_and(|entry| entry.channel != channel) {
            actions.push(error(channel, ERR_BUSY));
            return;
        }
        if self.assembly.take().is_some() {
            actions.push(error(channel, ERR_INVALID_SEQ));
            return;
        }
        if length > MAX_MESSAGE {
            actions.push(error(channel, ERR_INVALID_LEN));
            return;
        }
        let head = length.min(REPORT - 7);
        let assembly = Assembly {
            channel,
            command,
            length,
            data: report[7..7 + head].to_vec(),
            sequence: 0,
            started: now,
        };
        self.advance(assembly, actions);
    }

    fn continuation(&mut self, channel: u32, report: &[u8], actions: &mut Vec<Action>) {
        if self.assembly.as_ref().map(|entry| entry.channel) != Some(channel) {
            return;
        }
        let Some(mut assembly) = self.assembly.take() else {
            return;
        };
        if report[4] != assembly.sequence {
            actions.push(error(channel, ERR_INVALID_SEQ));
            return;
        }
        assembly.sequence += 1;
        let part = (assembly.length - assembly.data.len()).min(REPORT - 5);
        assembly.data.extend_from_slice(&report[5..5 + part]);
        self.advance(assembly, actions);
    }

    fn advance(&mut self, assembly: Assembly, actions: &mut Vec<Action>) {
        if assembly.data.len() < assembly.length {
            self.assembly = Some(assembly);
            return;
        }
        let channel = assembly.channel;
        match assembly.command {
            PING => actions.push(Action::Send(packets(channel, PING, &assembly.data))),
            WINK if assembly.data.is_empty() => actions.push(Action::Send(packets(channel, WINK, &[]))),
            CBOR if !assembly.data.is_empty() => {
                self.active = Some(channel);
                actions.push(Action::Call { channel, data: assembly.data });
            }
            CBOR | WINK => actions.push(error(channel, ERR_INVALID_LEN)),
            _ => actions.push(error(channel, ERR_INVALID_CMD)),
        }
    }

    fn init(&mut self, channel: u32, report: &[u8], length: usize, actions: &mut Vec<Action>) {
        if length != 8 {
            actions.push(error(channel, ERR_INVALID_LEN));
            return;
        }
        let assigned = if channel == BROADCAST {
            let assigned = self.next_channel;
            self.next_channel = if self.next_channel >= BROADCAST - 1 { 1 } else { self.next_channel + 1 };
            if self.channels.len() >= MAX_CHANNELS {
                self.channels.remove(0);
            }
            self.channels.push(assigned);
            assigned
        } else {
            if !self.channels.contains(&channel) {
                actions.push(error(channel, ERR_INVALID_CHANNEL));
                return;
            }
            if self.assembly.as_ref().is_some_and(|entry| entry.channel == channel) {
                self.assembly = None;
            }
            if self.active == Some(channel) {
                self.active = None;
                actions.push(Action::Cancel);
            }
            channel
        };
        let mut reply = report[7..15].to_vec();
        reply.extend_from_slice(&assigned.to_be_bytes());
        reply.extend_from_slice(&[2, 0, 1, 0, CAPABILITIES]);
        actions.push(Action::Send(packets(channel, INIT, &reply)));
    }
}
