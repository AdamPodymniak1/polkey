mod common;

use std::time::{Duration, Instant};

use ciborium::value::Value;
use common::{link, request_data, Reply};
use polkey_core::bridge::{self, limit_message_size};
use polkey_core::ctaphid::*;
use polkey_core::session::Session;
use serde_json::json;
use tokio::sync::mpsc;

const BROADCAST: u32 = 0xffff_ffff;

fn sent(actions: &[Action]) -> Vec<Report> {
    actions
        .iter()
        .flat_map(|action| match action {
            Action::Send(reports) => reports.clone(),
            _ => Vec::new(),
        })
        .collect()
}

fn message(reports: &[Report]) -> (u32, u8, Vec<u8>) {
    let first = &reports[0];
    let channel = u32::from_be_bytes(first[..4].try_into().unwrap());
    let command = first[4];
    let length = u16::from_be_bytes([first[5], first[6]]) as usize;
    let mut data = first[7..].to_vec();
    for (sequence, report) in reports[1..].iter().enumerate() {
        assert_eq!(report[4] as usize, sequence);
        data.extend_from_slice(&report[5..]);
    }
    data.truncate(length);
    (channel, command, data)
}

fn single(actions: Vec<Action>) -> (u32, u8, Vec<u8>) {
    message(&sent(&actions))
}

fn open(hid: &mut Hid) -> u32 {
    let nonce = [1, 2, 3, 4, 5, 6, 7, 8];
    let reports = packets(BROADCAST, INIT, &nonce);
    let (channel, command, data) = single(hid.receive(&reports[0], Instant::now()));
    assert_eq!((channel, command), (BROADCAST, INIT));
    assert_eq!(&data[..8], &nonce);
    assert_eq!(data[12], 2);
    assert_eq!(data[16], 0x0d);
    u32::from_be_bytes(data[8..12].try_into().unwrap())
}

fn feed(hid: &mut Hid, channel: u32, command: u8, data: &[u8]) -> Vec<Action> {
    packets(channel, command, data)
        .iter()
        .flat_map(|report| hid.receive(report, Instant::now()))
        .collect()
}

#[test]
fn channels_and_ping() {
    let mut hid = Hid::new();
    let first = open(&mut hid);
    let second = open(&mut hid);
    assert_ne!(first, second);
    for length in [0, 1, 57, 58, 116, 117, 1000, 7609] {
        let data: Vec<u8> = (0..length).map(|value| (value % 251) as u8).collect();
        assert_eq!(single(feed(&mut hid, first, PING, &data)), (first, PING, data));
    }
    assert_eq!(single(feed(&mut hid, first, WINK, &[])), (first, WINK, vec![]));
}

#[test]
fn protocol_errors() {
    let mut hid = Hid::new();
    let channel = open(&mut hid);
    let other = open(&mut hid);
    let error = |code: u8, channel: u32| (channel, ERROR, vec![code]);
    assert_eq!(single(feed(&mut hid, 0, PING, &[])), error(ERR_INVALID_CHANNEL, 0));
    assert_eq!(single(feed(&mut hid, BROADCAST, PING, &[])), error(ERR_INVALID_CHANNEL, BROADCAST));
    assert_eq!(single(feed(&mut hid, 999, PING, &[])), error(ERR_INVALID_CHANNEL, 999));
    assert_eq!(single(feed(&mut hid, channel, MSG, &[0, 1, 0, 0])), error(ERR_INVALID_CMD, channel));
    assert_eq!(single(feed(&mut hid, channel, 0xc0, &[])), error(ERR_INVALID_CMD, channel));
    assert_eq!(single(feed(&mut hid, channel, CBOR, &[])), error(ERR_INVALID_LEN, channel));
    assert_eq!(single(feed(&mut hid, channel, INIT, &[1])), error(ERR_INVALID_LEN, channel));
    let mut long = packets(channel, PING, &[]);
    long[0][5] = 0xff;
    long[0][6] = 0xff;
    assert_eq!(single(hid.receive(&long[0], Instant::now())), error(ERR_INVALID_LEN, channel));

    let parts = packets(channel, PING, &[7; 200]);
    assert!(hid.receive(&parts[0], Instant::now()).is_empty());
    assert_eq!(single(feed(&mut hid, other, PING, &[1])), error(ERR_BUSY, other));
    assert_eq!(single(hid.receive(&parts[2], Instant::now())), error(ERR_INVALID_SEQ, channel));
    assert!(hid.receive(&parts[1], Instant::now()).is_empty());

    assert!(hid.receive(&parts[0], Instant::now()).is_empty());
    let later = Instant::now() + Duration::from_secs(3);
    assert_eq!(single(vec![hid.expire(later).unwrap()]), error(ERR_TIMEOUT, channel));
    assert!(hid.expire(later).is_none());
    assert!(hid.receive(&[0u8; 10], Instant::now()).is_empty());
}

#[test]
fn transaction_busy_cancel_and_resynchronisation() {
    let mut hid = Hid::new();
    let channel = open(&mut hid);
    let other = open(&mut hid);
    assert_eq!(feed(&mut hid, channel, CBOR, &[4]), [Action::Call { channel, data: vec![4] }]);
    assert_eq!(single(feed(&mut hid, other, CBOR, &[4])), (other, ERROR, vec![ERR_BUSY]));
    assert!(feed(&mut hid, other, CANCEL, &[]).is_empty());
    assert_eq!(feed(&mut hid, channel, CANCEL, &[]), [Action::Cancel]);
    assert_eq!(message(&hid.finish(channel, Ok(vec![0x2d]))), (channel, CBOR, vec![0x2d]));
    assert!(hid.finish(channel, Ok(vec![0])).is_empty());
    feed(&mut hid, channel, CBOR, &[4]);
    let actions = feed(&mut hid, channel, INIT, &[9; 8]);
    assert_eq!(actions[0], Action::Cancel);
    assert_eq!(single(actions[1..].iter().map(|a| match a { Action::Send(r) => Action::Send(r.clone()), _ => panic!() }).collect()).1, INIT);
    assert!(hid.finish(channel, Ok(vec![0])).is_empty());
    feed(&mut hid, channel, CBOR, &[4]);
    assert_eq!(message(&hid.finish(channel, Err(ERR_BUSY))), (channel, ERROR, vec![ERR_BUSY]));
}

#[test]
fn random_reports_never_panic() {
    let mut hid = Hid::new();
    let channel = open(&mut hid);
    let mut state = 0x2545_f491_4f6c_dd1du64;
    for round in 0..200_000u32 {
        let mut report = [0u8; REPORT];
        for byte in report.iter_mut() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = state as u8;
        }
        if round % 3 != 0 {
            report[..4].copy_from_slice(&channel.to_be_bytes());
        }
        if round % 5 == 0 {
            report[5] = 0;
        }
        for action in hid.receive(&report, Instant::now()) {
            if let Action::Call { channel, .. } = action {
                hid.finish(channel, Ok(vec![0]));
            }
        }
    }
}

fn info(size: u64) -> Vec<u8> {
    let value = Value::Map(vec![
        (Value::Integer(1.into()), Value::Array(vec![Value::Text("FIDO_2_1".into())])),
        (Value::Integer(5.into()), Value::Integer(size.into())),
        (Value::Integer(8.into()), Value::Integer(128.into())),
    ]);
    let mut out = vec![0];
    ciborium::into_writer(&value, &mut out).unwrap();
    out
}

#[test]
fn message_size_is_limited_to_the_tunnel() {
    assert_eq!(limit_message_size(info(7609)), info(4096));
    assert_eq!(limit_message_size(info(1024)), info(1024));
    assert_eq!(limit_message_size(vec![0x30]), vec![0x30]);
    assert_eq!(limit_message_size(vec![0, 0xff]), vec![0, 0xff]);
    assert_eq!(limit_message_size(Vec::new()), Vec::<u8>::new());
}

struct Host {
    reports: mpsc::Sender<Vec<u8>>,
    replies: mpsc::Receiver<Report>,
    channel: u32,
}

impl Host {
    async fn send(&self, command: u8, data: &[u8]) {
        for report in packets(self.channel, command, data) {
            self.reports.send(report.to_vec()).await.unwrap();
        }
    }

    async fn receive(&mut self) -> (u8, Vec<u8>) {
        let first = self.replies.recv().await.unwrap();
        let length = u16::from_be_bytes([first[5], first[6]]) as usize;
        let mut reports = vec![first];
        while 57 + (reports.len() - 1) * 59 < length {
            reports.push(self.replies.recv().await.unwrap());
        }
        let (channel, command, data) = message(&reports);
        assert_eq!(channel, self.channel);
        (command, data)
    }

    async fn answer(&mut self) -> (u8, Vec<u8>) {
        loop {
            let reply = self.receive().await;
            if reply.0 != KEEPALIVE {
                return reply;
            }
        }
    }
}

async fn host() -> (Host, common::Key, Session) {
    let (link, key) = link();
    let identity = key.identity.clone();
    let session = Session::connect(link, Some(&identity)).await.unwrap();
    let (reports, incoming) = mpsc::channel(256);
    let (outgoing, mut replies) = mpsc::channel(256);
    tokio::spawn(bridge::run(session.clone(), incoming, outgoing));
    for report in packets(BROADCAST, INIT, &[1; 8]) {
        reports.send(report.to_vec()).await.unwrap();
    }
    let first: Report = replies.recv().await.unwrap();
    let channel = u32::from_be_bytes(first[15..19].try_into().unwrap());
    (Host { reports, replies, channel }, key, session)
}

#[tokio::test]
async fn bridge_forwards_requests_and_rewrites_information() {
    let (mut host, mut key, _session) = host().await;
    host.send(CBOR, &[4]).await;
    let command = key.command().await;
    assert_eq!(request_data(&command), [4]);
    key.respond(command["id"].as_u64().unwrap(), &info(7609));
    assert_eq!(host.answer().await, (CBOR, info(4096)));
    let request: Vec<u8> = std::iter::once(1).chain((0..3000u32).map(|v| v as u8)).collect();
    let response: Vec<u8> = std::iter::once(0).chain((0..7000u32).map(|v| (v * 7) as u8)).collect();
    host.send(CBOR, &request).await;
    let command = key.command().await;
    assert_eq!(request_data(&command), request);
    key.respond(command["id"].as_u64().unwrap(), &response);
    assert_eq!(host.answer().await, (CBOR, response));
}

#[tokio::test(start_paused = true)]
async fn bridge_repeats_keepalive_and_cancels() {
    let (mut host, mut key, _session) = host().await;
    host.send(CBOR, &[1, 0]).await;
    let id = key.command().await["id"].as_u64().unwrap();
    key.event("KEEPALIVE", json!({"id": id, "status": 2}));
    let mut seen = Vec::new();
    while seen.iter().filter(|status| **status == 2).count() < 5 {
        let (command, data) = host.receive().await;
        assert_eq!(command, KEEPALIVE);
        seen.push(data[0]);
    }
    host.send(CANCEL, &[]).await;
    let cancel = key.command().await;
    assert_eq!(cancel["cmd"], "CTAP_CANCEL");
    key.respond(id, &[0x2d]);
    assert_eq!(host.answer().await, (CBOR, vec![0x2d]));
}

#[tokio::test]
async fn bridge_maps_refusals() {
    let (mut host, mut key, _session) = host().await;
    for (code, expected) in [("NOT_ALLOWED", 0x30u8), ("TOO_LARGE", 0x39), ("BAD_REQUEST", 0x01)] {
        host.send(CBOR, &[7]).await;
        let id = key.command().await["id"].as_u64().unwrap();
        key.event(code, json!({"id": id}));
        assert_eq!(host.answer().await, (CBOR, vec![expected]));
    }
    host.send(CBOR, &[1; MAX_REQUEST_AND_ONE]).await;
    assert_eq!(host.answer().await, (CBOR, vec![0x39]));
}

const MAX_REQUEST_AND_ONE: usize = 4097;

#[tokio::test(start_paused = true)]
async fn bridge_retries_a_busy_key_then_reports_it() {
    let (mut host, mut key, _session) = host().await;
    host.send(CBOR, &[4]).await;
    let id = key.command().await["id"].as_u64().unwrap();
    key.event("BUSY", json!({"id": id}));
    let id = key.command().await["id"].as_u64().unwrap();
    key.respond(id, &[0]);
    assert_eq!(host.answer().await, (CBOR, vec![0]));
    host.send(CBOR, &[4]).await;
    for _ in 0..20 {
        let id = key.command().await["id"].as_u64().unwrap();
        key.event("BUSY", json!({"id": id}));
    }
    assert_eq!(host.answer().await, (ERROR, vec![ERR_BUSY]));
}

#[tokio::test]
async fn bridge_survives_resynchronisation() {
    let (mut host, mut key, _session) = host().await;
    host.send(CBOR, &[2, 0]).await;
    let first = key.command().await["id"].as_u64().unwrap();
    host.send(INIT, &[5; 8]).await;
    assert_eq!(host.answer().await.0, INIT);
    assert_eq!(key.command().await["cmd"], "CTAP_CANCEL");
    host.send(CBOR, &[4]).await;
    key.respond(first, &[0x2d]);
    let second = loop {
        let command = key.command().await;
        let id = command["id"].as_u64().unwrap();
        if command["cmd"] == "CTAP" && id != first {
            break id;
        }
    };
    key.respond(second, &[0, 0xa0]);
    assert_eq!(host.answer().await, (CBOR, vec![0, 0xa0]));
}

#[tokio::test]
async fn bridge_stops_when_the_session_closes() {
    let (mut host, mut key, session) = host().await;
    key.replies.send(Reply::Close).unwrap();
    key.commands.close();
    assert!(host.replies.recv().await.is_none() || host.replies.recv().await.is_none());
    drop(session);
}
