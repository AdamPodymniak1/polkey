mod common;

use common::{link, link_with, request_data, Reply};
use polkey_core::link::{LineReader, MAX_LINE};
use polkey_core::session::{ConnectError, CtapError, Session, Status, MAX_REQUEST};
use polkey_core::store::IdentityStore;
use polkey_core::tunnel::device::Device;
use polkey_core::tunnel::{Handshake, HandshakeError};
use serde_json::json;
use tokio::sync::{mpsc, oneshot};

async fn connected() -> (Session, common::Key) {
    let (link, key) = link();
    let identity = key.identity.clone();
    let session = Session::connect(link, Some(&identity)).await.expect("connect");
    (session, key)
}

#[test]
fn tunnel_round_trip_and_replay() {
    let device = Device::new();
    let (handshake, init) = Handshake::start();
    let (answer, mut other) = device.answer(&init).unwrap();
    let mut established = handshake.finish(&answer).unwrap();
    assert_eq!(established.identity, device.identity_hex());
    assert_eq!(established.pairing_code.len(), 9);
    let first = established.tunnel.seal("one");
    let second = established.tunnel.seal("two");
    assert!(first.starts_with("ENC:000000000000000000000000:"));
    assert!(second.starts_with("ENC:000000000000000000000001:"));
    assert_eq!(other.open(&first).as_deref(), Some("one"));
    assert_eq!(other.open(&first), None);
    assert_eq!(other.open(&second).as_deref(), Some("two"));
    let reply = other.seal("answer");
    let mut tampered = reply.clone();
    let last = if tampered.ends_with('0') { "1" } else { "0" };
    tampered.replace_range(tampered.len() - 1.., last);
    assert_eq!(established.tunnel.open(&tampered), None);
    assert_eq!(established.tunnel.open(&reply).as_deref(), Some("answer"));
    for bad in ["", "ENC:", "ENC:00:00", "ENC:zz:zz", "DH_ACK", "ENC:000000000000000000000009:"] {
        assert_eq!(established.tunnel.open(bad), None);
    }
}

#[test]
fn handshake_rejects_forgery() {
    let device = Device::new();
    for position in [10, 140, 300] {
        let (handshake, init) = Handshake::start();
        let (answer, _) = device.answer(&init).unwrap();
        let mut forged = answer.into_bytes();
        let index = forged.len() - position;
        forged[index] = if forged[index] == b'a' { b'b' } else { b'a' };
        assert!(handshake.finish(std::str::from_utf8(&forged).unwrap()).is_err());
    }
    let (handshake, _) = Handshake::start();
    let (_, other_init) = Handshake::start();
    let (answer, _) = device.answer(&other_init).unwrap();
    assert_eq!(handshake.finish(&answer).err(), Some(HandshakeError::BadSignature));
    for bad in ["", "DH_ACK:", "DH_ACK:00:00:00", "DH_ACK:zz:zz:zz", "DH_INIT:00"] {
        let (handshake, _) = Handshake::start();
        assert_eq!(handshake.finish(bad).err(), Some(HandshakeError::Malformed));
    }
}

#[test]
fn line_reader_joins_fragments_and_drops_long_lines() {
    let mut reader = LineReader::default();
    let mut lines = Vec::new();
    for byte in "first\r\nzażółć\n\nlast\n".bytes() {
        lines.extend(reader.push(&[byte]));
    }
    assert_eq!(lines, ["first", "zażółć", "last"]);
    assert!(reader.push(&vec![b'x'; MAX_LINE + 10]).is_empty());
    assert_eq!(reader.push(b"tail\nok\n"), ["ok"]);
}

#[test]
fn identity_store_keeps_the_pinned_device() {
    let directory = std::env::temp_dir().join(format!("polkey-store-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    let store = IdentityStore::new(directory.join("nested").join("device.json"));
    assert_eq!(store.load().unwrap(), None);
    store.save(Some("abcd")).unwrap();
    assert_eq!(store.load().unwrap().as_deref(), Some("abcd"));
    store.save(None).unwrap();
    assert_eq!(store.load().unwrap(), None);
    std::fs::write(directory.join("nested").join("device.json"), b"not json").unwrap();
    assert!(store.load().is_err());
    std::fs::remove_dir_all(&directory).unwrap();
}

#[tokio::test]
async fn pairing_is_required_for_an_unknown_device() {
    for pinned in [None, Some("00")] {
        let (link, mut key) = link();
        let session = Session::connect(link, pinned).await.unwrap();
        match session.status() {
            Status::Pairing { changed, code } => {
                assert_eq!(changed, pinned.is_some());
                assert_eq!(code.len(), 9);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(session.ctap(vec![4], None, None).await, Err(CtapError::Closed));
        assert!(key.commands.try_recv().is_err());
        session.confirm_pairing().await;
        assert!(matches!(session.status(), Status::Ready { .. }));
    }
}

#[tokio::test]
async fn rejected_pairing_sends_nothing() {
    let (link, mut key) = link();
    let session = Session::connect(link, None).await.unwrap();
    session.close().await;
    assert!(key.commands.recv().await.is_none());
}

#[tokio::test]
async fn request_and_chunked_response() {
    let (session, mut key) = connected().await;
    let expected: Vec<u8> = (0..5000u32).map(|value| value as u8).collect();
    let (sender, mut keepalives) = mpsc::unbounded_channel();
    let caller = session.clone();
    let call = tokio::spawn(async move { caller.ctap(vec![2, 1, 2, 3], Some(sender), None).await });
    let command = key.command().await;
    assert_eq!(command["cmd"], "CTAP");
    assert_eq!(request_data(&command), [2, 1, 2, 3]);
    let id = command["id"].as_u64().unwrap();
    key.event("KEEPALIVE", json!({"id": id + 7, "status": 9}));
    key.event("KEEPALIVE", json!({"id": id, "status": 2}));
    key.respond(id + 1, b"stale");
    key.respond(id, &expected);
    assert_eq!(call.await.unwrap(), Ok(expected));
    assert_eq!(keepalives.recv().await, Some(2));
    assert_eq!(keepalives.recv().await, None);
}

#[tokio::test]
async fn parallel_request_is_busy() {
    let (session, mut key) = connected().await;
    let caller = session.clone();
    let first = tokio::spawn(async move { caller.ctap(vec![4], None, None).await });
    let command = key.command().await;
    assert_eq!(session.ctap(vec![4], None, None).await, Err(CtapError::Busy));
    key.respond(command["id"].as_u64().unwrap(), &[0]);
    assert_eq!(first.await.unwrap(), Ok(vec![0]));
}

#[tokio::test]
async fn oversized_request_stays_local() {
    let (session, mut key) = connected().await;
    assert_eq!(session.ctap(vec![1; MAX_REQUEST + 1], None, None).await, Err(CtapError::TooLarge));
    assert!(key.commands.try_recv().is_err());
}

#[tokio::test]
async fn errors_of_the_key_are_reported() {
    let (session, mut key) = connected().await;
    for (code, expected) in [
        ("BUSY", CtapError::Busy),
        ("NOT_ALLOWED", CtapError::NotAllowed),
        ("TOO_LARGE", CtapError::TooLarge),
        ("BAD_REQUEST", CtapError::BadRequest),
    ] {
        let caller = session.clone();
        let call = tokio::spawn(async move { caller.ctap(vec![4], None, None).await });
        let id = key.command().await["id"].as_u64().unwrap();
        key.event(code, json!({"id": id}));
        assert_eq!(call.await.unwrap(), Err(expected));
    }
    for (message, expected) in [
        (json!({"type": "error", "module": "CTAP", "error_code": "UNAVAILABLE"}), CtapError::Unavailable),
        (json!({"type": "error", "module": "SECURITY", "error_code": "PIN_REQ"}), CtapError::Unsupported),
    ] {
        let caller = session.clone();
        let call = tokio::spawn(async move { caller.ctap(vec![4], None, None).await });
        key.command().await;
        key.replies.send(Reply::Event(message)).unwrap();
        assert_eq!(call.await.unwrap(), Err(expected));
    }
}

#[tokio::test]
async fn damaged_response_is_refused() {
    let (session, mut key) = connected().await;
    for data in [json!({"seq": 1, "last": true, "data": "AA=="}), json!({"seq": 0, "last": true, "data": "!!"})] {
        let caller = session.clone();
        let call = tokio::spawn(async move { caller.ctap(vec![4], None, None).await });
        let id = key.command().await["id"].as_u64().unwrap();
        let mut data = data.clone();
        data["id"] = json!(id);
        key.event("RESPONSE", data);
        assert_eq!(call.await.unwrap(), Err(CtapError::Damaged));
    }
}

#[tokio::test]
async fn cancel_is_forwarded_and_the_answer_returned() {
    let (session, mut key) = connected().await;
    let (cancel, cancelled) = oneshot::channel();
    let caller = session.clone();
    let call = tokio::spawn(async move { caller.ctap(vec![1, 0], None, Some(cancelled)).await });
    let id = key.command().await["id"].as_u64().unwrap();
    cancel.send(()).unwrap();
    let command = key.command().await;
    assert_eq!(command["cmd"], "CTAP_CANCEL");
    assert_eq!(command["id"].as_u64(), Some(id));
    key.respond(id, &[0x2d]);
    assert_eq!(call.await.unwrap(), Ok(vec![0x2d]));
}

#[tokio::test]
async fn dropped_cancel_handle_does_not_cancel() {
    let (session, mut key) = connected().await;
    let (cancel, cancelled) = oneshot::channel::<()>();
    let caller = session.clone();
    let call = tokio::spawn(async move { caller.ctap(vec![4], None, Some(cancelled)).await });
    let id = key.command().await["id"].as_u64().unwrap();
    drop(cancel);
    tokio::task::yield_now().await;
    key.respond(id, &[0]);
    assert_eq!(call.await.unwrap(), Ok(vec![0]));
    assert!(key.commands.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn silent_key_times_out_and_the_session_survives() {
    let (session, mut key) = connected().await;
    let caller = session.clone();
    let call = tokio::spawn(async move { caller.ctap(vec![4], None, None).await });
    key.command().await;
    assert_eq!(call.await.unwrap(), Err(CtapError::Timeout));
    assert!(matches!(session.status(), Status::Ready { .. }));
}

#[tokio::test]
async fn takeover_closes_the_session() {
    for code in ["SESSION_TAKEN", "SESSION_BUSY"] {
        let (session, mut key) = connected().await;
        let caller = session.clone();
        let call = tokio::spawn(async move { caller.ctap(vec![4], None, None).await });
        key.command().await;
        key.replies
            .send(Reply::Plain(format!(r#"{{"type":"error","module":"SYS","error_code":"{code}"}}"#)))
            .unwrap();
        assert_eq!(call.await.unwrap(), Err(CtapError::Closed));
        let mut status = session.watch();
        status.wait_for(|value| matches!(value, Status::Closed { .. })).await.unwrap();
    }
}

#[tokio::test]
async fn plaintext_responses_are_ignored() {
    let (session, mut key) = connected().await;
    let caller = session.clone();
    let call = tokio::spawn(async move { caller.ctap(vec![4], None, None).await });
    let id = key.command().await["id"].as_u64().unwrap();
    key.replies
        .send(Reply::Plain(format!(
            r#"{{"type":"event","module":"CTAP","event":"RESPONSE","data":{{"id":{id},"seq":0,"last":true,"data":"AQ=="}}}}"#
        )))
        .unwrap();
    key.respond(id, &[0]);
    assert_eq!(call.await.unwrap(), Ok(vec![0]));
}

#[tokio::test]
async fn lost_link_and_close() {
    let (session, mut key) = connected().await;
    let caller = session.clone();
    let call = tokio::spawn(async move { caller.ctap(vec![4], None, None).await });
    key.command().await;
    key.replies.send(Reply::Close).unwrap();
    assert_eq!(call.await.unwrap(), Err(CtapError::Closed));
    let (session, mut key) = connected().await;
    session.close().await;
    assert_eq!(key.command().await["cmd"], "DISCONNECT");
    assert_eq!(session.ctap(vec![4], None, None).await, Err(CtapError::Closed));
}

#[tokio::test(start_paused = true)]
async fn missing_handshake_reply() {
    let (outgoing, _hold) = mpsc::channel(4);
    let (_sender, incoming) = mpsc::channel(4);
    let link = polkey_core::link::Link { kind: polkey_core::link::LinkKind::Usb, outgoing, incoming };
    assert!(matches!(Session::connect(link, None).await, Err(ConnectError::NoAnswer)));
}

#[tokio::test]
async fn busy_device_refuses_the_handshake() {
    let (outgoing, _hold) = mpsc::channel(4);
    let (sender, incoming) = mpsc::channel(4);
    sender
        .send(r#"{"type":"error","module":"SYS","error_code":"SESSION_BUSY"}"#.to_string())
        .await
        .unwrap();
    let link = polkey_core::link::Link { kind: polkey_core::link::LinkKind::Bluetooth, outgoing, incoming };
    assert!(matches!(Session::connect(link, None).await, Err(ConnectError::Busy)));
    let _ = link_with(Device::default());
}
