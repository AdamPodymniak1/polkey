use std::time::{Duration, Instant};

use ciborium::value::Value;
use tokio::sync::{mpsc, oneshot};

use crate::ctaphid::{packets, Action, Hid, Report, ERR_BUSY, KEEPALIVE};
use crate::session::{CtapError, Session, MAX_REQUEST};

const GET_INFO: u8 = 0x04;
const MAX_MESSAGE_KEY: u8 = 5;
const KEEPALIVE_INTERVAL: Duration = Duration::from_millis(100);
const BUSY_ATTEMPTS: u32 = 20;
const BUSY_PAUSE: Duration = Duration::from_millis(100);

const CTAP2_ERR_KEEPALIVE_CANCEL: u8 = 0x2d;
const CTAP2_ERR_NOT_ALLOWED: u8 = 0x30;
const CTAP2_ERR_REQUEST_TOO_LARGE: u8 = 0x39;
const CTAP2_ERR_ACTION_TIMEOUT: u8 = 0x3a;
const CTAP1_ERR_INVALID_COMMAND: u8 = 0x01;
const CTAP1_ERR_OTHER: u8 = 0x7f;

pub fn limit_message_size(response: Vec<u8>) -> Vec<u8> {
    if response.first() != Some(&0) {
        return response;
    }
    let Ok(Value::Map(mut entries)) = ciborium::from_reader::<Value, _>(&response[1..]) else {
        return response;
    };
    for (key, value) in entries.iter_mut() {
        if key.as_integer() == Some(MAX_MESSAGE_KEY.into()) {
            let current = value.as_integer().and_then(|number| u64::try_from(number).ok());
            if current.is_some_and(|number| number > MAX_REQUEST as u64) {
                *value = Value::Integer((MAX_REQUEST as u64).into());
            }
        }
    }
    let mut out = vec![0u8];
    match ciborium::into_writer(&Value::Map(entries), &mut out) {
        Ok(()) => out,
        Err(_) => response,
    }
}

fn outcome(command: Option<u8>, result: Result<Vec<u8>, CtapError>) -> Result<Vec<u8>, u8> {
    match result {
        Ok(data) if command == Some(GET_INFO) => Ok(limit_message_size(data)),
        Ok(data) => Ok(data),
        Err(CtapError::Busy) => Err(ERR_BUSY),
        Err(error) => Ok(vec![match error {
            CtapError::NotAllowed => CTAP2_ERR_NOT_ALLOWED,
            CtapError::TooLarge => CTAP2_ERR_REQUEST_TOO_LARGE,
            CtapError::Timeout => CTAP2_ERR_ACTION_TIMEOUT,
            CtapError::BadRequest | CtapError::Unsupported => CTAP1_ERR_INVALID_COMMAND,
            _ => CTAP1_ERR_OTHER,
        }]),
    }
}

struct Running {
    channel: u32,
    status: u8,
    cancel: Option<oneshot::Sender<()>>,
}

async fn call(
    session: &Session,
    data: Vec<u8>,
    keepalive: mpsc::UnboundedSender<u8>,
    mut cancelled: oneshot::Receiver<()>,
) -> Result<Vec<u8>, CtapError> {
    let mut listening = true;
    for _ in 0..BUSY_ATTEMPTS {
        let (stop, stopped) = oneshot::channel();
        let mut stop = Some(stop);
        let attempt = session.ctap(data.clone(), Some(keepalive.clone()), Some(stopped));
        tokio::pin!(attempt);
        let result = loop {
            tokio::select! {
                value = &mut attempt => break value,
                signal = &mut cancelled, if listening => {
                    listening = false;
                    if signal.is_ok() {
                        if let Some(stop) = stop.take() {
                            let _ = stop.send(());
                        }
                    }
                }
            }
        };
        if result != Err(CtapError::Busy) {
            return result;
        }
        tokio::select! {
            _ = tokio::time::sleep(BUSY_PAUSE) => {}
            Ok(()) = &mut cancelled, if listening => return Ok(vec![CTAP2_ERR_KEEPALIVE_CANCEL]),
        }
    }
    Err(CtapError::Busy)
}

pub async fn run(
    session: Session,
    mut reports: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<Report>,
) {
    let mut hid = Hid::new();
    let mut running: Option<Running> = None;
    let (done, mut finished) = mpsc::unbounded_channel::<(u64, u32, Result<Vec<u8>, u8>)>();
    let (statuses, mut keepalives) = mpsc::unbounded_channel::<(u64, u8)>();
    let mut generation = 0u64;
    let mut tick = tokio::time::interval(KEEPALIVE_INTERVAL);
    let mut closed = session.watch();

    loop {
        let mut out: Vec<Report> = Vec::new();
        tokio::select! {
            report = reports.recv() => {
                let Some(report) = report else { break };
                for action in hid.receive(&report, Instant::now()) {
                    match action {
                        Action::Send(packets) => out.extend(packets),
                        Action::Cancel => {
                            if let Some(entry) = running.as_mut() {
                                if let Some(cancel) = entry.cancel.take() {
                                    let _ = cancel.send(());
                                }
                                if hid.active() != Some(entry.channel) {
                                    running = None;
                                }
                            }
                        }
                        Action::Call { channel, data } => {
                            generation += 1;
                            let current = generation;
                            let (cancel, cancelled) = oneshot::channel();
                            running = Some(Running { channel, status: 1, cancel: Some(cancel) });
                            let session = session.clone();
                            let done = done.clone();
                            let statuses = statuses.clone();
                            tokio::spawn(async move {
                                let command = data.first().copied();
                                let (keepalive, mut received) = mpsc::unbounded_channel();
                                let forward = tokio::spawn(async move {
                                    while let Some(status) = received.recv().await {
                                        let _ = statuses.send((current, status));
                                    }
                                });
                                let result = call(&session, data, keepalive, cancelled).await;
                                let _ = forward.await;
                                let _ = done.send((current, channel, outcome(command, result)));
                            });
                        }
                    }
                }
            }
            Some((number, channel, result)) = finished.recv() => {
                if number == generation {
                    running = None;
                    out.extend(hid.finish(channel, result));
                }
            }
            Some((number, status)) = keepalives.recv() => {
                if let Some(entry) = running.as_mut().filter(|_| number == generation) {
                    entry.status = status;
                    out.extend(packets(entry.channel, KEEPALIVE, &[status]));
                }
            }
            _ = tick.tick() => {
                if let Some(Action::Send(packets)) = hid.expire(Instant::now()) {
                    out.extend(packets);
                }
                if let Some(entry) = running.as_ref() {
                    out.extend(packets(entry.channel, KEEPALIVE, &[entry.status]));
                }
            }
            _ = closed.wait_for(|status| matches!(status, crate::session::Status::Closed { .. })) => break,
        }
        for report in out {
            if replies.send(report).await.is_err() {
                return;
            }
        }
    }
    if let Some(cancel) = running.and_then(|entry| entry.cancel) {
        let _ = cancel.send(());
    }
}
