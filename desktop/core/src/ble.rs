use std::time::Duration;

use btleplug::api::{Central, CharPropFlags, Characteristic, Manager as _, Peripheral as _, ScanFilter, WriteType};
use btleplug::platform::{Adapter, Manager, Peripheral};
use futures::StreamExt;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout, Instant};
use uuid::Uuid;

use crate::link::{LineReader, Link, LinkError, LinkKind};

const SERVICE: Uuid = Uuid::from_u128(0x1f58e6d8_7ced_4bae_9a84_469113d44da4);
const INPUT: Uuid = Uuid::from_u128(0x1f58e6d9_7ced_4bae_9a84_469113d44da4);
const OUTPUT: Uuid = Uuid::from_u128(0x1f58e6da_7ced_4bae_9a84_469113d44da4);
const CHUNK: usize = 180;
const ATTEMPTS: u64 = 6;
const SCAN: Duration = Duration::from_secs(15);
const SETUP: Duration = Duration::from_secs(20);
const CONNECT_ATTEMPTS: u32 = 6;

fn failed(error: impl std::fmt::Display) -> LinkError {
    LinkError::Failed(error.to_string())
}

fn step<E: std::fmt::Display>(name: &'static str) -> impl Fn(E) -> LinkError {
    move |error| LinkError::Failed(format!("Bluetooth failed while {name}: {error}"))
}

async fn find(adapter: &Adapter) -> Result<Peripheral, LinkError> {
    adapter
        .start_scan(ScanFilter { services: vec![SERVICE] })
        .await
        .map_err(failed)?;
    let end = Instant::now() + SCAN;
    let mut found = None;
    while found.is_none() && Instant::now() < end {
        sleep(Duration::from_millis(300)).await;
        for peripheral in adapter.peripherals().await.map_err(failed)? {
            let Ok(Some(properties)) = peripheral.properties().await else {
                continue;
            };
            if properties.services.contains(&SERVICE) {
                found = Some(peripheral);
                break;
            }
        }
    }
    let _ = adapter.stop_scan().await;
    found.ok_or(LinkError::NotFound)
}

async fn characteristics(peripheral: &Peripheral) -> Result<(Characteristic, Characteristic), LinkError> {
    peripheral.connect().await.map_err(step("connecting"))?;
    peripheral.discover_services().await.map_err(step("reading the services"))?;
    let all = peripheral.characteristics();
    let pick = |wanted: Uuid| all.iter().find(|entry| entry.uuid == wanted).cloned();
    match (pick(INPUT), pick(OUTPUT)) {
        (Some(input), Some(output)) if output.properties.contains(CharPropFlags::NOTIFY) => Ok((input, output)),
        _ => Err(LinkError::Failed("the management service is incomplete".into())),
    }
}

pub async fn open() -> Result<Link, LinkError> {
    let manager = Manager::new().await.map_err(failed)?;
    let adapter = manager
        .adapters()
        .await
        .map_err(failed)?
        .into_iter()
        .next()
        .ok_or_else(|| LinkError::Failed("no Bluetooth adapter".into()))?;
    let mut attempt = 1;
    let (peripheral, input, mut notifications) = loop {
        let peripheral = find(&adapter).await?;
        let setup = async {
            let (input, output) = characteristics(&peripheral).await?;
            let notifications = peripheral.notifications().await.map_err(step("listening"))?;
            peripheral.subscribe(&output).await.map_err(step("subscribing"))?;
            Ok::<_, LinkError>((input, notifications))
        };
        let error = match timeout(SETUP, setup).await {
            Ok(Ok((input, notifications))) => break (peripheral, input, notifications),
            Ok(Err(error)) => error,
            Err(_) => LinkError::Failed(
                "the key did not accept the connection; pair it in the system settings first".into(),
            ),
        };
        let _ = peripheral.disconnect().await;
        if attempt >= CONNECT_ATTEMPTS {
            return Err(error);
        }
        attempt += 1;
        sleep(Duration::from_secs(1)).await;
    };

    let (outgoing, mut to_write) = mpsc::channel::<String>(16);
    let (received, incoming) = mpsc::channel::<String>(256);

    tokio::spawn(async move {
        let mut reader = LineReader::default();
        let mut alive = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                notification = notifications.next() => {
                    let Some(notification) = notification else { break };
                    if notification.uuid != OUTPUT { continue }
                    for line in reader.push(&notification.value) {
                        if received.send(line).await.is_err() { break }
                    }
                }
                line = to_write.recv() => {
                    let Some(line) = line else { break };
                    if write(&peripheral, &input, format!("{line}\n").as_bytes()).await.is_err() { break }
                }
                _ = alive.tick() => {
                    if !peripheral.is_connected().await.unwrap_or(false) { break }
                }
            }
        }
        let _ = peripheral.disconnect().await;
    });

    Ok(Link { kind: LinkKind::Bluetooth, outgoing, incoming })
}

async fn write(peripheral: &Peripheral, input: &Characteristic, data: &[u8]) -> Result<(), LinkError> {
    for chunk in data.chunks(CHUNK) {
        let mut attempt = 1;
        loop {
            match timeout(Duration::from_secs(5), peripheral.write(input, chunk, WriteType::WithResponse)).await {
                Ok(Ok(())) => break,
                _ if attempt < ATTEMPTS => {
                    sleep(Duration::from_millis(100 * attempt)).await;
                    attempt += 1;
                }
                _ => return Err(LinkError::Failed("writing over Bluetooth failed".into())),
            }
        }
    }
    Ok(())
}
