use std::time::Instant;

use polkey_core::session::Session;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let argument = std::env::args().nth(1).ok_or("usage: polkey-probe ble|<serial port> [rounds]")?;
    let rounds: u32 = std::env::args().nth(2).map(|value| value.parse()).transpose()?.unwrap_or(5);
    for round in 1..=rounds {
        let started = Instant::now();
        let link = match argument.as_str() {
            "ble" => polkey_core::ble::open().await,
            port => polkey_core::serial::open(port),
        };
        let link = match link {
            Ok(link) => link,
            Err(error) => {
                println!("{round}: link failed after {:?}: {error}", started.elapsed());
                continue;
            }
        };
        let opened = started.elapsed();
        match Session::connect(link, None).await {
            Ok(session) => {
                session.confirm_pairing().await;
                let handshake = started.elapsed();
                let info = session.ctap(vec![4], None, None).await;
                println!(
                    "{round}: link {opened:?}, handshake {handshake:?}, getInfo {:?} bytes {:?}",
                    started.elapsed(),
                    info.map(|data| data.len())
                );
                session.close().await;
            }
            Err(error) => println!("{round}: handshake failed: {error}"),
        }
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    }
    Ok(())
}
