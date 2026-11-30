#[cfg(unix)]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::path::PathBuf;

    use polkey_core::session::{Session, Status};
    use polkey_core::store::IdentityStore;

    let mut port = None;
    let mut bluetooth = false;
    let mut socket = None;
    let mut store = None;
    let mut accept = false;
    let mut arguments = std::env::args().skip(1);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--port" => port = arguments.next(),
            "--ble" => bluetooth = true,
            "--socket" => socket = arguments.next().map(PathBuf::from),
            "--store" => store = arguments.next().map(PathBuf::from),
            "--accept-new-device" => accept = true,
            _ => return Err(format!("unknown argument {argument}").into()),
        }
    }
    let store = IdentityStore::new(store.ok_or("--store is required")?);
    let link = match (port, bluetooth) {
        (Some(port), false) => polkey_core::serial::open(&port)?,
        #[cfg(feature = "ble")]
        (None, true) => polkey_core::ble::open().await?,
        _ => return Err("choose --port <path> or --ble".into()),
    };
    let session = Session::connect(link, store.load()?.as_deref()).await?;
    if let Status::Pairing { code, changed } = session.status() {
        if !accept {
            session.close().await;
            return Err(format!("unknown device {code} (changed: {changed}); use --accept-new-device after comparing the code").into());
        }
        store.save(Some(&session.identity))?;
        session.confirm_pairing().await;
        println!("paired {code}");
    }
    let (reports, replies) = match socket {
        Some(path) => polkey_core::testsocket::listen(&path)?,
        #[cfg(target_os = "linux")]
        None => polkey_core::uhid::open()?,
        #[cfg(not(target_os = "linux"))]
        None => return Err("--socket is required on this system".into()),
    };
    println!("ready");
    let bridge = tokio::spawn(polkey_core::bridge::run(session.clone(), reports, replies));
    let mut status = session.watch();
    tokio::select! {
        _ = bridge => {}
        _ = tokio::signal::ctrl_c() => {}
        _ = status.wait_for(|value| matches!(value, Status::Closed { .. })) => {}
    }
    println!("{:?}", session.status());
    session.close().await;
    Ok(())
}

#[cfg(not(unix))]
fn main() {
    eprintln!("this tool runs on Linux only");
}
