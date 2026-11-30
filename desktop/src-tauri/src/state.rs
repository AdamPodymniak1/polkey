use std::path::PathBuf;

use polkey_core::link::LinkKind;
use polkey_core::session::{Session, Status};
use polkey_core::store::IdentityStore;
use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::Mutex;

pub struct AppState {
    pub store: IdentityStore,
    pub session: Mutex<Option<Session>>,
    pub connecting: Mutex<()>,
    #[cfg(target_os = "linux")]
    pub provider: Mutex<Option<tauri::async_runtime::JoinHandle<()>>>,
    #[cfg(windows)]
    pub prompts: crate::prompts::Prompts,
}

#[derive(serde::Serialize)]
pub struct Connection {
    pub link: LinkKind,
    #[serde(flatten)]
    pub status: Status,
}

impl AppState {
    pub fn new(path: PathBuf) -> Self {
        Self {
            store: IdentityStore::new(path),
            session: Mutex::new(None),
            connecting: Mutex::new(()),
            #[cfg(target_os = "linux")]
            provider: Mutex::new(None),
            #[cfg(windows)]
            prompts: Default::default(),
        }
    }

    pub async fn connection(&self) -> Option<Connection> {
        self.session
            .lock()
            .await
            .as_ref()
            .map(|session| Connection { link: session.kind, status: session.status() })
    }

    pub async fn ready(&self) -> Option<Session> {
        self.session
            .lock()
            .await
            .as_ref()
            .filter(|session| matches!(session.status(), Status::Ready { .. }))
            .cloned()
    }
}

pub fn changed(app: &AppHandle) {
    let _ = app.emit("changed", ());
}

pub async fn connect(app: &AppHandle, link: &str) -> Result<Session, String> {
    let state = app.state::<AppState>();
    let _guard = state.connecting.lock().await;
    let previous = state.session.lock().await.take();
    if let Some(previous) = previous {
        previous.close().await;
    }
    changed(app);
    let opened = match link.split_once(':') {
        Some(("usb", port)) => polkey_core::serial::open(port),
        _ if link == "bluetooth" => polkey_core::ble::open().await,
        _ => return Err("unknown connection type".into()),
    }
    .map_err(|error| error.to_string())?;
    let pinned = state.store.load().map_err(|error| format!("the settings file cannot be read: {error}"))?;
    let session = Session::connect(opened, pinned.as_deref()).await.map_err(|error| error.to_string())?;
    let _ = state.store.save_link(link);
    *state.session.lock().await = Some(session.clone());
    let mut status = session.watch();
    let watcher = app.clone();
    tauri::async_runtime::spawn(async move {
        while status.changed().await.is_ok() {
            changed(&watcher);
        }
        changed(&watcher);
    });
    changed(app);
    Ok(session)
}
