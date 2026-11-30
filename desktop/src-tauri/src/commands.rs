use ciborium::value::Value;
use polkey_core::provider::{decode_map, field, named};
use polkey_core::session::Status;
use tauri::{AppHandle, State};

use crate::state::{self, AppState, Connection};

#[derive(serde::Serialize)]
pub struct Provider {
    kind: &'static str,
    active: bool,
}

#[derive(serde::Serialize)]
pub struct Snapshot {
    connection: Option<Connection>,
    provider: Provider,
    paired: bool,
    link: Option<String>,
}

#[derive(serde::Serialize)]
pub struct KeyInfo {
    versions: Vec<String>,
    pin_set: bool,
    fingerprint: bool,
    algorithms: Vec<i64>,
    aaguid: String,
}

#[cfg(target_os = "linux")]
async fn provider(state: &AppState) -> Provider {
    let active = state.provider.lock().await.as_ref().is_some_and(|task| !task.inner().is_finished());
    Provider { kind: "virtual-key", active }
}

#[cfg(windows)]
async fn provider(_state: &AppState) -> Provider {
    Provider { kind: "windows-plugin", active: crate::windows::registered() }
}

#[cfg(not(any(target_os = "linux", windows)))]
async fn provider(_state: &AppState) -> Provider {
    Provider { kind: "none", active: false }
}

#[tauri::command]
pub async fn snapshot(state: State<'_, AppState>) -> Result<Snapshot, String> {
    let settings = state.store.settings().map_err(|error| error.to_string())?;
    Ok(Snapshot {
        connection: state.connection().await,
        provider: provider(&state).await,
        paired: settings.pinned_device.is_some(),
        link: settings.link,
    })
}

#[tauri::command]
pub fn list_ports() -> Vec<polkey_core::serial::Port> {
    polkey_core::serial::list()
}

#[tauri::command]
pub async fn connect(app: AppHandle, link: String) -> Result<(), String> {
    state::connect(&app, &link).await.map(|_| ())
}

#[tauri::command]
pub async fn confirm_pairing(app: AppHandle, state: State<'_, AppState>, code: String) -> Result<(), String> {
    let session = state.session.lock().await.clone().ok_or("not connected")?;
    match session.status() {
        Status::Pairing { code: expected, .. } if expected == code => {}
        _ => return Err("there is no pairing waiting for this code".into()),
    }
    state.store.save(Some(&session.identity)).map_err(|error| error.to_string())?;
    session.confirm_pairing().await;
    state::changed(&app);
    Ok(())
}

#[tauri::command]
pub async fn disconnect(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let session = state.session.lock().await.take();
    if let Some(session) = session {
        session.close().await;
    }
    state::changed(&app);
    Ok(())
}

#[tauri::command]
pub async fn forget_device(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    disconnect(app.clone(), state.clone()).await?;
    state.store.save(None).map_err(|error| error.to_string())?;
    state::changed(&app);
    Ok(())
}

#[tauri::command]
pub async fn key_info(state: State<'_, AppState>) -> Result<KeyInfo, String> {
    let session = state.ready().await.ok_or("not connected")?;
    let response = session.ctap(vec![0x04], None, None).await.map_err(|error| error.to_string())?;
    let entries = match response.split_first() {
        Some((0, body)) => decode_map(body),
        _ => None,
    }
    .ok_or("the key returned no information")?;
    let options = field(&entries, 4).cloned().unwrap_or(Value::Null);
    let flag = |name: &str| named(&options, name).and_then(Value::as_bool) == Some(true);
    let list = |key: u64| field(&entries, key).and_then(Value::as_array).cloned().unwrap_or_default();
    Ok(KeyInfo {
        versions: list(1).iter().filter_map(|entry| entry.as_text().map(str::to_string)).collect(),
        pin_set: flag("clientPin"),
        fingerprint: flag("uv"),
        algorithms: list(10)
            .iter()
            .filter_map(|entry| named(entry, "alg").and_then(Value::as_integer))
            .filter_map(|value| i64::try_from(value).ok())
            .collect(),
        aaguid: field(&entries, 3).and_then(Value::as_bytes).map(hex::encode).unwrap_or_default(),
    })
}

#[cfg(target_os = "linux")]
#[tauri::command]
pub async fn start_provider(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let session = state.ready().await.ok_or("connect to the key first")?;
    let mut provider = state.provider.lock().await;
    if provider.as_ref().is_some_and(|task| !task.inner().is_finished()) {
        return Ok(());
    }
    let handle = app.clone();
    let (started, result) = tokio::sync::oneshot::channel();
    *provider = Some(tauri::async_runtime::spawn(async move {
        match polkey_core::uhid::open() {
            Ok((reports, replies)) => {
                let _ = started.send(Ok(()));
                polkey_core::bridge::run(session, reports, replies).await;
            }
            Err(error) => {
                let _ = started.send(Err(format!(
                    "/dev/uhid cannot be opened ({error}). Install the udev rule from desktop/linux."
                )));
            }
        }
        let later = handle.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            state::changed(&later);
        });
    }));
    drop(provider);
    let outcome = result.await.map_err(|_| "the virtual key stopped".to_string())?;
    state::changed(&app);
    outcome
}

#[cfg(target_os = "linux")]
#[tauri::command]
pub async fn stop_provider(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    if let Some(task) = state.provider.lock().await.take() {
        task.abort();
        let _ = task.await;
    }
    state::changed(&app);
    Ok(())
}

#[cfg(windows)]
#[tauri::command]
pub async fn start_provider(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let info = key_info(state).await.map_err(|_| "connect to the key first".to_string())?;
    let aaguid = hex::decode(info.aaguid).map_err(|error| error.to_string())?;
    crate::windows::register(&aaguid)?;
    state::changed(&app);
    Ok(())
}

#[cfg(windows)]
#[tauri::command]
pub async fn stop_provider(app: AppHandle) -> Result<(), String> {
    crate::windows::unregister()?;
    state::changed(&app);
    Ok(())
}

#[cfg(not(any(target_os = "linux", windows)))]
#[tauri::command]
pub async fn start_provider() -> Result<(), String> {
    Err("this system is not supported".into())
}

#[cfg(not(any(target_os = "linux", windows)))]
#[tauri::command]
pub async fn stop_provider() -> Result<(), String> {
    Ok(())
}

#[tauri::command]
pub async fn answer_prompt(state: State<'_, AppState>, id: u64, answer: Option<String>) -> Result<(), String> {
    #[cfg(windows)]
    state.prompts.answer(id, answer);
    #[cfg(not(windows))]
    let _ = (state, id, answer);
    Ok(())
}
