use std::time::Duration;

use polkey_core::provider::{Client, ProviderError};
use polkey_core::session::{CtapError, Session, Status};
use polkey_core::transport::{cancelled, Cancellable};
use tauri::{AppHandle, Manager};
use tokio::sync::watch;

use crate::prompts::{Prompt, Window};
use crate::state::{self, AppState};

const PAIRING_WAIT: Duration = Duration::from_secs(90);

#[derive(Clone, Copy)]
pub enum Kind {
    Register,
    SignIn,
}

async fn session(app: &AppHandle, window: &Window) -> Result<Session, ProviderError> {
    let state = app.state::<AppState>();
    if let Some(session) = state.ready().await {
        return Ok(session);
    }
    let link = state.store.settings().ok().and_then(|settings| settings.link).unwrap_or_else(|| "bluetooth".into());
    window.show(Prompt::Notice { text: "Connecting to the key".into() });
    let session = state::connect(app, &link).await.map_err(|text| {
        window.show(Prompt::Notice { text });
        ProviderError::Link(CtapError::Closed)
    })?;
    if matches!(session.status(), Status::Pairing { .. }) {
        window.show(Prompt::Notice { text: "Compare the pairing code and confirm it".into() });
        let mut status = session.watch();
        let confirmed = async move {
            let _ = status.wait_for(|value| !matches!(value, Status::Pairing { .. })).await;
        };
        tokio::select! {
            _ = confirmed => {}
            _ = cancelled(window.cancel.clone()) => return Err(ProviderError::Cancelled),
            _ = tokio::time::sleep(PAIRING_WAIT) => return Err(ProviderError::Cancelled),
        }
    }
    state.ready().await.ok_or(ProviderError::Link(CtapError::Closed))
}

pub async fn run(app: AppHandle, kind: Kind, request: Vec<u8>, cancel: watch::Receiver<bool>) -> Result<Vec<u8>, ProviderError> {
    let window = Window { app: app.clone(), cancel: cancel.clone() };
    let result = async {
        let session = session(&app, &window).await?;
        let transport = Cancellable { session, cancel };
        let client = Client::new(&transport, &window);
        match kind {
            Kind::Register => client.make_credential(&request).await,
            Kind::SignIn => client.get_assertion(&request).await,
        }
    }
    .await;
    window.show(match &result {
        Ok(_) => Prompt::Done,
        Err(error) => Prompt::Notice { text: error.to_string() },
    });
    result
}
