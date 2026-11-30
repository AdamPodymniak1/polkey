use std::collections::HashMap;
use std::sync::Mutex;

use polkey_core::provider::{Account, Answer, Interaction};
use polkey_core::transport::cancelled;
use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::{oneshot, watch};

use crate::state::AppState;

#[derive(Default)]
pub struct Prompts {
    waiting: Mutex<(u64, HashMap<u64, oneshot::Sender<Option<String>>>)>,
}

impl Prompts {
    fn open(&self) -> (u64, oneshot::Receiver<Option<String>>) {
        let (sender, receiver) = oneshot::channel();
        let mut waiting = self.waiting.lock().expect("the lock is never poisoned");
        waiting.0 += 1;
        let id = waiting.0;
        waiting.1.insert(id, sender);
        (id, receiver)
    }

    pub fn answer(&self, id: u64, answer: Option<String>) {
        if let Some(sender) = self.waiting.lock().expect("the lock is never poisoned").1.remove(&id) {
            let _ = sender.send(answer);
        }
    }
}

#[derive(Clone, serde::Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Prompt {
    Notice { text: String },
    Pin { id: u64, retries: u64 },
    Accounts { id: u64, accounts: Vec<Account> },
    Done,
}

pub struct Window {
    pub app: AppHandle,
    pub cancel: watch::Receiver<bool>,
}

impl Window {
    pub fn show(&self, prompt: Prompt) {
        if let Some(window) = self.app.get_webview_window("main") {
            let _ = window.show();
            let _ = window.unminimize();
            let _ = window.set_focus();
        }
        let _ = self.app.emit("prompt", prompt);
    }

    async fn wait(&self, receiver: oneshot::Receiver<Option<String>>) -> Option<String> {
        tokio::select! {
            answer = receiver => answer.ok().flatten(),
            _ = cancelled(self.cancel.clone()) => None,
        }
    }
}

impl Interaction for Window {
    fn notice(&self, text: &str) {
        self.show(Prompt::Notice { text: text.to_string() });
    }

    fn ask_pin(&self, retries: u64) -> Answer<'_, Option<String>> {
        Box::pin(async move {
            let (id, receiver) = self.app.state::<AppState>().prompts.open();
            self.show(Prompt::Pin { id, retries });
            self.wait(receiver).await.filter(|pin| !pin.is_empty())
        })
    }

    fn choose_account(&self, accounts: Vec<Account>) -> Answer<'_, Option<usize>> {
        Box::pin(async move {
            let (id, receiver) = self.app.state::<AppState>().prompts.open();
            self.show(Prompt::Accounts { id, accounts });
            self.wait(receiver).await.and_then(|index| index.parse().ok())
        })
    }
}
