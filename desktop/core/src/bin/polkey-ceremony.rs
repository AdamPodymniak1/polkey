use std::io::{BufRead, Write};

use polkey_core::provider::{Account, Answer, Client, Interaction};
use polkey_core::session::Session;
use polkey_core::store::IdentityStore;

struct Terminal {
    pins: std::sync::Mutex<Vec<String>>,
    choice: usize,
}

impl Interaction for Terminal {
    fn notice(&self, text: &str) {
        eprintln!("{text}");
    }

    fn ask_pin(&self, retries: u64) -> Answer<'_, Option<String>> {
        eprintln!("PIN requested, {retries} attempts left");
        let pin = self.pins.lock().ok().and_then(|mut pins| (!pins.is_empty()).then(|| pins.remove(0)));
        Box::pin(async move { pin })
    }

    fn choose_account(&self, accounts: Vec<Account>) -> Answer<'_, Option<usize>> {
        eprintln!("accounts: {}", serde_json::to_string(&accounts).unwrap_or_default());
        let choice = self.choice;
        Box::pin(async move { Some(choice) })
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut arguments = std::env::args().skip(1);
    let port = arguments.next().ok_or("usage: polkey-ceremony <port> <store>")?;
    let store = IdentityStore::new(arguments.next().ok_or("usage: polkey-ceremony <port> <store>")?.into());
    let link = polkey_core::serial::open(&port)?;
    let session = Session::connect(link, store.load()?.as_deref()).await?;
    store.save(Some(&session.identity))?;
    session.confirm_pairing().await;
    println!("ready");
    std::io::stdout().flush()?;
    for line in std::io::stdin().lock().lines() {
        let request: serde_json::Value = serde_json::from_str(&line?)?;
        let terminal = Terminal {
            pins: std::sync::Mutex::new(
                request["pins"]
                    .as_array()
                    .map(|pins| pins.iter().filter_map(|pin| pin.as_str().map(str::to_string)).collect())
                    .unwrap_or_default(),
            ),
            choice: request["choice"].as_u64().unwrap_or(0) as usize,
        };
        let client = Client::new(&session, &terminal);
        let data = hex::decode(request["data"].as_str().ok_or("no data")?)?;
        let outcome = match request["kind"].as_str() {
            Some("create") => client.make_credential(&data).await,
            _ => client.get_assertion(&data).await,
        };
        let reply = match outcome {
            Ok(response) => serde_json::json!({"data": hex::encode(response)}),
            Err(error) => serde_json::json!({"error": format!("{error:?}")}),
        };
        println!("{reply}");
        std::io::stdout().flush()?;
    }
    session.close().await;
    Ok(())
}
