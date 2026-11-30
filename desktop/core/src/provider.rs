use std::future::Future;
use std::pin::Pin;

use aes::cipher::block_padding::NoPadding;
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use ciborium::value::Value;
use hmac::{Hmac, Mac};
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::PublicKey;
use rand_core::OsRng;
use sha2::{Digest, Sha256};

use crate::session::CtapError;

const MAKE_CREDENTIAL: u8 = 0x01;
const GET_ASSERTION: u8 = 0x02;
const GET_INFO: u8 = 0x04;
const CLIENT_PIN: u8 = 0x06;
const GET_NEXT_ASSERTION: u8 = 0x08;

const PERMISSION_REGISTER: u64 = 0x01;
const PERMISSION_ASSERT: u64 = 0x02;
const BATCH_LIMIT: u64 = 8;

const ERR_CREDENTIAL_EXCLUDED: u8 = 0x19;
const ERR_UNSUPPORTED_ALGORITHM: u8 = 0x26;
const ERR_UNSUPPORTED_OPTION: u8 = 0x2b;
const ERR_NO_CREDENTIALS: u8 = 0x2e;
const ERR_PIN_INVALID: u8 = 0x31;
const ERR_PIN_BLOCKED: u8 = 0x32;
const ERR_UV_BLOCKED: u8 = 0x3c;
const ERR_UV_INVALID: u8 = 0x3f;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProviderError {
    #[error("the operation was cancelled")]
    Cancelled,
    #[error("the key holds no passkey for this site")]
    NoCredential,
    #[error("this key is already registered for the account")]
    Excluded,
    #[error("the key supports none of the requested algorithms")]
    UnsupportedAlgorithm,
    #[error("the PIN is blocked")]
    PinBlocked,
    #[error("set a PIN or enrol a fingerprint on the key first")]
    VerificationUnavailable,
    #[error("change the PIN of the key first")]
    PinChangeRequired,
    #[error("the request is not valid")]
    BadRequest,
    #[error("the key answered with error {0:#04x}")]
    Key(u8),
    #[error(transparent)]
    Link(#[from] CtapError),
}

pub type Answer<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait Transport: Send + Sync {
    fn exchange(&self, request: Vec<u8>) -> Answer<'_, Result<Vec<u8>, CtapError>>;
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Account {
    pub name: String,
    pub display_name: String,
    pub id: String,
}

pub trait Interaction: Send + Sync {
    fn notice(&self, text: &str);
    fn ask_pin(&self, retries: u64) -> Answer<'_, Option<String>>;
    fn choose_account(&self, accounts: Vec<Account>) -> Answer<'_, Option<usize>>;
}

type Entries = Vec<(Value, Value)>;

pub fn integer(value: u64) -> Value {
    Value::Integer(value.into())
}

pub fn text(value: &str) -> Value {
    Value::Text(value.to_string())
}

pub fn field(entries: &[(Value, Value)], key: u64) -> Option<&Value> {
    entries.iter().find(|(name, _)| *name == integer(key)).map(|(_, value)| value)
}

pub fn named<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value
        .as_map()?
        .iter()
        .find(|(name, _)| name.as_text() == Some(key))
        .map(|(_, value)| value)
}

fn number(value: Option<&Value>) -> Option<u64> {
    value.and_then(Value::as_integer).and_then(|entry| u64::try_from(entry).ok())
}

fn set(entries: &mut Entries, key: u64, value: Value) {
    entries.retain(|(name, _)| *name != integer(key));
    let position = entries
        .iter()
        .position(|(name, _)| number(Some(name)).is_some_and(|other| other > key))
        .unwrap_or(entries.len());
    entries.insert(position, (integer(key), value));
}

fn remove(entries: &mut Entries, key: u64) {
    entries.retain(|(name, _)| *name != integer(key));
}

pub fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).expect("writing to memory cannot fail");
    out
}

pub fn decode_map(data: &[u8]) -> Option<Entries> {
    let mut rest = data;
    let value: Value = ciborium::from_reader(&mut rest).ok()?;
    match value {
        Value::Map(entries) if rest.is_empty() => Some(entries),
        _ => None,
    }
}

#[derive(Debug, Clone, Default)]
pub struct Info {
    pub client_pin: bool,
    pub built_in_verification: bool,
    pub scoped_tokens: bool,
    pub force_pin_change: bool,
    pub max_credentials: u64,
    pub max_credential_id: u64,
    pub algorithms: Vec<i128>,
}

struct Agreement {
    public: Value,
    secret: [u8; 32],
}

#[derive(Default)]
struct Authorisation {
    parameter: Option<Vec<u8>>,
    built_in: bool,
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("any key length is accepted");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn encrypt(key: &[u8; 32], data: &[u8]) -> Vec<u8> {
    cbc::Encryptor::<aes::Aes256>::new(key.into(), &[0u8; 16].into()).encrypt_padded_vec_mut::<NoPadding>(data)
}

fn decrypt(key: &[u8; 32], data: &[u8]) -> Option<Vec<u8>> {
    cbc::Decryptor::<aes::Aes256>::new(key.into(), &[0u8; 16].into())
        .decrypt_padded_vec_mut::<NoPadding>(data)
        .ok()
}

pub struct Client<'a> {
    transport: &'a dyn Transport,
    interaction: &'a dyn Interaction,
}

impl<'a> Client<'a> {
    pub fn new(transport: &'a dyn Transport, interaction: &'a dyn Interaction) -> Self {
        Self { transport, interaction }
    }

    async fn command(&self, code: u8, parameters: Option<Entries>) -> Result<Entries, ProviderError> {
        let mut request = vec![code];
        if let Some(parameters) = parameters {
            request.extend(encode(&Value::Map(parameters)));
        }
        let response = self.transport.exchange(request).await?;
        match response.split_first() {
            Some((0, [])) => Ok(Vec::new()),
            Some((0, body)) => decode_map(body).ok_or(ProviderError::Link(CtapError::Damaged)),
            Some((&status, _)) => Err(match status {
                ERR_CREDENTIAL_EXCLUDED => ProviderError::Excluded,
                ERR_UNSUPPORTED_ALGORITHM => ProviderError::UnsupportedAlgorithm,
                ERR_NO_CREDENTIALS => ProviderError::NoCredential,
                ERR_PIN_BLOCKED => ProviderError::PinBlocked,
                0x2d => ProviderError::Cancelled,
                other => ProviderError::Key(other),
            }),
            None => Err(ProviderError::Link(CtapError::Damaged)),
        }
    }

    pub async fn info(&self) -> Result<Info, ProviderError> {
        let reply = self.command(GET_INFO, None).await?;
        let options = field(&reply, 4).cloned().unwrap_or(Value::Map(Vec::new()));
        let option = |name: &str| named(&options, name).and_then(Value::as_bool) == Some(true);
        Ok(Info {
            client_pin: option("clientPin"),
            built_in_verification: option("uv"),
            scoped_tokens: option("pinUvAuthToken"),
            force_pin_change: field(&reply, 12).and_then(Value::as_bool) == Some(true),
            max_credentials: number(field(&reply, 7)).unwrap_or(1),
            max_credential_id: number(field(&reply, 8)).unwrap_or(1023),
            algorithms: field(&reply, 10)
                .and_then(Value::as_array)
                .map(|list| {
                    list.iter()
                        .filter_map(|entry| named(entry, "alg").and_then(Value::as_integer))
                        .map(i128::from)
                        .collect()
                })
                .unwrap_or_default(),
        })
    }

    async fn agreement(&self) -> Result<Agreement, ProviderError> {
        let reply = self.command(CLIENT_PIN, Some(vec![(integer(1), integer(1)), (integer(2), integer(2))])).await?;
        let damaged = ProviderError::Link(CtapError::Damaged);
        let key = field(&reply, 1).and_then(Value::as_map).ok_or_else(|| damaged.clone())?;
        let coordinate = |index: i64| {
            key.iter()
                .find(|(name, _)| *name == Value::Integer(index.into()))
                .and_then(|(_, value)| value.as_bytes())
        };
        let mut point = vec![4u8];
        point.extend(coordinate(-2).ok_or_else(|| damaged.clone())?);
        point.extend(coordinate(-3).ok_or_else(|| damaged.clone())?);
        let peer = PublicKey::from_sec1_bytes(&point).map_err(|_| damaged.clone())?;
        let own = EphemeralSecret::random(&mut OsRng);
        let public = own.public_key().to_encoded_point(false);
        let secret = Sha256::digest(own.diffie_hellman(&peer).raw_secret_bytes()).into();
        let (x, y) = (public.x().expect("not the identity"), public.y().expect("not compressed"));
        let signed = |value: i64| Value::Integer(value.into());
        Ok(Agreement {
            public: Value::Map(vec![
                (signed(1), signed(2)),
                (signed(3), signed(-25)),
                (signed(-1), signed(1)),
                (signed(-2), Value::Bytes(x.to_vec())),
                (signed(-3), Value::Bytes(y.to_vec())),
            ]),
            secret,
        })
    }

    async fn token(&self, info: &Info, pin: Option<&str>, permissions: u64, rp_id: &str) -> Result<Vec<u8>, ProviderError> {
        let agreement = self.agreement().await?;
        let mut parameters = vec![(integer(1), integer(1))];
        let subcommand = match pin {
            None => 6,
            Some(_) if info.scoped_tokens => 9,
            Some(_) => 5,
        };
        parameters.push((integer(2), integer(subcommand)));
        parameters.push((integer(3), agreement.public));
        if let Some(pin) = pin {
            let hash = Sha256::digest(pin.as_bytes());
            parameters.push((integer(6), Value::Bytes(encrypt(&agreement.secret, &hash[..16]))));
        }
        if subcommand != 5 {
            parameters.push((integer(9), integer(permissions)));
            parameters.push((integer(10), text(rp_id)));
        }
        let reply = self.command(CLIENT_PIN, Some(parameters)).await?;
        field(&reply, 2)
            .and_then(Value::as_bytes)
            .and_then(|encrypted| decrypt(&agreement.secret, encrypted))
            .ok_or(ProviderError::Link(CtapError::Damaged))
    }

    async fn authorise(
        &self,
        info: &Info,
        needed: bool,
        permissions: u64,
        rp_id: &str,
        hash: &[u8],
        use_pin: bool,
    ) -> Result<Authorisation, ProviderError> {
        if !needed {
            return Ok(Authorisation::default());
        }
        if info.force_pin_change {
            return Err(ProviderError::PinChangeRequired);
        }
        if info.built_in_verification && !use_pin {
            if !info.scoped_tokens {
                return Ok(Authorisation { parameter: None, built_in: true });
            }
            self.interaction.notice("Touch the fingerprint sensor of the key");
            let token = self.token(info, None, permissions, rp_id).await?;
            let parameter = hmac_sha256(&token, hash)[..16].to_vec();
            return Ok(Authorisation { parameter: Some(parameter), built_in: false });
        }
        if !info.client_pin {
            return Err(ProviderError::VerificationUnavailable);
        }
        loop {
            let query = vec![(integer(1), integer(1)), (integer(2), integer(1))];
            let retries = number(field(&self.command(CLIENT_PIN, Some(query)).await?, 3)).unwrap_or(0);
            if retries == 0 {
                return Err(ProviderError::PinBlocked);
            }
            let pin = self.interaction.ask_pin(retries).await.ok_or(ProviderError::Cancelled)?;
            match self.token(info, Some(&pin), permissions, rp_id).await {
                Ok(token) => {
                    let parameter = hmac_sha256(&token, hash)[..16].to_vec();
                    return Ok(Authorisation { parameter: Some(parameter), built_in: false });
                }
                Err(ProviderError::Key(ERR_PIN_INVALID)) => self.interaction.notice("Wrong PIN"),
                Err(error) => return Err(error),
            }
        }
    }

    async fn find(
        &self,
        rp_id: &str,
        hash: &[u8],
        groups: &[Vec<Value>],
        authorisation: &Authorisation,
    ) -> Result<Option<Value>, ProviderError> {
        for group in groups {
            let mut parameters = vec![
                (integer(1), text(rp_id)),
                (integer(2), Value::Bytes(hash.to_vec())),
                (integer(3), Value::Array(group.clone())),
            ];
            apply(&mut parameters, vec![(text("up"), Value::Bool(false))], authorisation, 6);
            match self.command(GET_ASSERTION, Some(parameters)).await {
                Ok(reply) => return Ok(field(&reply, 1).cloned().or_else(|| group.first().cloned())),
                Err(ProviderError::NoCredential) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    pub async fn make_credential(&self, request: &[u8]) -> Result<Vec<u8>, ProviderError> {
        let original = decode_map(request).ok_or(ProviderError::BadRequest)?;
        let hash = field(&original, 1).and_then(Value::as_bytes).ok_or(ProviderError::BadRequest)?.clone();
        let rp_id = field(&original, 2)
            .and_then(|rp| named(rp, "id"))
            .and_then(Value::as_text)
            .ok_or(ProviderError::BadRequest)?
            .to_string();
        let info = self.info().await?;
        let algorithms: Vec<Value> = field(&original, 4)
            .and_then(Value::as_array)
            .ok_or(ProviderError::BadRequest)?
            .iter()
            .filter(|entry| {
                named(entry, "alg")
                    .and_then(Value::as_integer)
                    .is_some_and(|alg| info.algorithms.contains(&i128::from(alg)))
            })
            .cloned()
            .collect();
        if algorithms.is_empty() {
            return Err(ProviderError::UnsupportedAlgorithm);
        }
        let options = field(&original, 7).cloned().unwrap_or(Value::Map(Vec::new()));
        let verification = named(&options, "uv").and_then(Value::as_bool) == Some(true)
            || field(&original, 8).is_some();
        let resident = named(&options, "rk").and_then(Value::as_bool) == Some(true);
        let groups = batches(&info, field(&original, 5));
        let permissions = PERMISSION_REGISTER | if groups.len() > 1 { PERMISSION_ASSERT } else { 0 };
        let possible = info.client_pin || info.built_in_verification;
        let needed = possible || verification;

        let mut use_pin = false;
        loop {
            let outcome = async {
                let authorisation = self.authorise(&info, needed, permissions, &rp_id, &hash, use_pin).await?;
                let mut exclude = groups.first().cloned();
                if groups.len() > 1 {
                    exclude = self.find(&rp_id, &hash, &groups, &authorisation).await?.map(|found| vec![found]);
                }
                let mut parameters = original.clone();
                for key in [5, 6, 7, 8, 9] {
                    remove(&mut parameters, key);
                }
                set(&mut parameters, 4, Value::Array(algorithms.clone()));
                if let Some(exclude) = exclude {
                    set(&mut parameters, 5, Value::Array(exclude));
                }
                if let Some(extensions) = supported_extensions(field(&original, 6)) {
                    set(&mut parameters, 6, extensions);
                }
                let flags = if resident { vec![(text("rk"), Value::Bool(true))] } else { Vec::new() };
                apply(&mut parameters, flags, &authorisation, 8);
                self.interaction.notice("Confirm on the key");
                self.command(MAKE_CREDENTIAL, Some(parameters)).await
            }
            .await;
            match outcome {
                Ok(reply) => return Ok(encode(&Value::Map(reply))),
                Err(error) if !use_pin && fallback(&info, &error) => {
                    self.interaction.notice("Fingerprint verification is not available, enter the PIN");
                    use_pin = true;
                }
                Err(error) => return Err(error),
            }
        }
    }

    pub async fn get_assertion(&self, request: &[u8]) -> Result<Vec<u8>, ProviderError> {
        let original = decode_map(request).ok_or(ProviderError::BadRequest)?;
        let rp_id = field(&original, 1).and_then(Value::as_text).ok_or(ProviderError::BadRequest)?.to_string();
        let hash = field(&original, 2).and_then(Value::as_bytes).ok_or(ProviderError::BadRequest)?.clone();
        let info = self.info().await?;
        let groups = batches(&info, field(&original, 3));
        let listed = field(&original, 3).and_then(Value::as_array).is_some_and(|list| !list.is_empty());
        if listed && groups.is_empty() {
            return Err(ProviderError::NoCredential);
        }
        let options = field(&original, 5).cloned().unwrap_or(Value::Map(Vec::new()));
        let needed = named(&options, "uv").and_then(Value::as_bool) == Some(true) || field(&original, 6).is_some();

        let mut use_pin = false;
        let (reply, chosen) = loop {
            let outcome = async {
                let authorisation = self.authorise(&info, needed, PERMISSION_ASSERT, &rp_id, &hash, use_pin).await?;
                let mut allow = groups.first().cloned();
                if groups.len() > 1 {
                    let found = self.find(&rp_id, &hash, &groups, &authorisation).await?;
                    allow = Some(vec![found.ok_or(ProviderError::NoCredential)?]);
                }
                let mut parameters = original.clone();
                for key in [3, 4, 5, 6, 7] {
                    remove(&mut parameters, key);
                }
                if let Some(allow) = &allow {
                    set(&mut parameters, 3, Value::Array(allow.clone()));
                }
                if let Some(extensions) = supported_extensions(field(&original, 4)) {
                    set(&mut parameters, 4, extensions);
                }
                apply(&mut parameters, Vec::new(), &authorisation, 6);
                self.interaction.notice("Confirm on the key");
                let single = allow.filter(|list| list.len() == 1).map(|mut list| list.remove(0));
                Ok::<_, ProviderError>((self.command(GET_ASSERTION, Some(parameters)).await?, single))
            }
            .await;
            match outcome {
                Ok(done) => break done,
                Err(error) if !use_pin && needed && fallback(&info, &error) => {
                    self.interaction.notice("Fingerprint verification is not available, enter the PIN");
                    use_pin = true;
                }
                Err(error) => return Err(error),
            }
        };

        let total = number(field(&reply, 5)).unwrap_or(1).min(64);
        let mut replies = vec![reply];
        for _ in 1..total {
            replies.push(self.command(GET_NEXT_ASSERTION, None).await?);
        }
        let mut selected = 0;
        if replies.len() > 1 {
            let accounts = replies.iter().map(|entry| account(field(entry, 4))).collect();
            selected = self.interaction.choose_account(accounts).await.ok_or(ProviderError::Cancelled)?;
        }
        if selected >= replies.len() {
            return Err(ProviderError::Cancelled);
        }
        let mut response = replies.swap_remove(selected);
        remove(&mut response, 5);
        if field(&response, 1).is_none() {
            let descriptor = chosen.ok_or(ProviderError::Link(CtapError::Damaged))?;
            set(&mut response, 1, descriptor);
        }
        Ok(encode(&Value::Map(response)))
    }
}

fn fallback(info: &Info, error: &ProviderError) -> bool {
    info.built_in_verification
        && info.client_pin
        && matches!(error, ProviderError::Key(ERR_UNSUPPORTED_OPTION | ERR_UV_BLOCKED | ERR_UV_INVALID))
}

fn apply(parameters: &mut Entries, mut flags: Entries, authorisation: &Authorisation, key: u64) {
    if authorisation.built_in {
        flags.push((text("uv"), Value::Bool(true)));
    }
    if !flags.is_empty() {
        set(parameters, key - 1, Value::Map(flags));
    }
    if let Some(value) = &authorisation.parameter {
        set(parameters, key, Value::Bytes(value.clone()));
        set(parameters, key + 1, integer(1));
    }
}

fn supported_extensions(extensions: Option<&Value>) -> Option<Value> {
    let kept: Entries = extensions?
        .as_map()?
        .iter()
        .filter(|(name, _)| matches!(name.as_text(), Some("credProtect" | "credBlob" | "minPinLength")))
        .cloned()
        .collect();
    (!kept.is_empty()).then_some(Value::Map(kept))
}

fn batches(info: &Info, list: Option<&Value>) -> Vec<Vec<Value>> {
    let usable: Vec<Value> = list
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter(|entry| {
                    named(entry, "id")
                        .and_then(Value::as_bytes)
                        .is_some_and(|id| !id.is_empty() && id.len() as u64 <= info.max_credential_id)
                })
                .map(|entry| {
                    Value::Map(vec![
                        (text("id"), named(entry, "id").cloned().unwrap_or(Value::Null)),
                        (text("type"), text("public-key")),
                    ])
                })
                .collect()
        })
        .unwrap_or_default();
    let size = info.max_credentials.clamp(1, BATCH_LIMIT) as usize;
    usable.chunks(size).map(<[Value]>::to_vec).collect()
}

fn account(user: Option<&Value>) -> Account {
    let get = |name: &str| user.and_then(|entry| named(entry, name));
    let string = |name: &str| get(name).and_then(Value::as_text).unwrap_or_default().to_string();
    Account {
        name: string("name"),
        display_name: string("displayName"),
        id: get("id").and_then(Value::as_bytes).map(hex::encode).unwrap_or_default(),
    }
}
