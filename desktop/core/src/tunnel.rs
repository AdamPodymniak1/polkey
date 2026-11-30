use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::Aes256Gcm;
use hmac::{Hmac, Mac};
use p256::ecdh::EphemeralSecret;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::PublicKey;
use rand_core::OsRng;
use sha2::{Digest, Sha256};

const LABEL: &[u8] = b"polkey-tunnel-v2";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HandshakeError {
    #[error("malformed handshake reply")]
    Malformed,
    #[error("the signature of the device is not valid")]
    BadSignature,
}

pub struct Handshake {
    secret: EphemeralSecret,
    host_public: Vec<u8>,
}

pub struct Tunnel {
    send: Aes256Gcm,
    receive: Aes256Gcm,
    send_counter: u64,
    receive_counter: Option<u64>,
}

pub struct Established {
    pub tunnel: Tunnel,
    pub identity: String,
    pub pairing_code: String,
}

fn nonce(counter: u64) -> [u8; 12] {
    let mut bytes = [0u8; 12];
    bytes[4..].copy_from_slice(&counter.to_be_bytes());
    bytes
}

fn direction_key(base: &[u8], direction: &[u8], transcript: &[u8]) -> Aes256Gcm {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(base).expect("any key length is accepted");
    mac.update(direction);
    mac.update(transcript);
    Aes256Gcm::new(&mac.finalize().into_bytes())
}

pub fn pairing_code(identity: &[u8]) -> String {
    let digest = hex::encode_upper(&Sha256::digest(identity)[..4]);
    format!("{}-{}", &digest[..4], &digest[4..])
}

impl Handshake {
    pub fn start() -> (Self, String) {
        let secret = EphemeralSecret::random(&mut OsRng);
        let host_public = secret.public_key().to_encoded_point(false).as_bytes().to_vec();
        let line = format!("DH_INIT:{}", hex::encode(&host_public));
        (Self { secret, host_public }, line)
    }

    pub fn finish(self, line: &str) -> Result<Established, HandshakeError> {
        let rest = line.trim().strip_prefix("DH_ACK:").ok_or(HandshakeError::Malformed)?;
        let parts = rest
            .split(':')
            .map(|part| hex::decode(part).map_err(|_| HandshakeError::Malformed))
            .collect::<Result<Vec<_>, _>>()?;
        let [device_public, identity, signature] = parts.as_slice() else {
            return Err(HandshakeError::Malformed);
        };
        if device_public.len() != 65 || identity.len() != 65 || signature.len() != 64 {
            return Err(HandshakeError::Malformed);
        }
        let mut transcript = LABEL.to_vec();
        transcript.extend_from_slice(&self.host_public);
        transcript.extend_from_slice(device_public);
        let verifying = VerifyingKey::from_sec1_bytes(identity).map_err(|_| HandshakeError::Malformed)?;
        let signature = Signature::from_slice(signature).map_err(|_| HandshakeError::BadSignature)?;
        verifying
            .verify(&transcript, &signature)
            .map_err(|_| HandshakeError::BadSignature)?;
        let peer = PublicKey::from_sec1_bytes(device_public).map_err(|_| HandshakeError::Malformed)?;
        let shared = self.secret.diffie_hellman(&peer);
        let base = Sha256::digest(shared.raw_secret_bytes());
        Ok(Established {
            tunnel: Tunnel {
                send: direction_key(&base, b"h2d", &transcript),
                receive: direction_key(&base, b"d2h", &transcript),
                send_counter: 0,
                receive_counter: None,
            },
            identity: hex::encode(identity),
            pairing_code: pairing_code(identity),
        })
    }
}

impl Tunnel {
    pub fn seal(&mut self, message: &str) -> String {
        let iv = nonce(self.send_counter);
        self.send_counter += 1;
        let body = self
            .send
            .encrypt(&iv.into(), message.as_bytes())
            .expect("messages are far below the size limit of the cipher");
        format!("ENC:{}:{}", hex::encode(iv), hex::encode(body))
    }

    pub fn open(&mut self, line: &str) -> Option<String> {
        let (iv, body) = line.trim().strip_prefix("ENC:")?.split_once(':')?;
        let iv: [u8; 12] = hex::decode(iv).ok()?.try_into().ok()?;
        let counter = u64::from_be_bytes(iv[4..].try_into().ok()?);
        if self.receive_counter.is_some_and(|last| counter <= last) {
            return None;
        }
        let plain = self
            .receive
            .decrypt(&iv.into(), hex::decode(body).ok()?.as_slice())
            .ok()?;
        self.receive_counter = Some(counter);
        String::from_utf8(plain).ok()
    }
}

pub mod device {
    use super::*;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::SigningKey;

    pub struct Device {
        pub identity: SigningKey,
    }

    impl Device {
        pub fn new() -> Self {
            Self { identity: SigningKey::random(&mut OsRng) }
        }

        pub fn identity_hex(&self) -> String {
            hex::encode(self.identity.verifying_key().to_encoded_point(false).as_bytes())
        }

        pub fn answer(&self, init: &str) -> Option<(String, Tunnel)> {
            let host_public = hex::decode(init.trim().strip_prefix("DH_INIT:")?).ok()?;
            let secret = EphemeralSecret::random(&mut OsRng);
            let device_public = secret.public_key().to_encoded_point(false).as_bytes().to_vec();
            let mut transcript = LABEL.to_vec();
            transcript.extend_from_slice(&host_public);
            transcript.extend_from_slice(&device_public);
            let signature: Signature = self.identity.sign(&transcript);
            let shared = secret.diffie_hellman(&PublicKey::from_sec1_bytes(&host_public).ok()?);
            let base = Sha256::digest(shared.raw_secret_bytes());
            let line = format!(
                "DH_ACK:{}:{}:{}",
                hex::encode(&device_public),
                self.identity_hex(),
                hex::encode(signature.to_bytes())
            );
            let tunnel = Tunnel {
                send: direction_key(&base, b"d2h", &transcript),
                receive: direction_key(&base, b"h2d", &transcript),
                send_counter: 0,
                receive_counter: None,
            };
            Some((line, tunnel))
        }
    }

    impl Default for Device {
        fn default() -> Self {
            Self::new()
        }
    }
}
