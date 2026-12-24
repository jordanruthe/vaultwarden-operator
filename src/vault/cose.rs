//! Bitwarden's "V2 encryption": COSE keys and messages (RFC 9052).
//!
//! Accounts created with Vaultwarden 1.38 or newer use it. Three things differ from the
//! encryption handled in `crypto.rs`:
//! - The user key is a COSE key, which names its algorithm and has an id.
//! - Cipher strings of type 7 hold a base64 `COSE_Encrypt0` message.
//! - Personal items are one encrypted CBOR document (a "blob") instead of encrypted fields.

use aes::{cipher::BlockCipherEncrypt, Aes256};
use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use chacha20poly1305::XChaCha20Poly1305;
use coset::{
    cbor::Value,
    iana::{self, EnumI64},
    CborSerializable, CoseEncrypt0, Header, Label, RegisteredLabel, RegisteredLabelWithPrivate,
};
use hmac::{Hmac, KeyInit, Mac};
use serde::Deserialize;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use super::crypto::{aes_cbc_decrypt, decrypt_cipher_key, CryptoError, SymmetricKey, VaultKey};
use super::sync::null_as_default;

// Bitwarden's algorithm ids, from COSE's private-use range.
const ALG_XCHACHA20_POLY1305: i64 = -70000;
const ALG_XAES_256_GCM: i64 = -70010;
const ALG_AES_256_CBC_HMAC_SHA256: i64 = -70011;

/// Protected headers saying what kind of object a message is and what it contains, so that
/// one encrypted object can't be passed off as another.
const HEADER_OBJECT_NAMESPACE: i64 = -80002;
const HEADER_CONTENT_NAMESPACE: i64 = -80001;
const OBJECT_NAMESPACE_DATA_ENVELOPE: i64 = 2;
const CONTENT_NAMESPACE_VAULT_ITEM: i64 = 1;

/// Prefix of the MAC input for `ALG_AES_256_CBC_HMAC_SHA256`.
const CBC_HMAC_DOMAIN: &[u8] = b"bitwarden.aes256-cbc-hmac-sha256-aead.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Algorithm {
    Aes256Gcm,
    XAes256Gcm,
    XChaCha20Poly1305,
    Aes256CbcHmac,
}

impl Algorithm {
    fn from_cose(alg: Option<&coset::Algorithm>) -> Result<Self, CryptoError> {
        match alg {
            Some(RegisteredLabelWithPrivate::Assigned(iana::Algorithm::A256GCM)) => {
                Ok(Self::Aes256Gcm)
            }
            Some(RegisteredLabelWithPrivate::PrivateUse(ALG_XAES_256_GCM)) => Ok(Self::XAes256Gcm),
            Some(RegisteredLabelWithPrivate::PrivateUse(ALG_XCHACHA20_POLY1305)) => {
                Ok(Self::XChaCha20Poly1305)
            }
            Some(RegisteredLabelWithPrivate::PrivateUse(ALG_AES_256_CBC_HMAC_SHA256)) => {
                Ok(Self::Aes256CbcHmac)
            }
            other => Err(CryptoError::Cose(format!(
                "unsupported algorithm {other:?}"
            ))),
        }
    }
}

/// What a message contains, from its protected header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentType {
    /// Padded UTF-8 text.
    Text,
    /// Padded CBOR document.
    Cbor,
    /// 64 raw bytes: AES-CBC key and HMAC key.
    LegacyKey,
    CoseKey,
    /// PKCS#8 private key.
    Pkcs8,
}

impl ContentType {
    fn from_header(header: &Header) -> Result<Self, CryptoError> {
        match &header.content_type {
            Some(RegisteredLabel::Text(t)) => match t.as_str() {
                "application/x.bitwarden.utf8-padded" => Ok(Self::Text),
                "application/x.bitwarden.cbor-padded" => Ok(Self::Cbor),
                "application/x.bitwarden.legacy-key" => Ok(Self::LegacyKey),
                other => Err(CryptoError::Cose(format!(
                    "unsupported content type {other:?}"
                ))),
            },
            Some(RegisteredLabel::Assigned(iana::CoapContentFormat::CoseKey)) => Ok(Self::CoseKey),
            Some(RegisteredLabel::Assigned(iana::CoapContentFormat::Pkcs8)) => Ok(Self::Pkcs8),
            Some(RegisteredLabel::Assigned(other)) => Err(CryptoError::Cose(format!(
                "unsupported content type {}",
                other.to_i64()
            ))),
            None => Err(CryptoError::Cose("missing content type".into())),
        }
    }

    fn is_padded(self) -> bool {
        matches!(self, Self::Text | Self::Cbor)
    }
}

/// A 256-bit key for one of the AEAD algorithms.
#[derive(Clone)]
pub struct AeadKey {
    algorithm: Algorithm,
    id: Vec<u8>,
    key: [u8; 32],
}

impl std::fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AeadKey")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// Parse a serialized `COSE_Key`.
pub fn parse_key(bytes: &[u8]) -> Result<VaultKey, CryptoError> {
    // The parser's error is left out of the message, as it could quote key material.
    let key = coset::CoseKey::from_slice(bytes)
        .map_err(|_| CryptoError::Cose("invalid COSE key".into()))?;
    if key.kty != coset::KeyType::Assigned(iana::KeyType::Symmetric) {
        return Err(CryptoError::Cose("not a symmetric COSE key".into()));
    }
    let k_label = Label::Int(iana::SymmetricKeyParameter::K.to_i64());
    let k = key
        .params
        .iter()
        .find(|(label, _)| *label == k_label)
        .and_then(|(_, value)| value.as_bytes())
        .ok_or_else(|| CryptoError::Cose("COSE key has no key bytes".into()))?;

    match Algorithm::from_cose(key.alg.as_ref())? {
        Algorithm::Aes256CbcHmac => Ok(SymmetricKey::from_bytes(k)?.into()),
        algorithm => Ok(VaultKey::Aead(AeadKey {
            algorithm,
            id: key.key_id,
            key: k
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::Cose(format!("key has {} bytes, not 32", k.len())))?,
        })),
    }
}

/// Decrypt a serialized `COSE_Encrypt0` message and remove its padding.
pub fn decrypt(message: &[u8], key: &VaultKey) -> Result<(Vec<u8>, ContentType), CryptoError> {
    decrypt_message(&parse_message(message)?, key)
}

fn parse_message(message: &[u8]) -> Result<CoseEncrypt0, CryptoError> {
    CoseEncrypt0::from_slice(message)
        .map_err(|e| CryptoError::Cose(format!("invalid COSE message: {e}")))
}

fn decrypt_message(
    message: &CoseEncrypt0,
    key: &VaultKey,
) -> Result<(Vec<u8>, ContentType), CryptoError> {
    let header = &message.protected.header;
    let algorithm = Algorithm::from_cose(header.alg.as_ref())?;
    let content_type = ContentType::from_header(header)?;
    // Senders list headers here that a reader must understand. Bitwarden sends none.
    if !header.crit.is_empty() {
        return Err(CryptoError::Cose("unsupported critical headers".into()));
    }

    let nonce = message.unprotected.iv.as_slice();
    let plaintext = message.decrypt_ciphertext(
        &[],
        || CryptoError::Cose("message has no ciphertext".into()),
        |ciphertext, aad| match key {
            VaultKey::Aead(key) => {
                if key.algorithm != algorithm {
                    return Err(CryptoError::WrongKey);
                }
                if key.id != header.key_id {
                    return Err(CryptoError::WrongKey);
                }
                aead_decrypt(key, nonce, ciphertext, aad)
            }
            // These keys have no id of their own; the MAC tells whether it's the right one.
            VaultKey::CbcHmac(key) => {
                if algorithm != Algorithm::Aes256CbcHmac {
                    return Err(CryptoError::WrongKey);
                }
                cbc_hmac_decrypt(key, nonce, ciphertext, aad)
            }
        },
    )?;

    let plaintext = if content_type.is_padded() {
        unpad(&plaintext)?.to_vec()
    } else {
        plaintext
    };
    Ok((plaintext, content_type))
}

fn aead_decrypt(
    key: &AeadKey,
    nonce: &[u8],
    msg: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let payload = Payload { msg, aad };
    let result = match key.algorithm {
        Algorithm::Aes256Gcm => {
            let nonce: [u8; 12] = to_nonce(nonce)?;
            Aes256Gcm::new(&key.key.into()).decrypt(&nonce.into(), payload)
        }
        Algorithm::XAes256Gcm => {
            let nonce: [u8; 24] = to_nonce(nonce)?;
            let (derive, rest) = nonce.split_at(12);
            let derive: &[u8; 12] = derive.try_into().expect("split at 12");
            let rest: [u8; 12] = rest.try_into().expect("24 - 12 bytes");
            Aes256Gcm::new(&xaes_derive_key(&key.key, derive).into()).decrypt(&rest.into(), payload)
        }
        Algorithm::XChaCha20Poly1305 => {
            let nonce: [u8; 24] = to_nonce(nonce)?;
            XChaCha20Poly1305::new(&key.key.into()).decrypt(&nonce.into(), payload)
        }
        Algorithm::Aes256CbcHmac => return Err(CryptoError::WrongKey),
    };
    result.map_err(|_| CryptoError::MacMismatch)
}

fn to_nonce<const N: usize>(nonce: &[u8]) -> Result<[u8; N], CryptoError> {
    nonce.try_into().map_err(|_| {
        CryptoError::Cose(format!(
            "invalid nonce length: expected {N}, got {}",
            nonce.len()
        ))
    })
}

/// The per-message AES-256-GCM key of XAES-256-GCM (<https://c2sp.org/XAES-256-GCM>), derived
/// from the first half of the nonce.
fn xaes_derive_key(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    let cipher = Aes256::new(key.into());

    // CMAC's K1: the encrypted zero block, doubled in GF(2^128).
    let mut l = aes::Block::default();
    cipher.encrypt_block(&mut l);
    let l = u128::from_be_bytes(l.into());
    let k1 = ((l << 1) ^ if l >> 127 == 1 { 0x87 } else { 0 }).to_be_bytes();

    let mut derived = [0u8; 32];
    for (counter, out) in (1u8..).zip(derived.as_chunks_mut::<16>().0) {
        let mut block = [0u8; 16];
        block[..4].copy_from_slice(&[0, counter, b'X', 0]);
        block[4..].copy_from_slice(nonce);
        for (b, k) in block.iter_mut().zip(k1) {
            *b ^= k;
        }
        let mut block = aes::Block::from(block);
        cipher.encrypt_block(&mut block);
        out.copy_from_slice(&block);
    }
    derived
}

/// AES-256-CBC with an HMAC-SHA256 over the IV, ciphertext and associated data. The tag is
/// the last 32 bytes of the message.
fn cbc_hmac_decrypt(
    key: &SymmetricKey,
    iv: &[u8],
    msg: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if key.mac_key.is_empty() {
        return Err(CryptoError::MacKeyMissing);
    }
    let (ciphertext, tag) = msg
        .split_last_chunk::<32>()
        .ok_or(CryptoError::InvalidCiphertext(msg.len()))?;
    let expected = cbc_hmac_tag(&key.mac_key, iv, ciphertext, aad);
    if !bool::from(expected.ct_eq(tag)) {
        return Err(CryptoError::MacMismatch);
    }
    aes_cbc_decrypt(&key.enc_key, iv, ciphertext)
}

fn cbc_hmac_tag(mac_key: &[u8], iv: &[u8], ciphertext: &[u8], aad: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(mac_key).expect("HMAC accepts any key size");
    mac.update(CBC_HMAC_DOMAIN);
    mac.update(iv);
    for part in [ciphertext, aad] {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// Remove padding of N bytes that each have the value N. Unlike PKCS#7, there is always at
/// least one byte but no fixed block size.
pub fn unpad(data: &[u8]) -> Result<&[u8], CryptoError> {
    let invalid = || CryptoError::Cose("invalid padding".into());
    let pad = *data.last().ok_or_else(invalid)?;
    let start = data.len().checked_sub(pad.into()).ok_or_else(invalid)?;
    if pad == 0 || data[start..].iter().any(|b| *b != pad) {
        return Err(invalid());
    }
    Ok(&data[..start])
}

// ---------------------------------------------------------------------------
// Blob-encrypted items
// ---------------------------------------------------------------------------

/// The `data` string of a blob-encrypted item.
#[derive(Deserialize)]
struct SealedBlob {
    format_version: u32,
    /// The envelope's key, encrypted with the item key.
    wrapped_cek: String,
    /// Base64 `COSE_Encrypt0` message.
    envelope: String,
}

/// An item's content. Only what the operator reads is listed.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemBlob {
    pub name: String,
    pub notes: Option<String>,
    pub type_data: BlobTypeData,
    #[serde(default, deserialize_with = "null_as_default")]
    pub fields: Vec<BlobField>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum BlobTypeData {
    Login(BlobLogin),
    /// Cards, identities, SSH keys and so on: only their name, notes and fields are used.
    #[serde(other)]
    Other,
}

#[derive(Debug, Deserialize)]
pub struct BlobLogin {
    pub username: Option<String>,
    pub password: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub uris: Vec<BlobUri>,
}

#[derive(Debug, Deserialize)]
pub struct BlobUri {
    pub uri: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct BlobField {
    pub name: Option<String>,
    pub value: Option<String>,
    #[serde(rename = "type")]
    pub field_type: u8,
}

/// Whether an item's `data` is a blob. Servers also use `data` for other things: older
/// Vaultwarden versions repeat the item's encrypted fields there.
pub fn is_blob(data: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(data)
        .is_ok_and(|value| value.get("format_version").is_some())
}

/// Decrypt the `data` string of a blob-encrypted item.
pub fn decrypt_blob(data: &str, item_key: &VaultKey) -> Result<ItemBlob, CryptoError> {
    #[derive(Deserialize)]
    struct Versioned {
        version: String,
        content: Value,
    }

    let sealed: SealedBlob = serde_json::from_str(data)
        .map_err(|e| CryptoError::Blob(format!("invalid item data: {e}")))?;
    if sealed.format_version != 1 {
        return Err(CryptoError::Blob(format!(
            "unsupported item format version {}",
            sealed.format_version
        )));
    }

    let content_key = decrypt_cipher_key(&sealed.wrapped_cek, item_key)?;
    let message = parse_message(&BASE64.decode(&sealed.envelope)?)?;
    check_namespace(
        &message.protected.header,
        HEADER_OBJECT_NAMESPACE,
        OBJECT_NAMESPACE_DATA_ENVELOPE,
    )?;
    check_namespace(
        &message.protected.header,
        HEADER_CONTENT_NAMESPACE,
        CONTENT_NAMESPACE_VAULT_ITEM,
    )?;
    let (cbor, content_type) = decrypt_message(&message, &content_key)?;
    if content_type != ContentType::Cbor {
        return Err(CryptoError::UnexpectedContent(content_type));
    }

    // Decoding errors are left out of the messages, as they can quote the decrypted item.
    let versioned: Versioned = ciborium::from_reader(cbor.as_slice())
        .map_err(|_| CryptoError::Blob("decrypted item is not valid CBOR".into()))?;
    if versioned.version != "1" {
        return Err(CryptoError::Blob(format!(
            "unsupported item version {:?}",
            versioned.version
        )));
    }
    versioned
        .content
        .deserialized()
        .map_err(|_| CryptoError::Blob("decrypted item has an unexpected structure".into()))
}

/// Check a namespace header. Bitwarden's early envelopes don't have them and its clients
/// accept that, so only a different value is an error.
fn check_namespace(header: &Header, label: i64, expected: i64) -> Result<(), CryptoError> {
    let value = header.rest.iter().find(|(l, _)| *l == Label::Int(label));
    match value {
        Some((_, value)) if *value != Value::from(expected) => {
            Err(CryptoError::Cose(format!("unexpected namespace {value:?}")))
        }
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Encryption, for tests only.
#[cfg(test)]
pub mod testing {
    use super::*;
    use cbc::cipher::{block_padding::Pkcs7, BlockModeEncrypt, KeyIvInit};
    use coset::{CoseEncrypt0Builder, CoseKeyBuilder, HeaderBuilder};

    pub const A256GCM: i64 = 3;
    pub const XAES: i64 = ALG_XAES_256_GCM;
    pub const XCHACHA: i64 = ALG_XCHACHA20_POLY1305;
    pub const CBC_HMAC: i64 = ALG_AES_256_CBC_HMAC_SHA256;

    pub const TEXT: &str = "application/x.bitwarden.utf8-padded";
    pub const CBOR: &str = "application/x.bitwarden.cbor-padded";
    pub const LEGACY_KEY: &str = "application/x.bitwarden.legacy-key";

    fn cose_alg(alg: i64) -> coset::Algorithm {
        if alg == A256GCM {
            RegisteredLabelWithPrivate::Assigned(iana::Algorithm::A256GCM)
        } else {
            RegisteredLabelWithPrivate::PrivateUse(alg)
        }
    }

    /// A serialized COSE key made of `byte`, with the key id `[byte; 16]`.
    pub fn key_bytes(alg: i64, byte: u8) -> Vec<u8> {
        let len = if alg == CBC_HMAC { 64 } else { 32 };
        let mut key = CoseKeyBuilder::new_symmetric_key(vec![byte; len])
            .key_id(vec![byte; 16])
            .build();
        key.alg = Some(cose_alg(alg));
        key.to_vec().unwrap()
    }

    pub fn key(alg: i64, byte: u8) -> VaultKey {
        parse_key(&key_bytes(alg, byte)).unwrap()
    }

    pub fn pad(data: &[u8], block: usize) -> Vec<u8> {
        let pad = block - data.len() % block;
        let mut out = data.to_vec();
        out.extend(std::iter::repeat_n(pad as u8, pad));
        out
    }

    /// Protected header for a message under `key(alg, byte)`.
    pub fn header(alg: i64, byte: u8, content_type: &str) -> Header {
        let mut header = HeaderBuilder::new()
            .content_type(content_type.to_string())
            .key_id(vec![byte; 16])
            .build();
        header.alg = Some(cose_alg(alg));
        header
    }

    /// Encrypt `plaintext` as is, without adding the padding some content types need.
    pub fn encrypt(header: Header, key: &VaultKey, plaintext: &[u8]) -> Vec<u8> {
        let nonce_len = match key {
            VaultKey::CbcHmac(_) => 16,
            VaultKey::Aead(k) if k.algorithm == Algorithm::Aes256Gcm => 12,
            VaultKey::Aead(_) => 24,
        };
        let nonce: Vec<u8> = (1..=nonce_len).collect();
        CoseEncrypt0Builder::new()
            .protected(header)
            .unprotected(HeaderBuilder::new().iv(nonce.clone()).build())
            .create_ciphertext(plaintext, &[], |msg, aad| {
                let payload = Payload { msg, aad };
                match key {
                    VaultKey::CbcHmac(key) => {
                        let enc: [u8; 32] = key.enc_key.as_slice().try_into().unwrap();
                        let iv: [u8; 16] = nonce.as_slice().try_into().unwrap();
                        let mut ct = cbc::Encryptor::<Aes256>::new(&enc.into(), &iv.into())
                            .encrypt_padded_vec::<Pkcs7>(msg);
                        let tag = cbc_hmac_tag(&key.mac_key, &nonce, &ct, aad);
                        ct.extend(tag);
                        ct
                    }
                    VaultKey::Aead(key) => match key.algorithm {
                        Algorithm::Aes256Gcm => {
                            let nonce: [u8; 12] = nonce.as_slice().try_into().unwrap();
                            Aes256Gcm::new(&key.key.into())
                                .encrypt(&nonce.into(), payload)
                                .unwrap()
                        }
                        Algorithm::XAes256Gcm => {
                            let derive: &[u8; 12] = nonce[..12].try_into().unwrap();
                            let rest: [u8; 12] = nonce[12..].try_into().unwrap();
                            Aes256Gcm::new(&xaes_derive_key(&key.key, derive).into())
                                .encrypt(&rest.into(), payload)
                                .unwrap()
                        }
                        Algorithm::XChaCha20Poly1305 => {
                            let nonce: [u8; 24] = nonce.as_slice().try_into().unwrap();
                            XChaCha20Poly1305::new(&key.key.into())
                                .encrypt(&nonce.into(), payload)
                                .unwrap()
                        }
                        Algorithm::Aes256CbcHmac => unreachable!(),
                    },
                }
            })
            .build()
            .to_vec()
            .unwrap()
    }

    /// A type 7 cipher string.
    pub fn cipher_string(message: &[u8]) -> String {
        format!("7.{}", BASE64.encode(message))
    }

    /// The `data` string of a blob-encrypted item: the content key `key(A256GCM, 9)` is
    /// wrapped by `item_key`.
    pub fn blob(
        item_key: &VaultKey,
        wrap_header: Header,
        header: Header,
        document: &serde_json::Value,
    ) -> String {
        // An AES-CBC item key wraps the padded form; COSE keys wrap it as is.
        let mut cbor = Vec::new();
        ciborium::into_writer(document, &mut cbor).unwrap();
        serde_json::json!({
            "format_version": 1,
            "wrapped_cek": cipher_string(&encrypt(wrap_header, item_key, &pad(&key_bytes(A256GCM, 9), 100))),
            "envelope": BASE64.encode(encrypt(header, &key(A256GCM, 9), &pad(&cbor, 64))),
        })
        .to_string()
    }

    pub fn envelope_header() -> Header {
        let mut header = header(A256GCM, 9, CBOR);
        header.rest = vec![
            (Label::Int(HEADER_OBJECT_NAMESPACE), Value::from(2)),
            (Label::Int(HEADER_CONTENT_NAMESPACE), Value::from(1)),
        ];
        header
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use serde_json::json;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Test vectors from <https://c2sp.org/XAES-256-GCM>. They cover both ways of deriving K1.
    #[test]
    fn xaes_256_gcm_known_answers() {
        for (key_byte, aad, ciphertext) in [
            (
                1u8,
                &b""[..],
                "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271",
            ),
            (
                3u8,
                &b"c2sp.org/XAES-256-GCM"[..],
                "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d",
            ),
        ] {
            let key = AeadKey {
                algorithm: Algorithm::XAes256Gcm,
                id: vec![],
                key: [key_byte; 32],
            };
            let plaintext =
                aead_decrypt(&key, b"ABCDEFGHIJKLMNOPQRSTUVWX", &hex(ciphertext), aad).unwrap();
            assert_eq!(plaintext, b"XAES-256-GCM");
        }
    }

    #[test]
    fn decrypts_every_algorithm_and_rejects_tampering() {
        for alg in [A256GCM, XAES, XCHACHA, CBC_HMAC] {
            let k = key(alg, 7);
            let message = encrypt(header(alg, 7, TEXT), &k, &pad(b"hello", 32));
            assert_eq!(
                decrypt(&message, &k).unwrap(),
                (b"hello".to_vec(), ContentType::Text),
                "{alg}"
            );

            // The last byte belongs to the tag.
            let mut tampered = message.clone();
            *tampered.last_mut().unwrap() ^= 1;
            assert!(
                matches!(decrypt(&tampered, &k), Err(CryptoError::MacMismatch)),
                "{alg}"
            );

            // The protected header is authenticated: "utf8-padded" -> "cbor-padded".
            let at = message.windows(4).position(|w| w == b"utf8").unwrap();
            let mut relabeled = message.clone();
            relabeled[at..at + 4].copy_from_slice(b"cbor");
            assert!(
                matches!(decrypt(&relabeled, &k), Err(CryptoError::MacMismatch)),
                "{alg}"
            );

            assert!(decrypt(&message, &key(alg, 8)).is_err(), "{alg}");
        }
    }

    #[test]
    fn rejects_a_key_for_another_algorithm_or_id() {
        let message = encrypt(header(XAES, 7, TEXT), &key(XAES, 7), &pad(b"x", 32));
        for wrong in [key(XCHACHA, 7), key(CBC_HMAC, 7), key(XAES, 8)] {
            assert!(matches!(
                decrypt(&message, &wrong),
                Err(CryptoError::WrongKey)
            ));
        }
    }

    #[test]
    fn rejects_unknown_algorithms_content_types_and_critical_headers() {
        let k = key(XAES, 7);
        let mut unknown_alg = header(XAES, 7, TEXT);
        unknown_alg.alg = Some(RegisteredLabelWithPrivate::PrivateUse(-79999));
        let mut critical = header(XAES, 7, TEXT);
        critical.crit = vec![RegisteredLabelWithPrivate::Assigned(
            iana::HeaderParameter::Alg,
        )];
        for bad in [unknown_alg, critical, header(XAES, 7, "text/html")] {
            assert!(matches!(
                decrypt(&encrypt(bad, &k, &pad(b"x", 32)), &k),
                Err(CryptoError::Cose(_))
            ));
        }
        assert!(decrypt(b"not cbor", &k).is_err());
        assert!(decrypt(&[], &k).is_err());
    }

    #[test]
    fn parses_only_usable_keys() {
        assert!(matches!(key(XAES, 1), VaultKey::Aead(_)));
        assert!(matches!(key(CBC_HMAC, 1), VaultKey::CbcHmac(_)));
        assert!(parse_key(b"").is_err());

        let short = coset::CoseKey {
            alg: Some(RegisteredLabelWithPrivate::PrivateUse(XAES)),
            ..coset::CoseKeyBuilder::new_symmetric_key(vec![1; 16]).build()
        };
        assert!(parse_key(&short.to_vec().unwrap()).is_err());
        let no_alg = coset::CoseKeyBuilder::new_symmetric_key(vec![1; 32]).build();
        assert!(parse_key(&no_alg.to_vec().unwrap()).is_err());
    }

    #[test]
    fn debug_output_hides_the_key() {
        let shown = format!("{:?}", key(XAES, 0xAB));
        assert!(!shown.contains("171") && !shown.to_lowercase().contains("ab, "));
    }

    #[test]
    fn unpads() {
        assert_eq!(unpad(&[5, 5, 2, 2]).unwrap(), [5, 5]);
        assert_eq!(unpad(&[1]).unwrap(), [0u8; 0]);
        for bad in [&[][..], &[0], &[3, 3], &[9, 1, 2]] {
            assert!(unpad(bad).is_err(), "{bad:?}");
        }
    }

    fn document() -> serde_json::Value {
        json!({"version": "1", "content": {
            "name": "db",
            "notes": null,
            "typeData": {"type": "login", "username": "u", "password": "p",
                         "uris": [{"uri": "https://example.com", "match": null}], "totp": null},
            "fields": [{"name": "f", "value": "v", "type": 1, "linkedId": null}],
        }})
    }

    fn seal(header: Header, document: &serde_json::Value) -> String {
        blob(
            &key(CBC_HMAC, 7),
            testing::header(CBC_HMAC, 7, LEGACY_KEY),
            header,
            document,
        )
    }

    #[test]
    fn decrypts_a_login_blob() {
        let data = seal(envelope_header(), &document());
        assert!(is_blob(&data));
        let item = decrypt_blob(&data, &key(CBC_HMAC, 7)).unwrap();
        assert_eq!(item.name, "db");
        assert_eq!(item.notes, None);
        let BlobTypeData::Login(login) = item.type_data else {
            panic!("not a login: {:?}", item.type_data);
        };
        assert_eq!(login.username.as_deref(), Some("u"));
        assert_eq!(login.password.as_deref(), Some("p"));
        assert_eq!(login.uris[0].uri.as_deref(), Some("https://example.com"));
        assert_eq!(item.fields[0].value.as_deref(), Some("v"));
        assert_eq!(item.fields[0].field_type, 1);

        assert!(decrypt_blob(&data, &key(CBC_HMAC, 8)).is_err());
    }

    #[test]
    fn null_lists_are_empty() {
        let doc = json!({"version": "1", "content": {"name": "n", "notes": null, "fields": null,
            "typeData": {"type": "login", "username": null, "password": "p", "uris": null}}});
        let item = decrypt_blob(&seal(envelope_header(), &doc), &key(CBC_HMAC, 7)).unwrap();
        assert!(item.fields.is_empty());
        assert!(matches!(item.type_data, BlobTypeData::Login(login) if login.uris.is_empty()));
    }

    #[test]
    fn other_item_types_keep_name_and_notes() {
        for kind in ["identity", "sshKey", "somethingNew"] {
            let doc = json!({"version": "1", "content": {
                "name": "n", "notes": "text", "typeData": {"type": kind, "username": "not a login"}}});
            let item = decrypt_blob(&seal(envelope_header(), &doc), &key(CBC_HMAC, 7)).unwrap();
            assert_eq!(item.notes.as_deref(), Some("text"));
            assert!(matches!(item.type_data, BlobTypeData::Other), "{kind}");
        }
    }

    #[test]
    fn rejects_blobs_of_another_kind_or_version() {
        let k = key(CBC_HMAC, 7);
        for label in [HEADER_OBJECT_NAMESPACE, HEADER_CONTENT_NAMESPACE] {
            let mut header = envelope_header();
            for (l, value) in &mut header.rest {
                if *l == Label::Int(label) {
                    *value = Value::from(77);
                }
            }
            let err = decrypt_blob(&seal(header, &document()), &k).unwrap_err();
            assert!(err.to_string().contains("namespace"), "{err}");
        }

        // Bitwarden accepts envelopes from before the namespaces existed.
        let mut bare = envelope_header();
        bare.rest.clear();
        assert!(decrypt_blob(&seal(bare, &document()), &k).is_ok());

        let mut wrong_type = envelope_header();
        wrong_type.content_type = Some(RegisteredLabel::Text(TEXT.into()));
        assert!(matches!(
            decrypt_blob(&seal(wrong_type, &document()), &k),
            Err(CryptoError::UnexpectedContent(ContentType::Text))
        ));

        let mut newer = document();
        newer["version"] = json!("2");
        let err = decrypt_blob(&seal(envelope_header(), &newer), &k).unwrap_err();
        assert!(err.to_string().contains("version"), "{err}");

        let newer = seal(envelope_header(), &document())
            .replace(r#""format_version":1"#, r#""format_version":2"#);
        let err = decrypt_blob(&newer, &k).unwrap_err();
        assert!(err.to_string().contains("version 2"), "{err}");
    }

    #[test]
    fn decoding_errors_do_not_quote_the_item() {
        let mut doc = document();
        doc["content"]["fields"][0]["type"] = json!("hunter2");
        let err = decrypt_blob(&seal(envelope_header(), &doc), &key(CBC_HMAC, 7)).unwrap_err();
        assert!(!format!("{err:?}").contains("hunter2"), "{err:?}");
    }

    #[test]
    fn only_versioned_json_is_a_blob() {
        assert!(!is_blob(""));
        assert!(!is_blob("null"));
        assert!(!is_blob(r#"{"username":"2.a|b|c"}"#));
        assert!(is_blob(r#"{"format_version":2}"#));
    }
}
