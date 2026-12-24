//! Bitwarden-compatible encryption and decryption.
#![allow(dead_code)]
//!
//! Faithfully ports the Go crypto.go from the Vaultwarden-API project so that
//! vault sessions created by either implementation are interoperable.

use aes::Aes256;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use cbc::cipher::{BlockModeDecrypt, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use pkcs8::DecodePrivateKey;
use rsa::PrivateKey;
use sha1::Sha1;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;

use super::cose::{self, AeadKey, ContentType};

type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

/// Bitwarden encryption type constants.
pub const ENC_TYPE_AES_CBC256_B64: u8 = 0;
pub const ENC_TYPE_AES_CBC256_HMAC_SHA256_B64: u8 = 2;
pub const ENC_TYPE_RSA2048_OAEP_SHA256_B64: u8 = 3;
pub const ENC_TYPE_RSA2048_OAEP_SHA1_B64: u8 = 4;
pub const ENC_TYPE_COSE_ENCRYPT0_B64: u8 = 7;

/// KDF type constants.
pub const KDF_PBKDF2: u32 = 0;
pub const KDF_ARGON2ID: u32 = 1;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("empty cipher string")]
    Empty,
    #[error("invalid cipher string format: {0}")]
    Format(String),
    #[error("unsupported encryption type: {0}")]
    UnsupportedType(u8),
    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("invalid IV length: expected 16, got {0}")]
    InvalidIv(usize),
    #[error("invalid ciphertext length: {0}")]
    InvalidCiphertext(usize),
    #[error("MAC key required for type 2 decryption")]
    MacKeyMissing,
    #[error("MAC verification failed")]
    MacMismatch,
    #[error("PKCS7 unpad error: {0}")]
    Pkcs7(String),
    #[error("not an RSA cipher type: {0}")]
    NotRsa(u8),
    #[error("RSA decrypt error: {0}")]
    Rsa(#[from] rsa::Error),
    #[error("PKCS8 parse error: {0}")]
    Pkcs8(String),
    #[error("private key is not RSA")]
    NotRsaKey,
    #[error("unexpected org key length: expected 64, got {0}")]
    OrgKeyLength(usize),
    #[error("unexpected symmetric key length: expected 64, got {0}")]
    SymKeyLength(usize),
    #[error("KDF error: {0}")]
    Kdf(String),
    #[error("HKDF expand error")]
    Hkdf,
    #[error("empty encrypted key")]
    EmptyKey,
    #[error("encrypted with a different key or algorithm than expected")]
    WrongKey,
    #[error("COSE error: {0}")]
    Cose(String),
    #[error("encrypted data has an unexpected type: {0:?}")]
    UnexpectedContent(ContentType),
    #[error("cannot read encrypted item: {0}")]
    Blob(String),
}

/// AES-256 symmetric key: 32-byte enc key + 32-byte MAC key.
#[derive(Clone, Debug, Default)]
pub struct SymmetricKey {
    pub enc_key: Vec<u8>,
    pub mac_key: Vec<u8>,
}

impl SymmetricKey {
    /// Split 64 bytes into the encryption and MAC keys.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != 64 {
            return Err(CryptoError::SymKeyLength(bytes.len()));
        }
        Ok(Self {
            enc_key: bytes[..32].to_vec(),
            mac_key: bytes[32..].to_vec(),
        })
    }
}

/// A user, organization, or item key.
#[derive(Clone, Debug)]
pub enum VaultKey {
    /// AES-CBC with HMAC: every key of accounts without V2 encryption, and the
    /// organization and item keys of accounts with it.
    CbcHmac(SymmetricKey),
    /// The user key of accounts with V2 encryption, and the keys of their items' content.
    Aead(AeadKey),
}

impl From<SymmetricKey> for VaultKey {
    fn from(key: SymmetricKey) -> Self {
        Self::CbcHmac(key)
    }
}

impl VaultKey {
    /// Read a decrypted key that has no content type. The length tells the formats apart:
    /// COSE keys are padded to more than 64 bytes.
    fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() > 64 {
            cose::parse_key(cose::unpad(bytes)?)
        } else {
            Ok(SymmetricKey::from_bytes(bytes)?.into())
        }
    }
}

/// A parsed Bitwarden cipher string.
///
/// AES format:  `<type>.<iv_b64>|<ct_b64>|<mac_b64>`  (type 2)
///              `<type>.<iv_b64>|<ct_b64>`             (type 0)
/// RSA format:  `<type>.<ct_b64>`                      (types 3, 4)
/// COSE format: `<type>.<message_b64>`                 (type 7)
#[derive(Debug)]
pub struct CipherString {
    pub enc_type: u8,
    pub iv: Vec<u8>,
    pub ct: Vec<u8>,
    pub mac: Vec<u8>,
}

impl CipherString {
    /// Parse a Bitwarden cipher string.
    pub fn parse(s: &str) -> Result<Self, CryptoError> {
        if s.is_empty() {
            return Err(CryptoError::Empty);
        }

        let (type_str, rest) = s
            .split_once('.')
            .ok_or_else(|| CryptoError::Format("missing type separator".into()))?;

        let enc_type: u8 = type_str
            .parse()
            .map_err(|_| CryptoError::Format(format!("invalid type: {type_str}")))?;

        match enc_type {
            ENC_TYPE_AES_CBC256_B64 => {
                // Format: iv|ct
                let parts: Vec<&str> = rest.splitn(3, '|').collect();
                if parts.len() != 2 {
                    return Err(CryptoError::Format(format!(
                        "AesCbc256_B64 expects 2 parts, got {}",
                        parts.len()
                    )));
                }
                Ok(CipherString {
                    enc_type,
                    iv: BASE64.decode(parts[0])?,
                    ct: BASE64.decode(parts[1])?,
                    mac: vec![],
                })
            }
            ENC_TYPE_AES_CBC256_HMAC_SHA256_B64 => {
                // Format: iv|ct|mac
                let parts: Vec<&str> = rest.splitn(4, '|').collect();
                if parts.len() != 3 {
                    return Err(CryptoError::Format(format!(
                        "AesCbc256_HmacSha256_B64 expects 3 parts, got {}",
                        parts.len()
                    )));
                }
                Ok(CipherString {
                    enc_type,
                    iv: BASE64.decode(parts[0])?,
                    ct: BASE64.decode(parts[1])?,
                    mac: BASE64.decode(parts[2])?,
                })
            }
            ENC_TYPE_RSA2048_OAEP_SHA256_B64 | ENC_TYPE_RSA2048_OAEP_SHA1_B64 => {
                // Format: ct only — rejoin any stray pipes (shouldn't occur but matches Go)
                let raw = rest.replace('|', "");
                Ok(CipherString {
                    enc_type,
                    iv: vec![],
                    ct: BASE64.decode(&raw)?,
                    mac: vec![],
                })
            }
            ENC_TYPE_COSE_ENCRYPT0_B64 => Ok(CipherString {
                enc_type,
                iv: vec![],
                ct: BASE64.decode(rest)?,
                mac: vec![],
            }),
            t => Err(CryptoError::UnsupportedType(t)),
        }
    }

    /// Decrypt with any key. Only type 7 says what it contains; it is `None` for the others.
    fn open(&self, key: &VaultKey) -> Result<(Vec<u8>, Option<ContentType>), CryptoError> {
        if self.enc_type == ENC_TYPE_COSE_ENCRYPT0_B64 {
            let (plaintext, content_type) = cose::decrypt(&self.ct, key)?;
            return Ok((plaintext, Some(content_type)));
        }
        match key {
            VaultKey::CbcHmac(key) => Ok((self.decrypt(key)?, None)),
            VaultKey::Aead(_) => Err(CryptoError::WrongKey),
        }
    }

    /// Decrypt content of a known type.
    fn open_as(&self, key: &VaultKey, expected: ContentType) -> Result<Vec<u8>, CryptoError> {
        match self.open(key)? {
            (_, Some(actual)) if actual != expected => Err(CryptoError::UnexpectedContent(actual)),
            (plaintext, _) => Ok(plaintext),
        }
    }

    /// Decrypt another symmetric key.
    fn open_key(&self, key: &VaultKey) -> Result<VaultKey, CryptoError> {
        match self.open(key)? {
            (bytes, None | Some(ContentType::LegacyKey)) => VaultKey::from_bytes(&bytes),
            (bytes, Some(ContentType::CoseKey)) => cose::parse_key(&bytes),
            (_, Some(other)) => Err(CryptoError::UnexpectedContent(other)),
        }
    }

    /// Decrypt using a symmetric key (AES-CBC). Verifies HMAC when present (type 2).
    pub fn decrypt(&self, key: &SymmetricKey) -> Result<Vec<u8>, CryptoError> {
        // Verify HMAC for type 2.
        if self.enc_type == ENC_TYPE_AES_CBC256_HMAC_SHA256_B64 {
            if key.mac_key.is_empty() {
                return Err(CryptoError::MacKeyMissing);
            }
            let mut mac =
                HmacSha256::new_from_slice(&key.mac_key).expect("HMAC accepts any key size");
            mac.update(&self.iv);
            mac.update(&self.ct);
            let expected = mac.finalize().into_bytes();
            if expected.ct_eq(&self.mac[..]).unwrap_u8() != 1 {
                return Err(CryptoError::MacMismatch);
            }
        }

        aes_cbc_decrypt(&key.enc_key, &self.iv, &self.ct)
    }

    /// Decrypt to a UTF-8 string.
    pub fn decrypt_to_string(&self, key: &VaultKey) -> Result<String, CryptoError> {
        let bytes = self.open_as(key, ContentType::Text)?;
        String::from_utf8(bytes).map_err(|e| CryptoError::Format(format!("UTF-8 decode: {e}")))
    }

    /// Decrypt using an RSA private key (OAEP). Supports types 3 (SHA-256) and 4 (SHA-1).
    pub fn decrypt_rsa(&self, private_key: &PrivateKey) -> Result<Vec<u8>, CryptoError> {
        use rsa::Oaep;
        match self.enc_type {
            ENC_TYPE_RSA2048_OAEP_SHA256_B64 => {
                let padding = Oaep::<Sha256>::new();
                private_key
                    .decrypt(padding, &self.ct)
                    .map_err(CryptoError::Rsa)
            }
            ENC_TYPE_RSA2048_OAEP_SHA1_B64 => {
                let padding = Oaep::<Sha1>::new();
                private_key
                    .decrypt(padding, &self.ct)
                    .map_err(CryptoError::Rsa)
            }
            t => Err(CryptoError::NotRsa(t)),
        }
    }
}

/// Parse and decrypt a Bitwarden cipher string in one call.
/// Returns an empty string for empty input (matches Go `DecryptStr`).
pub fn decrypt_str(s: &str, key: &VaultKey) -> Result<String, CryptoError> {
    if s.is_empty() {
        return Ok(String::new());
    }
    CipherString::parse(s)?.decrypt_to_string(key)
}

/// Derive the Bitwarden master key from password + email using the server-specified KDF.
///
/// - PBKDF2: PBKDF2-HMAC-SHA256; salt = lowercase-trimmed email.
/// - Argon2id: memory in MiB from server → converted to KiB; defaults 64 MiB / parallelism 4.
pub fn make_master_key(
    password: &str,
    email: &str,
    kdf_type: u32,
    iterations: u32,
    memory_mib: Option<u32>,
    parallelism: Option<u32>,
) -> Result<Vec<u8>, CryptoError> {
    let salt = email.trim().to_lowercase();

    match kdf_type {
        KDF_PBKDF2 => {
            if iterations < 1 {
                return Err(CryptoError::Kdf(format!(
                    "PBKDF2 iterations must be >= 1, got {iterations}"
                )));
            }
            use pbkdf2::pbkdf2_hmac;
            let mut key = vec![0u8; 32];
            pbkdf2_hmac::<Sha256>(password.as_bytes(), salt.as_bytes(), iterations, &mut key);
            Ok(key)
        }
        KDF_ARGON2ID => {
            let mem_kib = memory_mib
                .unwrap_or(64)
                .checked_mul(1024) // MiB → KiB
                .ok_or_else(|| CryptoError::Kdf("argon2 memory is too large".into()))?;
            let par = parallelism.unwrap_or(4);
            use argon2::{Algorithm, Argon2, Params, Version};
            let params = Params::new(mem_kib, iterations, par, Some(32))
                .map_err(|e| CryptoError::Kdf(format!("argon2 params: {e}")))?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            let mut key = vec![0u8; 32];
            argon2
                .hash_password_into(password.as_bytes(), salt.as_bytes(), &mut key)
                .map_err(|e| CryptoError::Kdf(format!("argon2 hash: {e}")))?;
            Ok(key)
        }
        t => Err(CryptoError::Kdf(format!("unsupported KDF type: {t}"))),
    }
}

/// Hash a password for Bitwarden authentication.
///
/// `hash = Base64(PBKDF2-HMAC-SHA256(masterKey, password, 1 iter, 32 bytes))`
pub fn hash_password(password: &str, master_key: &[u8]) -> String {
    use pbkdf2::pbkdf2_hmac;
    let mut hash = vec![0u8; 32];
    pbkdf2_hmac::<Sha256>(master_key, password.as_bytes(), 1, &mut hash);
    BASE64.encode(hash)
}

/// Expand a 32-byte master key into a 64-byte stretched key using HKDF-Expand-SHA256.
///
/// Returns `(enc_key[32], mac_key[32])` packed into a `SymmetricKey`.
pub fn stretch_key(master_key: &[u8]) -> Result<SymmetricKey, CryptoError> {
    let hk = Hkdf::<Sha256>::from_prk(master_key).map_err(|_| CryptoError::Hkdf)?;

    let mut enc_key = vec![0u8; 32];
    hk.expand(b"enc", &mut enc_key)
        .map_err(|_| CryptoError::Hkdf)?;

    let mut mac_key = vec![0u8; 32];
    hk.expand(b"mac", &mut mac_key)
        .map_err(|_| CryptoError::Hkdf)?;

    Ok(SymmetricKey { enc_key, mac_key })
}

/// Decrypt the user's encrypted symmetric key from the login response.
///
/// It is encrypted with the HKDF-stretched master key, or with the master key itself in
/// some old accounts.
pub fn decrypt_symmetric_key(
    encrypted_key: &str,
    master_key: &[u8],
) -> Result<VaultKey, CryptoError> {
    if encrypted_key.is_empty() {
        return Err(CryptoError::EmptyKey);
    }

    let cs = CipherString::parse(encrypted_key)?;

    let stretched = stretch_key(master_key)?.into();
    if cs.enc_type != ENC_TYPE_AES_CBC256_B64 {
        return cs.open_key(&stretched);
    }

    // Legacy accounts without a MAC may use the master key directly.
    cs.open_key(&stretched).or_else(|_| {
        let legacy = SymmetricKey {
            enc_key: master_key.to_vec(),
            mac_key: vec![],
        };
        cs.open_key(&legacy.into()).map_err(|_| {
            CryptoError::Format("decrypt symmetric key (tried stretched + legacy)".into())
        })
    })
}

/// Decrypt the user's RSA private key from the sync response.
///
/// The private key is encrypted with the user's symmetric key.
/// When decrypted it is a PKCS8 DER-encoded RSA private key.
pub fn decrypt_private_key(
    encrypted_private_key: &str,
    sym_key: &VaultKey,
) -> Result<PrivateKey, CryptoError> {
    if encrypted_private_key.is_empty() {
        return Err(CryptoError::EmptyKey);
    }

    let cs = CipherString::parse(encrypted_private_key)?;
    let der_bytes = cs.open_as(sym_key, ContentType::Pkcs8)?;

    PrivateKey::from_pkcs8_der(&der_bytes).map_err(|e| CryptoError::Pkcs8(e.to_string()))
}

/// Decrypt an organisation's symmetric key using the user's RSA private key.
///
/// The org key is RSA-OAEP encrypted, also for accounts with V2 encryption.
pub fn decrypt_org_key(
    encrypted_org_key: &str,
    private_key: &PrivateKey,
) -> Result<VaultKey, CryptoError> {
    if encrypted_org_key.is_empty() {
        return Err(CryptoError::EmptyKey);
    }

    let cs = CipherString::parse(encrypted_org_key)?;
    let decrypted = cs.decrypt_rsa(private_key)?;

    VaultKey::from_bytes(&decrypted).map_err(|e| match e {
        CryptoError::SymKeyLength(len) => CryptoError::OrgKeyLength(len),
        e => e,
    })
}

/// Decrypt a per-item cipher key (`cipher.key`) with the user or organization key.
pub fn decrypt_cipher_key(encrypted_key: &str, key: &VaultKey) -> Result<VaultKey, CryptoError> {
    if encrypted_key.is_empty() {
        return Err(CryptoError::EmptyKey);
    }
    CipherString::parse(encrypted_key)?.open_key(key)
}

/// Decrypt AES-256-CBC and remove the PKCS#7 padding. Doesn't authenticate the ciphertext.
pub(super) fn aes_cbc_decrypt(key: &[u8], iv: &[u8], ct: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let key: &[u8; 32] = key
        .try_into()
        .map_err(|_| CryptoError::Format("enc_key must be 32 bytes".into()))?;
    let iv: &[u8; 16] = iv
        .try_into()
        .map_err(|_| CryptoError::InvalidIv(iv.len()))?;
    if ct.is_empty() || !ct.len().is_multiple_of(16) {
        return Err(CryptoError::InvalidCiphertext(ct.len()));
    }

    let mut buf = ct.to_vec();
    Aes256CbcDec::new(key.into(), iv.into())
        .decrypt_padded::<cbc::cipher::block_padding::NoPadding>(&mut buf)
        .map_err(|e| CryptoError::Format(format!("AES-CBC decrypt: {e}")))?;
    pkcs7_unpad(&buf, 16)
}

/// Remove PKCS#7 padding from a block-aligned buffer.
fn pkcs7_unpad(data: &[u8], block_size: usize) -> Result<Vec<u8>, CryptoError> {
    if data.is_empty() {
        return Err(CryptoError::Pkcs7("empty data".into()));
    }
    if !data.len().is_multiple_of(block_size) {
        return Err(CryptoError::Pkcs7("data not block-aligned".into()));
    }

    let pad_len = *data.last().unwrap() as usize;
    if pad_len == 0 || pad_len > block_size {
        return Err(CryptoError::Pkcs7(format!(
            "invalid padding length: {pad_len}"
        )));
    }

    let pad_start = data.len() - pad_len;
    if !data[pad_start..].iter().all(|&b| b as usize == pad_len) {
        return Err(CryptoError::Pkcs7("invalid PKCS7 padding bytes".into()));
    }

    Ok(data[..pad_start].to_vec())
}

// ---------------------------------------------------------------------------
// Tests — ported from crypto_test.go
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use aes::Aes256;
    use cbc::cipher::{BlockModeEncrypt, KeyIvInit};
    use hmac::{Hmac, KeyInit, Mac};
    use rsa::{pkcs8::EncodePrivateKey, PrivateKey};
    use sha2::Sha256;

    type Aes256CbcEnc = cbc::Encryptor<Aes256>;
    type HmacSha256 = Hmac<Sha256>;

    fn make_type2_cipherstring(
        enc_key: &[u8; 32],
        mac_key: &[u8; 32],
        iv: &[u8; 16],
        plaintext: &[u8],
    ) -> String {
        // PKCS7 pad
        let pad_len = 16 - (plaintext.len() % 16);
        let mut padded = plaintext.to_vec();
        padded.extend(std::iter::repeat_n(pad_len as u8, pad_len));

        // AES-256-CBC encrypt
        let mut ct = padded.clone();
        Aes256CbcEnc::new(enc_key.into(), iv.into())
            .encrypt_padded::<cbc::cipher::block_padding::NoPadding>(&mut ct, padded.len())
            .unwrap();

        // HMAC-SHA256
        let mut mac = HmacSha256::new_from_slice(mac_key).unwrap();
        mac.update(iv);
        mac.update(&ct);
        let mac_bytes = mac.finalize().into_bytes();

        format!(
            "2.{}|{}|{}",
            BASE64.encode(iv),
            BASE64.encode(&ct),
            BASE64.encode(mac_bytes)
        )
    }

    #[test]
    fn test_parse_cipher_string_type2() {
        let iv = [0u8; 16];
        let ct = [0u8; 32];
        let mac = [0u8; 32];
        let s = format!(
            "2.{}|{}|{}",
            BASE64.encode(iv),
            BASE64.encode(ct),
            BASE64.encode(mac)
        );
        let cs = CipherString::parse(&s).unwrap();
        assert_eq!(cs.enc_type, 2);
        assert_eq!(cs.iv.len(), 16);
        assert_eq!(cs.ct.len(), 32);
        assert_eq!(cs.mac.len(), 32);
    }

    #[test]
    fn test_parse_cipher_string_type0() {
        let iv = [0u8; 16];
        let ct = [0u8; 32];
        let s = format!("0.{}|{}", BASE64.encode(iv), BASE64.encode(ct));
        let cs = CipherString::parse(&s).unwrap();
        assert_eq!(cs.enc_type, 0);
        assert!(cs.mac.is_empty());
    }

    #[test]
    fn test_parse_cipher_string_invalid() {
        assert!(CipherString::parse("").is_err());
        assert!(CipherString::parse("abcdef").is_err());
        assert!(CipherString::parse("x.abc|def|ghi").is_err());
        // type 2 missing mac
        assert!(CipherString::parse(&format!(
            "2.{}|{}",
            BASE64.encode([0u8; 16]),
            BASE64.encode([0u8; 32])
        ))
        .is_err());
        // unsupported type
        assert!(CipherString::parse(&format!(
            "5.{}|{}|{}",
            BASE64.encode([0u8; 16]),
            BASE64.encode([0u8; 32]),
            BASE64.encode([0u8; 32])
        ))
        .is_err());
    }

    #[test]
    fn test_pkcs7_unpad_1byte() {
        let input: Vec<u8> = vec![
            0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E,
            0x4F, 0x01,
        ];
        let result = pkcs7_unpad(&input, 16).unwrap();
        assert_eq!(result.len(), 15);
    }

    #[test]
    fn test_pkcs7_unpad_full_block() {
        let input = vec![0x10u8; 16];
        let result = pkcs7_unpad(&input, 16).unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn test_pkcs7_unpad_empty() {
        assert!(pkcs7_unpad(&[], 16).is_err());
    }

    #[test]
    fn test_pkcs7_unpad_zero_padding_byte() {
        let mut input: Vec<u8> = vec![
            0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E,
            0x4F, 0x00,
        ];
        input[15] = 0x00;
        assert!(pkcs7_unpad(&input, 16).is_err());
    }

    #[test]
    fn test_decrypt_type2_round_trip() {
        let enc_key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let mac_key: [u8; 32] = std::array::from_fn(|i| (i + 32) as u8);
        let iv: [u8; 16] = std::array::from_fn(|i| (i + 100) as u8);
        let key = SymmetricKey {
            enc_key: enc_key.to_vec(),
            mac_key: mac_key.to_vec(),
        };

        let s = make_type2_cipherstring(&enc_key, &mac_key, &iv, b"Hello, Vaultwarden!");
        let cs = CipherString::parse(&s).unwrap();
        let result = cs.decrypt_to_string(&key.into()).unwrap();
        assert_eq!(result, "Hello, Vaultwarden!");
    }

    #[test]
    fn test_decrypt_mac_verification_fails() {
        let enc_key = [0u8; 32];
        let mac_key = [0u8; 32];
        let iv = [0u8; 16];
        let wrong_mac = [0xFFu8; 32];

        let s = format!(
            "2.{}|{}|{}",
            BASE64.encode(iv),
            BASE64.encode([0u8; 16]),
            BASE64.encode(wrong_mac)
        );
        let cs = CipherString::parse(&s).unwrap();
        let key = SymmetricKey {
            enc_key: enc_key.to_vec(),
            mac_key: mac_key.to_vec(),
        };
        let err = cs.decrypt(&key).unwrap_err();
        assert!(
            matches!(err, CryptoError::MacMismatch),
            "expected MacMismatch, got {err}"
        );
    }

    #[test]
    fn test_make_master_key_pbkdf2() {
        use pbkdf2::pbkdf2_hmac;
        let key = make_master_key(
            "password123",
            "user@example.com",
            KDF_PBKDF2,
            600000,
            None,
            None,
        )
        .unwrap();
        assert_eq!(key.len(), 32);

        let mut expected = vec![0u8; 32];
        pbkdf2_hmac::<Sha256>(b"password123", b"user@example.com", 600000, &mut expected);
        assert_eq!(key, expected);
    }

    #[test]
    fn test_make_master_key_argon2id() {
        let key = make_master_key(
            "password123",
            "user@example.com",
            KDF_ARGON2ID,
            3,
            Some(64),
            Some(4),
        )
        .unwrap();
        assert_eq!(key.len(), 32);
    }

    #[test]
    fn test_hash_password() {
        let master_key: Vec<u8> = (0..32).collect();
        let hash = hash_password("password123", &master_key);
        assert!(!hash.is_empty());
        // Must be valid base64.
        BASE64.decode(&hash).unwrap();
    }

    #[test]
    fn test_stretch_key() {
        let master_key: Vec<u8> = (0..32).collect();
        let sk = stretch_key(&master_key).unwrap();
        assert_eq!(sk.enc_key.len(), 32);
        assert_eq!(sk.mac_key.len(), 32);
        assert_ne!(sk.enc_key, sk.mac_key);
    }

    #[test]
    fn test_decrypt_str_empty() {
        let key = SymmetricKey::default().into();
        let result = decrypt_str("", &key).unwrap();
        assert_eq!(result, "");
    }

    #[test]
    fn test_parse_cipher_string_type3_rsa_sha256() {
        let ct = [0u8; 256]; // RSA-2048 ciphertext
        let s = format!("3.{}", BASE64.encode(ct));
        let cs = CipherString::parse(&s).unwrap();
        assert_eq!(cs.enc_type, ENC_TYPE_RSA2048_OAEP_SHA256_B64);
        assert_eq!(cs.ct.len(), 256);
        assert!(cs.iv.is_empty());
        assert!(cs.mac.is_empty());
    }

    #[test]
    fn test_parse_cipher_string_type4_rsa_sha1() {
        let ct = [0u8; 256];
        let s = format!("4.{}", BASE64.encode(ct));
        let cs = CipherString::parse(&s).unwrap();
        assert_eq!(cs.enc_type, ENC_TYPE_RSA2048_OAEP_SHA1_B64);
        assert_eq!(cs.ct.len(), 256);
    }

    #[test]
    fn test_decrypt_rsa_oaep_sha1_round_trip() {
        use rsa::{Oaep, PublicKey};
        let mut rng = rand::rng();
        let private_key = PrivateKey::new(&mut rng, 2048).unwrap();
        let public_key = PublicKey::from(&private_key);

        let org_key_plain: Vec<u8> = (0..64u8).collect();
        let padding = Oaep::<Sha1>::new();
        let ciphertext = public_key
            .encrypt(&mut rng, padding, &org_key_plain)
            .unwrap();

        let s = format!("4.{}", BASE64.encode(&ciphertext));
        let cs = CipherString::parse(&s).unwrap();
        let decrypted = cs.decrypt_rsa(&private_key).unwrap();
        assert_eq!(decrypted.len(), 64);
        assert_eq!(decrypted, org_key_plain);
    }

    #[test]
    fn test_decrypt_rsa_oaep_sha256_round_trip() {
        use rsa::{Oaep, PublicKey};
        let mut rng = rand::rng();
        let private_key = PrivateKey::new(&mut rng, 2048).unwrap();
        let public_key = PublicKey::from(&private_key);

        let plaintext = b"Hello RSA-OAEP-SHA256!";
        let padding = Oaep::<Sha256>::new();
        let ciphertext = public_key.encrypt(&mut rng, padding, plaintext).unwrap();

        let s = format!("3.{}", BASE64.encode(&ciphertext));
        let cs = CipherString::parse(&s).unwrap();
        let decrypted = cs.decrypt_rsa(&private_key).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_decrypt_rsa_wrong_type() {
        let mut rng = rand::rng();
        let private_key = PrivateKey::new(&mut rng, 2048).unwrap();
        let cs = CipherString {
            enc_type: ENC_TYPE_AES_CBC256_HMAC_SHA256_B64,
            iv: vec![],
            ct: b"test".to_vec(),
            mac: vec![],
        };
        assert!(matches!(
            cs.decrypt_rsa(&private_key),
            Err(CryptoError::NotRsa(2))
        ));
    }

    #[test]
    fn test_decrypt_private_key_round_trip() {
        use rsa::traits::PublicKeyParts;
        let mut rng = rand::rng();
        let private_key = PrivateKey::new(&mut rng, 2048).unwrap();
        let der_bytes = private_key.to_pkcs8_der().unwrap();

        let enc_key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let mac_key: [u8; 32] = std::array::from_fn(|i| (i + 32) as u8);
        let iv: [u8; 16] = std::array::from_fn(|i| (i + 100) as u8);
        let sym_key = SymmetricKey {
            enc_key: enc_key.to_vec(),
            mac_key: mac_key.to_vec(),
        };

        let s = make_type2_cipherstring(&enc_key, &mac_key, &iv, der_bytes.as_bytes());
        let decrypted_key = decrypt_private_key(&s, &sym_key.into()).unwrap();
        assert_eq!(decrypted_key.n(), private_key.n());
    }

    #[test]
    fn test_decrypt_private_key_empty() {
        let key = SymmetricKey::default().into();
        assert!(matches!(
            decrypt_private_key("", &key),
            Err(CryptoError::EmptyKey)
        ));
    }

    #[test]
    fn test_decrypt_org_key_round_trip() {
        use rsa::{Oaep, PublicKey};
        let mut rng = rand::rng();
        let private_key = PrivateKey::new(&mut rng, 2048).unwrap();
        let public_key = PublicKey::from(&private_key);

        // 64-byte org key: enc[0..32] + mac[32..64]
        let mut org_key_plain = vec![0u8; 64];
        for i in 0..32usize {
            org_key_plain[i] = i as u8;
            org_key_plain[32 + i] = (i + 64) as u8;
        }

        let padding = Oaep::<Sha1>::new();
        let ciphertext = public_key
            .encrypt(&mut rng, padding, &org_key_plain)
            .unwrap();
        let s = format!("4.{}", BASE64.encode(&ciphertext));

        let VaultKey::CbcHmac(org_key) = decrypt_org_key(&s, &private_key).unwrap() else {
            panic!("expected an AES-CBC key");
        };
        for i in 0..32usize {
            assert_eq!(org_key.enc_key[i], i as u8);
            assert_eq!(org_key.mac_key[i], (i + 64) as u8);
        }
    }

    #[test]
    fn test_decrypt_org_key_empty() {
        let mut rng = rand::rng();
        let private_key = PrivateKey::new(&mut rng, 2048).unwrap();
        assert!(matches!(
            decrypt_org_key("", &private_key),
            Err(CryptoError::EmptyKey)
        ));
    }

    #[test]
    fn test_decrypt_org_key_wrong_length() {
        use rsa::{Oaep, PublicKey};
        let mut rng = rand::rng();
        let private_key = PrivateKey::new(&mut rng, 2048).unwrap();
        let public_key = PublicKey::from(&private_key);

        // Only 32 bytes (should be 64).
        let short = vec![0u8; 32];
        let padding = Oaep::<Sha1>::new();
        let ct = public_key.encrypt(&mut rng, padding, &short).unwrap();
        let s = format!("4.{}", BASE64.encode(&ct));

        assert!(matches!(
            decrypt_org_key(&s, &private_key),
            Err(CryptoError::OrgKeyLength(32))
        ));
    }

    use crate::vault::cose::testing::{self, key as cose_key, XAES};

    /// The user key of a V2 account is a padded COSE key in a type 2 cipher string.
    #[test]
    fn decrypts_the_user_key_of_a_v2_account() {
        let master_key = [5u8; 32];
        let stretched = stretch_key(&master_key).unwrap();
        let encrypted = make_type2_cipherstring(
            &stretched.enc_key.try_into().unwrap(),
            &stretched.mac_key.try_into().unwrap(),
            &[1; 16],
            &testing::pad(&testing::key_bytes(XAES, 7), 100),
        );
        let user_key = decrypt_symmetric_key(&encrypted, &master_key).unwrap();

        let text = testing::cipher_string(&testing::encrypt(
            testing::header(XAES, 7, testing::TEXT),
            &cose_key(XAES, 7),
            &testing::pad(b"hello", 32),
        ));
        assert_eq!(decrypt_str(&text, &user_key).unwrap(), "hello");

        assert!(matches!(
            decrypt_symmetric_key(&encrypted, &[6u8; 32]),
            Err(CryptoError::MacMismatch)
        ));
    }

    #[test]
    fn decrypts_the_user_key_encrypted_with_the_unstretched_master_key() {
        let master_key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let plain: Vec<u8> = (100..164).collect();
        let type2 = make_type2_cipherstring(&master_key, &[0; 32], &[1; 16], &plain);
        let parts: Vec<&str> = type2[2..].split('|').collect();
        let type0 = format!("0.{}|{}", parts[0], parts[1]);
        let VaultKey::CbcHmac(key) = decrypt_symmetric_key(&type0, &master_key).unwrap() else {
            panic!("expected an AES-CBC key");
        };
        assert_eq!(key.enc_key, plain[..32]);
        assert_eq!(key.mac_key, plain[32..]);
    }

    /// One kind of encrypted data must not be accepted in place of another.
    #[test]
    fn type_7_content_types_are_checked() {
        let key = cose_key(XAES, 7);
        let sealed = |content_type, plaintext: &[u8]| {
            testing::cipher_string(&testing::encrypt(
                testing::header(XAES, 7, content_type),
                &key,
                plaintext,
            ))
        };
        let item_key = sealed(testing::LEGACY_KEY, &[3u8; 64]);
        assert!(matches!(
            decrypt_cipher_key(&item_key, &key),
            Ok(VaultKey::CbcHmac(_))
        ));
        assert!(matches!(
            decrypt_str(&item_key, &key),
            Err(CryptoError::UnexpectedContent(ContentType::LegacyKey))
        ));
        assert!(matches!(
            decrypt_private_key(&item_key, &key),
            Err(CryptoError::UnexpectedContent(ContentType::LegacyKey))
        ));
        let text = sealed(testing::TEXT, &testing::pad(&[3u8; 64], 32));
        assert!(matches!(
            decrypt_cipher_key(&text, &key),
            Err(CryptoError::UnexpectedContent(ContentType::Text))
        ));
    }

    #[test]
    fn a_cose_key_does_not_decrypt_older_cipher_strings() {
        let s = make_type2_cipherstring(&[1; 32], &[2; 32], &[3; 16], b"x");
        assert!(matches!(
            decrypt_str(&s, &cose_key(XAES, 1)),
            Err(CryptoError::WrongKey)
        ));
    }
}
