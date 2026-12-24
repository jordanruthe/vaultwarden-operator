//! Vaultwarden `/api/sync` model, decryption, and item-lookup logic.
#![allow(dead_code)]
//!
//! Faithfully ports the relevant parts of api_client.go and client.go:
//! - `decryptCipher` → `decrypt_cipher`
//! - `findItem`      → `find_item`
//!
//! Unlike the Go version, names match exactly and every value has one explicit source.

use std::collections::HashMap;

use reqwest::Client as HttpClient;
use serde::{Deserialize, Deserializer};
use thiserror::Error;
use tracing::{debug, warn};

use super::cose::{decrypt_blob, is_blob, BlobTypeData};
use super::crypto::{
    decrypt_cipher_key, decrypt_org_key, decrypt_private_key, decrypt_str, CryptoError, VaultKey,
};
use crate::crd::SecretField;

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("server returned {status}: {body}")]
    Server { status: u16, body: String },
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("secret {0:?} not found in vault")]
    NotFound(String),
    #[error("unauthorized (401); caller should refresh and retry")]
    Unauthorized,
}

// ---------------------------------------------------------------------------
// Bitwarden sync API types
// ---------------------------------------------------------------------------

/// Deserialize a field that the server may send as an explicit `null` (Vaultwarden does
/// this for e.g. `fields`, `uris` and `privateKey`). `#[serde(default)]` alone only covers
/// a *missing* key; an explicit `null` would otherwise fail the whole `/api/sync` decode.
pub(super) fn null_as_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// Deserialize the cipher list one cipher at a time, so a single cipher with a shape we
/// don't understand is skipped (with a warning) instead of failing the entire sync and,
/// at startup, crash-looping the operator.
fn lenient_ciphers<'de, D>(d: D) -> Result<Vec<SyncCipher>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw: Vec<serde_json::Value> = null_as_default(d)?;
    let mut out = Vec::with_capacity(raw.len());
    for value in raw {
        let id = value
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("<unknown>")
            .to_owned();
        match serde_json::from_value::<SyncCipher>(value) {
            Ok(c) => out.push(c),
            Err(e) => warn!(cipher_id = %id, err = %e, "failed to parse cipher; skipping"),
        }
    }
    Ok(out)
}

/// Full response from `GET /api/sync`.
#[derive(Debug, Deserialize)]
pub struct SyncResponse {
    pub profile: SyncProfile,
    #[serde(default, deserialize_with = "lenient_ciphers")]
    pub ciphers: Vec<SyncCipher>,
}

#[derive(Debug, Deserialize)]
pub struct SyncProfile {
    pub id: String,
    pub email: String,
    pub key: String,
    #[serde(rename = "privateKey", default, deserialize_with = "null_as_default")]
    pub private_key: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub organizations: Vec<SyncOrganization>,
}

#[derive(Debug, Deserialize)]
pub struct SyncOrganization {
    pub id: String,
    pub name: String,
    pub key: String,
}

/// Bitwarden cipher types.
pub const CIPHER_TYPE_LOGIN: u8 = 1;
pub const CIPHER_TYPE_SECURE_NOTE: u8 = 2;
pub const CIPHER_TYPE_CARD: u8 = 3;
pub const CIPHER_TYPE_IDENTITY: u8 = 4;

#[derive(Debug, Deserialize)]
pub struct SyncCipher {
    pub id: String,
    #[serde(rename = "type")]
    pub cipher_type: u8,
    #[serde(rename = "organizationId")]
    pub organization_id: Option<String>,
    /// `None` for blob-encrypted items, whose name is in `data`.
    #[serde(default)]
    pub name: Option<String>,
    /// Per-item cipher key (Bitwarden clients >= 2024.2). When present, the item's
    /// fields are encrypted with this key, which is itself encrypted with the
    /// user or organization key.
    #[serde(default)]
    pub key: Option<String>,
    /// For blob-encrypted items ("V2 encryption") a JSON string with the whole item, while
    /// the fields below are null. For others anything the server likes, such as an object.
    #[serde(default)]
    pub data: serde_json::Value,
    pub notes: Option<String>,
    pub login: Option<SyncLogin>,
    pub card: Option<SyncCard>,
    /// Set while the item is in the trash; `/api/sync` still returns such items.
    #[serde(rename = "deletedDate", default)]
    pub deleted_date: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub fields: Vec<SyncField>,
}

#[derive(Debug, Deserialize)]
pub struct SyncLogin {
    pub username: Option<String>,
    pub password: Option<String>,
    pub uri: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub uris: Vec<SyncUri>,
}

#[derive(Debug, Deserialize)]
pub struct SyncUri {
    pub uri: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SyncCard {
    #[serde(rename = "cardholderName")]
    pub cardholder_name: Option<String>,
    pub number: Option<String>,
    pub code: Option<String>,
}

/// Custom field type that only points at another field and has no value of its own.
pub const FIELD_TYPE_LINKED: u8 = 3;

#[derive(Debug, Deserialize)]
pub struct SyncField {
    pub name: Option<String>,
    pub value: Option<String>,
    #[serde(rename = "type", default)]
    pub field_type: u8,
}

// ---------------------------------------------------------------------------
// Decrypted item
// ---------------------------------------------------------------------------

/// A vault item after decryption.
#[derive(Debug, Clone)]
pub struct DecryptedItem {
    pub id: String,
    pub cipher_type: u8,
    /// Owning organization id; `None` for personal-vault items.
    pub organization_id: Option<String>,
    pub name: String,
    pub username: String,
    pub password: String,
    pub notes: String,
    pub uri: String,
    /// Custom fields in item order. Names are not necessarily unique.
    pub fields: Vec<CustomField>,
}

/// A decrypted custom field.
#[derive(Debug, Clone)]
pub struct CustomField {
    pub name: String,
    pub value: String,
    pub field_type: u8,
}

/// Which value of an item to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretSource {
    /// Nothing selected in the CR: the password, else the fallbacks in `default_value`.
    Default,
    Field(SecretField),
    /// Custom field by exact, case-sensitive name.
    Custom(String),
}

/// A decrypted vault snapshot: items plus an organization-name index.
#[derive(Debug, Clone, Default)]
pub struct VaultCache {
    pub items: Vec<DecryptedItem>,
    /// Lowercased organization name -> org ids. More than one id means the
    /// name is ambiguous. Includes orgs whose key failed to decrypt (their
    /// items are absent, so scoped lookups report "not found in vault").
    pub orgs_by_name: HashMap<String, Vec<String>>,
}

/// Counts of ciphers dropped while decrypting a sync response, for diagnostics.
///
/// Neither case is visible to a scoped or unscoped lookup — the org still resolves
/// by name (`VaultCache::orgs_by_name`), it just has no items — so a caller logs
/// this alongside the decrypted item count to distinguish "cache is broken" from
/// "the name is simply wrong".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DecryptSkips {
    /// Ciphers skipped because their organization's key was missing or failed to decrypt.
    pub no_org_key: usize,
    /// Ciphers skipped because the cipher itself failed to decrypt (e.g. bad name field).
    pub decrypt_failed: usize,
}

impl DecryptSkips {
    pub fn total(&self) -> usize {
        self.no_org_key + self.decrypt_failed
    }
}

/// Errors from a vault-scoped item lookup.
#[derive(Debug, Error)]
pub enum LookupError {
    #[error("vault (organization) {0:?} not found")]
    VaultNotFound(String),
    #[error("vault name {0:?} matches multiple organizations; use a unique name")]
    VaultAmbiguous(String),
    #[error("secret {name:?} not found in vault {vault:?} ({searched} items searched)")]
    NotFoundInVault {
        name: String,
        vault: String,
        searched: usize,
    },
    #[error("secret {name:?} not found in vault cache ({searched} items searched)")]
    NotFound { name: String, searched: usize },
    #[error(
        "secret {0:?} has no password, notes, or default custom field; set field or customField"
    )]
    NoValue(String),
    #[error("secret {name:?} has no {field} set")]
    FieldEmpty { name: String, field: SecretField },
    #[error(
        "{count} items are named {name:?}; rename them, or set vault if they are in \
         different organizations"
    )]
    ItemAmbiguous { name: String, count: usize },
    #[error("secret {name:?} has no custom field {field:?} (names are case-sensitive)")]
    CustomFieldNotFound { name: String, field: String },
    #[error("custom field {field:?} of secret {name:?} is empty")]
    CustomFieldEmpty { name: String, field: String },
    #[error("secret {name:?} has several custom fields named {field:?}; use unique names")]
    CustomFieldAmbiguous { name: String, field: String },
    #[error(
        "custom field {field:?} of secret {name:?} is a linked field, which is not \
         supported; read the field it links to instead"
    )]
    CustomFieldLinked { name: String, field: String },
}

impl LookupError {
    /// Whether this error indicates the cache may simply be stale (item recently
    /// created/moved/edited, organization recently added) rather than a permanent
    /// configuration problem. Staleness-class errors are worth retrying after an
    /// on-demand re-sync; naming conflicts and linked fields need a change in
    /// Vaultwarden, so they wait for the regular refresh.
    pub fn is_stale_miss(&self) -> bool {
        !matches!(
            self,
            LookupError::VaultAmbiguous(_)
                | LookupError::ItemAmbiguous { .. }
                | LookupError::CustomFieldAmbiguous { .. }
                | LookupError::CustomFieldLinked { .. }
        )
    }
}

// ---------------------------------------------------------------------------
// Public functions
// ---------------------------------------------------------------------------

/// Fetch `/api/sync` and return the raw response.
///
/// Returns `Err(SyncError::Unauthorized)` on HTTP 401 so the caller can
/// refresh the token and retry.
pub async fn fetch_sync(
    http: &HttpClient,
    base_url: &str,
    access_token: &str,
) -> Result<SyncResponse, SyncError> {
    let resp = http
        .get(format!("{base_url}/api/sync"))
        .bearer_auth(access_token)
        .send()
        .await?;

    if resp.status().as_u16() == 401 {
        return Err(SyncError::Unauthorized);
    }

    if !resp.status().is_success() {
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        return Err(SyncError::Server { status, body });
    }

    Ok(resp.json::<SyncResponse>().await?)
}

/// Build the case-insensitive organization-name index for a vault cache.
pub fn index_orgs(orgs: &[SyncOrganization]) -> HashMap<String, Vec<String>> {
    let mut by_name: HashMap<String, Vec<String>> = HashMap::new();
    for org in orgs {
        by_name
            .entry(org.name.to_lowercase())
            .or_default()
            .push(org.id.clone());
    }
    by_name
}

/// Decrypt all ciphers in a sync response using the user's symmetric key
/// and any organisation keys derived from the user's RSA private key.
///
/// Returns the cache alongside counts of ciphers that were silently dropped, so
/// callers can log a summary instead of leaving misses undiagnosable.
pub fn decrypt_vault(sync: &SyncResponse, sym_key: &VaultKey) -> (VaultCache, DecryptSkips) {
    // Decrypt org keys if we have a private key.
    let mut org_keys: HashMap<String, VaultKey> = HashMap::new();
    if !sync.profile.organizations.is_empty() && !sync.profile.private_key.is_empty() {
        match decrypt_private_key(&sync.profile.private_key, sym_key) {
            Ok(private_key) => {
                for org in &sync.profile.organizations {
                    match decrypt_org_key(&org.key, &private_key) {
                        Ok(ok) => {
                            debug!(org_id = %org.id, "decrypted org key");
                            org_keys.insert(org.id.clone(), ok);
                        }
                        Err(e) => warn!(org_id = %org.id, err = %e, "failed to decrypt org key"),
                    }
                }
                debug!(count = org_keys.len(), "decrypted org keys");
            }
            Err(e) => {
                warn!(err = %e, "failed to decrypt RSA private key; org items will be skipped")
            }
        }
    }

    let mut items = Vec::with_capacity(sync.ciphers.len());
    let mut skips = DecryptSkips::default();
    for cipher in &sync.ciphers {
        // Trashed items must neither be synced nor make a live item's name ambiguous.
        if cipher.deleted_date.is_some() {
            continue;
        }

        let key = if let Some(org_id) = &cipher.organization_id {
            if org_id.is_empty() {
                sym_key
            } else if let Some(k) = org_keys.get(org_id.as_str()) {
                k
            } else {
                debug!(cipher_id = %cipher.id, org_id = %org_id, "no org key; skipping cipher");
                skips.no_org_key += 1;
                continue;
            }
        } else {
            sym_key
        };

        match decrypt_cipher(cipher, key) {
            Ok(item) => items.push(item),
            Err(e) => {
                warn!(cipher_id = %cipher.id, err = %e, "failed to decrypt cipher; skipping");
                skips.decrypt_failed += 1;
            }
        }
    }

    if skips.total() > 0 {
        warn!(
            no_org_key = skips.no_org_key,
            decrypt_failed = skips.decrypt_failed,
            decrypted = items.len(),
            total_ciphers = sync.ciphers.len(),
            "some ciphers were dropped while decrypting the vault; \
             affected organizations' items will report as \"not found\""
        );
    }
    debug!(count = items.len(), "decrypted vault items");

    let cache = VaultCache {
        items,
        orgs_by_name: index_orgs(&sync.profile.organizations),
    };
    (cache, skips)
}

/// Decrypt an item that is one encrypted document instead of separate encrypted fields.
fn decrypt_blob_cipher(
    cipher: &SyncCipher,
    data: &str,
    key: &VaultKey,
) -> Result<DecryptedItem, CryptoError> {
    let blob = decrypt_blob(data, key)?;
    let (username, password, uri) = match blob.type_data {
        BlobTypeData::Login(login) => (
            login.username.unwrap_or_default(),
            login.password.unwrap_or_default(),
            login
                .uris
                .into_iter()
                .next()
                .and_then(|u| u.uri)
                .unwrap_or_default(),
        ),
        BlobTypeData::Other => Default::default(),
    };
    let fields = blob
        .fields
        .into_iter()
        .map(|f| CustomField {
            name: f.name.unwrap_or_default(),
            value: f.value.unwrap_or_default(),
            field_type: f.field_type,
        })
        .filter(|f| !f.name.is_empty())
        .collect();

    Ok(DecryptedItem {
        id: cipher.id.clone(),
        cipher_type: cipher.cipher_type,
        organization_id: cipher.organization_id.clone().filter(|id| !id.is_empty()),
        name: blob.name,
        username,
        password,
        notes: blob.notes.unwrap_or_default(),
        uri,
        fields,
    })
}

/// Decrypt a single cipher into a `DecryptedItem`.
pub fn decrypt_cipher(cipher: &SyncCipher, key: &VaultKey) -> Result<DecryptedItem, CryptoError> {
    // Items with a per-item key: unwrap it with the user/org key, then use it for
    // every field of this cipher.
    let item_key;
    let key = match cipher.key.as_deref().filter(|k| !k.is_empty()) {
        Some(wrapped) => {
            item_key = decrypt_cipher_key(wrapped, key)?;
            &item_key
        }
        None => key,
    };

    if let Some(data) = cipher.data.as_str().filter(|d| is_blob(d)) {
        return decrypt_blob_cipher(cipher, data, key);
    }

    let name = cipher
        .name
        .as_deref()
        .ok_or_else(|| CryptoError::Blob("item has neither a name nor encrypted data".into()))?;
    let name = decrypt_str(name, key)?;
    let notes = match &cipher.notes {
        Some(n) => decrypt_str(n, key).unwrap_or_default(),
        None => String::new(),
    };

    // An undecryptable password or custom field fails the whole item. Treated as empty, the
    // default source would silently fall back to another value of the item.
    let mut username = String::new();
    let mut password = String::new();
    let mut uri = String::new();

    if let Some(login) = &cipher.login {
        if let Some(u) = &login.username {
            username = decrypt_str(u, key).unwrap_or_default();
        }
        if let Some(p) = &login.password {
            password = decrypt_str(p, key)?;
        }
        if let Some(u) = &login.uri {
            uri = decrypt_str(u, key).unwrap_or_default();
        }
        if uri.is_empty() {
            if let Some(first_uri) = login.uris.first() {
                if let Some(u) = &first_uri.uri {
                    uri = decrypt_str(u, key).unwrap_or_default();
                }
            }
        }
    }

    let mut fields = Vec::with_capacity(cipher.fields.len());
    for field in &cipher.fields {
        let name = match &field.name {
            Some(n) => decrypt_str(n, key)?,
            None => String::new(),
        };
        if name.is_empty() {
            continue;
        }
        let value = match &field.value {
            Some(v) if field.field_type != FIELD_TYPE_LINKED => decrypt_str(v, key)?,
            _ => String::new(),
        };
        fields.push(CustomField {
            name,
            value,
            field_type: field.field_type,
        });
    }

    Ok(DecryptedItem {
        id: cipher.id.clone(),
        cipher_type: cipher.cipher_type,
        organization_id: cipher.organization_id.clone().filter(|id| !id.is_empty()),
        name,
        username,
        password,
        notes,
        uri,
        fields,
    })
}

/// Search `items` for `name` (full name, case-insensitive), optionally restricted to
/// one organization. Several matches are an error rather than an arbitrary pick.
///
/// With `org_id = None`, items from the personal vault and all organizations
/// match. With `org_id = Some(..)`, only items owned by that organization match.
pub fn find_item<'a>(
    items: &'a [DecryptedItem],
    name: &str,
    org_id: Option<&str>,
) -> Result<Option<&'a DecryptedItem>, LookupError> {
    let key = name.to_lowercase();
    let matches: Vec<&DecryptedItem> = items
        .iter()
        .filter(|item| org_id.is_none_or(|id| item.organization_id.as_deref() == Some(id)))
        .filter(|item| item.name.to_lowercase() == key)
        .collect();

    if matches.len() > 1 {
        return Err(LookupError::ItemAmbiguous {
            name: name.to_string(),
            count: matches.len(),
        });
    }
    Ok(matches.first().copied())
}

/// Look up `name` in the cache, scoped to `vault` (an organization name,
/// case-insensitive) when given.
///
/// A scoped lookup never falls back to other vaults or the personal vault:
/// a miss inside the named organization is an error. Note that an
/// organization whose key failed to decrypt still resolves by name; its
/// items are simply absent, so lookups report `NotFoundInVault`.
pub fn lookup_item<'a>(
    cache: &'a VaultCache,
    name: &str,
    vault: Option<&str>,
) -> Result<&'a DecryptedItem, LookupError> {
    match vault {
        Some(v) => {
            let org_ids = cache
                .orgs_by_name
                .get(&v.to_lowercase())
                .ok_or_else(|| LookupError::VaultNotFound(v.to_string()))?;
            if org_ids.len() > 1 {
                return Err(LookupError::VaultAmbiguous(v.to_string()));
            }
            find_item(&cache.items, name, Some(&org_ids[0]))?.ok_or_else(|| {
                LookupError::NotFoundInVault {
                    name: name.to_string(),
                    vault: v.to_string(),
                    searched: cache.items.len(),
                }
            })
        }
        None => find_item(&cache.items, name, None)?.ok_or_else(|| LookupError::NotFound {
            name: name.to_string(),
            searched: cache.items.len(),
        }),
    }
}

/// The value of an item when the CR doesn't select one. First non-empty of:
/// 1. `login.password`
/// 2. Custom field named `value`, `secret`, `api_key`, `apikey`, or `token`
/// 3. `notes`
///
/// Other custom fields are only read through `customField`.
fn default_value(item: &DecryptedItem) -> Option<&str> {
    let well_known = ["value", "secret", "api_key", "apikey", "token"]
        .into_iter()
        .flat_map(|name| item.fields.iter().filter(move |f| f.name == name));

    std::iter::once(item.password.as_str())
        .chain(well_known.map(|f| f.value.as_str()))
        .chain(std::iter::once(item.notes.as_str()))
        .find(|v| !v.is_empty())
}

/// Read the requested value from a decrypted item.
///
/// An explicitly selected source never falls back to another one. A missing or empty
/// value is always an error, so an empty string is never written to a Secret.
pub fn extract_value<'a>(
    item: &'a DecryptedItem,
    source: &SecretSource,
) -> Result<&'a str, LookupError> {
    match source {
        SecretSource::Default => {
            default_value(item).ok_or_else(|| LookupError::NoValue(item.name.clone()))
        }
        SecretSource::Field(field) => {
            let value = match field {
                SecretField::Username => &item.username,
                SecretField::Password => &item.password,
                SecretField::Notes => &item.notes,
                SecretField::Uri => &item.uri,
            };
            if value.is_empty() {
                return Err(LookupError::FieldEmpty {
                    name: item.name.clone(),
                    field: *field,
                });
            }
            Ok(value)
        }
        SecretSource::Custom(wanted) => {
            let name = item.name.clone();
            let field = wanted.clone();
            let mut matches = item.fields.iter().filter(|f| f.name == *wanted);
            let Some(found) = matches.next() else {
                return Err(LookupError::CustomFieldNotFound { name, field });
            };
            if matches.next().is_some() {
                return Err(LookupError::CustomFieldAmbiguous { name, field });
            }
            if found.field_type == FIELD_TYPE_LINKED {
                return Err(LookupError::CustomFieldLinked { name, field });
            }
            if found.value.is_empty() {
                return Err(LookupError::CustomFieldEmpty { name, field });
            }
            Ok(&found.value)
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #[test]
    fn sync_response_tolerates_nulls_and_bad_ciphers() {
        let json = r#"{
            "profile": {"id": "u", "email": "e", "key": "k", "privateKey": null, "organizations": null},
            "ciphers": [
                {"id": "a", "type": 1, "organizationId": null, "name": "n", "notes": null,
                 "login": {"username": null, "password": "p", "uri": null, "uris": null},
                 "card": null, "fields": null},
                {"id": "b", "type": "not-a-number", "name": "broken"}
            ]
        }"#;
        let sync: super::SyncResponse = serde_json::from_str(json).expect("must decode");
        assert_eq!(sync.ciphers.len(), 1);
        assert_eq!(sync.ciphers[0].id, "a");
        assert!(sync.ciphers[0].fields.is_empty());
        assert!(sync.ciphers[0].login.as_ref().unwrap().uris.is_empty());
        assert!(sync.profile.organizations.is_empty());
        assert!(sync.profile.private_key.is_empty());
    }

    use super::*;
    use crate::vault::crypto::SymmetricKey;
    use aes::Aes256;
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
    use cbc::cipher::{BlockModeEncrypt, KeyIvInit};
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;

    type Aes256CbcEnc = cbc::Encryptor<Aes256>;
    type HmacSha256 = Hmac<Sha256>;

    fn encrypt_type2(
        enc_key: &[u8; 32],
        mac_key: &[u8; 32],
        iv: &[u8; 16],
        plaintext: &[u8],
    ) -> String {
        let pad_len = 16 - (plaintext.len() % 16);
        let mut padded = plaintext.to_vec();
        padded.extend(std::iter::repeat_n(pad_len as u8, pad_len));

        let mut ct = padded.clone();
        Aes256CbcEnc::new(enc_key.into(), iv.into())
            .encrypt_padded::<cbc::cipher::block_padding::NoPadding>(&mut ct, padded.len())
            .unwrap();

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

    fn make_key() -> (VaultKey, [u8; 32], [u8; 32]) {
        let enc_key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let mac_key: [u8; 32] = std::array::from_fn(|i| (i + 32) as u8);
        let sym = SymmetricKey {
            enc_key: enc_key.to_vec(),
            mac_key: mac_key.to_vec(),
        };
        (sym.into(), enc_key, mac_key)
    }

    fn make_org_key() -> (VaultKey, [u8; 32], [u8; 32]) {
        let enc_key: [u8; 32] = std::array::from_fn(|i| (i + 100) as u8);
        let mac_key: [u8; 32] = std::array::from_fn(|i| (i + 132) as u8);
        let sym = SymmetricKey {
            enc_key: enc_key.to_vec(),
            mac_key: mac_key.to_vec(),
        };
        (sym.into(), enc_key, mac_key)
    }

    #[test]
    fn test_decrypt_cipher_with_org_key() {
        let (personal_key, _, _) = make_key();
        let (org_key, org_enc, org_mac) = make_org_key();
        let iv = [50u8; 16];
        let org_id = "org-123".to_string();

        let enc_name = encrypt_type2(&org_enc, &org_mac, &iv, b"ORG_SECRET");

        let cipher = SyncCipher {
            id: "cipher-1".to_string(),
            cipher_type: CIPHER_TYPE_LOGIN,
            organization_id: Some(org_id),
            name: Some(enc_name),
            key: None,
            data: serde_json::Value::Null,
            notes: None,
            login: None,
            card: None,
            deleted_date: None,
            fields: vec![],
        };

        // Should fail with personal key.
        assert!(decrypt_cipher(&cipher, &personal_key).is_err());

        // Should succeed with org key.
        let item = decrypt_cipher(&cipher, &org_key).unwrap();
        assert_eq!(item.name, "ORG_SECRET");
        assert_eq!(item.organization_id.as_deref(), Some("org-123"));
    }

    #[test]
    fn test_decrypt_cipher_with_per_item_key() {
        let (user_key, user_enc, user_mac) = make_key();
        let item_enc: [u8; 32] = std::array::from_fn(|i| (i + 200) as u8);
        let item_mac: [u8; 32] = std::array::from_fn(|i| (i + 7) as u8);
        let mut raw_item_key = item_enc.to_vec();
        raw_item_key.extend_from_slice(&item_mac);

        let cipher = SyncCipher {
            id: "cipher-itemkey".to_string(),
            cipher_type: CIPHER_TYPE_LOGIN,
            organization_id: None,
            name: Some(encrypt_type2(
                &item_enc,
                &item_mac,
                &[3u8; 16],
                b"ITEM_KEYED",
            )),
            key: Some(encrypt_type2(
                &user_enc,
                &user_mac,
                &[4u8; 16],
                &raw_item_key,
            )),
            data: serde_json::Value::Null,
            notes: Some(encrypt_type2(&item_enc, &item_mac, &[5u8; 16], b"note")),
            login: None,
            card: None,
            deleted_date: None,
            fields: vec![],
        };

        let item = decrypt_cipher(&cipher, &user_key).unwrap();
        assert_eq!(item.name, "ITEM_KEYED");
        assert_eq!(item.notes, "note");

        // Without honoring the item key, the name fails MAC verification.
        let no_key = SyncCipher {
            key: None,
            ..cipher
        };
        assert!(decrypt_cipher(&no_key, &user_key).is_err());
    }

    #[test]
    fn test_decrypt_cipher_empty_org_id_normalized() {
        let (key, enc_key, mac_key) = make_key();
        let iv = [0u8; 16];

        let cipher = SyncCipher {
            id: "empty-org-1".to_string(),
            cipher_type: CIPHER_TYPE_SECURE_NOTE,
            organization_id: Some(String::new()),
            name: Some(encrypt_type2(&enc_key, &mac_key, &iv, b"X")),
            key: None,
            data: serde_json::Value::Null,
            notes: None,
            login: None,
            card: None,
            deleted_date: None,
            fields: vec![],
        };

        let item = decrypt_cipher(&cipher, &key).unwrap();
        assert_eq!(item.organization_id, None);
    }

    #[test]
    fn test_decrypt_cipher_personal_item() {
        let (key, enc_key, mac_key) = make_key();
        let iv = [0u8; 16];

        let enc_name = encrypt_type2(&enc_key, &mac_key, &iv, b"PERSONAL_SECRET");

        let cipher = SyncCipher {
            id: "personal-1".to_string(),
            cipher_type: CIPHER_TYPE_SECURE_NOTE,
            organization_id: None,
            name: Some(enc_name),
            key: None,
            data: serde_json::Value::Null,
            notes: None,
            login: None,
            card: None,
            deleted_date: None,
            fields: vec![],
        };

        let item = decrypt_cipher(&cipher, &key).unwrap();
        assert_eq!(item.name, "PERSONAL_SECRET");
        assert_eq!(item.organization_id, None);
    }

    fn make_item(name: &str, org_id: Option<&str>) -> DecryptedItem {
        DecryptedItem {
            id: format!("id-{name}-{}", org_id.unwrap_or("personal")),
            cipher_type: 1,
            organization_id: org_id.map(str::to_string),
            name: name.into(),
            username: String::new(),
            password: format!("pw-{name}-{}", org_id.unwrap_or("personal")),
            notes: String::new(),
            uri: String::new(),
            fields: vec![],
        }
    }

    fn find<'a>(
        items: &'a [DecryptedItem],
        name: &str,
        org_id: Option<&str>,
    ) -> Option<&'a DecryptedItem> {
        find_item(items, name, org_id).expect("unambiguous")
    }

    #[test]
    fn test_find_item_exact_case_insensitive() {
        let items = vec![make_item("MySecret", None), make_item("OtherSecret", None)];
        assert_eq!(find(&items, "mysecret", None).unwrap().name, "MySecret");
    }

    #[test]
    fn test_find_item_does_not_match_partial_names() {
        let items = vec![make_item("rustfs-k8up-access-key", None)];
        assert!(find(&items, "rustfs-k8up", None).is_none());
    }

    #[test]
    fn test_find_item_not_found() {
        assert!(find(&[], "missing", None).is_none());
    }

    #[test]
    fn test_find_item_org_filter_selects_right_copy() {
        let items = vec![
            make_item("shared-name", Some("org-a")),
            make_item("shared-name", Some("org-b")),
            make_item("shared-name", None),
        ];

        let found = find(&items, "shared-name", Some("org-b")).unwrap();
        assert_eq!(found.password, "pw-shared-name-org-b");
    }

    #[test]
    fn test_find_item_ambiguous() {
        let items = vec![
            make_item("shared-name", Some("org-a")),
            make_item("Shared-Name", None),
            make_item("twice", Some("org-a")),
            make_item("twice", Some("org-a")),
        ];

        let err = find_item(&items, "shared-name", None).unwrap_err();
        assert!(
            matches!(err, LookupError::ItemAmbiguous { count: 2, .. }),
            "{err}"
        );
        assert!(find_item(&items, "twice", Some("org-a")).is_err());
    }

    #[test]
    fn test_find_item_org_filter_excludes_personal() {
        let items = vec![make_item("only-personal", None)];
        assert!(find(&items, "only-personal", Some("org-a")).is_none());
    }

    #[test]
    fn test_find_item_no_filter_matches_org_items() {
        let items = vec![make_item("org-item", Some("org-a"))];
        assert!(find(&items, "org-item", None).is_some());
    }

    fn org(id: &str, name: &str) -> SyncOrganization {
        SyncOrganization {
            id: id.into(),
            name: name.into(),
            key: String::new(),
        }
    }

    #[test]
    fn test_index_orgs_case_insensitive() {
        let index = index_orgs(&[org("org-1", "Kubernetes - Apollo")]);
        assert_eq!(
            index.get("kubernetes - apollo"),
            Some(&vec!["org-1".to_string()])
        );
    }

    #[test]
    fn test_index_orgs_duplicate_names() {
        let index = index_orgs(&[org("org-1", "Shared"), org("org-2", "shared")]);
        assert_eq!(index.get("shared").map(Vec::len), Some(2));
    }

    fn make_cache() -> VaultCache {
        VaultCache {
            items: vec![
                make_item("shared-name", Some("org-a")),
                make_item("shared-name", None),
                make_item("only-in-b", Some("org-b")),
            ],
            orgs_by_name: index_orgs(&[
                org("org-a", "Kubernetes - Apollo"),
                org("org-b", "Kubernetes - Common"),
                org("dup-1", "Duplicated"),
                org("dup-2", "Duplicated"),
            ]),
        }
    }

    #[test]
    fn test_lookup_item_scoped_success() {
        let cache = make_cache();
        let item = lookup_item(&cache, "shared-name", Some("kubernetes - apollo")).unwrap();
        assert_eq!(item.password, "pw-shared-name-org-a");
    }

    #[test]
    fn test_lookup_item_unscoped_success() {
        let cache = make_cache();
        assert!(lookup_item(&cache, "only-in-b", None).is_ok());
    }

    #[test]
    fn test_lookup_item_vault_not_found() {
        let cache = make_cache();
        let err = lookup_item(&cache, "shared-name", Some("no-such-org")).unwrap_err();
        assert!(matches!(err, LookupError::VaultNotFound(_)), "{err}");
    }

    #[test]
    fn test_lookup_item_vault_ambiguous() {
        let cache = make_cache();
        let err = lookup_item(&cache, "shared-name", Some("Duplicated")).unwrap_err();
        assert!(matches!(err, LookupError::VaultAmbiguous(_)), "{err}");
    }

    #[test]
    fn test_lookup_item_no_fallback_across_vaults() {
        // "only-in-b" exists in org-b; a lookup scoped to org-a must fail
        // rather than fall back to another vault that has the name.
        let cache = make_cache();
        let err = lookup_item(&cache, "only-in-b", Some("Kubernetes - Apollo")).unwrap_err();
        assert!(matches!(err, LookupError::NotFoundInVault { .. }), "{err}");
    }

    #[test]
    fn test_lookup_item_unscoped_not_found() {
        let cache = make_cache();
        let err = lookup_item(&cache, "missing", None).unwrap_err();
        assert!(matches!(err, LookupError::NotFound { .. }), "{err}");
    }

    #[test]
    fn test_is_stale_miss_classification() {
        assert!(LookupError::NotFound {
            name: "x".into(),
            searched: 0
        }
        .is_stale_miss());
        assert!(LookupError::NotFoundInVault {
            name: "x".into(),
            vault: "v".into(),
            searched: 0
        }
        .is_stale_miss());
        assert!(LookupError::VaultNotFound("v".into()).is_stale_miss());
        assert!(LookupError::FieldEmpty {
            name: "x".into(),
            field: SecretField::Username
        }
        .is_stale_miss());
        assert!(!LookupError::VaultAmbiguous("v".into()).is_stale_miss());
    }

    #[test]
    fn test_decrypt_vault_counts_missing_org_key_skips() {
        let (personal_key, _, _) = make_key();
        let iv = [7u8; 16];
        let org_id = "org-missing-key".to_string();

        let enc_name = encrypt_type2(&[9u8; 32], &[9u8; 32], &iv, b"ORPHANED");
        let cipher = SyncCipher {
            id: "cipher-orphan".to_string(),
            cipher_type: CIPHER_TYPE_LOGIN,
            organization_id: Some(org_id.clone()),
            name: Some(enc_name),
            key: None,
            data: serde_json::Value::Null,
            notes: None,
            login: None,
            card: None,
            deleted_date: None,
            fields: vec![],
        };

        let sync = SyncResponse {
            profile: SyncProfile {
                id: "u1".into(),
                email: "u@example.com".into(),
                key: String::new(),
                private_key: String::new(),
                organizations: vec![org(&org_id, "Orphaned Org")],
            },
            ciphers: vec![cipher],
        };

        let (cache, skips) = decrypt_vault(&sync, &personal_key);
        assert_eq!(skips.no_org_key, 1);
        assert_eq!(skips.decrypt_failed, 0);
        assert_eq!(skips.total(), 1);
        assert!(cache.items.is_empty());
        // The org still resolves by name even though its items were dropped.
        assert!(cache.orgs_by_name.contains_key("orphaned org"));
    }

    #[test]
    fn test_decrypt_vault_skips_trashed_items() {
        let (key, enc_key, mac_key) = make_key();
        let cipher = |id: &str, deleted_date: Option<&str>| SyncCipher {
            id: id.into(),
            cipher_type: CIPHER_TYPE_LOGIN,
            organization_id: None,
            name: Some(encrypt_type2(&enc_key, &mac_key, &[1u8; 16], b"rotated")),
            key: None,
            data: serde_json::Value::Null,
            notes: None,
            login: None,
            card: None,
            deleted_date: deleted_date.map(str::to_string),
            fields: vec![],
        };
        let sync = SyncResponse {
            profile: SyncProfile {
                id: "u1".into(),
                email: "u@example.com".into(),
                key: String::new(),
                private_key: String::new(),
                organizations: vec![],
            },
            ciphers: vec![
                cipher("trashed", Some("2026-12-01T00:00:00.000000Z")),
                cipher("live", None),
            ],
        };

        let (cache, skips) = decrypt_vault(&sync, &key);
        assert_eq!(skips.total(), 0);
        assert_eq!(lookup_item(&cache, "rotated", None).unwrap().id, "live");
    }

    #[test]
    fn test_sync_cipher_parses_deleted_date() {
        let parse = |extra: &str| -> SyncCipher {
            serde_json::from_str(&format!(
                r#"{{"id":"1","type":1,"organizationId":null,"name":"n","notes":null,"login":null,"card":null{extra}}}"#
            ))
            .unwrap()
        };
        assert!(parse("").deleted_date.is_none());
        assert!(parse(r#","deletedDate":null"#).deleted_date.is_none());
        assert!(parse(r#","deletedDate":"2026-12-01T00:00:00Z""#)
            .deleted_date
            .is_some());
    }

    fn custom(name: &str, value: &str, field_type: u8) -> CustomField {
        CustomField {
            name: name.into(),
            value: value.into(),
            field_type,
        }
    }

    #[test]
    fn test_extract_value_returns_requested_field() {
        let mut item = make_item("s3", None);
        item.username = "access-key".into();
        item.password = "secret-key".into();
        item.notes = "line 1\nline 2".into();
        item.uri = "https://s3.example.com".into();

        for (field, expected) in [
            (SecretField::Username, "access-key"),
            (SecretField::Password, "secret-key"),
            (SecretField::Notes, "line 1\nline 2"),
            (SecretField::Uri, "https://s3.example.com"),
        ] {
            let value = extract_value(&item, &SecretSource::Field(field)).unwrap();
            assert_eq!(value, expected);
        }
    }

    #[test]
    fn test_extract_value_empty_field_errors_without_fallback() {
        let mut item = make_item("s3", None);
        item.password = String::new();
        item.fields = vec![custom("value", "field_value", 0)];

        for field in [
            SecretField::Username,
            SecretField::Password,
            SecretField::Notes,
            SecretField::Uri,
        ] {
            let err = extract_value(&item, &SecretSource::Field(field)).unwrap_err();
            assert_eq!(err.to_string(), format!("secret \"s3\" has no {field} set"));
        }
    }

    #[test]
    fn test_extract_value_default_priority() {
        let mut item = make_item("s3", None);
        item.password = "pw".into();
        item.notes = "notes".into();
        item.fields = vec![
            custom("first", "1", 0),
            custom("second", "2", 0),
            custom("token", "tok", 0),
            custom("value", "val", 0),
        ];
        let get =
            |item: &DecryptedItem| extract_value(item, &SecretSource::Default).map(str::to_string);

        assert_eq!(get(&item).unwrap(), "pw");
        item.password.clear();
        assert_eq!(get(&item).unwrap(), "val");
        item.fields.pop();
        assert_eq!(get(&item).unwrap(), "tok");
        item.fields.pop();
        assert_eq!(get(&item).unwrap(), "notes");
        item.notes.clear();
        // Only "first" and "second" are left, which need an explicit customField.
        assert_eq!(item.fields.len(), 2);
        let err = get(&item).unwrap_err();
        assert!(matches!(err, LookupError::NoValue(_)), "{err}");
        assert!(err.is_stale_miss());
    }

    #[test]
    fn test_extract_value_custom_field() {
        let mut item = make_item("s3", None);
        item.fields = vec![
            custom("bucket", "backups", 0),
            custom("Region", "eu", 1),
            custom("empty", "", 0),
            custom("dup", "a", 0),
            custom("dup", "b", 0),
            custom("linked", "", FIELD_TYPE_LINKED),
        ];
        let get = |name: &str| extract_value(&item, &SecretSource::Custom(name.into()));

        assert_eq!(get("bucket").unwrap(), "backups");
        assert_eq!(get("Region").unwrap(), "eu");

        let missing = get("region").unwrap_err();
        assert!(matches!(missing, LookupError::CustomFieldNotFound { .. }));
        assert!(missing.is_stale_miss());
        let empty = get("empty").unwrap_err();
        assert!(matches!(empty, LookupError::CustomFieldEmpty { .. }));
        assert!(empty.is_stale_miss());
        let dup = get("dup").unwrap_err();
        assert!(matches!(dup, LookupError::CustomFieldAmbiguous { .. }));
        assert!(!dup.is_stale_miss());
        let linked = get("linked").unwrap_err();
        assert!(matches!(linked, LookupError::CustomFieldLinked { .. }));
        assert!(!linked.is_stale_miss());
    }

    #[test]
    fn test_decrypt_blob_cipher() {
        use crate::vault::cose::testing;
        // As the web vault creates them: the user key is XAES-256-GCM, the item key is a
        // 64-byte key encrypted with it, and the item is encrypted with a third key.
        let user_key = testing::key(testing::XAES, 1);
        let item_key: VaultKey = SymmetricKey::from_bytes(&[7; 64]).unwrap().into();
        let data = testing::blob(
            &item_key,
            testing::header(testing::CBC_HMAC, 7, testing::LEGACY_KEY),
            testing::envelope_header(),
            &serde_json::json!({"version": "1", "content": {
                "name": "db", "notes": "n",
                "typeData": {"type": "login", "username": "u", "password": "p",
                             "uris": [{"uri": "https://a"}, {"uri": "https://b"}]},
                "fields": [{"name": "Token", "value": "t", "type": 1},
                           {"name": null, "value": "unnamed", "type": 0}],
            }}),
        );
        let cipher: SyncCipher = serde_json::from_value(serde_json::json!({
            "id": "1", "type": 1, "organizationId": null, "name": null, "notes": null,
            "login": null, "card": null, "fields": null, "data": data,
            "key": testing::cipher_string(&testing::encrypt(
                testing::header(testing::XAES, 1, testing::LEGACY_KEY), &user_key, &[7; 64])),
        }))
        .unwrap();

        let item = decrypt_cipher(&cipher, &user_key).unwrap();
        assert_eq!(item.name, "db");
        assert_eq!(item.username, "u");
        assert_eq!(item.password, "p");
        assert_eq!(item.notes, "n");
        assert_eq!(item.uri, "https://a");
        assert_eq!(item.fields.len(), 1);
        assert_eq!(item.fields[0].name, "Token");
        assert_eq!(item.fields[0].value, "t");
    }

    /// Before 1.38, `data` repeated the item's encrypted fields, as an object.
    #[test]
    fn test_decrypt_cipher_ignores_other_data() {
        let (key, enc_key, mac_key) = make_key();
        for data in [
            serde_json::json!({"name": "2.a|b|c", "username": null}),
            serde_json::json!("{\"username\":null}"),
        ] {
            let cipher: SyncCipher = serde_json::from_value(serde_json::json!({
                "id": "1", "type": 1, "organizationId": null, "notes": null,
                "login": null, "card": null, "data": data,
                "name": encrypt_type2(&enc_key, &mac_key, &[1; 16], b"plain"),
            }))
            .unwrap();
            assert_eq!(decrypt_cipher(&cipher, &key).unwrap().name, "plain");
        }
    }

    #[test]
    fn test_undecryptable_password_is_not_replaced_by_the_notes() {
        let (key, enc_key, mac_key) = make_key();
        let good = |s: &[u8]| encrypt_type2(&enc_key, &mac_key, &[1; 16], s);
        let bad = encrypt_type2(&enc_key, &[9; 32], &[1; 16], b"x");
        let item_with = |password: &str, field: serde_json::Value| -> SyncCipher {
            serde_json::from_value(serde_json::json!({
                "id": "1", "type": 1, "organizationId": null, "card": null,
                "name": good(b"db"), "notes": good(b"just a note"),
                "login": {"password": password},
                "fields": [field],
            }))
            .unwrap()
        };
        let item = |password: &str, value: &str| {
            item_with(
                password,
                serde_json::json!({"name": good(b"token"), "value": value, "type": 0}),
            )
        };
        assert!(decrypt_cipher(&item(&good(b"p"), &good(b"t")), &key).is_ok());
        assert!(decrypt_cipher(&item(&bad, &good(b"t")), &key).is_err());
        assert!(decrypt_cipher(&item("", &bad), &key).is_err());

        let field = |field| decrypt_cipher(&item_with("", field), &key);
        assert!(field(serde_json::json!({"name": bad, "value": good(b"t"), "type": 0})).is_err());
        // These values are never used.
        assert!(field(serde_json::json!({"name": null, "value": bad, "type": 0})).is_ok());
        assert!(field(serde_json::json!({"name": good(b"l"), "value": bad, "type": 3})).is_ok());
    }

    /// An account with V2 encryption as Bitwarden's own clients create it: registered in the
    /// web vault of Vaultwarden 1.38.0, items added with the Bitwarden CLI 2026.11.2. It only
    /// ever existed on a throwaway server.
    #[test]
    fn test_decrypt_vault_of_a_real_v2_account() {
        use crate::vault::crypto::{decrypt_symmetric_key, make_master_key, KDF_PBKDF2};

        let sync: SyncResponse =
            serde_json::from_str(include_str!("testdata/v2-account.json")).unwrap();
        let master_key = make_master_key(
            "CorrectHorseBatteryStaple1!",
            &sync.profile.email,
            KDF_PBKDF2,
            600_000,
            None,
            None,
        )
        .unwrap();
        let user_key = decrypt_symmetric_key(&sync.profile.key, &master_key).unwrap();
        assert!(matches!(user_key, VaultKey::Aead(_)));

        let (cache, skips) = decrypt_vault(&sync, &user_key);
        assert_eq!(skips.total(), 0);
        assert_eq!(cache.items.len(), 4);

        let login = lookup_item(&cache, "db-login", None).unwrap();
        assert_eq!(login.username, "app");
        assert_eq!(login.password, "p@ss-1");
        assert_eq!(login.notes, "some notes ü");
        assert_eq!(login.uri, "https://db.example.com");
        let token = SecretSource::Custom("API_TOKEN".into());
        assert_eq!(extract_value(login, &token).unwrap(), "tok-1");
        assert!(matches!(
            extract_value(login, &SecretSource::Custom("linked".into())),
            Err(LookupError::CustomFieldLinked { .. })
        ));

        let note = lookup_item(&cache, "a-note", None).unwrap();
        assert_eq!(note.notes, "note body");
        assert!(lookup_item(&cache, "a-card", None).is_ok());

        let org_login = lookup_item(&cache, "org-login", Some("kubernetes secrets")).unwrap();
        assert_eq!(org_login.username, "orguser");
        assert_eq!(org_login.password, "org-pass");
    }
}
