//! Vaultwarden client: authentication, cached vault sync, and secret lookup.
//!
//! `VaultClient` is the central shared state. It holds the authenticated session
//! (tokens, symmetric key) and a cache of decrypted vault items. It exposes
//! `fetch_secrets` to the controller and runs background tasks for:
//! - `start_token_refresh` — proactively refreshes the access token before expiry.
//! - `start_vault_cache_refresh` — periodically re-syncs the whole vault.

pub mod auth;
pub mod cose;
pub mod crypto;
pub mod sync;

use std::{sync::Arc, time::Duration};

use reqwest::Client as HttpClient;
use thiserror::Error;
use tokio::sync::RwLock;
use tokio::time::{self, Instant};
use tracing::{debug, info, warn};

use crate::metrics::Metrics;
use auth::{authenticate, refresh_token, AuthError};
use crypto::VaultKey;
pub use sync::SecretSource;
use sync::{
    decrypt_vault, extract_value, fetch_sync, lookup_item, LookupError, SyncError, SyncResponse,
};

/// Shortest pause between background token refreshes.
const MIN_TOKEN_REFRESH_INTERVAL: Duration = Duration::from_secs(10);

/// Pause after a failed background token refresh. It doubles up to the maximum, so that a
/// revoked password doesn't look like an attack to Vaultwarden or a proxy in front of it.
const MIN_AUTH_BACKOFF: Duration = Duration::from_secs(30);
const MAX_AUTH_BACKOFF: Duration = Duration::from_secs(300);

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("auth error: {0}")]
    Auth(#[from] AuthError),
    #[error("sync error: {0}")]
    Sync(#[from] SyncError),
    #[error("{0}")]
    Lookup(#[from] LookupError),
    #[error("vault not yet initialized")]
    NotInitialized,
}

/// One vault lookup: an item name plus an optional vault (organization) scope.
#[derive(Debug, Clone)]
pub struct SecretRequest {
    pub name: String,
    /// Organization name to scope the search to; `None` = whole account.
    pub vault: Option<String>,
    /// Which value of the item to read.
    pub source: SecretSource,
}

/// Shared session state protected by a readers-writer lock.
struct Session {
    access_token: String,
    refresh_token: String,
    /// Absolute instant when the access token expires.
    token_expires_at: Instant,
    sym_key: VaultKey,
    /// The account's encrypted user key as of the first sync after logging in. When a later
    /// sync returns a different one, `sym_key` is outdated.
    profile_key: Option<String>,
    /// The decrypted vault cache. `None` until the first successful sync.
    vault: Option<sync::VaultCache>,
    /// When the vault cache was last successfully refreshed (by either the
    /// background timer or an on-demand refresh-on-miss).
    last_refresh_at: Instant,
}

/// The shared Vaultwarden client.
///
/// Clone cheaply — the inner state is `Arc`-wrapped.
#[derive(Clone)]
pub struct VaultClient {
    inner: Arc<RwLock<Session>>,
    http: HttpClient,
    base_url: String,
    email: String,
    password: String,
    client_id: Option<String>,
    client_secret: Option<String>,
    device_id: String,
    /// Serializes on-demand refreshes triggered by cache misses, so a batch of
    /// reconciles failing at once collapses into a single re-sync.
    refresh_lock: Arc<tokio::sync::Mutex<()>>,
    /// Serializes renewing the session. Never held while waiting for `refresh_lock`.
    token_lock: Arc<tokio::sync::Mutex<()>>,
    /// Minimum time between on-demand refreshes (see `refresh_lock`). The
    /// background timer in `start_vault_cache_refresh` is unaffected by this.
    min_refresh_interval: Duration,
    metrics: Arc<Metrics>,
}

/// How to log in to Vaultwarden.
#[derive(Clone)]
pub struct Login {
    pub email: String,
    pub password: String,
    /// API key. Used instead of the password grant when both parts are set.
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    /// Vaultwarden sees each ID as a separate device, and sends an email about new ones, so
    /// this must stay the same across restarts.
    pub device_id: String,
}

impl VaultClient {
    /// Create and authenticate a new `VaultClient`.
    ///
    /// Runs the full auth flow immediately; returns an error if auth fails.
    pub async fn new(
        base_url: impl Into<String>,
        login: Login,
        min_refresh_interval: Duration,
        metrics: Arc<Metrics>,
    ) -> Result<Self, VaultError> {
        let http = HttpClient::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .expect("reqwest client build");

        let base_url = base_url.into().trim_end_matches('/').to_string();
        let Login {
            email,
            password,
            client_id,
            client_secret,
            device_id,
        } = login;

        let (access_token, refresh_tok, expires_in, sym_key) = authenticate(
            &http,
            &base_url,
            &email,
            &password,
            client_id.as_deref(),
            client_secret.as_deref(),
            &device_id,
        )
        .await?;

        let token_expires_at = Instant::now() + Duration::from_secs(expires_in);

        let client = Self {
            inner: Arc::new(RwLock::new(Session {
                access_token,
                refresh_token: refresh_tok,
                token_expires_at,
                sym_key,
                profile_key: None,
                vault: None,
                last_refresh_at: Instant::now(),
            })),
            http,
            base_url,
            email,
            password,
            client_id,
            client_secret,
            device_id,
            refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
            token_lock: Arc::new(tokio::sync::Mutex::new(())),
            min_refresh_interval,
            metrics,
        };

        // Perform the initial vault sync so reconciles can start immediately.
        client.refresh_vault_cache().await?;

        Ok(client)
    }

    /// Return the decrypted values for all requested lookups, index-aligned
    /// with `requests`.
    ///
    /// All-or-nothing: if any lookup fails, the entire call fails (no partial writes).
    ///
    /// On a staleness-class miss (see `LookupError::is_stale_miss`), this triggers one
    /// on-demand vault re-sync — subject to `min_refresh_interval` cooldown so a batch
    /// of CRs failing at once collapses into a single `/api/sync` call — and retries
    /// the lookups once against the refreshed cache. This is what lets a just-recreated
    /// Vaultwarden item become visible in seconds instead of waiting for the next
    /// background refresh (up to `VAULT_CACHE_REFRESH_INTERVAL`).
    pub async fn fetch_secrets(
        &self,
        requests: &[SecretRequest],
    ) -> Result<Vec<String>, VaultError> {
        let requested_at = Instant::now();
        match self.try_fetch_secrets(requests).await {
            Err(VaultError::Lookup(e)) if e.is_stale_miss() => {
                debug!(err = %e, "cache miss; attempting on-demand refresh");
                if self.refresh_if_due(requested_at).await {
                    self.try_fetch_secrets(requests).await
                } else {
                    Err(VaultError::Lookup(e))
                }
            }
            other => other,
        }
    }

    async fn try_fetch_secrets(
        &self,
        requests: &[SecretRequest],
    ) -> Result<Vec<String>, VaultError> {
        let session = self.inner.read().await;
        let cache = session.vault.as_ref().ok_or(VaultError::NotInitialized)?;

        let mut result = Vec::with_capacity(requests.len());
        for req in requests {
            let item = lookup_item(cache, &req.name, req.vault.as_deref())?;
            result.push(extract_value(item, &req.source)?.to_string());
        }
        Ok(result)
    }

    /// Refresh the vault cache on demand if the cooldown since the last refresh
    /// (background or on-demand) has elapsed. Returns whether the cache was refreshed since
    /// `requested_at`, be it by this call or by one it waited for.
    ///
    /// The cooldown check is repeated under `refresh_lock` so concurrent callers
    /// collapse into at most one sync per cooldown window instead of each racing
    /// past a stale check.
    async fn refresh_if_due(&self, requested_at: Instant) -> bool {
        let _guard = self.refresh_lock.lock().await;

        let last_refresh_at = self.inner.read().await.last_refresh_at;
        if last_refresh_at >= requested_at {
            return true;
        }
        let since_last = last_refresh_at.elapsed();
        if since_last < self.min_refresh_interval {
            debug!(?since_last, "on-demand refresh skipped; within cooldown");
            return false;
        }

        match self.refresh_vault_cache().await {
            Ok(()) => true,
            Err(e) => {
                warn!(err = %e, "on-demand vault refresh failed");
                false
            }
        }
    }

    /// Force a vault re-sync for an explicit user request (the force-sync annotation),
    /// bypassing the `min_refresh_interval` cooldown.
    ///
    /// `requested_at` is when the caller's request began. If another refresh already
    /// completed after that point (e.g. `kubectl annotate --all` fanning out across many
    /// CRs), the cache is already fresh enough and this is a no-op — so a batch collapses
    /// into a single `/api/sync` call.
    pub async fn force_refresh(&self, requested_at: Instant) -> Result<(), VaultError> {
        let _guard = self.refresh_lock.lock().await;

        if self.inner.read().await.last_refresh_at >= requested_at {
            debug!("forced refresh skipped; cache already refreshed since the request");
            return Ok(());
        }

        self.refresh_vault_cache().await
    }

    /// Re-sync the entire vault and update the decrypted item cache.
    pub async fn refresh_vault_cache(&self) -> Result<(), VaultError> {
        let result = self.try_refresh_vault_cache().await;
        match &result {
            Ok(()) => self.metrics.vault_refresh_succeeded(),
            Err(_) => self.metrics.vault_refresh_failed(),
        }
        result
    }

    async fn try_refresh_vault_cache(&self) -> Result<(), VaultError> {
        self.ensure_valid_token().await?;

        let mut sync_resp = self.sync_or_reauth().await?;
        if self.user_key_changed(&sync_resp).await {
            // Vaultwarden keeps sessions when an account is upgraded to V2 encryption, so
            // the token still works although everything is now encrypted with a new key.
            info!("the account's encryption key changed; logging in again");
            {
                let _guard = self.token_lock.lock().await;
                self.re_authenticate().await?;
            }
            sync_resp = self.sync_or_reauth().await?;
        }

        // Read only now, as syncing may have logged in again.
        let sym_key = {
            let mut session = self.inner.write().await;
            session.profile_key = Some(sync_resp.profile.key.clone());
            session.sym_key.clone()
        };
        let (cache, skips) = decrypt_vault(&sync_resp, &sym_key);
        let new_count = cache.items.len();

        let mut session = self.inner.write().await;
        let old_count = session.vault.as_ref().map(|c| c.items.len());
        if old_count != Some(new_count) {
            info!(
                ?old_count,
                new_count,
                skipped = skips.total(),
                "vault item count changed on refresh"
            );
        }
        session.vault = Some(cache);
        session.last_refresh_at = Instant::now();
        debug!(count = new_count, "vault cache refreshed");
        Ok(())
    }

    /// Whether the user key was replaced since we logged in.
    async fn user_key_changed(&self, sync: &SyncResponse) -> bool {
        let session = self.inner.read().await;
        session
            .profile_key
            .as_ref()
            .is_some_and(|key| *key != sync.profile.key)
    }

    /// Fetch the vault, renewing the session once if the server rejects the token.
    async fn sync_or_reauth(&self) -> Result<SyncResponse, VaultError> {
        let access_token = self.inner.read().await.access_token.clone();
        match fetch_sync(&self.http, &self.base_url, &access_token).await {
            Err(SyncError::Unauthorized) => {
                warn!("401 during sync; refreshing token");
                self.renew_rejected_token(&access_token).await?;
                let access_token = self.inner.read().await.access_token.clone();
                Ok(fetch_sync(&self.http, &self.base_url, &access_token).await?)
            }
            other => Ok(other?),
        }
    }

    /// Spawn a background task that keeps the access token fresh.
    ///
    /// Wakes up ~60 seconds before the token expires and refreshes it.
    /// On failure, backs off 30 s and up to 5 minutes, then retries. Runs until `ctx` is
    /// cancelled.
    pub async fn start_token_refresh(self, mut ctx: tokio::sync::watch::Receiver<bool>) {
        let mut backoff = MIN_AUTH_BACKOFF;
        loop {
            let sleep_dur = {
                let session = self.inner.read().await;
                let refresh_at = session
                    .token_expires_at
                    .checked_sub(Duration::from_secs(60))
                    .unwrap_or_else(Instant::now);
                // With a very short token lifetime this would be 0 every time.
                refresh_at
                    .saturating_duration_since(Instant::now())
                    .max(MIN_TOKEN_REFRESH_INTERVAL)
            };
            debug!(sleep_secs = sleep_dur.as_secs(), "token refresh sleeping");

            tokio::select! {
                _ = time::sleep(sleep_dur) => {}
                _ = ctx.changed() => {
                    info!("background token refresh stopped");
                    return;
                }
            }

            if let Err(e) = self.ensure_valid_token().await {
                warn!(err = %e, ?backoff, "background token refresh failed; backing off");
                tokio::select! {
                    _ = time::sleep(backoff) => {}
                    _ = ctx.changed() => { return; }
                }
                backoff = (backoff * 2).min(MAX_AUTH_BACKOFF);
            } else {
                backoff = MIN_AUTH_BACKOFF;
                debug!("background token refresh succeeded");
            }
        }
    }

    /// Spawn a background task that re-syncs the vault on `interval`.
    pub async fn start_vault_cache_refresh(
        self,
        interval: Duration,
        mut ctx: tokio::sync::watch::Receiver<bool>,
    ) {
        let mut ticker = time::interval(interval);
        ticker.tick().await; // consume the immediate first tick

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let _guard = self.refresh_lock.lock().await;
                    if let Err(e) = self.refresh_vault_cache().await {
                        warn!(err = %e, "background vault sync failed");
                    } else {
                        debug!("background vault sync completed");
                    }
                }
                _ = ctx.changed() => {
                    info!("background vault cache refresh stopped");
                    return;
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Token management internals
    // -----------------------------------------------------------------------

    async fn ensure_valid_token(&self) -> Result<(), VaultError> {
        // Whoever comes second finds the new token instead of logging in as well.
        let _guard = self.token_lock.lock().await;
        let expires_at = self.inner.read().await.token_expires_at;
        if Instant::now() + Duration::from_secs(60) >= expires_at {
            debug!("token expiring soon; refreshing");
            self.do_refresh_or_reauth().await?;
        }
        Ok(())
    }

    /// Renew the token after the server rejected `rejected`, unless that happened already.
    async fn renew_rejected_token(&self, rejected: &str) -> Result<(), VaultError> {
        let _guard = self.token_lock.lock().await;
        if self.inner.read().await.access_token != rejected {
            return Ok(());
        }
        self.do_refresh_or_reauth().await
    }

    /// The caller must hold `token_lock`.
    async fn do_refresh_or_reauth(&self) -> Result<(), VaultError> {
        let current_rt = self.inner.read().await.refresh_token.clone();

        match refresh_token(&self.http, &self.base_url, &current_rt).await {
            Ok((new_at, new_rt, expires_in)) => {
                let mut session = self.inner.write().await;
                session.access_token = new_at;
                if let Some(rt) = new_rt {
                    session.refresh_token = rt;
                }
                session.token_expires_at = Instant::now() + Duration::from_secs(expires_in);
                debug!("token refreshed via refresh_token grant");
                Ok(())
            }
            Err(e) => {
                warn!(err = %e, "token refresh failed; attempting full re-auth");
                self.re_authenticate().await
            }
        }
    }

    /// The caller must hold `token_lock`.
    async fn re_authenticate(&self) -> Result<(), VaultError> {
        let (access_token, refresh_tok, expires_in, sym_key) = authenticate(
            &self.http,
            &self.base_url,
            &self.email,
            &self.password,
            self.client_id.as_deref(),
            self.client_secret.as_deref(),
            &self.device_id,
        )
        .await?;

        let mut session = self.inner.write().await;
        session.access_token = access_token;
        session.refresh_token = refresh_tok;
        session.token_expires_at = Instant::now() + Duration::from_secs(expires_in);
        session.sym_key = sym_key;
        session.profile_key = None;
        info!("re-authentication successful");
        Ok(())
    }
}

/// Walk `std::error::Error::source()` and return the full error chain as a single string.
///
/// This produces a message like `"outer: ... -> inner: ... -> root cause"` that contains
/// the reqwest source (dns error, connect error, TLS error, etc.) which Display alone hides.
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut src = e.source();
    while let Some(s) = src {
        out.push_str(&format!(" -> {s}"));
        src = s.source();
    }
    out
}

/// Initialize a `VaultClient` with up to 3 retry attempts using quadratic backoff.
///
/// Mirrors `InitializeAPIClient` from Go's `init.go`.
pub async fn initialize_vault_client(
    base_url: &str,
    login: Login,
    min_refresh_interval: Duration,
    metrics: Arc<Metrics>,
) -> Result<VaultClient, VaultError> {
    info!("initializing Vaultwarden client...");
    let max_retries = 3usize;

    for attempt in 1..=max_retries {
        if attempt > 1 {
            let backoff = Duration::from_secs((attempt * attempt * 5) as u64);
            info!(attempt, max_retries, ?backoff, "retrying vault client init");
            time::sleep(backoff).await;
        }

        match VaultClient::new(
            base_url,
            login.clone(),
            min_refresh_interval,
            metrics.clone(),
        )
        .await
        {
            Ok(client) => {
                info!("Vaultwarden client initialized successfully");
                return Ok(client);
            }
            Err(e) => {
                warn!(attempt, err = %error_chain(&e), "vault client init attempt failed");
                if attempt == max_retries {
                    return Err(e);
                }
            }
        }
    }

    unreachable!()
}

#[cfg(test)]
mod tests {
    use super::cose::testing;
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A Vaultwarden with one item, whose account can be upgraded to V2 encryption.
    #[derive(Default)]
    struct FakeServer {
        upgraded: AtomicBool,
        logins: AtomicUsize,
        devices: std::sync::Mutex<std::collections::BTreeSet<String>>,
    }

    impl FakeServer {
        fn respond(&self, path: &str) -> serde_json::Value {
            let (alg, content_type) = if self.upgraded.load(Ordering::SeqCst) {
                (testing::XAES, "new")
            } else {
                (testing::CBC_HMAC, "old")
            };
            let user_key = testing::key(alg, 1);
            let master_key =
                crypto::make_master_key("pw", "u@example.com", crypto::KDF_PBKDF2, 1, None, None)
                    .unwrap();
            let wrapped_key = testing::cipher_string(&testing::encrypt(
                testing::header(testing::CBC_HMAC, 0, testing::LEGACY_KEY),
                &crypto::stretch_key(&master_key).unwrap().into(),
                &testing::pad(&testing::key_bytes(alg, 1), 120),
            ));
            let text = |s: &str| {
                testing::cipher_string(&testing::encrypt(
                    testing::header(alg, 1, testing::TEXT),
                    &user_key,
                    &testing::pad(s.as_bytes(), 32),
                ))
            };
            match path {
                "/identity/accounts/prelogin" => serde_json::json!({"kdf": 0, "kdfIterations": 1}),
                "/identity/connect/token" => {
                    self.logins.fetch_add(1, Ordering::SeqCst);
                    serde_json::json!({"access_token": "t", "refresh_token": "r",
                                       "expires_in": 7200, "Key": wrapped_key})
                }
                "/api/sync" => serde_json::json!({
                    "profile": {"id": "u", "email": "u@example.com", "key": wrapped_key,
                                "privateKey": null, "organizations": []},
                    "ciphers": [{"id": "1", "type": 1, "organizationId": null, "notes": null,
                                 "card": null, "name": text("item"),
                                 "login": {"password": text(content_type)}}],
                }),
                other => panic!("unexpected request: {other}"),
            }
        }

        async fn serve(self: Arc<Self>) -> String {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    // Requests are small, but the headers and body can arrive separately.
                    let mut request = Vec::new();
                    loop {
                        stream.read_buf(&mut request).await.unwrap();
                        let text = String::from_utf8_lossy(&request).to_lowercase();
                        let Some((head, body)) = text.split_once("\r\n\r\n") else {
                            continue;
                        };
                        let length = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length: "))
                            .map_or(0, |l| l.trim().parse().unwrap());
                        if body.len() >= length {
                            break;
                        }
                    }
                    let request = String::from_utf8_lossy(&request);
                    let path = request.split(' ').nth(1).unwrap();
                    if let Some((_, rest)) = request.split_once("deviceIdentifier=") {
                        let device = rest.split('&').next().unwrap().to_string();
                        self.devices.lock().unwrap().insert(device);
                    }
                    let body = self.respond(path).to_string();
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                         content-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(response.as_bytes()).await.unwrap();
                }
            });
            url
        }
    }

    async fn connect(server: &Arc<FakeServer>, min_refresh_interval: Duration) -> VaultClient {
        // main.rs installs it for the real process. Another test may have done so already.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        VaultClient::new(
            server.clone().serve().await,
            Login {
                email: "u@example.com".into(),
                password: "pw".into(),
                client_id: None,
                client_secret: None,
                device_id: "device".into(),
            },
            min_refresh_interval,
            Arc::new(Metrics::default()),
        )
        .await
        .unwrap()
    }

    /// A lookup that missed while another refresh was running must use its result.
    #[tokio::test]
    async fn a_refresh_since_the_request_counts_despite_the_cooldown() {
        let client = connect(&Arc::default(), Duration::from_secs(3600)).await;
        let missed_at = Instant::now();
        client.refresh_vault_cache().await.unwrap();
        assert!(client.refresh_if_due(missed_at).await);
        assert!(!client.refresh_if_due(Instant::now()).await);
    }

    #[tokio::test]
    async fn a_token_is_renewed_only_if_it_is_still_the_rejected_one() {
        let server = Arc::new(FakeServer::default());
        let client = connect(&server, Duration::ZERO).await;
        let logins = || server.logins.load(Ordering::SeqCst);
        assert_eq!(logins(), 1);
        client.renew_rejected_token("older").await.unwrap();
        assert_eq!(logins(), 1);
        client.renew_rejected_token("t").await.unwrap();
        assert_eq!(logins(), 2);
    }

    /// Vaultwarden sends an email for each new device.
    #[tokio::test]
    async fn all_logins_use_the_given_device_id() {
        let server = Arc::new(FakeServer::default());
        let client = connect(&server, Duration::ZERO).await;
        client.renew_rejected_token("t").await.unwrap();
        connect(&server, Duration::ZERO).await;
        assert_eq!(server.logins.load(Ordering::SeqCst), 3);
        assert_eq!(
            *server.devices.lock().unwrap(),
            ["device".to_string()].into()
        );
    }

    /// Upgrading an account to V2 encryption keeps its sessions, so the operator has to
    /// notice the new user key by itself.
    #[tokio::test]
    async fn logs_in_again_when_the_user_key_changes() {
        let server = Arc::new(FakeServer::default());
        let client = connect(&server, Duration::ZERO).await;
        let request = [SecretRequest {
            name: "item".into(),
            vault: None,
            source: SecretSource::Default,
        }];
        assert_eq!(client.fetch_secrets(&request).await.unwrap(), ["old"]);

        client.refresh_vault_cache().await.unwrap();
        assert_eq!(server.logins.load(Ordering::SeqCst), 1);

        server.upgraded.store(true, Ordering::SeqCst);
        client.refresh_vault_cache().await.unwrap();
        assert_eq!(client.fetch_secrets(&request).await.unwrap(), ["new"]);
        assert_eq!(server.logins.load(Ordering::SeqCst), 2);

        client.refresh_vault_cache().await.unwrap();
        assert_eq!(server.logins.load(Ordering::SeqCst), 2);
    }
}
