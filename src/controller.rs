//! VaultwardenSecret reconciler.
//!
//! Ports vaultwardensecret_controller.go faithfully:
//! - One owned `corev1.Secret` per CR (same name/namespace)
//! - Finalizer for clean deletion
//! - All-or-nothing vault fetch → no partial Secret writes
//! - Only Secrets owned by the CR are written, and their data is replaced as a whole
//! - `Ready` / `SyncFailed` status conditions
//! - Per-CR `spec.syncInterval` requeue

use std::{
    collections::BTreeMap,
    hash::{DefaultHasher, Hash, Hasher},
    sync::Arc,
    time::Duration,
};

use chrono::Utc;
use k8s_openapi::{
    api::core::v1::Secret, apimachinery::pkg::apis::meta::v1::OwnerReference, ByteString,
};
use kube::{
    api::{Api, Patch, PatchParams, PostParams},
    runtime::{
        controller::Action,
        finalizer::{finalizer, Event as FinalizerEvent},
    },
    Client, Resource, ResourceExt,
};
use serde_json::json;
use thiserror::Error;
use tokio::time::Instant;
use tracing::{debug, error, info, warn};

use crate::{
    crd::{StatusCondition, VaultwardenSecret, VaultwardenSecretSpec, VaultwardenSecretStatus},
    duration::parse_duration,
    policy::AccessPolicy,
    vault::{SecretRequest, SecretSource, VaultClient, VaultError},
};

const FINALIZER_NAME: &str = "secrets.vaultwarden.io/finalizer";
const MANAGED_BY_KEY: &str = "app.kubernetes.io/managed-by";
const MANAGED_BY_LABEL: &str = "vaultwarden-operator";
/// Requeue delay for conditions expected to clear by themselves within seconds.
const SHORT_REQUEUE: Duration = Duration::from_secs(5);
const DEFAULT_SYNC_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// Annotation that requests an immediate, cache-bypassing sync of one CR:
/// `kubectl annotate vws <name> secrets.vaultwarden.io/force-sync=1`.
/// The value is ignored; the operator removes the annotation once handled.
pub const FORCE_SYNC_ANNOTATION: &str = "secrets.vaultwarden.io/force-sync";

const CONDITION_READY: &str = "Ready";
const CONDITION_SYNC_FAILED: &str = "SyncFailed";

#[derive(Debug, Error)]
pub enum ReconcileError {
    #[error("kubernetes API error: {0}")]
    Kube(#[from] kube::Error),
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
    #[error("finalizer error: {0}")]
    Finalizer(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Context shared with every reconcile call.
pub struct Context {
    pub client: Client,
    pub vault: VaultClient,
    pub policy: AccessPolicy,
}

/// Entry point called by the kube Controller.
pub async fn reconcile(
    vws: Arc<VaultwardenSecret>,
    ctx: Arc<Context>,
) -> Result<Action, ReconcileError> {
    let ns = vws.namespace().unwrap_or_else(|| "default".to_string());
    let api: Api<VaultwardenSecret> = Api::namespaced(ctx.client.clone(), &ns);

    finalizer(&api, FINALIZER_NAME, vws.clone(), |event| async {
        match event {
            FinalizerEvent::Apply(vws) => reconcile_apply(vws, ctx.clone()).await,
            FinalizerEvent::Cleanup(_vws) => {
                // Owner reference on the managed Secret causes cascade deletion
                // automatically; nothing to do here.
                Ok(Action::await_change())
            }
        }
    })
    .await
    .map_err(|e| ReconcileError::Finalizer(Box::new(e)))
}

/// Called when the CR exists and is not being deleted.
///
/// Handles the force-sync annotation around the regular sync: a forced vault re-sync
/// first, then the annotation is removed once the request has been handled so the same
/// `kubectl annotate` command works again next time.
async fn reconcile_apply(
    vws: Arc<VaultwardenSecret>,
    ctx: Arc<Context>,
) -> Result<Action, ReconcileError> {
    let requested_at = Instant::now();

    if !vws.annotations().contains_key(FORCE_SYNC_ANNOTATION) {
        return sync_once(&vws, &ctx).await;
    }

    let ns = vws.namespace().unwrap_or_else(|| "default".to_string());
    let name = vws.name_any();
    info!(vws = %name, ns = %ns, "force-sync requested via annotation");

    // A kube API error (`?`) leaves the annotation in place, so the error_policy
    // retry still forces. Handled failures are reported via status instead; leaving
    // the annotation there would re-force a vault sync on every requeue.
    let action = match ctx.vault.force_refresh(requested_at).await {
        Ok(()) => sync_once(&vws, &ctx).await?,
        Err(e) => {
            // Don't report Ready from a cache the user explicitly asked to bypass.
            let msg = format!("forced vault refresh failed: {e}");
            warn!(vws = %name, "{msg}");
            set_failed_status(&vws, &ctx, &msg).await?;
            Action::requeue(
                parse_sync_interval(&vws.spec.sync_interval).unwrap_or(DEFAULT_SYNC_INTERVAL),
            )
        }
    };

    // Removing the annotation changes `force_sync_predicate`'s hash, so it triggers one
    // extra reconcile. That one takes the cheap cache-backed path above — harmless.
    let api: Api<VaultwardenSecret> = Api::namespaced(ctx.client.clone(), &ns);
    api.patch(
        &name,
        &PatchParams::default(),
        &Patch::Merge(clear_force_sync_patch()),
    )
    .await?;

    Ok(action)
}

/// One regular sync: vault cache → managed Secret → status.
async fn sync_once(
    vws: &Arc<VaultwardenSecret>,
    ctx: &Arc<Context>,
) -> Result<Action, ReconcileError> {
    let ns = vws.namespace().unwrap_or_else(|| "default".to_string());
    let name = vws.name_any();

    // Parse sync interval.
    let interval = match parse_sync_interval(&vws.spec.sync_interval) {
        Ok(d) => d,
        Err(msg) => {
            warn!(vws = %name, "invalid syncInterval: {msg}");
            set_failed_status(vws, ctx, &msg).await?;
            return Ok(Action::requeue(DEFAULT_SYNC_INTERVAL));
        }
    };

    // Build vault lookup requests from the spec.
    let requests = match build_requests(&vws.spec, &ns, &ctx.policy) {
        Ok(r) => r,
        Err(msg) => {
            warn!(vws = %name, "invalid spec: {msg}");
            set_failed_status(vws, ctx, &msg).await?;
            return Ok(Action::requeue(interval));
        }
    };

    // All-or-nothing vault fetch; results are index-aligned with `requests`.
    let values = match ctx.vault.fetch_secrets(&requests).await {
        Ok(v) => v,
        Err(e) => {
            let msg = format!("failed to fetch Vaultwarden secrets: {e}");
            warn!(vws = %name, "{msg}");
            set_failed_status(vws, ctx, &msg).await?;
            return Ok(Action::requeue(interval));
        }
    };

    let secret_data: BTreeMap<String, ByteString> = vws
        .spec
        .data
        .iter()
        .zip(values)
        .map(|(item, value)| (item.key.clone(), ByteString(value.into_bytes())))
        .collect();

    // Create or replace the managed Secret.
    let secrets_api: Api<Secret> = Api::namespaced(ctx.client.clone(), &ns);
    let owner_ref = vws.controller_owner_ref(&()).unwrap();
    let plan = plan_secret(
        secrets_api.get_opt(&name).await?,
        &name,
        &ns,
        &owner_ref,
        secret_data,
        vws.spec.adopt_existing_secret,
    );
    let written = match plan {
        Ok(SecretPlan::Unchanged) => Ok(()),
        Ok(SecretPlan::Create(secret)) => {
            info!(vws = %name, ns = %ns, "creating managed Secret");
            secrets_api
                .create(&PostParams::default(), &secret)
                .await
                .map(|_| ())
        }
        Ok(SecretPlan::Replace(secret)) => {
            info!(vws = %name, ns = %ns, "updating managed Secret");
            secrets_api
                .replace(&name, &PostParams::default(), &secret)
                .await
                .map(|_| ())
        }
        Err(conflict) => {
            warn!(vws = %name, ns = %ns, "{conflict}");
            set_failed_status(vws, ctx, &conflict.to_string()).await?;
            return Ok(Action::requeue(match conflict {
                SecretConflict::NotOwned(_) => interval,
                SecretConflict::Terminating(_) => SHORT_REQUEUE,
            }));
        }
    };
    match written {
        // The Secret changed between our read and write; start over from a fresh read.
        Err(kube::Error::Api(e)) if e.code == 409 => {
            debug!(vws = %name, ns = %ns, "Secret changed concurrently; retrying");
            return Ok(Action::requeue(SHORT_REQUEUE));
        }
        other => other?,
    }

    // Update status: success.
    set_ready_status(vws, ctx).await?;
    debug!(vws = %name, ?interval, "reconcile complete; requeuing");

    Ok(Action::requeue(interval))
}

/// What to do with the managed Secret.
#[derive(Debug)]
enum SecretPlan {
    Create(Secret),
    Replace(Secret),
    Unchanged,
}

/// Why the managed Secret can't be written.
#[derive(Debug, Error)]
enum SecretConflict {
    #[error("{0}")]
    NotOwned(String),
    #[error("Secret {0:?} is still being deleted; waiting for it to go away")]
    Terminating(String),
}

/// Decide how to bring the managed Secret to exactly `data`.
///
/// `data` is replaced as a whole, so keys removed from the CR disappear no matter which
/// operator version or field manager wrote them. Other labels, annotations, and the
/// (immutable) type of an existing Secret are kept.
fn plan_secret(
    existing: Option<Secret>,
    name: &str,
    namespace: &str,
    owner: &OwnerReference,
    data: BTreeMap<String, ByteString>,
    adopt: bool,
) -> Result<SecretPlan, SecretConflict> {
    let Some(existing) = existing else {
        let mut secret = Secret {
            data: Some(data),
            type_: Some("Opaque".to_string()),
            ..Default::default()
        };
        secret.metadata.name = Some(name.to_string());
        secret.metadata.namespace = Some(namespace.to_string());
        secret.metadata.owner_references = Some(vec![owner.clone()]);
        secret
            .labels_mut()
            .insert(MANAGED_BY_KEY.to_string(), MANAGED_BY_LABEL.to_string());
        return Ok(SecretPlan::Create(secret));
    };

    if existing.metadata.deletion_timestamp.is_some() {
        return Err(SecretConflict::Terminating(name.to_string()));
    }

    let mut desired = existing.clone();
    if !existing
        .owner_references()
        .iter()
        .any(|o| o.uid == owner.uid)
    {
        let controller = existing
            .owner_references()
            .iter()
            .find(|o| o.controller == Some(true));
        match controller {
            // Left over from a deleted CR of the same name; garbage collection removes it.
            Some(c) if c.kind == owner.kind && c.name == owner.name => {
                return Err(SecretConflict::Terminating(name.to_string()));
            }
            Some(c) => {
                return Err(SecretConflict::NotOwned(format!(
                    "Secret {name:?} already exists and is managed by {} {:?}",
                    c.kind, c.name
                )));
            }
            None if !adopt => {
                return Err(SecretConflict::NotOwned(format!(
                    "Secret {name:?} already exists and is not managed by this \
                     VaultwardenSecret; delete it, or set spec.adoptExistingSecret to \
                     replace its data"
                )));
            }
            None => desired.owner_references_mut().push(owner.clone()),
        }
    }

    desired.data = Some(data);
    desired
        .labels_mut()
        .insert(MANAGED_BY_KEY.to_string(), MANAGED_BY_LABEL.to_string());

    // The API server omits empty maps, so compare `data` by content.
    let same_data =
        existing.data.clone().unwrap_or_default() == desired.data.clone().unwrap_or_default();
    if same_data && existing.metadata == desired.metadata {
        return Ok(SecretPlan::Unchanged);
    }
    Ok(SecretPlan::Replace(desired))
}

/// Watch-stream predicate: hashes only the force-sync annotation's value, so adding
/// (or removing) it triggers a reconcile while unrelated annotation churn
/// (`last-applied-configuration`, GitOps tracking IDs, …) still doesn't.
pub fn force_sync_predicate(obj: &VaultwardenSecret) -> Option<u64> {
    let mut hasher = DefaultHasher::new();
    obj.annotations()
        .get(FORCE_SYNC_ANNOTATION)
        .hash(&mut hasher);
    Some(hasher.finish())
}

/// JSON merge patch body that removes the force-sync annotation (explicit `null`
/// deletes the key; see `status_patch` for the same merge-patch subtlety).
fn clear_force_sync_patch() -> serde_json::Value {
    json!({ "metadata": { "annotations": { FORCE_SYNC_ANNOTATION: null } } })
}

/// Handle controller errors — log and requeue after the default interval.
pub fn error_policy(
    vws: Arc<VaultwardenSecret>,
    err: &ReconcileError,
    _ctx: Arc<Context>,
) -> Action {
    error!(vws = %vws.name_any(), err = %err, "reconcile error");
    Action::requeue(DEFAULT_SYNC_INTERVAL)
}

// ---------------------------------------------------------------------------
// Status helpers
// ---------------------------------------------------------------------------

async fn set_ready_status(
    vws: &VaultwardenSecret,
    ctx: &Arc<Context>,
) -> Result<(), ReconcileError> {
    let ns = vws.namespace().unwrap_or_else(|| "default".to_string());
    let name = vws.name_any();
    let generation = vws.metadata.generation.unwrap_or(0);
    let now = Utc::now().to_rfc3339();

    // Build updated conditions: set Ready=True, remove SyncFailed.
    let mut conditions: Vec<StatusCondition> = vws
        .status
        .as_ref()
        .map(|s| s.conditions.clone())
        .unwrap_or_default()
        .into_iter()
        .filter(|c| c.type_ != CONDITION_SYNC_FAILED)
        .collect();

    upsert_condition(
        &mut conditions,
        StatusCondition {
            type_: CONDITION_READY.to_string(),
            status: "True".to_string(),
            observed_generation: Some(generation),
            reason: "SyncSucceeded".to_string(),
            message: "Vault secrets synced successfully".to_string(),
            last_transition_time: now.clone(),
        },
    );

    let status = VaultwardenSecretStatus {
        ready: true,
        last_sync_time: Some(now),
        last_sync_error: String::new(),
        observed_generation: Some(generation),
        conditions,
    };

    patch_status(ctx, &ns, &name, status).await
}

async fn set_failed_status(
    vws: &VaultwardenSecret,
    ctx: &Arc<Context>,
    msg: &str,
) -> Result<(), ReconcileError> {
    let ns = vws.namespace().unwrap_or_else(|| "default".to_string());
    let name = vws.name_any();
    let generation = vws.metadata.generation.unwrap_or(0);
    let now = Utc::now().to_rfc3339();

    let mut conditions: Vec<StatusCondition> = vws
        .status
        .as_ref()
        .map(|s| s.conditions.clone())
        .unwrap_or_default();

    upsert_condition(
        &mut conditions,
        StatusCondition {
            type_: CONDITION_READY.to_string(),
            status: "False".to_string(),
            observed_generation: Some(generation),
            reason: "SyncFailed".to_string(),
            message: msg.to_string(),
            last_transition_time: now.clone(),
        },
    );
    upsert_condition(
        &mut conditions,
        StatusCondition {
            type_: CONDITION_SYNC_FAILED.to_string(),
            status: "True".to_string(),
            observed_generation: Some(generation),
            reason: "SyncFailed".to_string(),
            message: msg.to_string(),
            last_transition_time: now,
        },
    );

    let status = VaultwardenSecretStatus {
        ready: false,
        last_sync_time: vws.status.as_ref().and_then(|s| s.last_sync_time.clone()),
        last_sync_error: msg.to_string(),
        observed_generation: Some(generation),
        conditions,
    };

    patch_status(ctx, &ns, &name, status).await
}

async fn patch_status(
    ctx: &Arc<Context>,
    ns: &str,
    name: &str,
    status: VaultwardenSecretStatus,
) -> Result<(), ReconcileError> {
    let api: Api<VaultwardenSecret> = Api::namespaced(ctx.client.clone(), ns);
    let patch = status_patch(&status);
    api.patch_status(
        name,
        &PatchParams::apply("vaultwarden-operator"),
        &Patch::Merge(patch),
    )
    .await?;
    Ok(())
}

/// Build the JSON merge patch body for a status update.
///
/// `#[serde(skip_serializing_if = "String::is_empty")]` on `lastSyncError` means a
/// cleared error is simply absent from the serialized status — but a JSON merge patch
/// treats an absent key as "leave the existing value alone", not "clear it". So a
/// stale `lastSyncError` from an earlier failure would otherwise stick forever, even
/// once syncs start succeeding again. Explicitly emitting `null` tells the merge patch
/// to delete the key.
fn status_patch(status: &VaultwardenSecretStatus) -> serde_json::Value {
    let mut patch = json!({ "status": status });
    if status.last_sync_error.is_empty() {
        patch["status"]["lastSyncError"] = serde_json::Value::Null;
    }
    patch
}

/// Insert or replace a condition in the list (keyed by `type_`).
fn upsert_condition(conditions: &mut Vec<StatusCondition>, new: StatusCondition) {
    if let Some(pos) = conditions.iter().position(|c| c.type_ == new.type_) {
        conditions[pos] = new;
    } else {
        conditions.push(new);
    }
}

// ---------------------------------------------------------------------------
// Interval parsing
// ---------------------------------------------------------------------------

/// Build vault lookup requests from the spec.
///
/// Per entry: `secretName` is preferred over the deprecated `vaultwardenSecret`;
/// the entry's `vault` overrides `spec.defaultVault`; empty strings are unset.
/// The value comes from `field` or `customField`; with neither, `SecretSource::Default`.
/// Every lookup is checked against the operator's access policy for `namespace`.
/// `Err` carries a user-facing validation message.
fn build_requests(
    spec: &VaultwardenSecretSpec,
    namespace: &str,
    policy: &AccessPolicy,
) -> Result<Vec<SecretRequest>, String> {
    let default_vault = spec.default_vault.as_deref().filter(|v| !v.is_empty());

    spec.data
        .iter()
        .enumerate()
        .map(|(i, item)| {
            let name = item.resolved_secret_name().ok_or_else(|| {
                format!(
                    "spec.data[{i}] (key {:?}): one of secretName or vaultwardenSecret must be set",
                    item.key
                )
            })?;
            if let (Some(new), Some(old)) = (
                item.secret_name.as_deref(),
                item.vaultwarden_secret.as_deref(),
            ) {
                if !new.is_empty() && !old.is_empty() && new != old {
                    warn!(
                        key = %item.key,
                        "both secretName and vaultwardenSecret set and differ; using secretName"
                    );
                }
            }
            let vault = item
                .vault
                .as_deref()
                .filter(|v| !v.is_empty())
                .or(default_vault);
            policy
                .check(namespace, vault)
                .map_err(|e| format!("spec.data[{i}] (key {:?}): {e}", item.key))?;
            let source = match (item.field, item.custom_field.as_deref()) {
                (Some(_), Some(_)) => Err("field and customField are mutually exclusive"),
                (None, Some("")) => Err("customField must not be empty"),
                (None, Some(name)) => Ok(SecretSource::Custom(name.to_string())),
                (Some(field), None) => Ok(SecretSource::Field(field)),
                (None, None) => Ok(SecretSource::Default),
            }
            .map_err(|e| format!("spec.data[{i}] (key {:?}): {e}", item.key))?;
            Ok(SecretRequest {
                name: name.to_string(),
                vault: vault.map(str::to_string),
                source,
            })
        })
        .collect()
}

/// Parse a Go-style duration string (`"5m"`, `"1h30m"`, etc.) into a `Duration`.
///
/// Empty string → default 5 minutes. Must be positive.
fn parse_sync_interval(s: &str) -> Result<Duration, String> {
    if s.is_empty() {
        return Ok(DEFAULT_SYNC_INTERVAL);
    }
    let d = parse_duration(s)?;
    if d.is_zero() {
        return Err("syncInterval must be positive".to_string());
    }
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::crd::SecretField;

    /// `build_requests` without an access policy.
    fn build_requests(spec: &VaultwardenSecretSpec) -> Result<Vec<SecretRequest>, String> {
        super::build_requests(spec, "ns", &AccessPolicy::default())
    }

    #[test]
    fn test_parse_sync_interval_empty() {
        assert_eq!(parse_sync_interval("").unwrap(), DEFAULT_SYNC_INTERVAL);
    }

    #[test]
    fn test_parse_sync_interval_5m() {
        assert_eq!(parse_sync_interval("5m").unwrap(), Duration::from_secs(300));
    }

    #[test]
    fn test_parse_sync_interval_1h() {
        assert_eq!(
            parse_sync_interval("1h").unwrap(),
            Duration::from_secs(3600)
        );
    }

    #[test]
    fn test_parse_sync_interval_1h30m() {
        assert_eq!(
            parse_sync_interval("1h30m").unwrap(),
            Duration::from_secs(5400)
        );
    }

    #[test]
    fn test_parse_sync_interval_30s() {
        assert_eq!(parse_sync_interval("30s").unwrap(), Duration::from_secs(30));
    }

    #[test]
    fn test_parse_sync_interval_invalid() {
        assert!(parse_sync_interval("abc").is_err());
        assert!(parse_sync_interval("5x").is_err());
    }

    fn vws_with_annotations(annotations: &[(&str, &str)]) -> VaultwardenSecret {
        let mut vws = VaultwardenSecret::new("test", spec("data: []\n"));
        vws.metadata.annotations = Some(
            annotations
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        );
        vws
    }

    #[test]
    fn test_force_sync_predicate_tracks_only_its_annotation() {
        let none = force_sync_predicate(&vws_with_annotations(&[]));
        let set = force_sync_predicate(&vws_with_annotations(&[(FORCE_SYNC_ANNOTATION, "1")]));
        let set_other_value =
            force_sync_predicate(&vws_with_annotations(&[(FORCE_SYNC_ANNOTATION, "2")]));
        let unrelated = force_sync_predicate(&vws_with_annotations(&[("example.com/foo", "bar")]));

        assert_ne!(none, set);
        assert_ne!(set, set_other_value);
        assert_eq!(none, unrelated);
    }

    #[test]
    fn test_clear_force_sync_patch_emits_explicit_null() {
        let patch = clear_force_sync_patch();
        assert_eq!(
            patch["metadata"]["annotations"][FORCE_SYNC_ANNOTATION],
            serde_json::Value::Null
        );
        assert!(patch["metadata"]["annotations"]
            .as_object()
            .unwrap()
            .contains_key(FORCE_SYNC_ANNOTATION));
    }

    fn spec(yaml: &str) -> VaultwardenSecretSpec {
        serde_yaml::from_str(yaml).expect("valid spec yaml")
    }

    #[test]
    fn test_build_requests_entry_vault_overrides_default() {
        let s = spec(
            "defaultVault: Common\n\
             data:\n\
             - key: a\n  secretName: item-a\n  vault: Apollo\n",
        );
        let reqs = build_requests(&s).unwrap();
        assert_eq!(reqs[0].vault.as_deref(), Some("Apollo"));
    }

    #[test]
    fn test_build_requests_inherits_default_vault() {
        let s = spec(
            "defaultVault: Common\n\
             data:\n\
             - key: a\n  secretName: item-a\n",
        );
        let reqs = build_requests(&s).unwrap();
        assert_eq!(reqs[0].vault.as_deref(), Some("Common"));
    }

    #[test]
    fn test_build_requests_no_vault() {
        let s = spec("data:\n- key: a\n  secretName: item-a\n");
        let reqs = build_requests(&s).unwrap();
        assert_eq!(reqs[0].vault, None);
        assert_eq!(reqs[0].name, "item-a");
    }

    #[test]
    fn test_build_requests_carries_field() {
        let s = spec(
            "data:\n\
             - key: access\n  secretName: s3\n  field: username\n\
             - key: secret\n  secretName: s3\n  field: password\n\
             - key: default\n  secretName: s3\n",
        );
        let reqs = build_requests(&s).unwrap();
        assert!(reqs.iter().all(|r| r.name == "s3"));
        assert_eq!(reqs[0].source, SecretSource::Field(SecretField::Username));
        assert_eq!(reqs[1].source, SecretSource::Field(SecretField::Password));
        assert_eq!(reqs[2].source, SecretSource::Default);
    }

    #[test]
    fn test_build_requests_custom_field() {
        let s = spec("data:\n- key: a\n  secretName: s3\n  customField: bucket\n");
        let reqs = build_requests(&s).unwrap();
        assert_eq!(reqs[0].source, SecretSource::Custom("bucket".into()));

        let both =
            spec("data:\n- key: a\n  secretName: s3\n  field: notes\n  customField: bucket\n");
        let err = build_requests(&both).unwrap_err();
        assert!(err.contains("mutually exclusive"), "{err}");

        let empty = spec("data:\n- key: a\n  secretName: s3\n  customField: \"\"\n");
        assert!(build_requests(&empty).is_err());
    }

    #[test]
    fn test_build_requests_enforces_policy_on_effective_vault() {
        let policy = AccessPolicy::parse(Some(r#"{"ns": ["Common"]}"#)).unwrap();
        let check = |yaml: &str| super::build_requests(&spec(yaml), "ns", &policy);

        assert!(check("defaultVault: common\ndata:\n- key: a\n  secretName: i\n").is_ok());
        assert!(check("data:\n- key: a\n  secretName: i\n").is_err());
        let err =
            check("defaultVault: Common\ndata:\n- key: a\n  secretName: i\n  vault: Private\n")
                .unwrap_err();
        assert!(err.contains("spec.data[0]"), "{err}");
        assert!(err.contains("Private"), "{err}");
    }

    fn data(pairs: &[(&str, &str)]) -> BTreeMap<String, ByteString> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), ByteString(v.as_bytes().to_vec())))
            .collect()
    }

    fn owner(kind: &str, name: &str, uid: &str) -> OwnerReference {
        OwnerReference {
            api_version: "secrets.vaultwarden.io/v1alpha1".into(),
            kind: kind.into(),
            name: name.into(),
            uid: uid.into(),
            controller: Some(true),
            block_owner_deletion: Some(true),
        }
    }

    fn me() -> OwnerReference {
        owner("VaultwardenSecret", "app", "uid-1")
    }

    fn created(pairs: &[(&str, &str)]) -> Secret {
        match plan_secret(None, "app", "ns", &me(), data(pairs), false).unwrap() {
            SecretPlan::Create(s) => s,
            other => panic!("expected Create, got {other:?}"),
        }
    }

    #[test]
    fn test_plan_secret_create() {
        let s = created(&[("a", "1")]);
        assert_eq!(s.metadata.name.as_deref(), Some("app"));
        assert_eq!(s.metadata.owner_references, Some(vec![me()]));
        assert_eq!(s.data, Some(data(&[("a", "1")])));
        assert_eq!(s.type_.as_deref(), Some("Opaque"));
    }

    #[test]
    fn test_plan_secret_unchanged() {
        let existing = created(&[("a", "1")]);
        let plan = plan_secret(
            Some(existing),
            "app",
            "ns",
            &me(),
            data(&[("a", "1")]),
            false,
        );
        assert!(matches!(plan, Ok(SecretPlan::Unchanged)));
    }

    #[test]
    fn test_plan_secret_drops_removed_keys_and_keeps_foreign_metadata() {
        let mut existing = created(&[("old", "1"), ("kept", "2")]);
        existing.metadata.resource_version = Some("42".into());
        existing
            .metadata
            .labels
            .as_mut()
            .unwrap()
            .insert("team".into(), "x".into());

        let plan = plan_secret(
            Some(existing),
            "app",
            "ns",
            &me(),
            data(&[("kept", "3")]),
            false,
        );
        let Ok(SecretPlan::Replace(s)) = plan else {
            panic!("expected Replace, got {plan:?}");
        };
        assert_eq!(s.data, Some(data(&[("kept", "3")])));
        // The resourceVersion makes the API server reject a concurrent change.
        assert_eq!(s.metadata.resource_version.as_deref(), Some("42"));
        assert_eq!(s.metadata.labels.unwrap()["team"], "x");
    }

    #[test]
    fn test_plan_secret_unowned_needs_adoption() {
        let mut existing = created(&[("theirs", "1")]);
        existing.metadata.owner_references = None;
        existing.metadata.labels = None;

        let refused = plan_secret(
            Some(existing.clone()),
            "app",
            "ns",
            &me(),
            data(&[("a", "1")]),
            false,
        );
        assert!(matches!(refused, Err(SecretConflict::NotOwned(_))));

        let adopted = plan_secret(
            Some(existing),
            "app",
            "ns",
            &me(),
            data(&[("a", "1")]),
            true,
        );
        let Ok(SecretPlan::Replace(s)) = adopted else {
            panic!("expected Replace, got {adopted:?}");
        };
        assert_eq!(s.metadata.owner_references, Some(vec![me()]));
        assert_eq!(s.data, Some(data(&[("a", "1")])));
    }

    #[test]
    fn test_plan_secret_never_adopts_from_another_controller() {
        let mut existing = created(&[("theirs", "1")]);
        existing.metadata.owner_references = Some(vec![owner("SealedSecret", "app", "uid-2")]);
        let plan = plan_secret(Some(existing), "app", "ns", &me(), data(&[]), true);
        assert!(matches!(plan, Err(SecretConflict::NotOwned(_))));
    }

    #[test]
    fn test_plan_secret_waits_for_previous_cr_secret_to_go_away() {
        // CR deleted and recreated: the old Secret is about to be garbage-collected.
        let mut existing = created(&[("a", "1")]);
        existing.metadata.owner_references =
            Some(vec![owner("VaultwardenSecret", "app", "uid-old")]);
        let plan = plan_secret(Some(existing), "app", "ns", &me(), data(&[]), false);
        assert!(matches!(plan, Err(SecretConflict::Terminating(_))));
    }

    #[test]
    fn test_build_requests_legacy_field() {
        let s = spec("data:\n- key: a\n  vaultwardenSecret: legacy-item\n");
        let reqs = build_requests(&s).unwrap();
        assert_eq!(reqs[0].name, "legacy-item");
    }

    #[test]
    fn test_build_requests_secret_name_wins_over_legacy() {
        let s = spec("data:\n- key: a\n  secretName: new\n  vaultwardenSecret: old\n");
        let reqs = build_requests(&s).unwrap();
        assert_eq!(reqs[0].name, "new");
    }

    #[test]
    fn test_build_requests_missing_name_errors() {
        let s = spec("data:\n- key: a\n  secretName: item-a\n- key: b\n");
        let err = build_requests(&s).unwrap_err();
        assert!(err.contains("spec.data[1]"), "{err}");
        assert!(err.contains("\"b\""), "{err}");
    }

    #[test]
    fn test_build_requests_empty_strings_unset() {
        let s = spec(
            "defaultVault: \"\"\n\
             data:\n\
             - key: a\n  secretName: item-a\n  vault: \"\"\n",
        );
        let reqs = build_requests(&s).unwrap();
        assert_eq!(reqs[0].vault, None);
    }

    #[test]
    fn test_status_patch_clears_error_on_success() {
        let status = VaultwardenSecretStatus {
            ready: true,
            last_sync_time: Some("2026-09-03T22:13:00Z".to_string()),
            last_sync_error: String::new(),
            observed_generation: Some(1),
            conditions: vec![],
        };
        let patch = status_patch(&status);
        assert_eq!(patch["status"]["lastSyncError"], serde_json::Value::Null);
    }

    #[test]
    fn test_status_patch_carries_error_on_failure() {
        let status = VaultwardenSecretStatus {
            ready: false,
            last_sync_time: None,
            last_sync_error: "boom".to_string(),
            observed_generation: Some(1),
            conditions: vec![],
        };
        let patch = status_patch(&status);
        assert_eq!(patch["status"]["lastSyncError"], json!("boom"));
    }

    #[test]
    fn test_build_requests_empty_entry_vault_inherits_default() {
        let s = spec(
            "defaultVault: Common\n\
             data:\n\
             - key: a\n  secretName: item-a\n  vault: \"\"\n",
        );
        let reqs = build_requests(&s).unwrap();
        assert_eq!(reqs[0].vault.as_deref(), Some("Common"));
    }
}
