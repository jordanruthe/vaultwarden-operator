//! VaultwardenSecret reconciler.
//!
//! Ports vaultwardensecret_controller.go faithfully:
//! - One owned `corev1.Secret` per CR (same name/namespace)
//! - Finalizer for clean deletion
//! - All-or-nothing vault fetch → no partial Secret writes
//! - Only Secrets owned by the CR are written, and their data is replaced as a whole
//! - `spec.target` labels and annotations are tracked, so only those are ever removed
//! - `Ready` / `SyncFailed` status conditions
//! - Per-CR `spec.syncInterval` requeue

use std::{
    collections::{BTreeMap, HashMap},
    hash::{DefaultHasher, Hash, Hasher},
    sync::{Arc, Mutex},
    time::Duration,
};

use chrono::Utc;
use k8s_openapi::{
    api::core::v1::Secret, apimachinery::pkg::apis::meta::v1::OwnerReference, ByteString,
};
use kube::{
    api::{Api, DeleteParams, Patch, PatchParams, PostParams, Preconditions},
    runtime::{
        controller::Action,
        events::{Event, EventType, Recorder},
        finalizer::{finalizer, Event as FinalizerEvent},
    },
    Client, Resource, ResourceExt,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
use tokio::time::Instant;
use tracing::{debug, error, info, warn};

use crate::{
    crd::{
        SecretRecreation, SecretTarget, StatusCondition, VaultwardenSecret, VaultwardenSecretSpec,
        VaultwardenSecretStatus,
    },
    duration::parse_duration,
    metrics::Metrics,
    policy::AccessPolicy,
    vault::{SecretRequest, SecretSource, VaultClient, VaultError},
};

const FINALIZER_NAME: &str = "secrets.vaultwarden.io/finalizer";
const MANAGED_BY_KEY: &str = "app.kubernetes.io/managed-by";
const MANAGED_BY_LABEL: &str = "vaultwarden-operator";
/// Requeue delay for conditions expected to clear by themselves within seconds.
const SHORT_REQUEUE: Duration = Duration::from_secs(5);
const DEFAULT_SYNC_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// Longest delay between retries after Kubernetes API errors (see `RetryBackoff`).
const MAX_RETRY_DELAY: Duration = DEFAULT_SYNC_INTERVAL;
/// Kubernetes rejects events with a longer note, in bytes.
const MAX_EVENT_NOTE: usize = 1024;

/// Annotation that requests an immediate, cache-bypassing sync of one CR:
/// `kubectl annotate vws <name> secrets.vaultwarden.io/force-sync=1`.
/// The value is ignored; the operator removes the annotation once handled.
pub const FORCE_SYNC_ANNOTATION: &str = "secrets.vaultwarden.io/force-sync";

/// Annotation on the managed Secret recording which label and annotation keys came from
/// `spec.target` (see `AppliedMetadata`), so that dropping one from the CR removes it.
const APPLIED_METADATA_ANNOTATION: &str = "secrets.vaultwarden.io/applied-metadata";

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
    pub metrics: Arc<Metrics>,
    pub retries: RetryBackoff,
}

/// Counts consecutive reconcile errors per (namespace, name), to retry quickly after a
/// brief API error but back off from a lasting one.
#[derive(Debug, Default)]
pub struct RetryBackoff(Mutex<HashMap<(String, String), u32>>);

impl RetryBackoff {
    /// Record an error and return how long to wait: 5s, doubling up to `MAX_RETRY_DELAY`.
    fn next_delay(&self, namespace: &str, name: &str) -> Duration {
        let mut errors = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let count = errors
            .entry((namespace.to_string(), name.to_string()))
            .or_default();
        let delay = SHORT_REQUEUE.saturating_mul(2u32.saturating_pow(*count));
        *count = count.saturating_add(1);
        delay.min(MAX_RETRY_DELAY)
    }

    fn reset(&self, namespace: &str, name: &str) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(namespace.to_string(), name.to_string()));
    }
}

/// Entry point called by the kube Controller.
pub async fn reconcile(
    vws: Arc<VaultwardenSecret>,
    ctx: Arc<Context>,
) -> Result<Action, ReconcileError> {
    let ns = vws.namespace().unwrap_or_else(|| "default".to_string());
    let api: Api<VaultwardenSecret> = Api::namespaced(ctx.client.clone(), &ns);

    let action = finalizer(&api, FINALIZER_NAME, vws.clone(), |event| async {
        match event {
            FinalizerEvent::Apply(vws) => reconcile_apply(vws, ctx.clone()).await,
            FinalizerEvent::Cleanup(vws) => {
                ctx.metrics.remove(&ns, &vws.name_any());
                // Owner reference on the managed Secret causes cascade deletion
                // automatically; nothing to do here.
                Ok(Action::await_change())
            }
        }
    })
    .await
    .map_err(|e| ReconcileError::Finalizer(Box::new(e)))?;
    ctx.retries.reset(&ns, &vws.name_any());
    Ok(action)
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

    // Validate the target and build vault lookup requests from the spec.
    let requests = match validate_target(&vws.spec)
        .and_then(|()| build_requests(&vws.spec, &ns, &ctx.policy))
    {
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
    let target = vws.spec.target.clone().unwrap_or_default();
    let plan = plan_secret(
        secrets_api.get_opt(&name).await?,
        &name,
        &ns,
        &owner_ref,
        secret_data,
        &target,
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
        Ok(SecretPlan::Recreate {
            secret,
            replaces,
            reason,
        }) => {
            info!(vws = %name, ns = %ns, "recreating managed Secret: {reason}");
            recreate_secret(vws, ctx, &secrets_api, &secret, replaces, reason).await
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
        // Rejected, e.g. an invalid label. Retrying sooner won't help; the CR must change.
        Err(kube::Error::Api(e)) if is_rejection(e.code) => {
            let msg = format!("failed to write Secret {name:?}: {}", e.message);
            warn!(vws = %name, ns = %ns, "{msg}");
            set_failed_status(vws, ctx, &msg).await?;
            return Ok(Action::requeue(interval));
        }
        other => other?,
    }

    // Update status: success.
    set_ready_status(vws, ctx).await?;
    debug!(vws = %name, ?interval, "reconcile complete; requeuing");

    Ok(Action::requeue(interval))
}

/// Whether an API status code means the request itself was refused: malformed,
/// forbidden (RBAC or admission), or invalid.
fn is_rejection(code: u16) -> bool {
    matches!(code, 400 | 403 | 422)
}

/// Delete the managed Secret and create `secret` in its place.
async fn recreate_secret(
    vws: &VaultwardenSecret,
    ctx: &Context,
    secrets_api: &Api<Secret>,
    secret: &Secret,
    replaces: Preconditions,
    reason: String,
) -> Result<(), kube::Error> {
    let name = vws.name_any();

    // Have the API server validate the new Secret while the old one still exists, so a
    // rejected Secret doesn't cost us the working one. A valid one gets as far as 409
    // (already exists).
    let dry_run = PostParams {
        dry_run: true,
        ..Default::default()
    };
    match secrets_api.create(&dry_run, secret).await {
        Ok(_) => {}
        Err(kube::Error::Api(e)) if e.code == 409 => {}
        Err(e) => return Err(e),
    }

    let delete = DeleteParams {
        preconditions: Some(replaces),
        ..Default::default()
    };
    secrets_api.delete(&name, &delete).await?;
    // If this fails, the deletion's watch event triggers another sync, which creates it.
    let created = secrets_api.create(&PostParams::default(), secret).await;

    let recreation = SecretRecreation {
        time: Utc::now().to_rfc3339(),
        reason,
    };
    // Other status writes leave the field out, and a merge patch then keeps it.
    let ns = vws.namespace().unwrap_or_else(|| "default".to_string());
    Api::<VaultwardenSecret>::namespaced(ctx.client.clone(), &ns)
        .patch_status(
            &name,
            &PatchParams::default(),
            &Patch::Merge(json!({ "status": { "lastRecreation": recreation } })),
        )
        .await?;
    created.map(|_| ())
}

/// What to do with the managed Secret.
#[derive(Debug)]
enum SecretPlan {
    Create(Secret),
    Replace(Secret),
    /// Delete the Secret matching `replaces`, then create `secret`.
    Recreate {
        secret: Secret,
        replaces: Preconditions,
        reason: String,
    },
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

/// Keys from `spec.target` that were last written to the managed Secret, stored as JSON
/// in `APPLIED_METADATA_ANNOTATION`.
#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct AppliedMetadata {
    labels: Vec<String>,
    annotations: Vec<String>,
}

/// Bring the metadata of `secret` in line with `target`: set its labels and annotations,
/// and remove those an earlier sync set that are no longer wanted. All others are kept.
fn apply_target_metadata(secret: &mut Secret, target: &SecretTarget) {
    // An unreadable record counts as empty: better to leave a key behind than to
    // remove one that isn't ours.
    let previous: AppliedMetadata = secret
        .annotations()
        .get(APPLIED_METADATA_ANNOTATION)
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_default();
    let applied = AppliedMetadata {
        labels: target.labels.keys().cloned().collect(),
        annotations: target.annotations.keys().cloned().collect(),
    };

    let labels = secret.labels_mut();
    labels.retain(|k, _| !previous.labels.contains(k));
    labels.extend(target.labels.clone());
    // Last, so that nothing above can change it.
    labels.insert(MANAGED_BY_KEY.to_string(), MANAGED_BY_LABEL.to_string());

    let annotations = secret.annotations_mut();
    annotations.retain(|k, _| !previous.annotations.contains(k));
    annotations.extend(target.annotations.clone());
    if applied == AppliedMetadata::default() {
        annotations.remove(APPLIED_METADATA_ANNOTATION);
    } else {
        annotations.insert(
            APPLIED_METADATA_ANNOTATION.to_string(),
            serde_json::to_string(&applied).expect("key lists serialize"),
        );
    }
    // The API server omits empty maps; match it, or the Secret would always look changed.
    if annotations.is_empty() {
        secret.metadata.annotations = None;
    }
}

/// Decide how to bring the managed Secret to exactly `data`, with the labels,
/// annotations, and type from `target`.
///
/// `data` is replaced as a whole, so keys removed from the CR disappear no matter which
/// operator version or field manager wrote them. Labels and annotations that didn't come
/// from `target` are kept, even when a type change means recreating the Secret.
fn plan_secret(
    existing: Option<Secret>,
    name: &str,
    namespace: &str,
    owner: &OwnerReference,
    data: BTreeMap<String, ByteString>,
    target: &SecretTarget,
    adopt: bool,
) -> Result<SecretPlan, SecretConflict> {
    let new_secret = |data| {
        let mut secret = Secret {
            data: Some(data),
            type_: Some(target.secret_type().to_string()),
            ..Default::default()
        };
        secret.metadata.name = Some(name.to_string());
        secret.metadata.namespace = Some(namespace.to_string());
        secret
    };

    let Some(existing) = existing else {
        let mut secret = new_secret(data);
        secret.metadata.owner_references = Some(vec![owner.clone()]);
        apply_target_metadata(&mut secret, target);
        return Ok(SecretPlan::Create(secret));
    };

    if existing.metadata.deletion_timestamp.is_some() {
        return Err(SecretConflict::Terminating(name.to_string()));
    }

    let mut desired = existing.clone();
    if let Some(ours) = desired
        .owner_references_mut()
        .iter_mut()
        .find(|o| o.uid == owner.uid)
    {
        // Secrets written before 1.0 name the v1alpha1 API here. The controller's watch on
        // owned Secrets only follows references to the current version.
        ours.api_version = owner.api_version.clone();
    } else {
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

    apply_target_metadata(&mut desired, target);

    let old_type = existing.type_.as_deref().unwrap_or("Opaque");
    if old_type != target.secret_type() {
        let mut secret = new_secret(data);
        secret.metadata.labels = desired.metadata.labels;
        secret.metadata.annotations = desired.metadata.annotations;
        secret.metadata.owner_references = desired.metadata.owner_references;
        return Ok(SecretPlan::Recreate {
            secret,
            reason: format!(
                "type changed from {old_type:?} to {:?}",
                target.secret_type()
            ),
            // Only delete the Secret that was checked above.
            replaces: Preconditions {
                uid: existing.metadata.uid,
                resource_version: existing.metadata.resource_version,
            },
        });
    }

    desired.data = Some(data);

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

/// Handle controller errors: log, count, and retry with a growing delay.
pub fn error_policy(
    vws: Arc<VaultwardenSecret>,
    err: &ReconcileError,
    ctx: Arc<Context>,
) -> Action {
    let ns = vws.namespace().unwrap_or_else(|| "default".to_string());
    let name = vws.name_any();
    let delay = ctx.retries.next_delay(&ns, &name);
    error!(vws = %name, ns = %ns, err = %err, retry_in = ?delay, "reconcile error");
    // While deleting, the metrics may be gone already; don't bring them back.
    if vws.metadata.deletion_timestamp.is_none() {
        ctx.metrics.sync_finished(&ns, &name, false);
    }
    Action::requeue(delay)
}

/// Publish a Kubernetes Event on the CR when a sync starts failing, fails for another
/// reason, or recovers. Repeats of the same outcome are left out. `error` is `None` after
/// a successful sync. Events are best effort: the status has the same information.
async fn publish_sync_event(vws: &VaultwardenSecret, ctx: &Context, error: Option<&str>) {
    let Some(event) = sync_event(vws.status.as_ref(), error) else {
        return;
    };
    let recorder = Recorder::new(
        ctx.client.clone(),
        MANAGED_BY_LABEL.into(),
        vws.object_ref(&()),
    );
    if let Err(e) = recorder.publish(event).await {
        warn!(vws = %vws.name_any(), err = %e, "could not publish an Event");
    }
}

/// The Event for a sync outcome, or `None` if `previous` already shows the same outcome.
fn sync_event(previous: Option<&VaultwardenSecretStatus>, error: Option<&str>) -> Option<Event> {
    let previous_error = previous.map_or("", |s| s.last_sync_error.as_str());
    if previous_error == error.unwrap_or_default() {
        return None;
    }
    let (type_, reason, note) = match error {
        Some(msg) => (EventType::Warning, "SyncFailed", msg),
        None => (EventType::Normal, "SyncRecovered", "Syncing works again"),
    };
    Some(Event {
        type_,
        reason: reason.to_string(),
        note: Some(note[..note.floor_char_boundary(MAX_EVENT_NOTE)].to_string()),
        action: "Sync".to_string(),
        secondary: None,
    })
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
        last_recreation: None, // left as is, see `recreate_secret`
    };

    patch_status(ctx, &ns, &name, status).await?;
    ctx.metrics.sync_finished(&ns, &name, true);
    publish_sync_event(vws, ctx, None).await;
    Ok(())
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
        last_recreation: None, // left as is, see `recreate_secret`
    };

    patch_status(ctx, &ns, &name, status).await?;
    ctx.metrics.sync_finished(&ns, &name, false);
    publish_sync_event(vws, ctx, Some(msg)).await;
    Ok(())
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

/// Check `spec.target` before anything is fetched or written.
///
/// Covers what the API server can't know (reserved keys) and the data keys each built-in
/// Secret type requires. Label and annotation syntax is left to the API server.
/// `Err` carries a user-facing validation message.
fn validate_target(spec: &VaultwardenSecretSpec) -> Result<(), String> {
    let Some(target) = &spec.target else {
        return Ok(());
    };
    if target.labels.contains_key(MANAGED_BY_KEY) {
        return Err(format!(
            "spec.target.labels: {MANAGED_BY_KEY:?} is set by the operator and can't be overridden"
        ));
    }
    if target.annotations.contains_key(APPLIED_METADATA_ANNOTATION) {
        return Err(format!(
            "spec.target.annotations: {APPLIED_METADATA_ANNOTATION:?} is reserved for the operator"
        ));
    }

    let secret_type = target.secret_type();
    let has = |key: &str| spec.data.iter().any(|item| item.key == key);
    let required: &[&str] = match secret_type {
        "kubernetes.io/dockerconfigjson" => &[".dockerconfigjson"],
        "kubernetes.io/dockercfg" => &[".dockercfg"],
        "kubernetes.io/tls" => &["tls.crt", "tls.key"],
        "kubernetes.io/ssh-auth" => &["ssh-privatekey"],
        "kubernetes.io/basic-auth" if !has("username") && !has("password") => {
            return Err(format!(
                "spec.target.type {secret_type:?} needs a \"username\" or \"password\" key in spec.data"
            ));
        }
        // Kubernetes fills in the data itself and would fight the operator over it.
        "kubernetes.io/service-account-token" => {
            return Err(format!(
                "spec.target.type {secret_type:?} is not supported: Kubernetes writes its data"
            ));
        }
        _ => &[],
    };
    let missing: Vec<&str> = required.iter().copied().filter(|k| !has(k)).collect();
    if !missing.is_empty() {
        return Err(format!(
            "spec.target.type {secret_type:?} needs these keys in spec.data: {}",
            missing.join(", ")
        ));
    }
    Ok(())
}

/// Build vault lookup requests from the spec.
///
/// Per entry: `secretName` must not be empty; the entry's `vault` overrides
/// `spec.defaultVault`; an empty vault is unset.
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
            if item.secret_name.is_empty() {
                return Err(format!(
                    "spec.data[{i}] (key {:?}): secretName must not be empty",
                    item.key
                ));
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
                name: item.secret_name.clone(),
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
    fn test_retry_backoff() {
        let retries = RetryBackoff::default();
        let delays = || retries.next_delay("ns", "a").as_secs();
        let seen: Vec<u64> = (0..8).map(|_| delays()).collect();
        assert_eq!(seen, [5, 10, 20, 40, 80, 160, 300, 300]);
        assert_eq!(retries.next_delay("ns", "b").as_secs(), 5);
        for _ in 0..100 {
            retries.next_delay("ns", "a"); // must not overflow
        }
        retries.reset("ns", "a");
        assert_eq!(retries.next_delay("ns", "a").as_secs(), 5);
    }

    #[test]
    fn test_sync_event_only_on_change() {
        let failed = VaultwardenSecretStatus {
            last_sync_error: "boom".to_string(),
            ..Default::default()
        };
        let ok = VaultwardenSecretStatus::default();
        let reason = |prev, err| sync_event(prev, err).map(|e| e.reason);

        assert_eq!(reason(None, None), None);
        assert_eq!(reason(Some(&ok), None), None);
        assert_eq!(reason(Some(&failed), Some("boom")), None);
        assert_eq!(reason(None, Some("boom")).unwrap(), "SyncFailed");
        assert_eq!(reason(Some(&failed), Some("other")).unwrap(), "SyncFailed");
        assert_eq!(reason(Some(&failed), None).unwrap(), "SyncRecovered");
    }

    #[test]
    fn test_sync_event_note_is_truncated() {
        let long = "é".repeat(MAX_EVENT_NOTE);
        let note = sync_event(None, Some(&format!("x{long}"))).unwrap().note;
        assert_eq!(note.unwrap().len(), MAX_EVENT_NOTE - 1);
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
            api_version: "secrets.vaultwarden.io/v1".into(),
            kind: kind.into(),
            name: name.into(),
            uid: uid.into(),
            controller: Some(true),
            block_owner_deletion: Some(true),
        }
    }

    #[test]
    fn test_plan_secret_updates_the_api_version_of_our_owner_reference() {
        let mut old = me();
        old.api_version = "secrets.vaultwarden.io/v1alpha1".into();
        let mut other = owner("Other", "x", "uid-2");
        other.api_version = "example.com/v1alpha1".into();
        other.controller = None;
        let data = BTreeMap::from([("a".to_string(), ByteString(b"1".to_vec()))]);
        let mut existing = Secret {
            data: Some(data.clone()),
            type_: Some("Opaque".into()),
            ..Default::default()
        };
        existing.metadata.name = Some("app".into());
        existing.metadata.owner_references = Some(vec![other.clone(), old]);

        let plan = |existing| {
            super::plan_secret(
                Some(existing),
                "app",
                "ns",
                &me(),
                data.clone(),
                &SecretTarget::default(),
                false,
            )
        };
        let Ok(SecretPlan::Replace(updated)) = plan(existing) else {
            panic!("expected the Secret to be replaced");
        };
        assert_eq!(updated.owner_references(), [other, me()]);
        assert_eq!(updated.data.as_ref(), Some(&data));
        assert!(matches!(plan(updated), Ok(SecretPlan::Unchanged)));
    }

    fn me() -> OwnerReference {
        owner("VaultwardenSecret", "app", "uid-1")
    }

    /// `plan_secret` for the CR `app`, without a target.
    fn plan_secret(
        existing: Option<Secret>,
        name: &str,
        namespace: &str,
        owner: &OwnerReference,
        data: BTreeMap<String, ByteString>,
        adopt: bool,
    ) -> Result<SecretPlan, SecretConflict> {
        let target = SecretTarget::default();
        super::plan_secret(existing, name, namespace, owner, data, &target, adopt)
    }

    /// `plan_secret` for the CR `app` with fixed data and the given target.
    fn plan_target(existing: Option<Secret>, target: &str, adopt: bool) -> SecretPlan {
        let target: SecretTarget = serde_yaml::from_str(target).expect("valid target yaml");
        let data = data(&[("username", "u")]);
        super::plan_secret(existing, "app", "ns", &me(), data, &target, adopt).unwrap()
    }

    fn created_with_target(target: &str) -> Secret {
        match plan_target(None, target, false) {
            SecretPlan::Create(s) => s,
            other => panic!("expected Create, got {other:?}"),
        }
    }

    fn replaced(plan: SecretPlan) -> Secret {
        match plan {
            SecretPlan::Replace(s) => s,
            other => panic!("expected Replace, got {other:?}"),
        }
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
    fn test_target_applied_on_create_then_unchanged() {
        let target = "{labels: {team: a}, annotations: {note: b}, type: kubernetes.io/basic-auth}";
        let s = created_with_target(target);
        assert_eq!(s.labels()["team"], "a");
        assert_eq!(s.labels()[MANAGED_BY_KEY], MANAGED_BY_LABEL);
        assert_eq!(s.annotations()["note"], "b");
        assert_eq!(s.type_.as_deref(), Some("kubernetes.io/basic-auth"));
        assert!(matches!(
            plan_target(Some(s), target, false),
            SecretPlan::Unchanged
        ));
    }

    #[test]
    fn test_target_metadata_only_change_triggers_replace() {
        let s = created_with_target("labels: {team: a}");
        let s = replaced(plan_target(Some(s), "labels: {team: b}", false));
        assert_eq!(s.labels()["team"], "b");

        let s = replaced(plan_target(
            Some(s),
            "{labels: {team: b}, annotations: {note: x}}",
            false,
        ));
        assert_eq!(s.annotations()["note"], "x");
    }

    #[test]
    fn test_target_removes_only_keys_it_applied() {
        let mut s = created_with_target("{labels: {a: '1', b: '2'}, annotations: {c: '3'}}");
        s.labels_mut().insert("manual".into(), "x".into());
        s.annotations_mut().insert("manual".into(), "y".into());

        let s = replaced(plan_target(Some(s), "labels: {b: '2'}", false));
        assert!(!s.labels().contains_key("a"));
        assert_eq!(s.labels()["b"], "2");
        assert_eq!(s.labels()["manual"], "x");
        assert!(!s.annotations().contains_key("c"));
        assert_eq!(s.annotations()["manual"], "y");

        // Dropping the whole target also drops the record of applied keys.
        let mut s = replaced(plan_target(Some(s), "{}", false));
        assert!(!s.labels().contains_key("b"));
        assert_eq!(s.labels()["manual"], "x");
        assert_eq!(s.annotations().len(), 1);

        // Without any annotations left, the Secret must not look changed forever.
        s.metadata.annotations = None;
        assert!(matches!(
            plan_target(Some(s), "{}", false),
            SecretPlan::Unchanged
        ));
    }

    #[test]
    fn test_target_tampered_record_cannot_remove_managed_by() {
        let mut s = created_with_target("labels: {a: '1'}");
        s.annotations_mut().insert(
            APPLIED_METADATA_ANNOTATION.into(),
            format!(r#"{{"labels":["{MANAGED_BY_KEY}"]}}"#),
        );
        let s = replaced(plan_target(Some(s), "labels: {a: '1'}", false));
        assert_eq!(s.labels()[MANAGED_BY_KEY], MANAGED_BY_LABEL);

        let mut s = created_with_target("labels: {a: '1'}");
        s.annotations_mut()
            .insert(APPLIED_METADATA_ANNOTATION.into(), "not json".into());
        let s = replaced(plan_target(Some(s), "{}", false));
        assert_eq!(s.labels()["a"], "1");
    }

    #[test]
    fn test_target_type_change_recreates_and_keeps_foreign_metadata() {
        let mut s = created_with_target("labels: {a: '1'}");
        s.metadata.uid = Some("secret-uid".into());
        s.metadata.resource_version = Some("42".into());
        s.labels_mut().insert("manual".into(), "x".into());

        let plan = plan_target(Some(s), "type: kubernetes.io/basic-auth", false);
        let SecretPlan::Recreate {
            secret,
            replaces,
            reason,
        } = plan
        else {
            panic!("expected Recreate, got {plan:?}");
        };
        assert_eq!(secret.type_.as_deref(), Some("kubernetes.io/basic-auth"));
        assert_eq!(secret.data, Some(data(&[("username", "u")])));
        assert_eq!(secret.metadata.owner_references, Some(vec![me()]));
        assert_eq!(secret.labels()["manual"], "x");
        assert!(!secret.labels().contains_key("a"));
        // Server-set fields must be absent, or the create would be rejected.
        assert_eq!(secret.metadata.uid, None);
        assert_eq!(secret.metadata.resource_version, None);
        assert_eq!(replaces.uid.as_deref(), Some("secret-uid"));
        assert_eq!(replaces.resource_version.as_deref(), Some("42"));
        assert!(reason.contains("Opaque") && reason.contains("basic-auth"));

        // Dropping the type goes back to Opaque.
        assert!(matches!(
            plan_target(Some(secret), "{}", false),
            SecretPlan::Recreate { .. }
        ));
    }

    #[test]
    fn test_target_applied_on_adoption() {
        let mut existing = created(&[("theirs", "1")]);
        existing.metadata.owner_references = None;
        existing.metadata.labels = Some([("manual".to_string(), "x".to_string())].into());

        let s = replaced(plan_target(
            Some(existing.clone()),
            "{labels: {a: '1'}, annotations: {b: '2'}}",
            true,
        ));
        assert_eq!(s.labels()["a"], "1");
        assert_eq!(s.labels()["manual"], "x");
        assert_eq!(s.annotations()["b"], "2");
        assert_eq!(s.metadata.owner_references, Some(vec![me()]));

        let plan = plan_target(Some(existing), "type: kubernetes.io/basic-auth", true);
        let SecretPlan::Recreate { secret, .. } = plan else {
            panic!("expected Recreate, got {plan:?}");
        };
        assert_eq!(secret.metadata.owner_references, Some(vec![me()]));
    }

    #[test]
    fn test_target_type_change_needs_ownership() {
        let mut existing = created(&[("theirs", "1")]);
        existing.metadata.owner_references = None;
        let target: SecretTarget = serde_yaml::from_str("type: example.com/x").unwrap();
        let plan = super::plan_secret(
            Some(existing),
            "app",
            "ns",
            &me(),
            data(&[]),
            &target,
            false,
        );
        assert!(matches!(plan, Err(SecretConflict::NotOwned(_))));
    }

    /// `validate_target` for a target and the given data keys.
    fn validate(target: &str, keys: &[&str]) -> Result<(), String> {
        let items: Vec<_> = keys
            .iter()
            .map(|k| json!({ "key": k, "secretName": "i" }))
            .collect();
        let target: serde_json::Value = serde_yaml::from_str(target).unwrap();
        let spec = serde_json::from_value(json!({ "target": target, "data": items })).unwrap();
        validate_target(&spec)
    }

    #[test]
    fn test_validate_target_reserved_keys() {
        let err = validate(&format!("labels: {{{MANAGED_BY_KEY}: me}}"), &[]).unwrap_err();
        assert!(err.contains(MANAGED_BY_KEY), "{err}");
        let reserved = format!("annotations: {{{APPLIED_METADATA_ANNOTATION}: x}}");
        assert!(validate(&reserved, &[]).is_err());
        assert!(validate("labels: {argocd.argoproj.io/secret-type: repository}", &[]).is_ok());
    }

    #[test]
    fn test_validate_target_type_needs_its_keys() {
        let check = |t: &str, keys: &[&str]| validate(&format!("type: {t}"), keys);

        let err = check("kubernetes.io/tls", &["tls.crt"]).unwrap_err();
        assert!(err.contains("tls.key") && !err.contains("tls.crt"), "{err}");
        assert!(check("kubernetes.io/tls", &["tls.crt", "tls.key", "ca.crt"]).is_ok());
        assert!(check("kubernetes.io/dockerconfigjson", &["config"]).is_err());
        assert!(check("kubernetes.io/dockerconfigjson", &[".dockerconfigjson"]).is_ok());
        assert!(check("kubernetes.io/dockercfg", &[]).is_err());
        assert!(check("kubernetes.io/ssh-auth", &["key"]).is_err());
        assert!(check("kubernetes.io/ssh-auth", &["ssh-privatekey"]).is_ok());
        assert!(check("kubernetes.io/basic-auth", &["user"]).is_err());
        assert!(check("kubernetes.io/basic-auth", &["password"]).is_ok());
        assert!(check("kubernetes.io/service-account-token", &["token"]).is_err());
        assert!(check("example.com/anything", &[]).is_ok());
    }

    #[test]
    fn test_status_patch_leaves_last_recreation_alone() {
        let patch = status_patch(&VaultwardenSecretStatus::default());
        assert!(!patch["status"]
            .as_object()
            .unwrap()
            .contains_key("lastRecreation"));
    }

    #[test]
    fn test_build_requests_empty_name_errors() {
        let s = spec("data:\n- key: a\n  secretName: item-a\n- key: b\n  secretName: \"\"\n");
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
            last_recreation: None,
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
            last_recreation: None,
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
