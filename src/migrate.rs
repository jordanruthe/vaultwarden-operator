//! One-time, idempotent migration of `VaultwardenSecret` resources written before 1.0.
//!
//! Before 1.0 a data entry could name its item with the deprecated `vaultwardenSecret`
//! alias instead of `secretName`. `v1` drops the alias and requires `secretName`, so
//! at startup the leader reads every resource through the `v1alpha1` endpoint (whose
//! schema still knows the alias) and rewrites any entry that still uses it.

use json_patch::{AddOperation, Patch, PatchOperation, RemoveOperation, TestOperation};
use kube::{
    api::{Api, ApiResource, DynamicObject, ListParams, Patch as KubePatch, PatchParams},
    core::GroupVersionKind,
    Client, ResourceExt,
};
use serde_json::Value;
use std::time::Duration;
use tracing::{info, warn};

const LEGACY_FIELD: &str = "vaultwardenSecret";
const NAME_FIELD: &str = "secretName";

const ATTEMPTS: u32 = 5;
const RETRY_DELAY: Duration = Duration::from_secs(3);

/// Rewrite every `VaultwardenSecret` that still uses the `vaultwardenSecret` alias, or
/// that has a data entry without `secretName`. Returns how many were changed.
///
/// Fails if any are still left after several attempts. The operator must not start then:
/// a single resource without `secretName` makes listing them all as `v1` fail, so nothing
/// would sync, without any visible sign of it.
pub async fn migrate_legacy_alias(client: Client) -> anyhow::Result<usize> {
    let mut migrated = 0;
    let mut attempt = 1;
    loop {
        let error = match migrate_once(&client, &mut migrated).await {
            Ok(failed) if failed.is_empty() => return Ok(migrated),
            Ok(failed) => anyhow::anyhow!("could not migrate {}", failed.join(", ")),
            Err(e) => e,
        };
        if attempt == ATTEMPTS {
            return Err(error);
        }
        warn!(attempt, err = %error, "VaultwardenSecret migration incomplete; retrying");
        attempt += 1;
        tokio::time::sleep(RETRY_DELAY).await;
    }
}

/// One pass over all resources. Adds to `migrated` and returns those that failed.
async fn migrate_once(client: &Client, migrated: &mut usize) -> anyhow::Result<Vec<String>> {
    let gvk = GroupVersionKind::gvk("secrets.vaultwarden.io", "v1alpha1", "VaultwardenSecret");
    let resource = ApiResource::from_gvk_with_plural(&gvk, "vaultwardensecrets");
    let all: Api<DynamicObject> = Api::all_with(client.clone(), &resource);

    let mut failed = Vec::new();
    for obj in all.list(&ListParams::default()).await?.items {
        let value = serde_json::to_value(&obj)?;
        let Some(patch) = migration_patch(&value) else {
            continue;
        };
        let name = obj.name_any();
        let namespace = obj.namespace().unwrap_or_default();
        let api: Api<DynamicObject> = Api::namespaced_with(client.clone(), &namespace, &resource);
        match api
            .patch(
                &name,
                &PatchParams::default(),
                &KubePatch::<()>::Json(patch),
            )
            .await
        {
            Ok(_) => {
                info!(%namespace, %name, "migrated VaultwardenSecret: {}", describe(&value));
                *migrated += 1;
            }
            // Deleted since it was listed.
            Err(kube::Error::Api(e)) if e.code == 404 => {}
            Err(e) => failed.push(format!("{namespace}/{name}: {e}")),
        }
    }
    Ok(failed)
}

/// What migrating `obj` changes, for the log.
fn describe(obj: &Value) -> &'static str {
    let has_alias = obj
        .pointer("/spec/data")
        .and_then(Value::as_array)
        .is_some_and(|data| data.iter().any(|item| item.get(LEGACY_FIELD).is_some()));
    if has_alias {
        "replaced vaultwardenSecret with secretName"
    } else {
        "added an empty secretName to entries without one; set it to the item's name"
    }
}

/// JSON patch that moves the `vaultwardenSecret` alias of each data entry into
/// `secretName`, or `None` when nothing needs to change.
///
/// Per entry:
/// - alias set, `secretName` missing or empty: `secretName` takes the alias's value;
/// - alias set, `secretName` non-empty: `secretName` already won, so the alias is dropped;
/// - neither set: `secretName` is set to `""`, so the entry still parses under `v1`
///   and the controller reports it on the resource instead of failing to read it.
///
/// The patch first tests `metadata.resourceVersion`, so it fails instead of
/// patching the wrong entries if the resource changed after it was read.
pub fn migration_patch(obj: &Value) -> Option<Patch> {
    let data = obj.pointer("/spec/data")?.as_array()?;
    let mut ops = Vec::new();
    for (i, item) in data.iter().enumerate() {
        let Some(item) = item.as_object() else {
            continue;
        };
        let alias = item.get(LEGACY_FIELD);
        let name = item.get(NAME_FIELD);
        let name_set = name.and_then(Value::as_str).is_some_and(|s| !s.is_empty());

        if !name_set {
            let value = alias
                .filter(|v| v.as_str().is_some_and(|s| !s.is_empty()))
                .cloned()
                .unwrap_or_else(|| Value::String(String::new()));
            if name != Some(&value) {
                ops.push(PatchOperation::Add(AddOperation {
                    path: format!("/spec/data/{i}/{NAME_FIELD}").parse().ok()?,
                    value,
                }));
            }
        }
        if let Some(alias) = alias {
            let path = format!("/spec/data/{i}/{LEGACY_FIELD}");
            ops.push(PatchOperation::Test(TestOperation {
                path: path.parse().ok()?,
                value: alias.clone(),
            }));
            ops.push(PatchOperation::Remove(RemoveOperation {
                path: path.parse().ok()?,
            }));
        }
    }
    if ops.is_empty() {
        return None;
    }
    if let Some(rv) = obj.pointer("/metadata/resourceVersion") {
        ops.insert(
            0,
            PatchOperation::Test(TestOperation {
                path: "/metadata/resourceVersion".parse().ok()?,
                value: rv.clone(),
            }),
        );
    }
    Some(Patch(ops))
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{Method, Request, Response, StatusCode};
    use kube::client::Body;
    use serde_json::json;
    use std::sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    };

    /// API server with one legacy resource, whose first `conflicts` patches fail.
    fn api_server(conflicts: u32) -> (Client, Arc<AtomicU32>) {
        let patches = Arc::new(AtomicU32::new(0));
        let seen = patches.clone();
        let service = tower::service_fn(move |req: Request<Body>| {
            let seen = seen.clone();
            async move {
                let legacy = json!({
                    "apiVersion": "secrets.vaultwarden.io/v1alpha1",
                    "kind": "VaultwardenSecret",
                    "metadata": { "name": "old", "namespace": "ns", "resourceVersion": "7" },
                    "spec": { "data": [{ "key": "a", "vaultwardenSecret": "x" }] }
                });
                let (status, body) = if req.method() == Method::PATCH {
                    if seen.fetch_add(1, Ordering::SeqCst) < conflicts {
                        let status = json!({
                            "kind": "Status", "apiVersion": "v1", "metadata": {},
                            "status": "Failure", "message": "changed", "reason": "Conflict",
                            "code": 409
                        });
                        (StatusCode::CONFLICT, status)
                    } else {
                        (StatusCode::OK, legacy)
                    }
                } else {
                    let list = json!({
                        "apiVersion": "secrets.vaultwarden.io/v1alpha1",
                        "kind": "VaultwardenSecretList",
                        "metadata": { "resourceVersion": "7" },
                        "items": [legacy]
                    });
                    (StatusCode::OK, list)
                };
                let body = Body::from(serde_json::to_vec(&body).unwrap());
                let response = Response::builder().status(status).body(body).unwrap();
                Ok::<_, std::convert::Infallible>(response)
            }
        });
        (Client::new(service, "default"), patches)
    }

    #[tokio::test(start_paused = true)]
    async fn failed_patch_is_retried() {
        let (client, patches) = api_server(2);
        assert_eq!(migrate_legacy_alias(client).await.unwrap(), 1);
        assert_eq!(patches.load(Ordering::SeqCst), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn leftover_resource_is_an_error() {
        let (client, patches) = api_server(u32::MAX);
        let err = migrate_legacy_alias(client).await.unwrap_err().to_string();
        assert!(err.contains("ns/old"), "{err}");
        assert_eq!(patches.load(Ordering::SeqCst), ATTEMPTS);
    }

    fn apply(obj: &Value) -> Value {
        let mut out = obj.clone();
        if let Some(patch) = migration_patch(obj) {
            json_patch::patch(&mut out, &patch).expect("patch applies");
        }
        out
    }

    fn cr(data: Value) -> Value {
        json!({ "metadata": { "resourceVersion": "7" }, "spec": { "data": data } })
    }

    #[test]
    fn alias_only_moves_to_secret_name() {
        let out = apply(&cr(json!([{ "key": "a", "vaultwardenSecret": "legacy" }])));
        assert_eq!(
            out["spec"]["data"][0],
            json!({ "key": "a", "secretName": "legacy" })
        );
    }

    #[test]
    fn both_set_keeps_secret_name() {
        let out = apply(&cr(
            json!([{ "key": "a", "secretName": "new", "vaultwardenSecret": "old" }]),
        ));
        assert_eq!(
            out["spec"]["data"][0],
            json!({ "key": "a", "secretName": "new" })
        );
    }

    #[test]
    fn empty_secret_name_takes_alias() {
        let out = apply(&cr(
            json!([{ "key": "a", "secretName": "", "vaultwardenSecret": "old" }]),
        ));
        assert_eq!(
            out["spec"]["data"][0],
            json!({ "key": "a", "secretName": "old" })
        );
    }

    #[test]
    fn empty_alias_is_dropped() {
        let out = apply(&cr(json!([{ "key": "a", "vaultwardenSecret": "" }])));
        assert_eq!(
            out["spec"]["data"][0],
            json!({ "key": "a", "secretName": "" })
        );
    }

    #[test]
    fn neither_set_gets_empty_secret_name() {
        let out = apply(&cr(json!([{ "key": "a" }])));
        assert_eq!(
            out["spec"]["data"][0],
            json!({ "key": "a", "secretName": "" })
        );
    }

    #[test]
    fn already_migrated_needs_no_patch() {
        assert!(migration_patch(&cr(json!([{ "key": "a", "secretName": "x" }]))).is_none());
        assert!(migration_patch(&cr(json!([{ "key": "a", "secretName": "" }]))).is_none());
        assert!(migration_patch(&cr(json!([]))).is_none());
        assert!(migration_patch(&json!({ "spec": {} })).is_none());
    }

    #[test]
    fn describes_what_changed() {
        let alias = cr(json!([{ "key": "a" }, { "key": "b", "vaultwardenSecret": "y" }]));
        assert!(describe(&alias).starts_with("replaced vaultwardenSecret"));
        assert!(describe(&cr(json!([{ "key": "a" }]))).starts_with("added an empty secretName"));
    }

    #[test]
    fn several_entries() {
        let obj = cr(json!([
            { "key": "a", "secretName": "x" },
            { "key": "b", "vaultwardenSecret": "y" },
            { "key": "c", "secretName": "z", "vaultwardenSecret": "w" },
        ]));
        let out = apply(&obj);
        assert_eq!(
            out["spec"]["data"],
            json!([
                { "key": "a", "secretName": "x" },
                { "key": "b", "secretName": "y" },
                { "key": "c", "secretName": "z" },
            ])
        );
    }

    #[test]
    fn patch_tests_resource_version() {
        let obj = cr(json!([{ "key": "a", "vaultwardenSecret": "legacy" }]));
        let patch = migration_patch(&obj).unwrap();
        let mut changed = obj.clone();
        changed["metadata"]["resourceVersion"] = json!("8");
        assert!(json_patch::patch(&mut changed, &patch).is_err());
    }
}
