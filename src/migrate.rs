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
use tracing::{info, warn};

const LEGACY_FIELD: &str = "vaultwardenSecret";
const NAME_FIELD: &str = "secretName";

/// Rewrite every `VaultwardenSecret` that still uses the `vaultwardenSecret` alias, or
/// that has a data entry without `secretName`. Returns how many were changed.
///
/// A resource that can't be patched is logged and skipped, so one bad resource doesn't
/// block startup. The next start tries it again.
pub async fn migrate_legacy_alias(client: Client) -> anyhow::Result<usize> {
    let gvk = GroupVersionKind::gvk("secrets.vaultwarden.io", "v1alpha1", "VaultwardenSecret");
    let resource = ApiResource::from_gvk_with_plural(&gvk, "vaultwardensecrets");
    let all: Api<DynamicObject> = Api::all_with(client.clone(), &resource);

    let mut migrated = 0;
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
                info!(
                    %namespace, %name,
                    "migrated VaultwardenSecret: moved vaultwardenSecret to secretName"
                );
                migrated += 1;
            }
            Err(e) => warn!(
                %namespace, %name, err = %e,
                "could not migrate VaultwardenSecret; will retry on next start"
            ),
        }
    }
    Ok(migrated)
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
    use serde_json::json;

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
