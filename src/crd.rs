use std::collections::BTreeMap;

use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Built-in field of a Vaultwarden item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum SecretField {
    Username,
    Password,
    Notes,
    Uri,
}

impl std::fmt::Display for SecretField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SecretField::Username => "username",
            SecretField::Password => "password",
            SecretField::Notes => "notes",
            SecretField::Uri => "uri",
        })
    }
}

/// Maps a Kubernetes Secret key to a Vaultwarden item name.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct VaultwardenSecretDataItem {
    /// Key name in the resulting Kubernetes Secret.
    pub key: String,
    /// Item name to look up in Vaultwarden (full name, case-insensitive).
    #[serde(
        rename = "secretName",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub secret_name: Option<String>,
    /// Deprecated: legacy alias for `secretName`. Ignored when `secretName` is set.
    #[serde(
        rename = "vaultwardenSecret",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub vaultwarden_secret: Option<String>,
    /// Vault (Vaultwarden organization name) to search for this item.
    /// Overrides `spec.defaultVault`. When set, the lookup fails if the item
    /// is not found within that organization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    /// Field to read from the item: `username`, `password`, `notes`, or `uri`
    /// (the item's first URI). The sync fails if the field is empty. Mutually
    /// exclusive with `customField`. With neither set, the password is used,
    /// falling back to a custom field named `value`, `secret`, `api_key`,
    /// `apikey`, or `token`, then the notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<SecretField>,
    /// Name of a custom field to read from the item (case-sensitive). The sync
    /// fails if it is missing or empty. Mutually exclusive with `field`.
    #[serde(
        rename = "customField",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub custom_field: Option<String>,
}

impl VaultwardenSecretDataItem {
    /// Effective item name: `secretName` preferred, `vaultwardenSecret` fallback.
    /// Empty strings are treated as unset.
    pub fn resolved_secret_name(&self) -> Option<&str> {
        self.secret_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| self.vaultwarden_secret.as_deref().filter(|s| !s.is_empty()))
    }
}

/// Labels, annotations, and type of the managed Secret.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct SecretTarget {
    /// Labels to set on the Secret. Removing one here removes it from the Secret;
    /// labels set by others are kept. `app.kubernetes.io/managed-by` is reserved.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    /// Annotations to set on the Secret. Removing one here removes it from the
    /// Secret; annotations set by others are kept.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
    /// Type of the Secret. Defaults to `Opaque`. Kubernetes doesn't allow changing
    /// the type of a Secret, so a change deletes and recreates it.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
}

impl SecretTarget {
    /// Effective Secret type. An empty string is treated as unset.
    pub fn secret_type(&self) -> &str {
        self.type_
            .as_deref()
            .filter(|t| !t.is_empty())
            .unwrap_or("Opaque")
    }
}

/// VaultwardenSecret syncs secrets from Vaultwarden into a Kubernetes Secret.
///
/// Create a VaultwardenSecret to have the operator pull the listed vault items
/// and write them as a native Kubernetes Secret with the same name and namespace.
#[derive(Debug, Clone, CustomResource, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "secrets.vaultwarden.io",
    version = "v1alpha1",
    kind = "VaultwardenSecret",
    namespaced,
    shortname = "vws",
    status = "VaultwardenSecretStatus",
    printcolumn = r#"{"name":"Ready","type":"boolean","jsonPath":".status.ready"}"#,
    printcolumn = r#"{"name":"Last Sync","type":"date","jsonPath":".status.lastSyncTime"}"#,
    printcolumn = r#"{"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}"#
)]
pub struct VaultwardenSecretSpec {
    /// How often to re-sync from Vaultwarden. Must be a valid duration string
    /// (e.g. "5m", "1h"). Defaults to "5m".
    #[serde(
        rename = "syncInterval",
        default = "default_sync_interval",
        skip_serializing_if = "String::is_empty"
    )]
    pub sync_interval: String,
    /// Default vault (Vaultwarden organization name) to search for all data
    /// entries; each entry may override this with its own `vault`.
    /// Unset = search the whole account (personal + all organizations).
    #[serde(
        rename = "defaultVault",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub default_vault: Option<String>,
    /// Take over an existing Secret of the same name that this resource doesn't
    /// own. Its data is replaced, and it is deleted along with this resource.
    /// When false (the default), the sync fails instead.
    #[serde(rename = "adoptExistingSecret", default)]
    pub adopt_existing_secret: bool,
    /// Labels, annotations, and type of the managed Secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<SecretTarget>,
    /// List of Vaultwarden items to fetch.
    pub data: Vec<VaultwardenSecretDataItem>,
}

fn default_sync_interval() -> String {
    "5m".to_string()
}

/// A standard Kubernetes status condition (mirrors `metav1.Condition`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct StatusCondition {
    /// Type of the condition (e.g. "Ready", "SyncFailed").
    #[serde(rename = "type")]
    pub type_: String,
    /// Status of the condition: "True", "False", or "Unknown".
    pub status: String,
    /// CamelCase reason code for the condition.
    pub reason: String,
    /// Human-readable message.
    pub message: String,
    /// Generation of the object the condition was set on.
    #[serde(rename = "observedGeneration", skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    /// When this condition last transitioned (RFC3339).
    #[serde(rename = "lastTransitionTime")]
    pub last_transition_time: String,
}

/// Records that the managed Secret was deleted and recreated.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SecretRecreation {
    /// When the Secret was recreated (RFC3339).
    pub time: String,
    /// Why it had to be recreated.
    pub reason: String,
}

/// VaultwardenSecretStatus reflects the observed state.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct VaultwardenSecretStatus {
    /// Whether the secret has been successfully synced.
    #[serde(default)]
    pub ready: bool,
    /// Timestamp of the last successful sync (RFC3339).
    #[serde(rename = "lastSyncTime", skip_serializing_if = "Option::is_none")]
    pub last_sync_time: Option<String>,
    /// Error message from the last failed sync.
    #[serde(
        rename = "lastSyncError",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub last_sync_error: String,
    /// Most recent generation observed by the controller.
    #[serde(rename = "observedGeneration", skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    /// Latest available observations of the resource state.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<StatusCondition>,
    /// The last time the managed Secret was deleted and recreated, which a change of
    /// `spec.target.type` requires.
    #[serde(
        rename = "lastRecreation",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub last_recreation: Option<SecretRecreation>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(yaml: &str) -> VaultwardenSecretDataItem {
        serde_yaml::from_str(yaml).expect("valid data item yaml")
    }

    #[test]
    fn test_resolved_secret_name_secret_name_only() {
        let i = item("key: k\nsecretName: my-item");
        assert_eq!(i.resolved_secret_name(), Some("my-item"));
    }

    #[test]
    fn test_resolved_secret_name_legacy_only() {
        let i = item("key: k\nvaultwardenSecret: legacy-item");
        assert_eq!(i.resolved_secret_name(), Some("legacy-item"));
    }

    #[test]
    fn test_resolved_secret_name_prefers_secret_name() {
        let i = item("key: k\nsecretName: new\nvaultwardenSecret: old");
        assert_eq!(i.resolved_secret_name(), Some("new"));
    }

    #[test]
    fn test_resolved_secret_name_neither() {
        let i = item("key: k");
        assert_eq!(i.resolved_secret_name(), None);
    }

    #[test]
    fn test_resolved_secret_name_empty_falls_back() {
        let i = item("key: k\nsecretName: \"\"\nvaultwardenSecret: old");
        assert_eq!(i.resolved_secret_name(), Some("old"));
    }

    #[test]
    fn test_field_parsing() {
        assert_eq!(
            item("key: k\nsecretName: i\nfield: username").field,
            Some(SecretField::Username)
        );
        assert_eq!(
            item("key: k\nsecretName: i\nfield: password").field,
            Some(SecretField::Password)
        );
        assert_eq!(
            item("key: k\nsecretName: i\nfield: notes").field,
            Some(SecretField::Notes)
        );
        assert_eq!(
            item("key: k\nsecretName: i\nfield: uri").field,
            Some(SecretField::Uri)
        );
        let unset = item("key: k\nsecretName: i");
        assert_eq!(unset.field, None);
        assert_eq!(unset.custom_field, None);
        assert_eq!(
            item("key: k\nsecretName: i\ncustomField: bucket")
                .custom_field
                .as_deref(),
            Some("bucket")
        );
    }

    #[test]
    fn test_field_rejects_unknown_value() {
        let res: Result<VaultwardenSecretDataItem, _> =
            serde_yaml::from_str("key: k\nsecretName: i\nfield: totp");
        assert!(res.is_err());
    }

    #[test]
    fn test_spec_default_vault_and_entry_vault() {
        let spec: VaultwardenSecretSpec = serde_yaml::from_str(
            "defaultVault: Kubernetes - Common\n\
             data:\n\
             - key: a\n  secretName: item-a\n  vault: Kubernetes - Apollo\n\
             - key: b\n  secretName: item-b\n",
        )
        .expect("valid spec yaml");
        assert_eq!(spec.default_vault.as_deref(), Some("Kubernetes - Common"));
        assert_eq!(spec.data[0].vault.as_deref(), Some("Kubernetes - Apollo"));
        assert_eq!(spec.data[1].vault, None);
    }

    #[test]
    fn test_spec_default_vault_absent() {
        let spec: VaultwardenSecretSpec =
            serde_yaml::from_str("data:\n- key: a\n  secretName: item-a\n").expect("valid spec");
        assert_eq!(spec.default_vault, None);
        assert!(!spec.adopt_existing_secret);
        assert!(spec.target.is_none());
    }

    #[test]
    fn test_spec_target() {
        let spec: VaultwardenSecretSpec = serde_yaml::from_str(
            "target:\n  labels:\n    a: b\n  annotations:\n    c: d\n  type: kubernetes.io/tls\ndata: []\n",
        )
        .expect("valid spec yaml");
        let target = spec.target.unwrap();
        assert_eq!(target.labels["a"], "b");
        assert_eq!(target.annotations["c"], "d");
        assert_eq!(target.secret_type(), "kubernetes.io/tls");
    }

    #[test]
    fn test_target_type_defaults_to_opaque() {
        assert_eq!(SecretTarget::default().secret_type(), "Opaque");
        let empty: SecretTarget = serde_yaml::from_str("type: \"\"").unwrap();
        assert_eq!(empty.secret_type(), "Opaque");
    }
}
