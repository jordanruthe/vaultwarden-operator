//! Generates the CRD YAML to stdout.
//!
//! Usage: `cargo run --bin crdgen > config/crd/vaultwardensecret.yaml`
//!
//! The CRD serves two versions:
//! - `v1`: the storage version, generated from the types in `crd.rs`.
//! - `v1alpha1`: deprecated and to be removed in a future release. Its schema is `v1`'s
//!   plus the old `vaultwardenSecret` alias. The alias is kept in the schema so that
//!   resources stored before 1.0 still show it when read as `v1alpha1` (the operator
//!   migrates them at startup) and so that a CEL rule can reject new writes that use it.

// This bin only renders the schema; helper methods on the CRD types go unused here.
#[allow(dead_code)]
mod crd;

use crd::VaultwardenSecret;
use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinitionVersion;
use kube::CustomResourceExt;
use serde_json::json;

const DEPRECATION_WARNING: &str = "secrets.vaultwarden.io/v1alpha1 VaultwardenSecret is \
     deprecated and will be removed in a future release; use secrets.vaultwarden.io/v1";

fn v1alpha1(v1: &CustomResourceDefinitionVersion) -> CustomResourceDefinitionVersion {
    let mut version = serde_json::to_value(v1).expect("serialize CRD version");
    version["name"] = json!("v1alpha1");
    version["storage"] = json!(false);
    version["deprecated"] = json!(true);
    version["deprecationWarning"] = json!(DEPRECATION_WARNING);

    let item = version
        .pointer_mut("/schema/openAPIV3Schema/properties/spec/properties/data/items")
        .expect("data item schema");
    item["properties"]["vaultwardenSecret"] = json!({
        "description": "Removed in 1.0: use `secretName`.",
        "type": "string",
    });
    item["x-kubernetes-validations"] = json!([{
        "rule": "!has(self.vaultwardenSecret)",
        "message": "vaultwardenSecret was removed in 1.0; rename it to secretName",
    }]);

    serde_json::from_value(version).expect("deserialize CRD version")
}

fn main() {
    let mut crd = VaultwardenSecret::crd();
    crd.spec.names.categories = None;
    let alpha = v1alpha1(&crd.spec.versions[0]);
    crd.spec.versions.push(alpha);
    let yaml = serde_yaml::to_string(&crd).expect("serialize CRD");
    print!("{yaml}");
}
