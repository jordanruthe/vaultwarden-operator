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
    // The API server skips CEL rules when a required field is missing. A manifest with only
    // the alias would then get "secretName: Required value" instead of the hint to rename
    // it, so a rule requires `secretName` here instead of the schema.
    item["required"]
        .as_array_mut()
        .expect("required fields of a data item")
        .retain(|field| field != "secretName");
    item["x-kubernetes-validations"] = json!([
        {
            "rule": "!has(self.vaultwardenSecret)",
            "message": "vaultwardenSecret was removed in 1.0; rename it to secretName",
        },
        {
            "rule": "has(self.secretName) || has(self.vaultwardenSecret)",
            "message": "secretName is required",
        },
    ]);

    serde_json::from_value(version).expect("deserialize CRD version")
}

fn crd_yaml() -> String {
    let mut crd = VaultwardenSecret::crd();
    crd.spec.names.categories = None;
    let alpha = v1alpha1(&crd.spec.versions[0]);
    crd.spec.versions.push(alpha);
    serde_yaml::to_string(&crd).expect("serialize CRD")
}

fn main() {
    print!("{}", crd_yaml());
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn data_item(version: usize) -> Value {
        let crd: Value = serde_yaml::from_str(&crd_yaml()).unwrap();
        crd.pointer(&format!(
            "/spec/versions/{version}/schema/openAPIV3Schema/properties/spec/properties/data/items"
        ))
        .unwrap()
        .clone()
    }

    #[test]
    fn v1_requires_secret_name_in_the_schema() {
        let item = data_item(0);
        assert_eq!(item["required"], json!(["key", "secretName"]));
        assert!(item["properties"].get("vaultwardenSecret").is_none());
    }

    #[test]
    fn v1alpha1_requires_secret_name_by_rule_so_the_rename_hint_shows() {
        let item = data_item(1);
        assert_eq!(item["required"], json!(["key"]));
        assert_eq!(
            item["x-kubernetes-validations"].as_array().unwrap().len(),
            2
        );
    }

    #[test]
    fn committed_crd_is_up_to_date() {
        let crd = crd_yaml();
        assert_eq!(crd, include_str!("../config/crd/vaultwardensecret.yaml"));
        // The chart's copy differs only in its metadata and the `installCRDs` condition.
        let spec = &crd[crd.find("\nspec:\n").unwrap()..];
        let chart = include_str!("../charts/vaultwarden-operator/templates/crd.yaml");
        assert!(chart.contains(spec), "copy the CRD's spec to the chart");
    }
}
