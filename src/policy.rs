//! Operator-level policy: which namespaces may read which vaults.
//!
//! Configured through `VAULT_ACCESS_POLICY`, a JSON object mapping a namespace to the
//! Vaultwarden organizations it may read:
//! `{"backup": ["Kubernetes - Common"], "admin": ["*"]}`.

use std::collections::HashMap;

/// Organization entry granting the whole account: every organization, the personal
/// vault, and lookups without a vault.
const ANY_VAULT: &str = "*";

/// `None` inside = no policy configured, everything is allowed. Once a policy is
/// configured, namespaces it doesn't list are denied.
#[derive(Debug, Clone, Default)]
pub struct AccessPolicy(Option<HashMap<String, Vec<String>>>);

impl AccessPolicy {
    /// Parse the policy. An empty or absent value means "no policy"; an explicit `{}`
    /// is a policy that lists nobody, so it denies every namespace.
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(Self(None)),
            Some(s) => serde_json::from_str(s)
                .map(|rules| Self(Some(rules)))
                .map_err(|e| {
                    format!("expected a JSON object of namespace -> [organization names]: {e}")
                }),
        }
    }

    pub fn is_configured(&self) -> bool {
        self.0.is_some()
    }

    /// Check whether `namespace` may look items up in `vault` (`None` = whole account).
    /// `Err` carries a user-facing message.
    pub fn check(&self, namespace: &str, vault: Option<&str>) -> Result<(), String> {
        let Some(rules) = &self.0 else {
            return Ok(());
        };
        let Some(allowed) = rules.get(namespace) else {
            return Err(format!(
                "namespace {namespace:?} is not allowed to read any vault by the operator's access policy"
            ));
        };
        if allowed.iter().any(|a| a == ANY_VAULT) {
            return Ok(());
        }
        match vault {
            None => Err(format!(
                "the operator's access policy requires namespace {namespace:?} to set vault or defaultVault"
            )),
            // Same case-insensitive comparison as the organization lookup.
            Some(v) if allowed.iter().any(|a| a.to_lowercase() == v.to_lowercase()) => Ok(()),
            Some(v) => Err(format!(
                "namespace {namespace:?} is not allowed to read vault {v:?} by the operator's access policy"
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(raw: &str) -> AccessPolicy {
        AccessPolicy::parse(Some(raw)).expect("valid policy")
    }

    #[test]
    fn test_no_policy_allows_everything() {
        for raw in [None, Some(""), Some("  ")] {
            let p = AccessPolicy::parse(raw).unwrap();
            assert!(!p.is_configured());
            assert!(p.check("any", None).is_ok());
            assert!(p.check("any", Some("Org")).is_ok());
        }
    }

    #[test]
    fn test_empty_policy_denies_everything() {
        let p = policy("{}");
        assert!(p.is_configured());
        assert!(p.check("any", Some("Org")).is_err());
    }

    #[test]
    fn test_listed_namespace_limited_to_its_vaults() {
        let p = policy(r#"{"backup": ["Kubernetes - Common"]}"#);
        assert!(p.check("backup", Some("kubernetes - common")).is_ok());
        assert!(p.check("backup", Some("Private")).is_err());
        // An unscoped lookup would reach the personal vault and every organization.
        assert!(p.check("backup", None).is_err());
        assert!(p.check("other", Some("Kubernetes - Common")).is_err());
    }

    #[test]
    fn test_wildcard_allows_whole_account() {
        let p = policy(r#"{"admin": ["*"]}"#);
        assert!(p.check("admin", None).is_ok());
        assert!(p.check("admin", Some("Anything")).is_ok());
        assert!(p.check("other", None).is_err());
    }

    #[test]
    fn test_invalid_policy_is_an_error() {
        assert!(AccessPolicy::parse(Some("not json")).is_err());
        assert!(AccessPolicy::parse(Some(r#"{"ns": "Org"}"#)).is_err());
    }
}
