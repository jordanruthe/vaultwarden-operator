//! Prometheus metrics, served as text on `/metrics` by the health server.
//!
//! Only names and counters are exposed, never vault data.

use std::{
    collections::BTreeMap,
    fmt::Write,
    sync::{Mutex, MutexGuard},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// State of one `VaultwardenSecret`.
#[derive(Debug, Default)]
struct SecretState {
    ready: bool,
    /// Unix time of the last successful sync by this process.
    last_success: Option<u64>,
}

#[derive(Debug, Default)]
struct State {
    leader: bool,
    /// Unix time of the last successful fetch from Vaultwarden.
    vault_refreshed: Option<u64>,
    vault_refresh_interval: Duration,
    vault_refresh_failures: u64,
    syncs_ok: u64,
    syncs_failed: u64,
    /// Keyed by (namespace, name).
    secrets: BTreeMap<(String, String), SecretState>,
}

/// Metrics shared by the vault client, the controller, and the health server.
#[derive(Debug, Default)]
pub struct Metrics(Mutex<State>);

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl Metrics {
    fn state(&self) -> MutexGuard<'_, State> {
        // Every update is a plain assignment, so a poisoned state is still consistent.
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_leader(&self, refresh_interval: Duration) {
        let mut state = self.state();
        state.leader = true;
        state.vault_refresh_interval = refresh_interval;
    }

    pub fn vault_refresh_succeeded(&self) {
        self.state().vault_refreshed = Some(unix_now());
    }

    pub fn vault_refresh_failed(&self) {
        self.state().vault_refresh_failures += 1;
    }

    /// Record the outcome of syncing one `VaultwardenSecret`.
    pub fn sync_finished(&self, namespace: &str, name: &str, ok: bool) {
        let mut state = self.state();
        if ok {
            state.syncs_ok += 1;
        } else {
            state.syncs_failed += 1;
        }
        let secret = state
            .secrets
            .entry((namespace.to_string(), name.to_string()))
            .or_default();
        secret.ready = ok;
        if ok {
            secret.last_success = Some(unix_now());
        }
    }

    /// Forget a deleted `VaultwardenSecret`.
    pub fn remove(&self, namespace: &str, name: &str) {
        self.state()
            .secrets
            .remove(&(namespace.to_string(), name.to_string()));
    }

    /// Render everything in the Prometheus text format.
    pub fn render(&self) -> String {
        let state = self.state();
        let mut out = String::new();
        let mut metric = |name: &str, kind: &str, help: &str, samples: Vec<(String, u64)>| {
            // Writing to a String can't fail.
            let _ = writeln!(out, "# HELP vaultwarden_operator_{name} {help}");
            let _ = writeln!(out, "# TYPE vaultwarden_operator_{name} {kind}");
            for (labels, value) in samples {
                let _ = writeln!(out, "vaultwarden_operator_{name}{labels} {value}");
            }
        };
        let plain = |value: u64| vec![(String::new(), value)];
        // Kubernetes names can't contain characters that need escaping here.
        let labels =
            |(ns, name): &(String, String)| format!("{{namespace=\"{ns}\",name=\"{name}\"}}");

        metric(
            "leader",
            "gauge",
            "Whether this replica is the leader. Only the leader reports the other metrics.",
            plain(state.leader.into()),
        );
        if !state.leader {
            return out;
        }
        metric(
            "vault_last_refresh_timestamp_seconds",
            "gauge",
            "Unix time of the last successful fetch from Vaultwarden.",
            state
                .vault_refreshed
                .map(|t| (String::new(), t))
                .into_iter()
                .collect(),
        );
        metric(
            "vault_refresh_interval_seconds",
            "gauge",
            "Configured interval between background fetches from Vaultwarden.",
            plain(state.vault_refresh_interval.as_secs()),
        );
        metric(
            "vault_refresh_failures_total",
            "counter",
            "Failed fetches from Vaultwarden.",
            plain(state.vault_refresh_failures),
        );
        metric(
            "syncs_total",
            "counter",
            "Finished VaultwardenSecret syncs.",
            vec![
                ("{result=\"success\"}".to_string(), state.syncs_ok),
                ("{result=\"error\"}".to_string(), state.syncs_failed),
            ],
        );
        metric(
            "secret_ready",
            "gauge",
            "Whether the last sync of the VaultwardenSecret succeeded.",
            state
                .secrets
                .iter()
                .map(|(key, s)| (labels(key), s.ready.into()))
                .collect(),
        );
        metric(
            "secret_last_success_timestamp_seconds",
            "gauge",
            "Unix time of the last successful sync of the VaultwardenSecret by this process.",
            state
                .secrets
                .iter()
                .filter_map(|(key, s)| Some((labels(key), s.last_success?)))
                .collect(),
        );
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standby_only_reports_that_it_is_not_leader() {
        let out = Metrics::default().render();
        assert!(out.contains("\nvaultwarden_operator_leader 0\n"));
        assert!(!out.contains("vault_refresh"));
    }

    #[test]
    fn reports_syncs_and_refreshes() {
        let m = Metrics::default();
        m.set_leader(Duration::from_secs(300));
        assert!(!m
            .render()
            .contains("\nvaultwarden_operator_vault_last_refresh_timestamp_seconds "));
        m.vault_refresh_succeeded();
        m.vault_refresh_failed();
        m.sync_finished("ns", "a", true);
        m.sync_finished("ns", "a", false);
        m.sync_finished("ns", "b", false);

        let out = m.render();
        for line in [
            "vaultwarden_operator_leader 1",
            "vaultwarden_operator_vault_refresh_interval_seconds 300",
            "vaultwarden_operator_vault_refresh_failures_total 1",
            "vaultwarden_operator_syncs_total{result=\"success\"} 1",
            "vaultwarden_operator_syncs_total{result=\"error\"} 2",
            "vaultwarden_operator_secret_ready{namespace=\"ns\",name=\"a\"} 0",
        ] {
            assert!(
                out.lines().any(|l| l == line),
                "missing {line:?} in:\n{out}"
            );
        }
        assert!(out.contains("\nvaultwarden_operator_vault_last_refresh_timestamp_seconds "));
        // A failure keeps the time of the last success; "b" never succeeded.
        assert!(out.contains("last_success_timestamp_seconds{namespace=\"ns\",name=\"a\"}"));
        assert!(!out.contains("last_success_timestamp_seconds{namespace=\"ns\",name=\"b\"}"));
    }

    #[test]
    fn deleted_secret_disappears() {
        let m = Metrics::default();
        m.set_leader(Duration::from_secs(300));
        m.sync_finished("ns", "a", true);
        m.remove("ns", "a");
        assert!(!m.render().contains("name=\"a\""));
    }
}
