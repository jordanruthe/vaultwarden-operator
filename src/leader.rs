//! Leader election via a `coordination.k8s.io/v1` Lease.
//!
//! The operator can run with >1 replica; exactly one replica ("leader") runs the
//! reconciler and vault background tasks. Others stand by, healthy, and ready to
//! take over if the leader pod is removed or its lease expires.
//!
//! # Model
//! - [`acquire`] blocks until this instance wins the lease. While waiting it
//!   handles SIGTERM gracefully so standby pods terminate cleanly on rollout.
//! - [`keep_renewing`] renews the lease on a tight loop after acquisition.
//!   When the lease is lost, or can't be renewed before it expires, it
//!   **returns** — the caller should stop the controller and exit the process.
//! - [`step_down`] is called before exit to release the lease immediately so a
//!   successor picks it up without waiting out the full TTL.
//!
//! # Configuration
//! | Env var             | Default                         |
//! |----------------------|--------------------------------|
//! | `LEADER_LEASE_NAME`  | `vaultwarden-operator-leader`   |
//!
//! No downward-API wiring is required: the holder identity comes from the pod's
//! system hostname (which Kubernetes sets to the pod name automatically) and the
//! namespace comes from the service account namespace file that `kube::Client`
//! already reads when running in-cluster.

use std::time::Duration;

use gethostname::gethostname;
use kube::Client;
use kube_leader_election::{LeaseLock, LeaseLockParams};
use tokio::time::Instant;
use tracing::{debug, info, warn};

/// Default name of the `coordination.k8s.io/v1` Lease object.
const DEFAULT_LEASE_NAME: &str = "vaultwarden-operator-leader";

/// How long until an unrenewed lease expires and another candidate may take over.
const LEASE_TTL: Duration = Duration::from_secs(15);

/// How often the leader renews the lease. Should be well under `LEASE_TTL`.
const RENEW_INTERVAL: Duration = Duration::from_secs(5);

/// How soon to try again after a failed renewal.
const RETRY_INTERVAL: Duration = Duration::from_secs(2);

/// How long after the last successful renewal the leader gives up. The rest of `LEASE_TTL`
/// is for stopping before a successor starts.
const RENEW_DEADLINE: Duration = Duration::from_secs(11);

/// How long to wait before confirming a newly acquired lease.
const SETTLE_TIME: Duration = Duration::from_secs(1);

/// Configuration for the leader-election Lease.
pub struct LeaderConfig {
    /// Name of the `coordination.k8s.io/v1` Lease object.
    pub lease_name: String,
    /// Namespace where the Lease lives (should be the operator's own namespace).
    pub namespace: String,
    /// Unique identity for this candidate (typically the pod name).
    pub holder_id: String,
}

impl LeaderConfig {
    /// Build from environment/system info, with sensible fallbacks.
    ///
    /// No downward API required: `holder_id` comes from the system hostname
    /// (Kubernetes sets a pod's hostname to its pod name automatically) and
    /// `namespace` comes from `kube::Client`'s default namespace, which reads
    /// the service account namespace file when running in-cluster.
    pub fn from_env(client: &Client) -> Self {
        let lease_name =
            std::env::var("LEADER_LEASE_NAME").unwrap_or_else(|_| DEFAULT_LEASE_NAME.to_string());

        // kube::Client knows the configured default namespace.
        let namespace = client.default_namespace().to_string();

        let holder_id = gethostname()
            .into_string()
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                // Fallback: random UUID so two instances never clash even if the
                // hostname can't be read.
                uuid::Uuid::new_v4().to_string()
            });

        Self {
            lease_name,
            namespace,
            holder_id,
        }
    }
}

/// Block until this instance acquires the leader lease.
///
/// Loops, calling `try_acquire_or_renew` every [`RENEW_INTERVAL`], until
/// `acquired_lease == true`. While waiting, a `SIGTERM` (or `ctrl-c` locally)
/// causes a clean exit so standby pods don't linger past the pod grace period.
///
/// Returns the [`LeaseLock`] that is now held by this instance, and when it was last renewed.
pub async fn acquire(client: Client, cfg: &LeaderConfig) -> (LeaseLock, Instant) {
    info!(
        holder = %cfg.holder_id,
        namespace = %cfg.namespace,
        lease = %cfg.lease_name,
        "attempting to acquire leadership",
    );

    let lock = LeaseLock::new(
        client,
        &cfg.namespace,
        LeaseLockParams {
            holder_id: cfg.holder_id.clone(),
            lease_name: cfg.lease_name.clone(),
            lease_ttl: LEASE_TTL,
        },
    );

    loop {
        match lock.try_acquire_or_renew().await {
            Ok(result) if result.acquired_lease => {
                // Taking over isn't atomic: two candidates can both be told they succeeded,
                // but the Lease only names the last one. Check again once that has settled.
                tokio::time::sleep(SETTLE_TIME).await;
                let started = Instant::now();
                match lock.try_acquire_or_renew().await {
                    Ok(result) if result.acquired_lease => {
                        info!(holder = %cfg.holder_id, "acquired leadership");
                        return (lock, started);
                    }
                    Ok(_) => debug!(holder = %cfg.holder_id, "another candidate won the lease"),
                    Err(e) => warn!(err = %e, "error confirming the lease; will retry"),
                }
            }
            Ok(_) => {
                debug!(holder = %cfg.holder_id, "lease held by another; waiting");
            }
            Err(e) => {
                warn!(err = %e, "error trying to acquire lease; will retry");
            }
        }

        // Sleep before the next attempt, but exit immediately on SIGTERM so
        // the standby pod terminates cleanly within the pod's grace period.
        tokio::select! {
            _ = tokio::time::sleep(RENEW_INTERVAL) => {}
            _ = sigterm() => {
                info!("SIGTERM while waiting for leadership; exiting");
                std::process::exit(0);
            }
        }
    }
}

/// Renew the already-acquired lease on a loop.
///
/// Returns when leadership is lost: another pod took over, or no renewal succeeded for
/// [`RENEW_DEADLINE`]. That is before the lease expires, so this instance stops before
/// another one may start.
///
/// The caller is expected to **stop the controller and exit the process** so
/// that a fresh replica can re-contend cleanly (canonical active/passive model).
pub async fn keep_renewing(lock: &LeaseLock, acquired_at: Instant, cfg: &LeaderConfig) {
    renew_until_lost(acquired_at, || async {
        lock.try_acquire_or_renew()
            .await
            .map(|result| result.acquired_lease)
    })
    .await;
    warn!(holder = %cfg.holder_id, "leadership lost");
}

async fn renew_until_lost<F, E>(mut last_renewed: Instant, mut renew: impl FnMut() -> F)
where
    F: std::future::Future<Output = Result<bool, E>>,
    E: std::fmt::Display,
{
    let mut next_try = last_renewed + RENEW_INTERVAL;
    loop {
        let deadline = last_renewed + RENEW_DEADLINE;
        tokio::time::sleep_until(next_try.min(deadline)).await;
        if Instant::now() >= deadline {
            warn!("could not renew the lease in time");
            return;
        }

        // Measured from before the request, as the server may set the time any moment after.
        let started = Instant::now();
        match tokio::time::timeout_at(deadline, renew()).await {
            Ok(Ok(true)) => {
                last_renewed = started;
                // Not from now: after a slow response, little time would be left to retry.
                next_try = started + RENEW_INTERVAL;
                debug!("leadership renewed");
            }
            Ok(Ok(false)) => {
                warn!("another holder acquired the lease");
                return;
            }
            Ok(Err(e)) => {
                warn!(err = %e, "lease renewal error");
                next_try = Instant::now() + RETRY_INTERVAL;
            }
            Err(_) => {
                warn!("could not renew the lease in time");
                return;
            }
        }
    }
}

/// Release the lease, so that a successor doesn't have to wait until it expires.
pub async fn step_down(lock: &LeaseLock) {
    match tokio::time::timeout(RENEW_INTERVAL, lock.step_down()).await {
        Ok(Ok(())) => info!("stepped down from leadership"),
        Ok(Err(e)) => warn!(err = %e, "step_down failed (non-fatal)"),
        Err(_) => warn!("step_down timed out (non-fatal)"),
    }
}

/// Returns a future that resolves on SIGTERM (or ctrl-c in dev).
async fn sigterm() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        // Ignore errors: if we can't install the signal handler, just never
        // resolve (the process will still be killed by the OS).
        if let Ok(mut s) = signal(SignalKind::terminate()) {
            s.recv().await;
            return;
        }
    }
    // Fallback: ctrl-c (also fires on SIGINT in non-unix builds).
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn gives_up_before_the_lease_expires() {
        // The last successful renewal starts after 5s. After that, requests hang.
        let start = Instant::now();
        let mut calls = 0;
        renew_until_lost(start, || {
            calls += 1;
            let ok = calls == 1;
            async move {
                if !ok {
                    std::future::pending::<()>().await;
                }
                Ok::<_, String>(true)
            }
        })
        .await;
        assert_eq!(start.elapsed(), RENEW_INTERVAL + RENEW_DEADLINE);
        assert!(RENEW_DEADLINE < LEASE_TTL);
    }

    #[tokio::test(start_paused = true)]
    async fn survives_errors_until_the_deadline() {
        let start = Instant::now();
        let mut calls = 0;
        renew_until_lost(start, || {
            calls += 1;
            let result = match calls {
                2 | 3 => Err("unavailable"),
                5 => Ok(false),
                _ => Ok(true),
            };
            async move { result }
        })
        .await;
        assert_eq!(calls, 5);

        let failing_since = Instant::now();
        renew_until_lost(failing_since, || async { Err::<bool, _>("unavailable") }).await;
        assert_eq!(failing_since.elapsed(), RENEW_DEADLINE);
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_renewal_does_not_use_up_the_time_for_the_next_one() {
        let mut calls = 0;
        renew_until_lost(Instant::now(), || {
            calls += 1;
            let (delay, held) = match calls {
                1 => (5800, true),
                2 => (1000, true),
                _ => (0, false),
            };
            async move {
                tokio::time::sleep(Duration::from_millis(delay)).await;
                Ok::<_, String>(held)
            }
        })
        .await;
        assert_eq!(calls, 3);
    }
}
