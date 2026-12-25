# vaultwarden-operator

A Kubernetes operator that syncs secrets from a [Vaultwarden](https://github.com/dani-garcia/vaultwarden) instance (self-hosted Bitwarden) into native Kubernetes `Secret` objects.

Written in Rust using [kube-rs](https://github.com/kube-rs/kube).

> **Vaultwarden 1.38 and newer** needs operator version 0.6.0 or newer; older versions can't log in.
> Accounts with "V2 encryption", the default for accounts created since Vaultwarden 1.38, are supported.

## How it works

1. The operator authenticates with Vaultwarden once at startup using a single user account (standard Bitwarden auth — **not** the admin token).
2. All Bitwarden decryption happens **client-side inside the operator** using native Rust crypto — no CLI dependency.
3. Users create `VaultwardenSecret` custom resources listing which vault items to pull and what keys to write them under.
4. The controller writes a Kubernetes `Secret` (same name/namespace as the CR) containing the decrypted values, and re-syncs on a configurable interval.

## CRD

```yaml
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: my-app-secrets
  namespace: my-app
spec:
  syncInterval: "5m"        # optional, default 5m
  defaultVault: "Kubernetes - Common"  # optional org name to scope all lookups
  data:
    - key: DATABASE_PASSWORD   # key in the output Secret
      secretName: "Prod DB"    # vault item name (full name, case-insensitive)
      vault: "Kubernetes Secrets"  # optional per-entry override of defaultVault
    - key: API_KEY
      secretName: "My API Key" # uses defaultVault
```

This creates a `Secret` named `my-app-secrets` in `my-app` with `DATABASE_PASSWORD` and `API_KEY` populated from vault.

### Vault scoping

`defaultVault` and per-entry `vault` name a Vaultwarden **organization** (case-insensitive exact match). Per-entry `vault` overrides `defaultVault`. Behavior when a vault is set:

- Only items owned by that organization match — personal-vault items are excluded.
- If the item is not found in that organization, the sync **fails** (Ready=False, `status.lastSyncError` explains) — it never falls back to a same-named item in another vault.
- A vault name matching multiple organizations is an error; rename one to disambiguate.

When neither `vault` nor `defaultVault` is set, the item is matched by name across the whole account (personal vault + all organizations).

Either way, the name must be the item's full name, and it must be unique within the scope:
if several items match, the sync fails instead of picking one. Items in the trash are ignored.

### Restricting namespaces

By default, anyone who can create a `VaultwardenSecret` in any namespace can read everything the
operator's account can see. To limit that, set `vault.accessPolicy` in the Helm values:

```yaml
vault:
  accessPolicy:
    backup: ["Kubernetes - Common"]  # only this organization
    admin: ["*"]                     # whole account, including the personal vault
```

Once a policy is set, namespaces it doesn't list are denied. A namespace without `"*"` must set
`vault` or `defaultVault`. A denied sync fails with the reason in `status.lastSyncError`; a
`Secret` that was synced earlier is **not** deleted. Without Helm, set `VAULT_ACCESS_POLICY` to the
same map as JSON. The operator refuses to start if it is invalid.

### Managed Secret

The operator replaces the `Secret`'s data as a whole, so keys you remove from the CR, or add to the
`Secret` by hand, disappear. Labels and annotations set by others are kept; to set your own, see
[Labels, annotations, and type](#labels-annotations-and-type).

If a `Secret` with the same name already exists and doesn't belong to the CR, the sync fails. Set
`spec.adoptExistingSecret: true` to take it over: its data is replaced, and it is deleted along with
the CR. A `Secret` managed by another controller is never taken over.

### Labels, annotations, and type

`spec.target` sets the labels, annotations, and type of the managed `Secret`. For example, ArgoCD only
reads repository credentials from Secrets with a certain label:

```yaml
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: repo-my-app
  namespace: argocd
spec:
  target:
    labels:
      argocd.argoproj.io/secret-type: repository
  data:
    - key: url                 # https://git.example.com/me/my-app.git
      secretName: argocd-my-app
      field: uri
    - key: username
      secretName: argocd-my-app
      field: username
    - key: password            # read-only access token
      secretName: argocd-my-app
      field: password
```

The item's first URI must be the repository URL that the ArgoCD `Application` uses. ArgoCD assumes a Git
repository when the `Secret` has no `type` key.

**`target.labels` and `target.annotations`** are written on every sync. Removing one from the CR removes
it from the `Secret`; labels and annotations added by hand or by other controllers stay. The operator
records the keys it set in the `secrets.vaultwarden.io/applied-metadata` annotation, so leave that one
alone. `app.kubernetes.io/managed-by` belongs to the operator, and a CR that sets it fails. If Kubernetes
rejects a label or annotation, its error is in `status.lastSyncError` and the `Secret` is left unchanged.

**`target.type`** defaults to `Opaque`. The built-in types need certain keys in `spec.data`:

| Type | Required keys |
|---|---|
| `kubernetes.io/dockerconfigjson` | `.dockerconfigjson` |
| `kubernetes.io/dockercfg` | `.dockercfg` |
| `kubernetes.io/tls` | `tls.crt` and `tls.key` |
| `kubernetes.io/ssh-auth` | `ssh-privatekey` |
| `kubernetes.io/basic-auth` | `username` or `password` |

If a key is missing, the sync fails and the `Secret` is left unchanged.
`kubernetes.io/service-account-token` is not supported, because Kubernetes writes the data of those Secrets.

Kubernetes doesn't allow changing a Secret's type, so the operator **deletes and recreates** the `Secret`
when the type changes, and records it in `status.lastRecreation`. The `Secret` is missing for a moment in
between. Labels and annotations set by others are carried over. This also applies to a `Secret` taken over
with `adoptExistingSecret`: without `target.type`, it becomes `Opaque`.

> **Upgrading:** apply the new CRD before or together with the operator (a `helm upgrade` does both; the `helm.sh/resource-policy: keep` annotation only prevents deletion on uninstall). An old CRD schema silently prunes `secretName`, `vault`, `defaultVault`, `field`, `customField`, `adoptExistingSecret`, and `target`.

#### Upgrading to 1.0.1

- **Each installation is now one device in Vaultwarden.** Earlier versions logged in as a new device on
  every start, and Vaultwarden sent an email about each one. You get one last email after upgrading. The
  old `vaultwarden-operator` devices of the account are no longer used.

#### Upgrading to 1.0.0

- **The CRD is now `secrets.vaultwarden.io/v1`.** `v1alpha1` is still served, so existing manifests keep
  applying, but it is deprecated and will be removed in a future release. `kubectl` prints a warning
  when you use it. Change `apiVersion` to `secrets.vaultwarden.io/v1` in your manifests and GitOps repos.
- **The `vaultwardenSecret` alias is gone; use `secretName`.** At startup, the operator rewrites
  existing resources that still use it, moving the value to `secretName` (when both are set,
  `secretName` already won and the alias is just removed). Each rewritten resource is logged. If one
  can't be rewritten, the operator exits with an error that names it, and tries again on restart. If you
  then apply a manifest that still uses `vaultwardenSecret`, it is rejected with
  `vaultwardenSecret was removed in 1.0; rename it to secretName`, so update those manifests too.
  Otherwise a GitOps tool keeps failing to sync them.
- **You can't simply go back to a 0.x release.** The cluster stores resources as `v1` from now on, and
  Kubernetes rejects the CRD of older releases, which doesn't have that version. See
  [Rolling back from 1.0.0](#rolling-back-from-100).
- **Kubernetes 1.25 or newer is required.** The rejection above relies on CEL validation rules.
- Apply the new CRD before or together with the operator, as for every upgrade (`helm upgrade` does both).

#### Rolling back from 1.0.0

Stay on the 1.0 chart, which keeps its CRD, and run the 0.6.0 image:

```sh
helm upgrade vaultwarden-operator vaultwarden-operator/vaultwarden-operator \
  --namespace vaultwarden-operator-system --version 1.0.1 --reuse-values --set image.tag=0.6.0
```

Existing Secrets stay as they are and keep syncing. But 0.6.0 doesn't watch Secrets that 1.0 has
updated: if one is deleted or edited, it is only restored at the next `syncInterval` (5 minutes by
default). To restore it right away, [force a sync](#force-refresh).

To return to 1.0, remove the `image.tag` override.

#### Upgrading to 0.5.0

Check your existing resources for these breaking changes. An affected CR goes `Ready=false` with the
reason in `status.lastSyncError`, and its current `Secret` stays as it is.

- **Full item names only.** Partial matches no longer work; use the item's full name.
- **Names must be unique in scope.** Rename duplicates, or set `vault` to pick an organization.
- **Other custom fields need `customField`.** An entry without `field` or `customField` still falls back
  from the password to the well-known custom fields and then the notes, but no longer to an arbitrary
  custom field.
- **Items with no usable value fail** instead of syncing an empty string.
- **Existing Secrets aren't overwritten** unless the CR owns them or sets `adoptExistingSecret`.
- **Extra keys are removed** from managed Secrets, including ones added by hand.
- **Trashed items are ignored.** Restore the item if a CR still needs it.

### Vault cache refresh

Reconciles never hit Vaultwarden directly — they read an in-memory cache that is
re-synced in the background. Two intervals control this, both set as environment
variables on the operator (see `vault.cacheRefreshInterval` / `vault.minRefreshInterval`
in the Helm chart's `values.yaml`):

- `VAULT_CACHE_REFRESH_INTERVAL` (default `5m`) — how often the whole vault is
  re-fetched in the background. This is independent of each CR's own `syncInterval`,
  which only controls how often the *already-cached* data is re-applied to the
  managed `Secret`.
- `VAULT_CACHE_MIN_REFRESH_INTERVAL` (default `30s`) — when a lookup misses (the item
  isn't in the cache, or names a vault the cache doesn't know about yet), the operator
  triggers one on-demand re-sync and retries before failing, so a just-created or
  just-moved item can become visible in seconds rather than waiting for the next
  background refresh. This cooldown caps how often that on-demand refresh can fire,
  so a batch of CRs failing at once collapses into a single extra `/api/sync` call.

A vault name matching multiple organizations (`VaultAmbiguous`) is a naming conflict,
not staleness, so it fails immediately without triggering a refresh. The same goes for duplicate item names.

### Force refresh

To re-sync a secret right now — e.g. just after rotating a value in Vaultwarden — annotate
its `VaultwardenSecret`:

```sh
kubectl annotate vws my-secret secrets.vaultwarden.io/force-sync=1

# or everything in a namespace
kubectl annotate vws -n my-namespace --all secrets.vaultwarden.io/force-sync=1
```

The operator re-fetches the vault from Vaultwarden (bypassing both the cache and the
`VAULT_CACHE_MIN_REFRESH_INTERVAL` cooldown), rewrites the managed `Secret`, updates
`status`, and then **removes the annotation** — so the exact same command works again next
time, with no `--overwrite` and no unique value needed (the value is ignored). Annotating
many CRs at once collapses into a single `/api/sync` call. If the forced refresh fails, the
CR goes `Ready=false` with the reason in `status.lastSyncError`.

### Choosing which value to read

Each entry reads one value from its item. This lets one item hold a whole set of related values,
such as S3 credentials:

```yaml
data:
  - key: AWS_ACCESS_KEY_ID
    secretName: rustfs-k8up
    field: username
  - key: AWS_SECRET_ACCESS_KEY
    secretName: rustfs-k8up
    field: password
  - key: S3_ENDPOINT
    secretName: rustfs-k8up
    field: uri
  - key: S3_BUCKET
    secretName: rustfs-k8up
    customField: bucket
```

| Setting | Reads |
|---|---|
| `field: password` | Login password |
| `field: username` | Login username |
| `field: uri` | The item's first URI |
| `field: notes` | Notes, including line breaks |
| `customField: <name>` | The custom field with exactly that name (case-sensitive) |

`field` and `customField` can't be combined. Neither falls back to another value: if the selected one
is missing or empty, the sync **fails** (Ready=False, `status.lastSyncError` explains) and the managed
`Secret` is left unchanged. Duplicate custom field names and Bitwarden's "linked" fields also fail.

With neither set, the entry uses the first of these that isn't empty:

1. The login password
2. A custom field named `value`, `secret`, `api_key`, `apikey`, or `token`
3. The notes

If none of them has a value, the sync fails. Any other custom field needs `customField`.

## Monitoring

If Vaultwarden becomes unreachable, or its password changes, the operator keeps syncing from its
last copy of the vault. Existing resources **stay `Ready`**, but changes in Vaultwarden no longer
arrive. Only the metrics and the operator's log show this, so alert on the metrics.

`/metrics` on port 8081 serves Prometheus metrics. They include the names and namespaces of your
`VaultwardenSecret`s, but no vault data. Only the leader reports more than the first one:

| Metric | Meaning |
|---|---|
| `vaultwarden_operator_leader` | 1 on the leader, 0 on standby replicas |
| `vaultwarden_operator_vault_last_refresh_timestamp_seconds` | Last successful fetch from Vaultwarden |
| `vaultwarden_operator_vault_refresh_interval_seconds` | Configured background fetch interval |
| `vaultwarden_operator_vault_refresh_failures_total` | Failed fetches from Vaultwarden |
| `vaultwarden_operator_syncs_total{result}` | Syncs by result: `success` or `error` |
| `vaultwarden_operator_secret_ready{namespace,name}` | Whether the last sync of this resource succeeded |
| `vaultwarden_operator_secret_last_success_timestamp_seconds{namespace,name}` | Last successful sync since this leader started |

Useful alert expressions:

```promql
# The copy of the vault is stale.
time() - vaultwarden_operator_vault_last_refresh_timestamp_seconds
  > 3 * vaultwarden_operator_vault_refresh_interval_seconds

# A resource doesn't sync.
vaultwarden_operator_secret_ready == 0

# No replica is running as leader.
absent(vaultwarden_operator_leader == 1)
```

The operator also publishes Kubernetes Events on a `VaultwardenSecret` when its sync starts failing,
fails for a different reason, or recovers. `kubectl describe vws <name>` shows them.

## Install via Helm

The easiest way to deploy the operator is via the Helm chart published on GitHub Pages.

```sh
helm repo add vaultwarden-operator https://jordanruthe.github.io/vaultwarden-operator
helm repo update

# Create credentials Secret first (see below), then:
helm install vaultwarden-operator vaultwarden-operator/vaultwarden-operator \
  --namespace vaultwarden-operator-system \
  --create-namespace
```

See [`charts/vaultwarden-operator/README.md`](charts/vaultwarden-operator/README.md) for the full values reference.

## Deployment (raw manifests)

### 1. Install the CRD

```sh
kubectl apply -f config/crd/vaultwardensecret.yaml
```

### 2. Create the credentials Secret

```sh
kubectl create namespace vaultwarden-operator-system

kubectl create secret generic vaultwarden-operator-credentials \
  --namespace vaultwarden-operator-system \
  --from-literal=VAULTWARDEN_URL=https://vault.example.com \
  --from-literal=VAULTWARDEN_EMAIL=operator@example.com \
  --from-literal=VAULTWARDEN_PASSWORD=supersecret
```

For API-key auth (bypasses 2FA), also add `VAULTWARDEN_CLIENT_ID` and `VAULTWARDEN_CLIENT_SECRET` to the above Secret. The manifest references them as optional keys, so they are used automatically when present; the operator logs `using API-key (client_credentials) grant` at startup.

### 3. Apply RBAC and Deployment

```sh
kubectl apply -f config/rbac/
kubectl apply -f config/manager/
```

### 4. Apply VaultwardenSecret resources

```sh
kubectl apply -f your-vaultwardensecret.yaml
```

## Environment variables

| Variable | Required | Description |
|---|---|---|
| `VAULTWARDEN_URL` | ✅ | Base URL of your Vaultwarden instance |
| `VAULTWARDEN_EMAIL` | ✅ | Login email |
| `VAULTWARDEN_PASSWORD` | ✅ | Login password |
| `VAULTWARDEN_CLIENT_ID` | ❌ | API key client ID (bypasses 2FA) |
| `VAULTWARDEN_CLIENT_SECRET` | ❌ | API key client secret (bypasses 2FA) |
| `VAULT_ACCESS_POLICY` | ❌ | JSON map of namespace to allowed organizations (see [Restricting namespaces](#restricting-namespaces)) |
| `RUST_LOG` | ❌ | Log level (default: `info`) |

## Development

```sh
# Run tests (crypto unit tests are the primary correctness gate)
cargo test

# Generate the CRD YAML
cargo run --bin crdgen > config/crd/vaultwardensecret.yaml

# Run locally against a cluster (uses in-cluster or ~/.kube/config)
VAULTWARDEN_URL=... VAULTWARDEN_EMAIL=... VAULTWARDEN_PASSWORD=... cargo run

# Lint
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## Architecture

```
src/
  main.rs          Startup: env config, vault init, spawn tasks, run controller
  crd.rs           VaultwardenSecret CRD types (kube-derive + schemars)
  controller.rs    Reconciler: finalizer, vault fetch, Secret ownership + write, status
  policy.rs        Namespace -> vault access policy
  health.rs        /healthz, /readyz, and /metrics HTTP server on :8081
  leader.rs        Leader election with a Lease
  metrics.rs       Prometheus metrics
  migrate.rs       Startup migration of pre-1.0 resources
  vault/
    mod.rs         VaultClient: shared session, cached vault, fetch_secrets()
    auth.rs        Prelogin, password/API-key grants, token refresh
    crypto.rs      Bitwarden CipherString, AES-CBC+HMAC, PBKDF2/Argon2id, HKDF, RSA
    sync.rs        /api/sync model, org-key decrypt, find_item/extract_value
  crdgen.rs        Binary: prints CRD YAML to stdout
```

## Notes

- **Leader election** — you can run several replicas for high availability. One is active; the others take over if it goes away.
- **All-or-nothing fetch** — if any vault item listed in a CR is not found, the entire sync fails and no partial Secret is written.
- **Vault cache** — the decrypted vault is refreshed in the background every 5 minutes. Reconciles read from this cache (no per-reconcile HTTP sync).
- **TLS** — Vaultwarden's certificate is checked against the CA certificates in the image. For a private CA, mount a bundle and point `SSL_CERT_FILE` at it.
- The operator does **not** expose vault data over HTTP — the server on `:8081` has only `/healthz`, `/readyz`, and `/metrics`.

## License

[MIT](LICENSE)
