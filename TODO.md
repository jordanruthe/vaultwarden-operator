# Roadmap to 1.0

Tick items off as they land. An item is done when it has unit tests, README docs and,
where behavior is visible in a cluster, e2e coverage.

## 0.5.0: explicit sources and safer syncing

Sources:

- [x] `field: username` / `field: password` per data entry, with no fallback
- [x] `field: notes` and `field: uri` (first URI of the item)
- [x] `customField: <name>` for custom fields: case-sensitive exact name; mutually
      exclusive with `field`; missing, empty, duplicate or "linked" fields fail the sync

Safety:

- [x] Removed or renamed keys disappear from the managed Secret: its `data` is replaced as a
      whole, whichever operator version wrote it
- [x] Never overwrite a Secret the CR doesn't own; fail with a clear status unless
      `spec.adoptExistingSecret` is set
- [x] **Breaking:** exact (case-insensitive) item name matching; partial matching is
      removed. Several items with the same name in scope is an error.
- [x] With neither `field` nor `customField` set, the fallback stays: password, well-known
      custom fields, notes. **Breaking:** it no longer ends with an arbitrary custom field,
      and an item with no usable value fails the sync instead of writing an empty string.
- [x] Trashed items are ignored (they would otherwise make names ambiguous)
- [x] Operator-level policy (`vault.accessPolicy`) for which namespaces may read which vaults (organizations),
      including the personal vault and unscoped lookups. No policy configured = allow all
      (as today); once one is configured, unlisted namespaces are denied.

Target Secret (`spec.target`):

Motivating case: an ArgoCD repository credential. ArgoCD only reads Secrets labelled
`argocd.argoproj.io/secret-type: repository` (or `repo-creds`), so today the token has to be
created by hand with kubectl instead of coming from Vaultwarden. With this, one CR does it:

```yaml
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: repo-lugnote
  namespace: argocd
spec:
  target:
    labels:
      argocd.argoproj.io/secret-type: repository
  data:
    - key: url                 # https://git.home.shdw.pw/jordan/LugNote.git
      secretName: argocd-gitea-lugnote
      field: uri
    - key: username
      secretName: argocd-gitea-lugnote
      field: username
    - key: password            # read-only Gitea token
      secretName: argocd-gitea-lugnote
      field: password
```

(ArgoCD defaults a repository's `type` key to `git`, so no literal value is needed.)

- [x] `spec.target.labels` and `spec.target.annotations`: maps written onto the managed
      Secret on create and every sync
  - The operator owns exactly the keys it set: a key removed from the CR is removed from the
    Secret, while labels and annotations added by hand or by other controllers stay (as
    `plan_secret` keeps them today). Needs a record of what was applied last, e.g. an
    annotation listing the managed keys, or server-side apply with the operator's field
    manager.
  - The operator's own managed-by label can't be overridden; a CR that tries fails
    validation with a clear status.
  - Invalid label/annotation keys or values (API server rules) fail the sync with the
    API error in `status.lastSyncError`, not a crash loop.
  - Changing only labels/annotations triggers a sync (`plan_secret` already compares
    metadata, so this should fall out; cover it with a test).
- [x] `spec.target.type`: the Secret `type` (default `Opaque`, as now). Secret types are
      immutable, so a change means delete and recreate; report that in status. Validate
      that the data keys satisfy the type (e.g. `kubernetes.io/dockerconfigjson` needs
      `.dockerconfigjson`, `kubernetes.io/tls` needs `tls.crt` and `tls.key`) before
      touching the Secret.
- [x] Adoption (`adoptExistingSecret`, new in this release) applies `target` to the adopted Secret too
- [x] README: a `target` section with the ArgoCD repository example above
- [x] e2e: a CR with `target.labels`, then edit and remove a label and check that a
      hand-added label survives; a `type` change recreates the Secret

Release:

- [x] Version bump to 0.5.0 (`Cargo.toml`, `Cargo.lock`, `Chart.yaml`)
- [x] README upgrade notes for every breaking change above
- [x] CRD regenerated and the Helm copy in `charts/vaultwarden-operator/templates/crd.yaml` synced
- [x] Full `scripts/e2e-test.sh` run passes (without `--fast`)

## 1.0.0: stable API

- [x] Run 0.5.x for a while before freezing the API
- [x] Graduate the CRD from `v1alpha1` to `v1`, with a migration path for existing CRs:
      `v1` is the storage version, and `v1alpha1` is still served but deprecated
- [x] Drop the deprecated `vaultwardenSecret` alias: the operator migrates existing CRs at startup,
      and a CEL rule on `v1alpha1` rejects new writes that use it
- [x] Version bump to 1.0.0, CRD regenerated, Helm copy synced, `kubeVersion` raised to 1.25

- [x] Prometheus metrics: failed syncs, last successful sync, vault cache age
- [x] Kubernetes Events for sync failures
- [x] Dependency audit in CI
- [x] Log in to Vaultwarden 1.38, which requires a client version header
- [x] Accounts with V2 encryption (default for new accounts since Vaultwarden 1.38): COSE keys,
      encryption type 7 and blob-encrypted items, in `src/vault/cose.rs`
- [x] Full `scripts/e2e-test.sh` run passes (without `--fast`)

## Future

- [ ] V2 encryption: organization keys shared through the newer ML-KEM key pairs. The web
      vault of Vaultwarden 1.38.0 still creates RSA key pairs.
- [ ] Remove `v1alpha1` (no release chosen yet). Before that, run a storage migration so every
      CR is rewritten as `v1`, and trim the CRD's `status.storedVersions` to `["v1"]`.
      The startup alias migration in `src/migrate.rs` can go at the same time.

Not planned: templating, writing back to Vaultwarden.
