#!/usr/bin/env bash
# End-to-end test: builds the operator image, spins up an ephemeral kind
# cluster with a throwaway Vaultwarden, deploys the real Helm chart in HA
# (replicaCount=2), and verifies:
#   1. the happy path (reconcile produces the expected Secret) using
#      password auth (VAULTWARDEN_EMAIL/PASSWORD), covering `secretName` plus
#      `field: username` / `field: password` selection from one item
#   1a. the 1.0 upgrade: CRs created under the v0.6.0 CRD with the removed
#      `vaultwardenSecret` alias are migrated to `secretName` at startup and
#      sync; the deprecated v1alpha1 API still serves plain CRs (with a
#      deprecation warning) and rejects new writes that use the alias
#   2. vault (organization) scoping: an org and a same-named personal item
#      with different values are seeded; a CR using `defaultVault`
#      (case-insensitively) and a per-entry `vault` override must resolve the
#      org copy, and a CR scoped to a nonexistent vault must fail its sync
#      (Ready=false, lastSyncError set, no Secret written)
#   3. status.lastSyncError actually clears once a previously-failing CR
#      starts succeeding, rather than sticking around forever (regression
#      test for a JSON-merge-patch bug)
#   4. refresh-on-miss: a CR referencing a not-yet-existing vault item fails,
#      then becomes ready shortly after the item is created -- without
#      waiting for the ~5min background cache refresh
#   5. force-sync: annotating a CR with secrets.vaultwarden.io/force-sync makes
#      a rotated vault value land in seconds (bypassing the vault cache), and
#      the operator removes the annotation so the same command is repeatable
#   6. leader failover (killing the leader hands off within the lease TTL and
#      reconciliation resumes under the new leader)
#   7. API-key auth: fetches a personal API key for the test account and
#      restarts the operator with VAULTWARDEN_CLIENT_ID/CLIENT_SECRET wired
#      in (the chart picks them up from the credentials Secret), confirming it still
#      authenticates and reconciles
#   8. the RBAC-gap failure mode: if the `leases` ClusterRole rule is missing,
#      every pod passes health probes but never reconciles (silent stall) --
#      this documents the symptom to watch for if RBAC lags the image during
#      a real rollout.
#
#   9. value sources (`notes`, `uri`, `customField`), full-name matching, removal of
#      keys dropped from the CR, and refusing/adopting a pre-existing Secret
#  10. `spec.target`: an ArgoCD repository credential, adding/editing/removing labels
#      and annotations while hand-added ones survive, rejected labels, recreating the
#      Secret on a type change, and applying the target to an adopted Secret
#  11. the namespace access policy: an unscoped CR is denied, an allowed one syncs
#  12. monitoring: /metrics on the leader and a standby, and Events for a sync that
#      fails and recovers
#  13. the NetworkPolicy: everything above runs with it enabled (plus port 80 for the
#      throwaway Vaultwarden), and a port it doesn't list is blocked
#  14. V2 encryption: a second account, created on the new Vaultwarden, is used for
#      password and API-key login and for syncing personal and organization items
#
# Nothing here touches any real/production cluster or Vaultwarden instance;
# everything is created in and torn down with a dedicated kind cluster.
#
# Usage: scripts/e2e-test.sh [--keep] [--skip-cargo] [--skip-rbac-negative] [--skip-api-key] [--fast]
#   --keep               Don't delete the kind cluster / helm release on exit (debugging).
#   --skip-cargo         Skip `cargo fmt/clippy/test` (assume already run).
#   --skip-rbac-negative Skip the negative RBAC test (step 4 above).
#   --skip-api-key       Skip the API-key auth test (step 3 above).
#   --fast               Skip the ~5min wait that verifies reconciliation resumes
#                         after failover (still verifies the lease changes hands).
#
# Requires: docker, kubectl, helm, node/npm, python3, openssl, go (to install kind).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
E2E_DIR="$ROOT_DIR/scripts/e2e"
CLUSTER_NAME="vwo-e2e"
IMAGE_TAG="vaultwarden-operator:e2e"
TEST_EMAIL="test@example.com"
TEST_NAME="Test User"
TEST_PASSWORD="CorrectHorseBatteryStaple1!"
# Created on VAULTWARDEN_NEW, so it uses V2 encryption. Same password.
V2_EMAIL="v2@example.com"
ORG_NAME="Kubernetes Secrets"
# The account is created on the older version and the server then upgraded, as existing
# installations do. It keeps the previous encryption; see V2_EMAIL for the new one.
VAULTWARDEN_OLD="vaultwarden/server:1.37.5"
VAULTWARDEN_NEW="vaultwarden/server:1.38.0"

# Dynamically allocated (not hardcoded) so this doesn't collide with an
# unrelated service already bound to a fixed port on a shared dev machine --
# a fixed 8443 once silently lost a bind race to an unrelated kind cluster's
# published port, and the readiness check below happily "passed"
# against that other service instead of ours, producing baffling connection
# errors much later in the browser-driven registration step.
free_port() {
  python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'
}
VW_HTTP_PORT="$(free_port)"
TLS_PROXY_PORT="$(free_port)"

KEEP=false
SKIP_CARGO=false
SKIP_RBAC_NEGATIVE=false
SKIP_API_KEY=false
FAST=false
for arg in "$@"; do
  case "$arg" in
    --keep) KEEP=true ;;
    --skip-cargo) SKIP_CARGO=true ;;
    --skip-rbac-negative) SKIP_RBAC_NEGATIVE=true ;;
    --skip-api-key) SKIP_API_KEY=true ;;
    --fast) FAST=true ;;
    *) echo "unknown argument: $arg" >&2; exit 1 ;;
  esac
done

WORKDIR="$(mktemp -d)"
# Keep the kubectl context and the Bitwarden CLI login of whoever runs this untouched.
export KUBECONFIG="$WORKDIR/kubeconfig"
export BITWARDENCLI_APPDATA_DIR="$WORKDIR/bw"
mkdir -p "$BITWARDENCLI_APPDATA_DIR"
PORT_FORWARD_PID=""
TLS_PROXY_PID=""

log()  { printf '\n\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mWARN:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31mFATAL:\033[0m %s\n' "$*" >&2; exit 1; }

cleanup() {
  local status=$?
  set +e
  if [ "$status" -ne 0 ] && [ -s "$KUBECONFIG" ]; then
    log "Failed; state of the operator:"
    kubectl get pods -A
    kubectl get vaultwardensecrets -A -o wide
    kubectl -n vwo logs -l app.kubernetes.io/instance=vwo --prefix --tail=60
    kubectl -n vwo logs -l app.kubernetes.io/instance=vwo --prefix --tail=30 --previous 2>/dev/null
  fi
  [ -n "$PORT_FORWARD_PID" ] && kill "$PORT_FORWARD_PID" 2>/dev/null
  [ -n "$TLS_PROXY_PID" ] && kill "$TLS_PROXY_PID" 2>/dev/null
  if [ "$KEEP" = false ]; then
    log "Tearing down kind cluster '$CLUSTER_NAME'"
    "$KIND" delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1
  else
    warn "Leaving kind cluster '$CLUSTER_NAME' running (--keep). Delete with: kind delete cluster --name $CLUSTER_NAME"
  fi
  if [ "$KEEP" = false ]; then
    rm -rf "$WORKDIR"
  else
    warn "Reach the cluster with: export KUBECONFIG=$KUBECONFIG (delete $WORKDIR when done)"
  fi
  exit "$status"
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# Step: prerequisites
# ---------------------------------------------------------------------------
step_prereqs() {
  log "Checking prerequisites"
  for bin in docker kubectl helm node npm python3 openssl; do
    command -v "$bin" >/dev/null 2>&1 || die "'$bin' is required but not found on PATH"
  done
  docker info >/dev/null 2>&1 || die "docker is not usable (daemon not running / no permission)"

  if command -v kind >/dev/null 2>&1; then
    KIND="kind"
  elif [ -x "$(go env GOPATH 2>/dev/null)/bin/kind" ]; then
    KIND="$(go env GOPATH)/bin/kind"
  else
    command -v go >/dev/null 2>&1 || die "'kind' not found and 'go' unavailable to install it"
    log "Installing kind via 'go install' (session-local, not added to shell profile)"
    go install sigs.k8s.io/kind@v0.27.0
    KIND="$(go env GOPATH)/bin/kind"
  fi

  log "Installing e2e Node helper dependencies"
  (cd "$E2E_DIR" && npm install --no-audit --no-fund >/dev/null)
  # Includes the Bitwarden CLI: Vaultwarden rejects versions that are too old, such as a
  # globally installed one may be.
  export PATH="$E2E_DIR/node_modules/.bin:$PATH"
  (cd "$E2E_DIR" && npx --yes playwright install chromium >/dev/null)
}

# ---------------------------------------------------------------------------
# Step: offline checks (mirrors CI)
# ---------------------------------------------------------------------------
step_cargo_checks() {
  [ "$SKIP_CARGO" = true ] && { warn "Skipping cargo fmt/clippy/test (--skip-cargo)"; return; }
  log "cargo fmt --check"
  (cd "$ROOT_DIR" && cargo fmt --all --check)
  log "cargo clippy"
  (cd "$ROOT_DIR" && cargo clippy --all-targets --all-features -- -D warnings)
  log "cargo test"
  (cd "$ROOT_DIR" && cargo test --all-features)
}

# ---------------------------------------------------------------------------
# Step: ephemeral cluster + image
# ---------------------------------------------------------------------------
step_cluster_and_image() {
  log "Creating kind cluster '$CLUSTER_NAME'"
  "$KIND" create cluster --name "$CLUSTER_NAME"

  log "Building operator image ($IMAGE_TAG)"
  docker build -t "$IMAGE_TAG" "$ROOT_DIR"

  log "Loading image into kind"
  "$KIND" load docker-image "$IMAGE_TAG" --name "$CLUSTER_NAME"
}

# Forwards VW_HTTP_PORT to the current Vaultwarden pod, replacing an earlier forward.
port_forward_vaultwarden() {
  log "Port-forwarding Vaultwarden locally"
  if [ -n "$PORT_FORWARD_PID" ]; then
    kill "$PORT_FORWARD_PID" 2>/dev/null || true
    wait "$PORT_FORWARD_PID" 2>/dev/null || true
  fi
  kubectl -n vw port-forward svc/vaultwarden "${VW_HTTP_PORT}:80" >"$WORKDIR/port-forward.log" 2>&1 &
  PORT_FORWARD_PID=$!
  local vw_ready=false
  for _ in $(seq 1 45); do
    curl -sf "http://127.0.0.1:${VW_HTTP_PORT}/" >/dev/null 2>&1 && { vw_ready=true; break; }
    kill -0 "$PORT_FORWARD_PID" 2>/dev/null || die "port-forward to vaultwarden died; log:
$(cat "$WORKDIR/port-forward.log")"
    sleep 1
  done
  [ "$vw_ready" = true ] || die "vaultwarden not reachable via port-forward after 45s; log:
$(cat "$WORKDIR/port-forward.log")"
}

# ---------------------------------------------------------------------------
# Step: throwaway Vaultwarden + seed a test item
# ---------------------------------------------------------------------------
step_vaultwarden() {
  log "Deploying throwaway Vaultwarden (namespace vw)"
  kubectl create namespace vw --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl apply -n vw -f - >/dev/null <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: data
  namespace: vw
spec:
  accessModes: [ReadWriteOnce]
  resources: { requests: { storage: 1Gi } }
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: vaultwarden
  namespace: vw
spec:
  replicas: 1
  strategy: { type: Recreate }
  selector:
    matchLabels: { app: vaultwarden }
  template:
    metadata:
      labels: { app: vaultwarden }
    spec:
      containers:
        - name: vaultwarden
          image: $VAULTWARDEN_OLD
          env:
            - { name: SIGNUPS_ALLOWED, value: "true" }
            - { name: WEBSOCKET_ENABLED, value: "false" }
          ports:
            - containerPort: 80
          readinessProbe: { httpGet: { path: /alive, port: 80 }, periodSeconds: 1 }
          volumeMounts:
            - { name: data, mountPath: /data }
      volumes:
        - { name: data, persistentVolumeClaim: { claimName: data } }
---
apiVersion: v1
kind: Service
metadata:
  name: vaultwarden
  namespace: vw
spec:
  selector: { app: vaultwarden }
  ports:
    - { port: 80, targetPort: 80 }
EOF
  kubectl -n vw rollout status deployment/vaultwarden --timeout=120s

  port_forward_vaultwarden

  # The web vault signup flow refuses plain HTTP even on loopback, so front
  # the throwaway instance with a self-signed TLS proxy purely to satisfy it.
  log "Starting local TLS proxy for registration"
  openssl req -x509 -newkey rsa:2048 -keyout "$WORKDIR/key.pem" -out "$WORKDIR/cert.pem" \
    -days 1 -nodes -subj "/CN=127.0.0.1" >/dev/null 2>&1
  node "$E2E_DIR/tlsproxy.js" "$WORKDIR/cert.pem" "$WORKDIR/key.pem" "$TLS_PROXY_PORT" \
    "http://127.0.0.1:${VW_HTTP_PORT}" >"$WORKDIR/tlsproxy.log" 2>&1 &
  TLS_PROXY_PID=$!
  local tls_ready=false
  for _ in $(seq 1 45); do
    curl -sfk "https://127.0.0.1:${TLS_PROXY_PORT}/" >/dev/null 2>&1 && { tls_ready=true; break; }
    kill -0 "$TLS_PROXY_PID" 2>/dev/null || die "TLS proxy died; log:
$(cat "$WORKDIR/tlsproxy.log")"
    sleep 1
  done
  [ "$tls_ready" = true ] || die "TLS proxy not reachable after 45s; log:
$(cat "$WORKDIR/tlsproxy.log")"

  log "Registering throwaway test account"
  node "$E2E_DIR/register.js" "https://127.0.0.1:${TLS_PROXY_PORT}" "$TEST_EMAIL" "$TEST_NAME" "$TEST_PASSWORD"

  log "Seeding a test vault item via bw CLI"
  bw logout >/dev/null 2>&1 || true
  bw config server "https://127.0.0.1:${TLS_PROXY_PORT}" >/dev/null
  # NODE_TLS_REJECT_UNAUTHORIZED=0 only trusts our own throwaway loopback
  # proxy's self-signed cert for this session; never used against a real server.
  BW_SESSION="$(NODE_TLS_REJECT_UNAUTHORIZED=0 bw login "$TEST_EMAIL" "$TEST_PASSWORD" --raw)"
  export BW_SESSION
  NODE_TLS_REJECT_UNAUTHORIZED=0 bw sync >/dev/null
  local item_json="$WORKDIR/item.json"
  cat >"$item_json" <<EOF
{"organizationId":null,"folderId":null,"type":1,"name":"test-secret","notes":null,"favorite":false,"reprompt":0,"login":{"username":"myuser","password":"s3cr3t-value-123","totp":null,"uris":[]},"fields":[],"passwordHistory":[]}
EOF
  local encoded
  encoded="$(NODE_TLS_REJECT_UNAUTHORIZED=0 bw encode <"$item_json")"
  NODE_TLS_REJECT_UNAUTHORIZED=0 bw create item "$encoded" >/dev/null
  ITEM_ID="$(NODE_TLS_REJECT_UNAUTHORIZED=0 bw list items --search test-secret | python3 -c 'import json,sys;print(json.load(sys.stdin)[0]["id"])')"

  # -- Vault (organization) scoping fixtures ---------------------------------
  # Create an organization and seed the SAME item name into both the org and
  # the personal vault with different values, so the scoped test can prove the
  # operator picks the org copy and never falls back across vaults.
  log "Creating organization '$ORG_NAME' via web vault"
  node "$E2E_DIR/create-org.js" "https://127.0.0.1:${TLS_PROXY_PORT}" "$TEST_EMAIL" "$TEST_PASSWORD" "$ORG_NAME"

  log "Seeding org-scoped and colliding personal vault items"
  NODE_TLS_REJECT_UNAUTHORIZED=0 bw sync >/dev/null
  local org_id coll_id
  org_id="$(NODE_TLS_REJECT_UNAUTHORIZED=0 bw list organizations \
    | python3 -c 'import json,sys;orgs=json.load(sys.stdin);print(next(o["id"] for o in orgs if o["name"]=="'"$ORG_NAME"'"))')"
  coll_id="$(NODE_TLS_REJECT_UNAUTHORIZED=0 bw list org-collections --organizationid "$org_id" \
    | python3 -c 'import json,sys;print(json.load(sys.stdin)[0]["id"])')"

  cat >"$item_json" <<EOF
{"organizationId":"$org_id","collectionIds":["$coll_id"],"folderId":null,"type":1,"name":"scoped-secret","notes":null,"favorite":false,"reprompt":0,"login":{"username":"orguser","password":"org-value-999","totp":null,"uris":[]},"fields":[],"passwordHistory":[]}
EOF
  encoded="$(NODE_TLS_REJECT_UNAUTHORIZED=0 bw encode <"$item_json")"
  NODE_TLS_REJECT_UNAUTHORIZED=0 bw create item "$encoded" >/dev/null

  cat >"$item_json" <<EOF
{"organizationId":null,"folderId":null,"type":1,"name":"scoped-secret","notes":null,"favorite":false,"reprompt":0,"login":{"username":"personaluser","password":"personal-value-111","totp":null,"uris":[]},"fields":[],"passwordHistory":[]}
EOF
  encoded="$(NODE_TLS_REJECT_UNAUTHORIZED=0 bw encode <"$item_json")"
  NODE_TLS_REJECT_UNAUTHORIZED=0 bw create item "$encoded" >/dev/null
}

# ---------------------------------------------------------------------------
# Step: upgrade Vaultwarden, keeping the account and items seeded above
# ---------------------------------------------------------------------------
step_upgrade_vaultwarden() {
  log "Upgrading Vaultwarden to $VAULTWARDEN_NEW"
  kubectl -n vw set image deployment/vaultwarden vaultwarden="$VAULTWARDEN_NEW" >/dev/null
  kubectl -n vw rollout status deployment/vaultwarden --timeout=180s
  port_forward_vaultwarden
}

# ---------------------------------------------------------------------------
# Step: deploy operator via the real Helm chart (HA)
# ---------------------------------------------------------------------------
step_deploy_operator() {
  log "Installing operator via Helm chart (replicaCount=2)"
  kubectl create namespace vwo --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl -n vwo create secret generic vaultwarden-operator-credentials \
    --from-literal=VAULTWARDEN_URL="http://vaultwarden.vw.svc.cluster.local" \
    --from-literal=VAULTWARDEN_EMAIL="$TEST_EMAIL" \
    --from-literal=VAULTWARDEN_PASSWORD="$TEST_PASSWORD" \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null

  seed_legacy_crs

  helm upgrade --install vwo "$ROOT_DIR/charts/vaultwarden-operator" \
    --namespace vwo \
    --set image.repository="${IMAGE_TAG%%:*}" \
    --set image.tag="${IMAGE_TAG##*:}" \
    --set image.pullPolicy=IfNotPresent \
    --set replicaCount=2 \
    --set-json 'networkPolicy.egressPorts=[{"port":53,"protocol":"UDP"},{"port":53,"protocol":"TCP"},{"port":80,"protocol":"TCP"},{"port":6443,"protocol":"TCP"}]' \
    --wait --timeout=120s

  log "Applying test VaultwardenSecret CR"
  kubectl apply -n app-test -f - >/dev/null <<'EOF'
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: test-secret
  namespace: app-test
spec:
  syncInterval: "5m"
  data:
    - key: password
      secretName: test-secret
    # One vault item supplying both halves of a credential pair.
    - key: field_username
      secretName: test-secret
      field: username
    - key: field_password
      secretName: test-secret
      field: password
EOF
}

# ---------------------------------------------------------------------------
# Step: verify happy path
# ---------------------------------------------------------------------------
step_verify_happy_path() {
  log "Verifying happy path"
  # Allow for leader election, vault login, and the startup migration.
  for _ in $(seq 1 60); do
    [ "$(kubectl -n app-test get vaultwardensecret test-secret -o jsonpath='{.status.ready}' 2>/dev/null)" = "true" ] && break
    sleep 1
  done

  local holder value
  holder="$(kubectl -n vwo get lease vaultwarden-operator-leader -o jsonpath='{.spec.holderIdentity}')"
  [ -n "$holder" ] || die "no lease holder found"
  log "lease held by: $holder"

  local ready
  ready="$(kubectl -n app-test get vaultwardensecret test-secret -o jsonpath='{.status.ready}')"
  [ "$ready" = "true" ] || die "VaultwardenSecret status.ready != true (got: $ready)"

  value="$(kubectl -n app-test get secret test-secret -o jsonpath='{.data.password}' | base64 -d)"
  [ "$value" = "s3cr3t-value-123" ] || die "unexpected secret value: $value"

  # Explicit `field` selection reads both login fields of the same item.
  value="$(kubectl -n app-test get secret test-secret -o jsonpath='{.data.field_username}' | base64 -d)"
  [ "$value" = "myuser" ] || die "unexpected value for field: username: $value"
  value="$(kubectl -n app-test get secret test-secret -o jsonpath='{.data.field_password}' | base64 -d)"
  [ "$value" = "s3cr3t-value-123" ] || die "unexpected value for field: password: $value"
  log "happy path OK (secretName and field selection match seeded vault item)"
}

# ---------------------------------------------------------------------------
# Step: upgrade from 0.6.0 (seeded before the chart is installed)
# ---------------------------------------------------------------------------
# Installs the v0.6.0 chart (CRD only, no operator pods) and creates a CR that uses
# the `vaultwardenSecret` alias, as a cluster running 0.6.0 would have it. The
# `helm upgrade --install` that follows then upgrades this release to 1.0.
seed_legacy_crs() {
  log "Seeding a pre-1.0 CR under the v0.6.0 chart"
  mkdir -p "$WORKDIR/v0.6.0"
  git -C "$ROOT_DIR" archive v0.6.0 charts/vaultwarden-operator | tar -x -C "$WORKDIR/v0.6.0"
  helm install vwo "$WORKDIR/v0.6.0/charts/vaultwarden-operator" \
    --namespace vwo \
    --set replicaCount=0 \
    --set networkPolicy.enabled=false \
    --wait --timeout=120s >/dev/null
  kubectl wait --for=condition=Established crd/vaultwardensecrets.secrets.vaultwarden.io --timeout=60s >/dev/null

  kubectl create namespace app-test --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl apply -n app-test -f - >/dev/null <<'EOF'
apiVersion: secrets.vaultwarden.io/v1alpha1
kind: VaultwardenSecret
metadata:
  name: legacy-alias
  namespace: app-test
spec:
  data:
    # Alias only: must become secretName.
    - key: alias_only
      vaultwardenSecret: test-secret
    # Both set: secretName already won, so the alias is just dropped.
    - key: both
      secretName: test-secret
      vaultwardenSecret: does-not-exist
      field: username
EOF

  # The Secret as 0.6.0 left it: same data, with an owner reference to v1alpha1.
  local uid
  uid="$(kubectl -n app-test get vaultwardensecret legacy-alias -o jsonpath='{.metadata.uid}')"
  kubectl apply -n app-test -f - >/dev/null <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: legacy-alias
  namespace: app-test
  ownerReferences:
    - apiVersion: secrets.vaultwarden.io/v1alpha1
      kind: VaultwardenSecret
      name: legacy-alias
      uid: $uid
      controller: true
      blockOwnerDeletion: true
type: Opaque
stringData:
  alias_only: s3cr3t-value-123
  both: myuser
EOF
}

step_verify_legacy_migration() {
  log "Verifying the startup migration of the vaultwardenSecret alias"
  local stored data
  stored="$(kubectl get crd vaultwardensecrets.secrets.vaultwarden.io -o jsonpath='{.status.storedVersions}')"
  [[ "$stored" == *v1alpha1* && "$stored" == *'"v1"'* ]] || die "unexpected storedVersions: $stored"

  # Read through v1alpha1, whose schema still has the alias, so a leftover would show.
  data="$(kubectl -n app-test get vaultwardensecrets.v1alpha1.secrets.vaultwarden.io legacy-alias \
    -o jsonpath='{.spec.data}' 2>/dev/null)"
  [[ "$data" != *vaultwardenSecret* ]] || die "legacy-alias still uses vaultwardenSecret: $data"
  data="$(kubectl -n app-test get vaultwardensecret legacy-alias -o jsonpath='{.spec.data[*].secretName}')"
  [ "$data" = "test-secret test-secret" ] || die "unexpected secretName values after migration: $data"

  wait_secret_value legacy-alias alias_only "s3cr3t-value-123"
  wait_secret_value legacy-alias both "myuser"

  local leader
  leader="$(kubectl -n vwo get lease vaultwarden-operator-leader -o jsonpath='{.spec.holderIdentity}')"
  kubectl -n vwo logs "$leader" | grep -q "migrated VaultwardenSecret" \
    || die "leader $leader did not log the migration"

  # The operator only notices changes to Secrets that name v1 as their owner's version.
  for _ in $(seq 1 30); do
    data="$(kubectl -n app-test get secret legacy-alias -o jsonpath='{.metadata.ownerReferences[*].apiVersion}')"
    [ "$data" = "secrets.vaultwarden.io/v1" ] && break
    sleep 1
  done
  [ "$data" = "secrets.vaultwarden.io/v1" ] || die "owner reference was not updated to v1: $data"
  kubectl -n app-test delete secret legacy-alias --wait=true >/dev/null
  wait_secret_value legacy-alias alias_only "s3cr3t-value-123"
  log "legacy migration OK (alias, and Secrets owned through v1alpha1)"
}

step_verify_v1alpha1_api() {
  log "Verifying the deprecated v1alpha1 API"
  local out
  local entry expected
  while IFS='|' read -r entry expected; do
    if out="$(kubectl apply -n app-test -f - 2>&1 <<EOF
apiVersion: secrets.vaultwarden.io/v1alpha1
kind: VaultwardenSecret
metadata:
  name: legacy-rejected
  namespace: app-test
spec:
  data:
    - $entry
EOF
    )"; then
      die "an invalid v1alpha1 CR was accepted ($entry): $out"
    fi
    [[ "$out" == *"$expected"* ]] || die "rejection of $entry did not say '$expected': $out"
  done <<'EOF'
{key: a, vaultwardenSecret: test-secret}|vaultwardenSecret was removed in 1.0; rename it to secretName
{key: a, secretName: test-secret, vaultwardenSecret: test-secret}|vaultwardenSecret was removed in 1.0; rename it to secretName
{key: a}|secretName is required
EOF

  out="$(kubectl apply -n app-test -f - 2>&1 <<'EOF'
apiVersion: secrets.vaultwarden.io/v1alpha1
kind: VaultwardenSecret
metadata:
  name: alpha-plain
  namespace: app-test
spec:
  data:
    - key: password
      secretName: test-secret
EOF
  )" || die "plain v1alpha1 CR was rejected: $out"
  [[ "$out" == *"deprecated and will be removed in a future release"* ]] \
    || die "no deprecation warning for v1alpha1: $out"
  wait_secret_value alpha-plain password "s3cr3t-value-123"
  kubectl -n app-test delete vaultwardensecret alpha-plain --wait=true >/dev/null
  log "v1alpha1 API OK (alias rejected, plain CR syncs with a deprecation warning)"
}


# ---------------------------------------------------------------------------
# Step: vault (organization) scoping
# ---------------------------------------------------------------------------
step_verify_vault_scoping() {
  log "Verifying vault-scoped lookups pick the org copy over a same-named personal item"
  # defaultVault is deliberately lowercased to prove case-insensitive matching;
  # the second entry proves the per-entry vault override path.
  kubectl apply -n app-test -f - >/dev/null <<EOF
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: test-secret-scoped
  namespace: app-test
spec:
  syncInterval: "5m"
  defaultVault: "$(echo "$ORG_NAME" | tr '[:upper:]' '[:lower:]')"
  data:
    - key: inherited
      secretName: scoped-secret
    - key: explicit
      secretName: scoped-secret
      vault: "$ORG_NAME"
EOF

  for _ in $(seq 1 20); do
    kubectl -n app-test get secret test-secret-scoped >/dev/null 2>&1 && break
    sleep 1
  done

  local ready value
  ready="$(kubectl -n app-test get vaultwardensecret test-secret-scoped -o jsonpath='{.status.ready}')"
  [ "$ready" = "true" ] || die "scoped VaultwardenSecret status.ready != true (got: $ready; lastSyncError: $(kubectl -n app-test get vaultwardensecret test-secret-scoped -o jsonpath='{.status.lastSyncError}'))"

  value="$(kubectl -n app-test get secret test-secret-scoped -o jsonpath='{.data.inherited}' | base64 -d)"
  [ "$value" = "org-value-999" ] || die "defaultVault-scoped lookup returned wrong copy: $value (personal collision value is personal-value-111)"

  value="$(kubectl -n app-test get secret test-secret-scoped -o jsonpath='{.data.explicit}' | base64 -d)"
  [ "$value" = "org-value-999" ] || die "vault-override lookup returned wrong copy: $value"

  log "vault scoping OK (org copy selected via defaultVault and per-entry vault; personal collision ignored)"
}

# ---------------------------------------------------------------------------
# Step: vault scoping negative test
# ---------------------------------------------------------------------------
step_verify_vault_scoping_negative() {
  log "Verifying that a lookup scoped to a nonexistent vault fails the sync"
  kubectl apply -n app-test -f - >/dev/null <<'EOF'
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: test-secret-badvault
  namespace: app-test
spec:
  syncInterval: "5m"
  data:
    - key: password
      secretName: test-secret
      vault: no-such-org
EOF

  local err=""
  for _ in $(seq 1 20); do
    err="$(kubectl -n app-test get vaultwardensecret test-secret-badvault -o jsonpath='{.status.lastSyncError}' 2>/dev/null || true)"
    [ -n "$err" ] && break
    sleep 1
  done
  echo "$err" | grep -q 'vault (organization) "no-such-org" not found' \
    || die "expected vault-not-found error in lastSyncError, got: $err"

  local ready
  ready="$(kubectl -n app-test get vaultwardensecret test-secret-badvault -o jsonpath='{.status.ready}')"
  [ "$ready" != "true" ] || die "VaultwardenSecret with bad vault became ready"

  kubectl -n app-test get secret test-secret-badvault >/dev/null 2>&1 \
    && die "managed Secret was created despite the failed vault-scoped lookup"

  log "vault scoping negative test OK (sync failed, no Secret written)"
  # test-secret-badvault is left in place (Ready=false, lastSyncError set) for
  # step_verify_status_error_clears, which fixes it and confirms the stale
  # error is cleared rather than surviving forever.
}

# ---------------------------------------------------------------------------
# Step: status.lastSyncError clears on a subsequent successful sync
#
# Regression test: a JSON merge patch that omits a key leaves the existing
# server-side value alone, so a status struct that serializes an empty
# lastSyncError as "absent" (via skip_serializing_if) never actually clears
# it. This fixes test-secret-badvault (left failing by the previous step)
# and confirms lastSyncError is gone, not just stale, once the sync succeeds.
# ---------------------------------------------------------------------------
step_verify_status_error_clears() {
  log "Verifying status.lastSyncError clears once a failing VaultwardenSecret starts succeeding"

  kubectl -n app-test patch vaultwardensecret test-secret-badvault --type=merge \
    -p '{"spec":{"data":[{"key":"password","secretName":"test-secret"}]}}' >/dev/null

  local ready err
  ready="false"
  for _ in $(seq 1 30); do
    ready="$(kubectl -n app-test get vaultwardensecret test-secret-badvault -o jsonpath='{.status.ready}' 2>/dev/null || true)"
    [ "$ready" = "true" ] && break
    sleep 1
  done
  [ "$ready" = "true" ] || die "test-secret-badvault never became ready after fixing its vault scope"

  err="$(kubectl -n app-test get vaultwardensecret test-secret-badvault -o jsonpath='{.status.lastSyncError}' 2>/dev/null || true)"
  [ -z "$err" ] || die "status.lastSyncError is still set after a successful sync: $err"

  local value
  value="$(kubectl -n app-test get secret test-secret-badvault -o jsonpath='{.data.password}' | base64 -d)"
  [ "$value" = "s3cr3t-value-123" ] || die "unexpected secret value after fixing vault scope: $value"

  kubectl -n app-test delete vaultwardensecret test-secret-badvault --wait=false >/dev/null
  log "status.lastSyncError clears OK (no longer sticks around after the sync that fixed it)"
}

# ---------------------------------------------------------------------------
# Step: metrics and Events (uses the CR that the two steps before broke and fixed)
# ---------------------------------------------------------------------------
pod_metrics() {
  kubectl get --raw "/api/v1/namespaces/vwo/pods/$1:8081/proxy/metrics"
}

step_verify_monitoring() {
  log "Verifying metrics and Events"
  local leader pod out reason seen
  leader="$(kubectl -n vwo get lease vaultwarden-operator-leader -o jsonpath='{.spec.holderIdentity}')"
  for pod in $(kubectl -n vwo get pods -l app.kubernetes.io/instance=vwo -o jsonpath='{.items[*].metadata.name}'); do
    out="$(pod_metrics "$pod")"
    if [ "$pod" = "$leader" ]; then
      for line in 'vaultwarden_operator_leader 1' \
        'vaultwarden_operator_vault_refresh_interval_seconds 300' \
        'vaultwarden_operator_secret_ready{namespace="app-test",name="test-secret"} 1'; do
        grep -qxF "$line" <<<"$out" || die "leader metrics lack '$line':
$out"
      done
      grep -q '^vaultwarden_operator_vault_last_refresh_timestamp_seconds [0-9]' <<<"$out" \
        || die "leader metrics lack the vault refresh time"
      grep -q '^vaultwarden_operator_syncs_total{result="error"} [1-9]' <<<"$out" \
        || die "leader metrics did not count the failed sync"
    else
      grep -qxF 'vaultwarden_operator_leader 0' <<<"$out" || die "standby $pod reports to be leader"
    fi
  done

  for reason in SyncFailed SyncRecovered; do
    seen=""
    for _ in $(seq 1 20); do
      seen="$(kubectl -n app-test get events -o name \
        --field-selector "involvedObject.name=test-secret-badvault,reason=$reason")"
      [ -n "$seen" ] && break
      sleep 1
    done
    [ -n "$seen" ] || die "no $reason Event for test-secret-badvault"
  done
  log "metrics and Events OK"
}

# ---------------------------------------------------------------------------
# Step: NetworkPolicy
# ---------------------------------------------------------------------------
# The operator already works under the policy. Check that it is really enforced, with a
# pod that has the operator's labels.
step_verify_network_policy() {
  log "Verifying that the NetworkPolicy is enforced"
  local dns_ip
  dns_ip="$(kubectl -n kube-system get pods -l k8s-app=kube-dns -o jsonpath='{.items[0].status.podIP}')"
  kubectl -n vwo run netpol-probe --image=busybox:1.38 --restart=Never \
    --labels=app.kubernetes.io/name=vaultwarden-operator,app.kubernetes.io/instance=vwo \
    --command -- sleep 600 >/dev/null
  kubectl run netpol-control -n default --image=busybox:1.38 --restart=Never \
    --command -- sleep 600 >/dev/null
  kubectl -n vwo wait --for=condition=Ready pod/netpol-probe --timeout=60s >/dev/null
  kubectl -n default wait --for=condition=Ready pod/netpol-control --timeout=60s >/dev/null

  # CoreDNS serves metrics on 9153, which the policy doesn't list.
  kubectl -n default exec netpol-control -- nc -z -w 3 "$dns_ip" 9153 \
    || die "port 9153 is not reachable even without the policy (test invalid)"
  kubectl -n vwo exec netpol-probe -- nc -z -w 3 "$dns_ip" 53 \
    || die "the NetworkPolicy blocks DNS"
  if kubectl -n vwo exec netpol-probe -- nc -z -w 3 "$dns_ip" 9153 2>/dev/null; then
    die "the NetworkPolicy does not block port 9153"
  fi
  kubectl -n vwo delete pod netpol-probe --now >/dev/null
  kubectl -n default delete pod netpol-control --now >/dev/null
  log "NetworkPolicy OK"
}

# ---------------------------------------------------------------------------
# Step: refresh-on-miss
#
# A cache miss triggers one on-demand vault re-sync (subject to a cooldown)
# before failing, so a just-created vault item becomes visible without
# waiting for the ~5min background refresh. Uses a short syncInterval so the
# reconciler retries often enough to observe the on-demand refresh land.
# ---------------------------------------------------------------------------
step_verify_refresh_on_miss() {
  log "Verifying a cache miss triggers an on-demand refresh instead of waiting for the background timer"

  kubectl apply -n app-test -f - >/dev/null <<'EOF'
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: test-secret-refresh-miss
  namespace: app-test
spec:
  syncInterval: "10s"
  data:
    - key: password
      secretName: refresh-miss-secret
EOF

  local err=""
  for _ in $(seq 1 20); do
    err="$(kubectl -n app-test get vaultwardensecret test-secret-refresh-miss -o jsonpath='{.status.lastSyncError}' 2>/dev/null || true)"
    [ -n "$err" ] && break
    sleep 1
  done
  [ -n "$err" ] || die "expected an initial cache-miss failure for test-secret-refresh-miss, got none"

  log "Creating the previously-missing vault item"
  local item_json="$WORKDIR/refresh-miss-item.json"
  cat >"$item_json" <<EOF
{"organizationId":null,"folderId":null,"type":1,"name":"refresh-miss-secret","notes":null,"favorite":false,"reprompt":0,"login":{"username":"refreshuser","password":"refresh-value-789","totp":null,"uris":[]},"fields":[],"passwordHistory":[]}
EOF
  local encoded
  encoded="$(NODE_TLS_REJECT_UNAUTHORIZED=0 bw encode <"$item_json")"
  NODE_TLS_REJECT_UNAUTHORIZED=0 bw create item "$encoded" >/dev/null

  # Well under the ~5min background refresh interval, but comfortably past the
  # ~30s on-demand refresh cooldown plus a couple of 10s reconcile retries.
  local value=""
  for _ in $(seq 1 120); do
    value="$(kubectl -n app-test get secret test-secret-refresh-miss -o jsonpath='{.data.password}' 2>/dev/null | base64 -d 2>/dev/null || true)"
    [ "$value" = "refresh-value-789" ] && break
    sleep 1
  done
  [ "$value" = "refresh-value-789" ] || die "recreated vault item did not become visible via on-demand refresh (got: $value)"

  kubectl -n app-test delete vaultwardensecret test-secret-refresh-miss --wait=false >/dev/null
  log "refresh-on-miss OK (recreated item became visible without waiting for the background refresh)"
}

# ---------------------------------------------------------------------------
# Step: force-sync annotation
#
# `kubectl annotate vws <name> secrets.vaultwarden.io/force-sync=1` must bypass
# both the CR's syncInterval and the vault cache: a rotated vault value has to
# land in seconds, not after the ~5min background refresh. The operator removes
# the annotation once handled, so the identical command must work twice in a
# row without --overwrite.
# ---------------------------------------------------------------------------
wait_force_sync_annotation_cleared() {
  local ann="x"
  for _ in $(seq 1 30); do
    ann="$(kubectl -n app-test get vaultwardensecret test-secret-force-sync -o jsonpath='{.metadata.annotations.secrets\.vaultwarden\.io/force-sync}')"
    [ -z "$ann" ] && return 0
    sleep 1
  done
  die "force-sync annotation was not removed by the operator ($1)"
}

step_verify_force_sync() {
  log "Verifying the force-sync annotation bypasses the vault cache"

  local item_json="$WORKDIR/force-sync-item.json"
  cat >"$item_json" <<EOF
{"organizationId":null,"folderId":null,"type":1,"name":"force-sync-secret","notes":null,"favorite":false,"reprompt":0,"login":{"username":"forceuser","password":"force-value-1","totp":null,"uris":[]},"fields":[],"passwordHistory":[]}
EOF
  local encoded
  encoded="$(NODE_TLS_REJECT_UNAUTHORIZED=0 bw encode <"$item_json")"
  NODE_TLS_REJECT_UNAUTHORIZED=0 bw create item "$encoded" >/dev/null
  local item_id
  item_id="$(NODE_TLS_REJECT_UNAUTHORIZED=0 bw list items --search force-sync-secret | python3 -c 'import json,sys;print(json.load(sys.stdin)[0]["id"])')"

  # Default (5m) syncInterval on purpose: nothing but the annotation should be
  # able to refresh this Secret within the windows asserted below.
  kubectl apply -n app-test -f - >/dev/null <<'EOF'
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: test-secret-force-sync
  namespace: app-test
spec:
  data:
    - key: password
      secretName: force-sync-secret
EOF

  # The item was created moments ago, so the first reconcile may miss inside the
  # ~30s refresh-on-miss cooldown and then not retry for 5m. Nudge with the
  # annotation itself (a no-op error while one is still pending).
  local value=""
  for _ in $(seq 1 60); do
    value="$(kubectl -n app-test get secret test-secret-force-sync -o jsonpath='{.data.password}' 2>/dev/null | base64 -d 2>/dev/null || true)"
    [ "$value" = "force-value-1" ] && break
    kubectl -n app-test annotate vaultwardensecret test-secret-force-sync \
      secrets.vaultwarden.io/force-sync=1 >/dev/null 2>&1 || true
    sleep 2
  done
  [ "$value" = "force-value-1" ] || die "initial sync of test-secret-force-sync failed (got: $value)"

  local round new_value updated
  for round in 2 3; do
    new_value="force-value-${round}"
    log "Rotating vault item to ${new_value} and force-syncing"
    updated="$(NODE_TLS_REJECT_UNAUTHORIZED=0 bw get item "$item_id" | NEW_VALUE="$new_value" python3 -c 'import json,os,sys; d=json.load(sys.stdin); d["login"]["password"]=os.environ["NEW_VALUE"]; print(json.dumps(d))')"
    encoded="$(echo "$updated" | NODE_TLS_REJECT_UNAUTHORIZED=0 bw encode)"
    NODE_TLS_REJECT_UNAUTHORIZED=0 bw edit item "$item_id" "$encoded" >/dev/null

    # The exact same command each round (no --overwrite) proves repeatability;
    # it only succeeds if the operator removed the previous annotation.
    wait_force_sync_annotation_cleared "before rotating to ${new_value}"
    kubectl -n app-test annotate vaultwardensecret test-secret-force-sync \
      secrets.vaultwarden.io/force-sync=1 >/dev/null

    value=""
    for _ in $(seq 1 30); do
      value="$(kubectl -n app-test get secret test-secret-force-sync -o jsonpath='{.data.password}' | base64 -d)"
      [ "$value" = "$new_value" ] && break
      sleep 1
    done
    [ "$value" = "$new_value" ] || die "force-sync did not pick up the rotated value within 30s (got: $value)"
  done

  wait_force_sync_annotation_cleared "after the final sync"

  kubectl -n app-test delete vaultwardensecret test-secret-force-sync --wait=false >/dev/null
  log "force-sync OK (rotated values landed in seconds, twice, and the annotation was removed each time)"
}

# ---------------------------------------------------------------------------
# Step: failover
# ---------------------------------------------------------------------------
step_verify_failover() {
  log "Verifying failover"
  local old_holder new_holder
  old_holder="$(kubectl -n vwo get lease vaultwarden-operator-leader -o jsonpath='{.spec.holderIdentity}')"
  kubectl -n vwo delete pod "$old_holder"

  new_holder=""
  for _ in $(seq 1 30); do
    new_holder="$(kubectl -n vwo get lease vaultwarden-operator-leader -o jsonpath='{.spec.holderIdentity}' 2>/dev/null || true)"
    [ -n "$new_holder" ] && [ "$new_holder" != "$old_holder" ] && break
    sleep 1
  done
  [ -n "$new_holder" ] && [ "$new_holder" != "$old_holder" ] || die "no new leader took over after deleting $old_holder"
  log "failover OK: leadership moved from $old_holder to $new_holder"

  if [ "$FAST" = true ]; then
    warn "Skipping post-failover reconcile propagation check (--fast); lease handoff was verified above"
    return
  fi

  log "Rotating vault item to verify reconciliation resumes under new leader (waits for the 5min cache refresh)"
  local updated
  updated="$(NODE_TLS_REJECT_UNAUTHORIZED=0 bw get item "$ITEM_ID" | python3 -c 'import json,sys; d=json.load(sys.stdin); d["login"]["password"]="rotated-value-456"; print(json.dumps(d))')"
  local encoded
  encoded="$(echo "$updated" | NODE_TLS_REJECT_UNAUTHORIZED=0 bw encode)"
  NODE_TLS_REJECT_UNAUTHORIZED=0 bw edit item "$ITEM_ID" "$encoded" >/dev/null

  local value=""
  for _ in $(seq 1 330); do
    value="$(kubectl -n app-test get secret test-secret -o jsonpath='{.data.password}' | base64 -d)"
    [ "$value" = "rotated-value-456" ] && break
    sleep 1
  done
  [ "$value" = "rotated-value-456" ] || die "secret did not pick up rotated value after failover (got: $value)"
  log "post-failover reconciliation OK"
}

# ---------------------------------------------------------------------------
# Step: value sources, exact matching, and managed-Secret ownership
# ---------------------------------------------------------------------------
# Prints one decoded key of a Secret in app-test (empty if absent).
secret_value() {
  kubectl -n app-test get secret "$1" -o "jsonpath={.data.$2}" 2>/dev/null | base64 -d 2>/dev/null || true
}

# Waits until the CR's lastSyncError contains the given text.
wait_sync_error() {
  local err=""
  for _ in $(seq 1 60); do
    err="$(kubectl -n app-test get vaultwardensecret "$1" -o jsonpath='{.status.lastSyncError}' 2>/dev/null || true)"
    [[ "$err" == *"$2"* ]] && return 0
    sleep 1
  done
  die "expected lastSyncError of $1 to contain '$2', got: $err"
}

# Waits until a key of a Secret in app-test has the given value.
wait_secret_value() {
  local value=""
  for _ in $(seq 1 60); do
    value="$(secret_value "$1" "$2")"
    [ "$value" = "$3" ] && return 0
    sleep 1
  done
  die "expected key $2 of Secret $1 to be '$3', got: '$value'"
}

step_verify_sources_and_ownership() {
  log "Verifying notes/uri/customField sources"
  local item_json="$WORKDIR/sources-item.json" encoded
  cat >"$item_json" <<'EOF'
{"organizationId":null,"folderId":null,"type":1,"name":"sources-secret-full","notes":"line 1\nline 2","favorite":false,"reprompt":0,"login":{"username":"srcuser","password":"srcpass","totp":null,"uris":[{"match":null,"uri":"https://s3.example.com"}]},"fields":[{"name":"bucket","value":"backups","type":0}],"passwordHistory":[]}
EOF
  encoded="$(NODE_TLS_REJECT_UNAUTHORIZED=0 bw encode <"$item_json")"
  NODE_TLS_REJECT_UNAUTHORIZED=0 bw create item "$encoded" >/dev/null

  # A Secret the CR doesn't own must survive until adoption is requested.
  kubectl -n app-test create secret generic test-sources --from-literal=theirs=keep-me >/dev/null

  # The annotation makes the first sync see the item created just above.
  kubectl apply -n app-test -f - >/dev/null <<'EOF'
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: test-sources
  namespace: app-test
  annotations:
    secrets.vaultwarden.io/force-sync: "1"
spec:
  data:
    - key: notes
      secretName: sources-secret-full
      field: notes
    - key: uri
      secretName: sources-secret-full
      field: uri
    - key: bucket
      secretName: sources-secret-full
      customField: bucket
EOF
  wait_sync_error test-sources "not managed by this VaultwardenSecret"
  [ "$(secret_value test-sources theirs)" = "keep-me" ] || die "unowned Secret was modified"

  kubectl -n app-test patch vaultwardensecret test-sources --type=merge \
    -p '{"spec":{"adoptExistingSecret":true}}' >/dev/null
  wait_secret_value test-sources bucket "backups"
  wait_secret_value test-sources uri "https://s3.example.com"
  wait_secret_value test-sources notes $'line 1\nline 2'
  [ -z "$(secret_value test-sources theirs)" ] || die "adopted Secret kept its old data"

  log "Verifying that keys dropped from the CR, or added by hand, are removed"
  kubectl -n app-test patch vaultwardensecret test-sources --type=merge \
    -p '{"spec":{"data":[{"key":"password","secretName":"sources-secret-full"}]}}' >/dev/null
  wait_secret_value test-sources password "srcpass"
  wait_secret_value test-sources bucket ""
  kubectl -n app-test patch secret test-sources --type=merge \
    -p '{"stringData":{"manual":"x"}}' >/dev/null
  wait_secret_value test-sources manual ""
  wait_secret_value test-sources password "srcpass"

  log "Verifying that a partial item name no longer matches"
  kubectl -n app-test patch vaultwardensecret test-sources --type=merge \
    -p '{"spec":{"data":[{"key":"password","secretName":"sources-secret"}]}}' >/dev/null
  wait_sync_error test-sources 'secret "sources-secret" not found'
  [ "$(secret_value test-sources password)" = "srcpass" ] || die "failed sync modified the Secret"

  kubectl -n app-test delete vaultwardensecret test-sources --wait=false >/dev/null
  log "sources, ownership, and exact matching OK"
}

# ---------------------------------------------------------------------------
# Step: labels, annotations, and type of the managed Secret (spec.target)
# ---------------------------------------------------------------------------
# Prints a jsonpath of a resource in the argocd namespace (empty if absent).
argocd_get() {
  kubectl -n argocd get "$1" "$2" -o "jsonpath=$3" 2>/dev/null || true
}

# Waits until a jsonpath of a resource in the argocd namespace has the given value.
wait_argocd() {
  local value=""
  for _ in $(seq 1 60); do
    value="$(argocd_get "$1" "$2" "$3")"
    [ "$value" = "$4" ] && return 0
    sleep 1
  done
  die "expected $3 of $1 $2 to be '$4', got: '$value' (lastSyncError: $(argocd_get vws "$2" '{.status.lastSyncError}'))"
}

# Waits until lastSyncError of the CR repo-lugnote contains the given text.
wait_target_error() {
  local err=""
  for _ in $(seq 1 60); do
    err="$(argocd_get vws repo-lugnote '{.status.lastSyncError}')"
    [[ "$err" == *"$1"* ]] && return 0
    sleep 1
  done
  die "expected lastSyncError of repo-lugnote to contain '$1', got: $err"
}

patch_target() {
  kubectl -n argocd patch vws repo-lugnote --type=merge -p "{\"spec\":{\"target\":$1}}" >/dev/null
}

step_verify_target() {
  log "Verifying spec.target with an ArgoCD repository credential"
  local item_json="$WORKDIR/target-item.json" encoded
  cat >"$item_json" <<'EOF'
{"organizationId":null,"folderId":null,"type":1,"name":"argocd-gitea-lugnote","notes":null,"favorite":false,"reprompt":0,"login":{"username":"argocd","password":"gitea-token","totp":null,"uris":[{"match":null,"uri":"https://git.home.shdw.pw/jordan/LugNote.git"}]},"fields":[],"passwordHistory":[]}
EOF
  encoded="$(NODE_TLS_REJECT_UNAUTHORIZED=0 bw encode <"$item_json")"
  NODE_TLS_REJECT_UNAUTHORIZED=0 bw create item "$encoded" >/dev/null

  kubectl create namespace argocd >/dev/null
  kubectl apply -f - >/dev/null <<'EOF'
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
EOF
  # Make the operator see the item created just above.
  kubectl -n argocd annotate --overwrite vws repo-lugnote secrets.vaultwarden.io/force-sync=1 >/dev/null

  local argocd_label='{.metadata.labels.argocd\.argoproj\.io/secret-type}'
  local managed_by='{.metadata.labels.app\.kubernetes\.io/managed-by}'
  wait_argocd secret repo-lugnote "$argocd_label" repository
  wait_argocd vws repo-lugnote '{.status.ready}' true
  # ArgoCD finds its repositories with this selector.
  [ "$(kubectl -n argocd get secret -l argocd.argoproj.io/secret-type=repository -o name)" = "secret/repo-lugnote" ] \
    || die "ArgoCD's label selector does not find the Secret"
  [ "$(argocd_get secret repo-lugnote '{.data.url}' | base64 -d)" = "https://git.home.shdw.pw/jordan/LugNote.git" ] || die "wrong url"
  [ "$(argocd_get secret repo-lugnote '{.data.username}' | base64 -d)" = "argocd" ] || die "wrong username"
  [ "$(argocd_get secret repo-lugnote '{.data.password}' | base64 -d)" = "gitea-token" ] || die "wrong password"
  [ "$(argocd_get secret repo-lugnote '{.type}')" = "Opaque" ] || die "type is not Opaque by default"

  log "Verifying that labels and annotations are added, edited, and removed, and hand-added ones survive"
  kubectl -n argocd label secret repo-lugnote manual=keep >/dev/null
  kubectl -n argocd annotate secret repo-lugnote manual=keep >/dev/null
  patch_target '{"labels":{"team":"a"},"annotations":{"note":"x"}}'
  wait_argocd secret repo-lugnote '{.metadata.labels.team}' a
  wait_argocd secret repo-lugnote '{.metadata.annotations.note}' x
  patch_target '{"labels":{"team":"b"}}'
  wait_argocd secret repo-lugnote '{.metadata.labels.team}' b
  patch_target '{"labels":{"team":null},"annotations":null}'
  wait_argocd secret repo-lugnote '{.metadata.labels.team}' ""
  wait_argocd secret repo-lugnote '{.metadata.annotations.note}' ""
  [ "$(argocd_get secret repo-lugnote "$argocd_label")" = "repository" ] || die "a label still in the CR was removed"
  [ "$(argocd_get secret repo-lugnote '{.metadata.labels.manual}')" = "keep" ] || die "hand-added label was removed"
  [ "$(argocd_get secret repo-lugnote '{.metadata.annotations.manual}')" = "keep" ] || die "hand-added annotation was removed"

  log "Verifying that a bad target fails the sync and leaves the Secret alone"
  local uid
  uid="$(argocd_get secret repo-lugnote '{.metadata.uid}')"
  patch_target '{"labels":{"app.kubernetes.io/managed-by":"me"}}'
  wait_target_error "can't be overridden"
  patch_target '{"labels":{"app.kubernetes.io/managed-by":null,"team":"not valid!"}}'
  wait_target_error "metadata.labels"
  # The new type is fine, but the label isn't: the old Secret must not be deleted for it.
  patch_target '{"type":"kubernetes.io/tls"}'
  wait_target_error "tls.crt, tls.key"
  patch_target '{"type":"kubernetes.io/basic-auth"}'
  wait_target_error "metadata.labels"
  [ "$(argocd_get secret repo-lugnote '{.metadata.uid}')" = "$uid" ] || die "a rejected target replaced the Secret"
  [ "$(argocd_get secret repo-lugnote "$managed_by")" = "vaultwarden-operator" ] || die "managed-by label was changed"

  log "Verifying that a type change recreates the Secret"
  patch_target '{"labels":{"team":null}}'
  wait_argocd secret repo-lugnote '{.type}' kubernetes.io/basic-auth
  wait_argocd vws repo-lugnote '{.status.ready}' true
  wait_argocd vws repo-lugnote '{.status.lastRecreation.reason}' \
    'type changed from "Opaque" to "kubernetes.io/basic-auth"'
  [ "$(argocd_get secret repo-lugnote '{.metadata.uid}')" != "$uid" ] || die "Secret was not recreated"
  [ "$(argocd_get secret repo-lugnote "$argocd_label")" = "repository" ] || die "recreated Secret lost its target label"
  [ "$(argocd_get secret repo-lugnote '{.metadata.labels.manual}')" = "keep" ] || die "recreated Secret lost a hand-added label"
  [ "$(argocd_get secret repo-lugnote '{.data.password}' | base64 -d)" = "gitea-token" ] || die "recreated Secret has wrong data"

  # The sync triggered by the new Secret must neither loop nor drop lastRecreation.
  uid="$(argocd_get secret repo-lugnote '{.metadata.uid}{.metadata.resourceVersion}')"
  sleep 5
  [ "$(argocd_get secret repo-lugnote '{.metadata.uid}{.metadata.resourceVersion}')" = "$uid" ] || die "Secret keeps being rewritten"
  [ -n "$(argocd_get vws repo-lugnote '{.status.lastRecreation.time}')" ] || die "status.lastRecreation was dropped"

  log "Verifying that the target is applied to an adopted Secret"
  kubectl -n argocd create secret generic repo-adopted --from-literal=theirs=x >/dev/null
  kubectl -n argocd label secret repo-adopted manual=keep >/dev/null
  kubectl apply -f - >/dev/null <<'EOF'
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: repo-adopted
  namespace: argocd
spec:
  adoptExistingSecret: true
  target:
    labels:
      team: a
    type: kubernetes.io/basic-auth
  data:
    - key: password
      secretName: argocd-gitea-lugnote
EOF
  wait_argocd secret repo-adopted '{.type}' kubernetes.io/basic-auth
  [ "$(argocd_get secret repo-adopted '{.metadata.labels.team}')" = "a" ] || die "target label missing on adopted Secret"
  [ "$(argocd_get secret repo-adopted '{.metadata.labels.manual}')" = "keep" ] || die "adopted Secret lost a hand-added label"
  [ -z "$(argocd_get secret repo-adopted '{.data.theirs}')" ] || die "adopted Secret kept its old data"

  kubectl -n argocd delete vws --all >/dev/null
  log "spec.target OK"
}

# ---------------------------------------------------------------------------
# Step: namespace access policy
# ---------------------------------------------------------------------------
step_verify_access_policy() {
  log "Verifying the namespace access policy"
  helm upgrade vwo "$ROOT_DIR/charts/vaultwarden-operator" \
    --namespace vwo --reuse-values \
    --set-json "vault.accessPolicy={\"app-test\":[\"$ORG_NAME\"]}" \
    --wait --timeout=120s >/dev/null

  # test-secret has no vault, so it could reach the whole account: denied.
  wait_sync_error test-secret "access policy"

  # test-secret-scoped only reads the allowed organization: still syncs.
  kubectl -n app-test annotate --overwrite vaultwardensecret test-secret-scoped \
    secrets.vaultwarden.io/force-sync=1 >/dev/null
  local ann="pending" ready
  for _ in $(seq 1 60); do
    ann="$(kubectl -n app-test get vaultwardensecret test-secret-scoped -o jsonpath='{.metadata.annotations.secrets\.vaultwarden\.io/force-sync}')"
    [ -z "$ann" ] && break
    sleep 1
  done
  [ -z "$ann" ] || die "force-sync of test-secret-scoped was not handled under the access policy"
  ready="$(kubectl -n app-test get vaultwardensecret test-secret-scoped -o jsonpath='{.status.ready}')"
  [ "$ready" = "true" ] || die "CR scoped to an allowed organization is not ready under the access policy"
  log "access policy OK (unscoped CR denied, allowed organization still syncs)"
}

# ---------------------------------------------------------------------------
# Step: API-key auth
# ---------------------------------------------------------------------------
# Points the operator at an account: set_credentials <email> [<client id> <client secret>]
set_credentials() {
  local extra=()
  [ $# -eq 1 ] || extra=(--from-literal=VAULTWARDEN_CLIENT_ID="$2" --from-literal=VAULTWARDEN_CLIENT_SECRET="$3")
  kubectl -n vwo create secret generic vaultwarden-operator-credentials \
    --from-literal=VAULTWARDEN_URL="http://vaultwarden.vw.svc.cluster.local" \
    --from-literal=VAULTWARDEN_EMAIL="$1" \
    --from-literal=VAULTWARDEN_PASSWORD="$TEST_PASSWORD" \
    "${extra[@]}" \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null

  # The chart already references both API keys as optional, so a restart is enough.
  log "Restarting operator to pick up the credentials Secret"
  kubectl -n vwo rollout restart deployment/vwo-vaultwarden-operator >/dev/null
  kubectl -n vwo rollout status deployment/vwo-vaultwarden-operator --timeout=120s >/dev/null
}

# Fetches an API key for the account and waits until the operator has logged in with it.
switch_to_api_key() {
  local api_key_json client_id client_secret
  api_key_json="$(node "$E2E_DIR/get-api-key.js" "https://127.0.0.1:${TLS_PROXY_PORT}" "$1" "$TEST_PASSWORD")"
  client_id="$(echo "$api_key_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["clientId"])')"
  client_secret="$(echo "$api_key_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["clientSecret"])')"
  [ -n "$client_id" ] && [ -n "$client_secret" ] || die "failed to obtain an API key for $1"

  log "Adding VAULTWARDEN_CLIENT_ID/CLIENT_SECRET to the credentials Secret"
  set_credentials "$1" "$client_id" "$client_secret"

  log "Waiting for the operator to authenticate over the API-key grant and become ready"
  local holder=""
  local vault_ready=false
  for _ in $(seq 1 30); do
    holder="$(kubectl -n vwo get lease vaultwarden-operator-leader -o jsonpath='{.spec.holderIdentity}' 2>/dev/null || true)"
    if [ -n "$holder" ] && kubectl -n vwo logs "$holder" 2>/dev/null | grep -c -e "using API-key" -e "vault client ready" | grep -qx 2; then
      vault_ready=true
      break
    fi
    sleep 2
  done
  [ "$vault_ready" = true ] || die "operator did not authenticate/become ready after switching to API-key auth (holder: $holder)"
  # main.rs's initialize_vault_client() propagates auth failures via `?`, which
  # exits the process -- so a wrong client_id/secret shows up as CrashLoopBackOff,
  # not a hang. Confirm that didn't happen.
  local restarts
  restarts="$(kubectl -n vwo get pod "$holder" -o jsonpath='{.status.containerStatuses[0].restartCount}')"
  [ "$restarts" = "0" ] || die "operator pod restarted $restarts time(s) after switching to API-key auth (likely auth failure)"
}

step_verify_api_key_auth() {
  [ "$SKIP_API_KEY" = true ] && { warn "Skipping API-key auth test (--skip-api-key)"; return; }
  log "Fetching a personal API key for the test account (drives the web vault UI)"
  # `bw` has no non-interactive command for this -- same constraint as
  # register.js -- so it's scraped from the web vault's Settings > Security >
  # Keys > "View API key" flow via get-api-key.js.
  switch_to_api_key "$TEST_EMAIL"

  log "Confirming reconciliation still works over API-key auth"
  local value=""
  for _ in $(seq 1 30); do
    value="$(kubectl -n app-test get secret test-secret -o jsonpath='{.data.password}' 2>/dev/null | base64 -d 2>/dev/null || true)"
    [ -n "$value" ] && break
    sleep 1
  done
  [ -n "$value" ] || die "reconciliation did not produce a secret after switching to API-key auth"
  log "API-key auth OK: operator authenticated via VAULTWARDEN_CLIENT_ID/CLIENT_SECRET and reconciled"
}

# ---------------------------------------------------------------------------
# Step: an account with V2 encryption
# ---------------------------------------------------------------------------
# The account gets items with the same names as the first one, so the existing CRs pick up
# its values. The operator stays on it for the steps that follow.
step_verify_v2_account() {
  log "Creating an account with V2 encryption"
  local url="https://127.0.0.1:${TLS_PROXY_PORT}"
  node "$E2E_DIR/register.js" "$url" "$V2_EMAIL" "$TEST_NAME" "$TEST_PASSWORD"
  node "$E2E_DIR/create-org.js" "$url" "$V2_EMAIL" "$TEST_PASSWORD" "$ORG_NAME"

  # A separate CLI profile. The subshell keeps its session out of the other steps.
  mkdir -p "$WORKDIR/bw-v2"
  (
    export BITWARDENCLI_APPDATA_DIR="$WORKDIR/bw-v2" NODE_TLS_REJECT_UNAUTHORIZED=0
    unset BW_SESSION
    bw config server "$url" >/dev/null
    BW_SESSION="$(bw login "$V2_EMAIL" "$TEST_PASSWORD" --raw)"
    export BW_SESSION
    bw sync >/dev/null

    local org_id coll_id item encoded
    org_id="$(bw list organizations | python3 -c 'import json,sys;print(json.load(sys.stdin)[0]["id"])')"
    coll_id="$(bw list org-collections --organizationid "$org_id" \
      | python3 -c 'import json,sys;print(json.load(sys.stdin)[0]["id"])')"
    for item in \
      '{"type":1,"name":"test-secret","notes":"v2-notes","login":{"username":"v2-user","password":"v2-password","uris":[]},"fields":[{"name":"TOKEN","value":"v2-token","type":1}]}' \
      '{"type":1,"name":"scoped-secret","notes":null,"login":{"username":"v2-user","password":"v2-personal","uris":[]},"fields":[]}' \
      "{\"type\":1,\"name\":\"scoped-secret\",\"organizationId\":\"$org_id\",\"collectionIds\":[\"$coll_id\"],\"notes\":null,\"login\":{\"username\":\"v2-org-user\",\"password\":\"v2-org\",\"uris\":[]},\"fields\":[]}"; do
      encoded="$(bw encode <<<"$item")"
      bw create item "$encoded" >/dev/null
    done
  )

  # Make sure this tests what it says: otherwise a change in the web vault or in the
  # server's defaults could silently turn this into another V1 account.
  local private_key
  kubectl -n vw cp "$(kubectl -n vw get pod -l app=vaultwarden -o jsonpath='{.items[0].metadata.name}')":/data "$WORKDIR/vw-data" >/dev/null
  private_key="$(python3 - "$WORKDIR/vw-data/db.sqlite3" "$V2_EMAIL" <<'PYEOF'
import sqlite3, sys
print(sqlite3.connect(sys.argv[1]).execute("SELECT private_key FROM users WHERE email = ?", sys.argv[2:]).fetchone()[0])
PYEOF
)"
  [[ "$private_key" == 7.* ]] || die "the new account does not use V2 encryption"

  log "Logging in to the V2 account with its password"
  set_credentials "$V2_EMAIL"
  wait_secret_value test-secret password "v2-password"
  wait_secret_value test-secret field_username "v2-user"
  wait_secret_value test-secret-scoped inherited "v2-org"
  wait_secret_value test-secret-scoped explicit "v2-org"

  if [ "$SKIP_API_KEY" = true ]; then
    warn "Skipping API-key login of the V2 account (--skip-api-key)"
  else
    switch_to_api_key "$V2_EMAIL"
  fi
  # A new CR, so its Secret can only come from the current login.
  kubectl apply -n app-test -f - >/dev/null <<'EOF'
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: v2-sources
  namespace: app-test
spec:
  data:
    - key: notes
      secretName: test-secret
      field: notes
    - key: token
      secretName: test-secret
      customField: TOKEN
EOF
  wait_secret_value v2-sources notes "v2-notes"
  wait_secret_value v2-sources token "v2-token"
  log "V2 encryption OK (personal and organization items, notes and custom fields)"
}

# ---------------------------------------------------------------------------
# Step: negative RBAC test (silent-stall symptom)
# ---------------------------------------------------------------------------
step_verify_rbac_gap() {
  [ "$SKIP_RBAC_NEGATIVE" = true ] && { warn "Skipping RBAC-gap negative test (--skip-rbac-negative)"; return; }
  log "Verifying the RBAC-gap failure mode (leases permission missing)"

  kubectl create namespace vwo-norbac --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl -n vwo-norbac create secret generic vaultwarden-operator-credentials \
    --from-literal=VAULTWARDEN_URL="http://vaultwarden.vw.svc.cluster.local" \
    --from-literal=VAULTWARDEN_EMAIL="$TEST_EMAIL" \
    --from-literal=VAULTWARDEN_PASSWORD="$TEST_PASSWORD" \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null

  local rendered="$WORKDIR/vwo-norbac.yaml"
  helm template vwo-norbac "$ROOT_DIR/charts/vaultwarden-operator" \
    --namespace vwo-norbac \
    --set image.repository="${IMAGE_TAG%%:*}" \
    --set image.tag="${IMAGE_TAG##*:}" \
    --set image.pullPolicy=IfNotPresent \
    --set replicaCount=1 \
    --set networkPolicy.enabled=false \
    --set installCRDs=false \
    >"$rendered"

  python3 - "$rendered" <<'PYEOF'
import re, sys
path = sys.argv[1]
with open(path) as f:
    content = f.read()
pattern = re.compile(
    r"  # Leader election Lease\n  - apiGroups:\n      - coordination\.k8s\.io\n"
    r"    resources:\n      - leases\n    verbs:\n(?:      - \w+\n)+",
    re.MULTILINE,
)
new_content, n = pattern.subn("", content)
if n != 1:
    sys.exit(f"expected to strip exactly 1 leases rule, stripped {n}")
with open(path, "w") as f:
    f.write(new_content)
PYEOF

  kubectl apply -f "$rendered" >/dev/null
  kubectl -n vwo-norbac wait --for=condition=Ready pod -l app.kubernetes.io/instance=vwo-norbac --timeout=60s

  sleep 10
  local logs
  logs="$(kubectl -n vwo-norbac logs deployment/vwo-norbac-vaultwarden-operator --tail=10)"
  echo "$logs" | grep -q "Forbidden" || die "expected Forbidden lease errors, got:
$logs"
  echo "$logs" | grep -q "running as leader" && die "operator became leader despite missing RBAC (test invalid)"
  log "RBAC-gap symptom reproduced: pod is Ready but stuck retrying (Forbidden), never reconciles"

  kubectl delete namespace vwo-norbac --wait=false >/dev/null
}

main() {
  step_prereqs
  step_cargo_checks
  step_cluster_and_image
  step_vaultwarden
  step_upgrade_vaultwarden
  step_deploy_operator
  step_verify_happy_path
  step_verify_legacy_migration
  step_verify_v1alpha1_api
  step_verify_vault_scoping
  step_verify_vault_scoping_negative
  step_verify_status_error_clears
  step_verify_monitoring
  step_verify_network_policy
  step_verify_refresh_on_miss
  step_verify_force_sync
  step_verify_sources_and_ownership
  step_verify_target
  step_verify_failover
  step_verify_api_key_auth
  step_verify_v2_account
  step_verify_access_policy
  step_verify_rbac_gap
  log "All e2e checks passed."
}

main
