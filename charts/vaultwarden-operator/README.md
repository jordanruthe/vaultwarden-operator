# vaultwarden-operator Helm Chart

A Kubernetes operator that syncs secrets from a [Vaultwarden](https://github.com/dani-garcia/vaultwarden)
(self-hosted Bitwarden) instance into native Kubernetes `Secret` objects using client-side
Bitwarden crypto.

## Installing

```sh
helm repo add vaultwarden-operator https://jordanruthe.github.io/vaultwarden-operator
helm repo update
```

### 1. Create the credentials Secret

The operator reads Vaultwarden credentials from a pre-existing Kubernetes Secret.
Create it before installing the chart:

```sh
kubectl create namespace vaultwarden-operator-system

kubectl create secret generic vaultwarden-operator-credentials \
  --namespace vaultwarden-operator-system \
  --from-literal=VAULTWARDEN_URL=https://vault.example.com \
  --from-literal=VAULTWARDEN_EMAIL=operator@example.com \
  --from-literal=VAULTWARDEN_PASSWORD=supersecret
```

For API-key auth (bypasses 2FA), also add `VAULTWARDEN_CLIENT_ID` and
`VAULTWARDEN_CLIENT_SECRET` to the same Secret. The chart wires them in
automatically (as optional keys), and the operator logs
`using API-key (client_credentials) grant` at startup when they are present.

### 2. Install the chart

```sh
helm install vaultwarden-operator vaultwarden-operator/vaultwarden-operator \
  --namespace vaultwarden-operator-system \
  --create-namespace
```

## Upgrading

```sh
helm upgrade vaultwarden-operator vaultwarden-operator/vaultwarden-operator \
  --namespace vaultwarden-operator-system
```

The CRD is templated and gated by `installCRDs` (default `true`), so Helm will upgrade
it alongside the chart. The CRD is annotated with `helm.sh/resource-policy: keep` to
prevent accidental deletion of user resources on `helm uninstall`.

Some versions have breaking changes. Read the notes for each one you upgrade past:

- [Upgrading to 1.0.0](https://github.com/jordanruthe/vaultwarden-operator#upgrading-to-100):
  the `vaultwardenSecret` alias is rejected, `v1alpha1` is deprecated, and Kubernetes 1.25 is required
- [Upgrading to 0.5.0](https://github.com/jordanruthe/vaultwarden-operator#upgrading-to-050)

## Metrics

The operator serves Prometheus metrics on `/metrics` of the health port. To have Prometheus
find the pods by annotation:

```yaml
podAnnotations:
  prometheus.io/scrape: "true"
  prometheus.io/port: "8081"
```

See [Monitoring](https://github.com/jordanruthe/vaultwarden-operator#monitoring) for the metrics
and alerts.

## Uninstalling

```sh
helm uninstall vaultwarden-operator --namespace vaultwarden-operator-system
```

**Note:** The CRD is retained after uninstall (resource-policy: keep). To remove it:

```sh
kubectl delete crd vaultwardensecrets.secrets.vaultwarden.io
```

## Values

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `installCRDs` | bool | `true` | Install the VaultwardenSecret CRD |
| `image.repository` | string | `ghcr.io/jordanruthe/vaultwarden-operator` | Container image repository |
| `image.tag` | string | `""` | Image tag (defaults to chart appVersion) |
| `image.pullPolicy` | string | `IfNotPresent` | Image pull policy |
| `imagePullSecrets` | list | `[]` | Image pull secrets |
| `replicaCount` | int | `1` | Number of replicas. Leader election is enabled so `>1` is safe for HA. |
| `nameOverride` | string | `""` | Override for chart name |
| `fullnameOverride` | string | `""` | Override for full resource name |
| `serviceAccount.create` | bool | `true` | Create a ServiceAccount |
| `serviceAccount.name` | string | `""` | ServiceAccount name (generated if empty) |
| `serviceAccount.annotations` | object | `{}` | ServiceAccount annotations |
| `rbac.create` | bool | `true` | Create ClusterRole and ClusterRoleBinding |
| `credentials.existingSecret` | string | `vaultwarden-operator-credentials` | Name of the pre-existing credentials Secret |
| `vault.cacheRefreshInterval` | string | `""` | Background vault re-sync interval (operator default `5m`) |
| `vault.minRefreshInterval` | string | `""` | Cooldown between on-demand re-syncs (operator default `30s`) |
| `vault.accessPolicy` | object | `{}` | Map of namespace to the organizations it may read (`"*"` = whole account). Empty allows everything; once set, unlisted namespaces are denied |
| `env.RUST_LOG` | string | `info` | Log level |
| `extraEnv` | list | `[]` | Additional env vars (raw envVar objects) |
| `podSecurityContext` | object | hardened (uid/gid 65532, seccomp) | Pod security context |
| `securityContext` | object | hardened (no privilege escalation, read-only FS) | Container security context |
| `resources.requests.cpu` | string | `50m` | CPU request |
| `resources.requests.memory` | string | `64Mi` | Memory request |
| `resources.limits.cpu` | string | `200m` | CPU limit |
| `resources.limits.memory` | string | `256Mi` | Memory limit |
| `healthPort` | int | `8081` | Port of the health and metrics server |
| `livenessProbe.initialDelaySeconds` | int | `15` | Liveness probe initial delay |
| `livenessProbe.periodSeconds` | int | `20` | Liveness probe period |
| `readinessProbe.initialDelaySeconds` | int | `5` | Readiness probe initial delay |
| `readinessProbe.periodSeconds` | int | `10` | Readiness probe period |
| `networkPolicy.enabled` | bool | `true` | Enable NetworkPolicy |
| `networkPolicy.ingressPorts` | list | `[]` | Allowed ingress ports; empty means `healthPort` |
| `networkPolicy.egressPorts` | list | 53/UDP, 53/TCP, 443/TCP, 6443/TCP | Allowed egress ports |
| `nodeSelector` | object | `{}` | Node selector |
| `tolerations` | list | `[]` | Tolerations |
| `affinity` | object | `{}` | Affinity rules |
| `podAnnotations` | object | `{}` | Pod annotations |
| `podLabels` | object | `{}` | Pod labels |
| `terminationGracePeriodSeconds` | int | `10` | Pod termination grace period |

## CRD sync note

`templates/crd.yaml` is a vendored copy of `config/crd/vaultwardensecret.yaml`, which
is generated by:

```sh
cargo run --bin crdgen > config/crd/vaultwardensecret.yaml
```

When the CRD schema changes, regenerate that file and copy it into `templates/crd.yaml`
(keep both in sync).
