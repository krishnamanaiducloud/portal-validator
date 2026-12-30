# Portal Validator

Portal Validator opens an authorized site in Chromium and reports redirects,
TLS checks, sign-in outcomes, failed resources, console errors and page timings.
This chart runs one instance with an internal dashboard and API.

| Component | Release |
| --- | --- |
| Chart | `1.13.17` |
| Production image | `docker.io/mohankrishna999/portal-validator:1.13.15.6-patched` |
| OCI manifest digest | `sha256:6d35be34cdfcc503cbabdcd842395283ba0057dc3f16478833e98e75c46f80ab` |

The default Linux amd64 image includes managed Chromium. The digest pins the release. For offline installations, preload the pinned image on each eligible node and set `--set image.pullPolicy=Never` with that same public image name. Keep the same digest.

## Before installing

Use Helm 3.8 or later, Kubernetes 1.25 or later, and a Linux amd64 node. Select
a namespace whose operators may share scan results and browser sessions.
The dashboard and API require a pre-existing Secret with a `users.json`
credential file. Generate it privately with `python -m app.dashboard_auth --user
operator --role operator` and redirect stdout to a private file. The command
prompts for a password. Use the `viewer`, `operator` or `admin` role appropriate
to the user's work. Keep both the file and the Secret out of version control.
Restrict port-forward permissions. Require TLS at any gateway and configure
trusted proxy, host and client allowlists before granting it ingress.

The chart creates a ClusterIP Service and denies ingress by default. Egress
allows cluster DNS only until the operator approves individual destinations.
Use a network plugin that enforces this policy and check for
other policies that grant access. The chart creates no public endpoint, RBAC
grants or credentials. It disables service account token mounting, drops Linux
capabilities, runs as a non-root user and keeps the root filesystem read-only.

## Prepare trusted certificates

The application checks its trust inputs before starting the web server. Obtain
a managed PEM bundle and the approved enterprise root CA certificates from your
certificate administrator. **Never include private keys.** The enterprise
directory must contain at least one valid self-signed root CA. Chromium imports
the enterprise roots into its runtime trust store.

For a new namespace, place the managed PEM file at `./ca-bundle.crt` and the
approved `.crt`, `.pem` or `.cer` files directly inside `./enterprise-cas/`.

```sh
kubectl create namespace portal-validator
kubectl -n portal-validator create secret generic portal-validator-users \
  --from-file=users.json=./users.json
kubectl -n portal-validator create configmap portal-validator-trusted-ca \
  --from-file=ca-bundle.crt=./ca-bundle.crt
kubectl -n portal-validator create configmap portal-validator-enterprise-ca \
  --from-file=./enterprise-cas/
```

For an existing namespace, use the names of its approved ConfigMaps in the
values below. For **OpenShift** you can skip the managed ConfigMap creation
and add `--set trust.injectOpenShiftBundle=true` to the install command.
The chart then requests a dedicated ConfigMap from the cluster's trusted bundle
injector. The enterprise ConfigMap is still required. The chart leaves UID
allocation to the namespace's security policy. Set `fsGroup: null` if the
platform assigns its own supplemental group for Secret and volume access.

## Install and check health

```sh
helm upgrade --install portal-validator oci://registry-1.docker.io/mohankrishna999/portal-validator-helm --version 1.13.17 \
  --namespace portal-validator --wait --timeout 5m

kubectl -n portal-validator rollout status deployment/portal-validator
kubectl -n portal-validator port-forward svc/portal-validator 8080:8080
```

Keep the port-forward running. Open <http://127.0.0.1:8080> and check the
health endpoint in another terminal.

```sh
curl --fail http://127.0.0.1:8080/healthz
```

If the pod is waiting for a volume, verify the ConfigMap names and the
`ca-bundle.crt` key. On OpenShift, check that the injector populated the
generated ConfigMap. If startup fails, inspect the container logs for trust
initialization errors. Fix the CA inputs and restart the Deployment.

## Configuration

Set these values in a YAML file and pass it with `-f` to Helm. Reference
existing objects in the release namespace by name. Keep cookies, session
contents, tokens and private keys out of Helm values and release history.

| Value | Default | Purpose |
| --- | --- | --- |
| `trust.managedConfigMap` | `portal-validator-trusted-ca` | Managed PEM bundle under `ca-bundle.crt`. |
| `trust.enterpriseConfigMap` | `portal-validator-enterprise-ca` | Approved corporate CA files for TLS and Chromium. |
| `trust.injectOpenShiftBundle` | `false` | Use an OpenShift-injected bundle in place of the managed ConfigMap. |
| `sessionsSecret` | Empty | Mount a Secret of approved Playwright storage-state JSON files read-only at `/auth`. |
| `authPoliciesConfigMap` | Empty | Load operator-approved authentication destinations from `auth-policies.json`. |
| `readOnlyPolicyConfigMap` | Empty | Load the operator's read-only request policy from `read-only.json`. |
| `maxConcurrentScans` | `2` | Maximum concurrent browser scans. Check CPU and memory before increasing it. |
| `resources.requests` | `250m`, `512Mi` | CPU and memory reservations. |
| `resources.limits` | `2`, `2Gi` | CPU and memory limits. |
| `tmpSizeLimit` | `1Gi` | Disk-backed temporary storage for browser and trust state. |
| `image.repository`, `image.tag`, `image.digest` | Release above | Set all three together for a mirror or another verified build. |
| `image.pullPolicy`, `imagePullSecrets` | `IfNotPresent`, `[]` | Pull behavior and existing registry Secret references. |
| `dashboard.usersSecret` | `portal-validator-users` | Existing Secret containing `users.json`. |
| `dashboard.allowedHosts`, `dashboard.allowedCIDRs` | Loopback | Accepted Host names and client addresses. |
| `dashboard.trustedProxyCIDRs` | `[]` | Trusted TLS terminators that overwrite forwarded client and protocol headers. |
| `fsGroup` | `10001` | Volume group for private files and history. |
| `monitoring.configMap`, `monitoring.existingClaim` | Empty | Set both for schedules under `monitors.json` and a private single-writer PVC at `/history`. |
| `monitoring.profilesConfigMap` | Empty | Exact-origin profile definitions under `profiles.json`. |
| `monitoring.credentials` | `[]` | Each entry maps a `PV_MONITOR_` environment name (`env`) to an existing Secret (`secret`, `key`). |
| `networkPolicy.enabled` | `true` | Keep ingress isolated unless equivalent platform controls are in place. |
| `networkPolicy.allowFrom` | `[]` | Grant specific gateway pods access on TCP 8080. |
| `networkPolicy.allowClusterDNS` | `true` | Permit kube-dns pods in kube-system over UDP and TCP 53. |
| `networkPolicy.allowTo` | `[]` | Approve `cidr` and explicit TCP `ports` for each destination. |

For example, to allow a trusted, authenticated gateway, use both its namespace
and its pod labels. Replace these example identifiers with your own.

```yaml
networkPolicy:
  allowTo:
    - cidr: "192.0.2.18/32"
      ports: [443]
  allowFrom:
    - namespace: gateway
      podLabels:
        app.kubernetes.io/name: authenticated-proxy
```

See the [application documentation](https://github.com/krishnamanaiducloud/portal-validator#readme)
for policy formats, session profiles and scan controls. Validate only sites
that you have permission to check.

## Upgrade and removal

The service keeps active jobs and temporary browser data in one pod. Finish
scans before upgrading or restarting. A replacement pod discards temporary
state and reloads certificates. After rotating CA inputs, run
`kubectl -n portal-validator rollout restart deployment/portal-validator`.

Run `helm uninstall portal-validator -n portal-validator` to remove the release.
Pre-existing Secrets, ConfigMaps and claims remain under operator control.
The Recreate rollout keeps a single owner of the local SQLite database.
Back up the history separately from configuration and identity secrets before
changing storage. Restoring a snapshot requires a fresh database path and a
stopped writer. Never place the database on a shared multi-writer filesystem.

## Signature verification

For releases signed with the [Cosign release key](https://raw.githubusercontent.com/krishnamanaiducloud/portal-validator/main/cosign.pub), check the SHA-256 fingerprint of the DER public key against `artifacthub.io/signKey` and a trusted copy. Verify the immutable chart manifest digest using `cosign verify --key cosign.pub --new-bundle-format=false registry-1.docker.io/mohankrishna999/portal-validator-helm@sha256:<digest>`. The Signed badge depends on registry evidence for each version.
