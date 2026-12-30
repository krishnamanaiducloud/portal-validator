# Install Portal Validator 1.13.15.6-patched

The current chart is `1.13.17`. It uses the verified public image digest shown below. After preparing the required access Secret and trusted CA, run

```sh
helm upgrade --install portal-validator oci://registry-1.docker.io/mohankrishna999/portal-validator-helm --version 1.13.17 --namespace portal-validator --wait --timeout 5m
```

## Historical release verification for chart 1.13.16

The production image is Linux AMD64 only. Helm chart `1.13.16` pins the image by
tag and manifest digest. The original package defaults to a preloaded image with
a local repository name and pull policy `Never`. The Docker Hub command below
overrides only the repository and pull policy. Keep the digest unchanged.

## Verify the distribution

| Artifact | SHA-256 |
| --- | --- |
| Docker image manifest | `6d35be34cdfcc503cbabdcd842395283ba0057dc3f16478833e98e75c46f80ab` |
| Helm OCI manifest | `fd7bdf290d007b990790e5745e3f3a0c289e97311b923a0c4d5f28dd6e2fddab` |
| Helm package | `ac27ab55a62dfb069792773dd25f62599494def94a5e4c8e91bb66d2dcfe39a4` |
| Windows companion ZIP | `615c1997088f9f46f3bf6892deca0f186df993ead45efe80d5b1aab577d714b5` |

```sh
docker pull --platform linux/amd64 docker.io/mohankrishna999/portal-validator@sha256:6d35be34cdfcc503cbabdcd842395283ba0057dc3f16478833e98e75c46f80ab
helm pull oci://registry-1.docker.io/mohankrishna999/portal-validator-helm --version 1.13.16
echo 'ac27ab55a62dfb069792773dd25f62599494def94a5e4c8e91bb66d2dcfe39a4  portal-validator-helm-1.13.16.tgz' | sha256sum -c -
```

The [release assets](https://github.com/krishnamanaiducloud/portal-validator/releases/tag/v1.13.15.6-patched)
include the original signed checksum list, public keys, companion, chart,
verification script and a ZIP containing the production attestations and
CycloneDX SBOM. The signed list also names three offline-only files, the
local README, chart guide and image tar. The registry delivers the image.
The two keys are release-specific local keys. Independently confirm the
fingerprints with your release operator before trusting these signatures.

Download the release assets to a clean directory. On Linux, run these commands
with Python 3, OpenSSL and GNU coreutils. The final check requires all 16
distributed entries, including the extracted attestation files.

```sh
set -eu
export LC_ALL=C
echo 'e736e26b4cf45f2d3a59dce31f97281841f53dafb6baf3f4a7610a9cc30454b9  release-signing.pub' | sha256sum -c -
openssl dgst -sha256 -verify release-signing.pub -signature SHA256SUMS.sig SHA256SUMS
unzip portal-validator-1.13.15.6-patched-attestations.zip
sha256sum -c --ignore-missing SHA256SUMS > verified.txt
test "$(grep -c ': OK$' verified.txt)" -eq 16
python3 -B verify_images.py attestations --variants prod --verify bbc2086a03726d794242fe29f48f0a8f9586cff6b87d20342ae331f68360c8a3
```

The signed statement binds the image to the validated working-tree inputs,
SBOM and build records. The build predates the release commit and makes no
Git revision assertion. The signatures cover the original files inside the
attestation ZIP. The outer ZIP is a transport archive.

## Prepare a private namespace

Use Helm 3.8 or later, Kubernetes 1.25 or later, Linux AMD64 workers and a
network plugin that enforces NetworkPolicy. The release was exercised in Kind.
Keep the dashboard private. A direct development launch defaults to open access.

Generate `users.json` in a protected directory outside the repository as described
in the [access guide](auth.md). Use the `operator` role for public scans. Obtain
a managed PEM bundle and a directory of approved enterprise root CA certificates,
including at least one self-signed root. Include public certificates only.
For a new namespace, run the following from that protected directory.

```sh
kubectl create namespace portal-validator
kubectl -n portal-validator create secret generic portal-validator-users \
  --from-file=users.json=./users.json
kubectl -n portal-validator create configmap portal-validator-trusted-ca \
  --from-file=ca-bundle.crt=./ca-bundle.crt
kubectl -n portal-validator create configmap portal-validator-enterprise-ca \
  --from-file=./enterprise-cas/
```

## Deploy from Docker Hub

```sh
helm upgrade --install portal-validator oci://registry-1.docker.io/mohankrishna999/portal-validator-helm \
  --version 1.13.16 --namespace portal-validator \
  --set-string image.repository=docker.io/mohankrishna999/portal-validator \
  --set-string image.pullPolicy=IfNotPresent --wait --timeout 5m
kubectl -n portal-validator rollout status deployment/portal-validator
kubectl -n portal-validator port-forward svc/portal-validator 8080:8080
```

Open [the forwarded dashboard](http://127.0.0.1:8080/) and sign in. A successful
`GET /healthz` checks only the validator process. The default policy permits DNS
and denies portal traffic. Add only authorized destination CIDRs and web ports
through `networkPolicy.allowTo` in a private values file. Retain those settings
on upgrades. Keep credentials out of values and command arguments.

For [scheduled monitoring](synthetic-monitoring.md), configure an existing
monitor ConfigMap and a single-writer claim together. Back up history before
upgrades. See the [chart guide](../charts/portal-validator/README.md) for
storage and policy settings. Its preloading instructions apply to offline
installations. For an existing release, review `helm history portal-validator
-n portal-validator` before rolling back to a verified revision. A Helm
rollback does not restore an external database or Secret.
