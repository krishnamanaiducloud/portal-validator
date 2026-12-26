# Changelog

## [1.13.15.6-patched](https://github.com/krishnamanaiducloud/portal-validator/releases/tag/v1.13.15.6-patched) · December 26, 2026

Production scope covers the hardened Linux AMD64 service with headless
Chromium 159.0.8154.112 and Helm chart 1.13.16. See the
[platform matrix and limitations](README.md#supported-platforms) and
[installation guide](docs/installation.md).

### Changes since the previous published image

- DNS, TCP, TLS and HTTP observations remain available when browser content
  is inaccessible. The report separates connectivity, application health,
  content access and validation coverage.
- The classifier handles repeated and comma-separated mitigation headers
  and additional challenge form patterns. A challenge served with HTTP 200
  leaves application health unknown and validated content at zero.
- The dashboard supports role-based access, audit logging, approved network
  boundaries and user-initiated companion delivery. A browser observation
  describes a single view and leaves scan coverage unchanged.
- Endpoint assertions and opt-in synthetic checks support availability history
  and incident reporting. The chart requires an existing credential Secret
  and trusted CA inputs. Portal egress requires explicit approval.

### Qualification

The frozen build passed 148 classifier checks and 313 separate targeted
tests. Trivy and the three Grype scans of the production image, SBOM and
all layers reported zero matches at qualification. The CycloneDX inventory
contains 3,078 components. Kind checks covered installation, a configuration
upgrade, rollback and history recovery. Publication uses the existing bytes
and local signatures.

No permitted Udemy session was available. An earlier image's interrupted
endurance campaign establishes neither 24-hour load nor 72-hour stability.
Only Windows Chrome, Edge and Brave are qualified for companion delivery.
Experimental browsers, Vivaldi automation, native Safari, ARM64, OpenShift
rollout, debug and multi-engine images are outside production scope.
