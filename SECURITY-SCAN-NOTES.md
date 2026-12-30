# Security review for portal-validator-helm 1.13.17

Automated release evidence review on December 30, 2026. Recheck by January 28, 2027. No human attestation or suppression is implied. Original reports and CycloneDX inventories are retained in local release evidence.

## published

Manifest `sha256:6d35be34cdfcc503cbabdcd842395283ba0057dc3f16478833e98e75c46f80ab`. Trivy 0.77.0 at 2026-12-30T12:35:17.330773217-06:00 with database 2026-12-29T19:07:49.010187878Z found [0, 0, 0] (vulnerability, misconfiguration, secret). Grype 0.124.0 at 2026-12-30T12:35:54.107927478-06:00 with database 2026-12-30T06:20:26Z reported [2, 2, 2] (image, SBOM, all layers). CycloneDX has 3078 components.

| Advisory | Package/version | Severity | Fixed version | Applicable? | Evidence | Action | Status |
|---|---|---|---|---|---|---|---|
| [CVE-2026-157324](https://cveawg.mitre.org/api/cve/CVE-2026-157324) | busybox 1.38.0-r4 | High | no version listed by scanner | no | The CNA identifies httpd. The BusyBox binary lists 219 applets. httpd is absent from the compiled applet list. Binary SHA256 1659f900713a72080aa40d8ecf29cb9428f292b8762c4521dab2481506236964. | Recheck busybox --list on any package change | NOT AFFECTED |
| [CVE-2026-157325](https://cveawg.mitre.org/api/cve/CVE-2026-157325) | busybox 1.38.0-r4 | Medium | no version listed by scanner | no | The CNA identifies wget. The BusyBox binary lists 219 applets. wget is absent from the compiled applet list. Binary SHA256 1659f900713a72080aa40d8ecf29cb9428f292b8762c4521dab2481506236964. | Recheck busybox --list on any package change | NOT AFFECTED |

## Chart and source checks

Unfiltered Trivy chart findings include KSV-0020, KSV-0021, KSV-0125. KSV-0125 flags the publisher’s Docker Hub repository. The release procedure requires checking the manifest against the published Cosign key. No trust list or scanner defaults were changed.

KSV-0020 and KSV-0021 flag unspecified numeric IDs. The charts allow a platform-assigned identity. The live test uses non-root processes. Restrict admitted UIDs and GIDs through the namespace policy where required.

Gitleaks flagged a public SQLite commit identifier in build/sqlite/metadata.py line 21, revision c61a7f8e. It exactly matches the public upstream patch identifier pinned in the Dockerfile. Fetching the patch and comparing the pinned SHA256 succeeded. Renaming the descriptive metadata field removes the current trigger. The original history finding remains visible. The chart reuses the signed public Linux image unchanged.
