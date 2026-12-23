# How cra-agent meets the Cyber Resilience Act

We treat cra-agent as a product with digital elements under Regulation (EU) 2024/2847 and
follow the regulation for it ourselves, without relying on any open-source exemption. It is
not in Annex III or IV, so the conformity route is internal control (Module A, Annex VIII
Part I). This page is the public checklist; it is updated together with the change that
moves an item.

Status: **done**, **partial**, **not started**. Everything marked *before first release* must
be done before the first public release.

## Annex I, Part I — properties of the product

| Point | Requirement | How cra-agent meets it | Status |
| --- | --- | --- | --- |
| 2(a) | No known exploitable vulnerabilities at release | The release workflow builds the image, makes its SBOM and attaches it to the release; the SBOM is scanned before the tag is published | partial — the scan of the SBOM is manual |
| 2(b) | Secure by default | Nothing is uploaded unless a platform URL is set; the token goes over plain HTTP only to a local address | done |
| 2(c) | Security updates | Patch releases of the latest minor version, 5 years per release ([SECURITY.md](../SECURITY.md)) | done |
| 2(d) | Protection from unauthorised access | Token read from the environment, never logged or written to reports | done |
| 2(e) | Confidentiality | HTTPS to the platform; source code never sent ([ingest contract](ingest-api-v1.md)) | done |
| 2(f) | Integrity | The Action is pinned by the commit of a release tag; every scanner and the nuclei templates are pinned and checked when the image is built. Signed images: see Known deviations | partial |
| 2(g) | Data minimisation | Only build metadata, SBOM and allowlist-sanitized SARIF are uploaded | done |
| 2(h)–(i) | Availability, no harm to other services | Bounded retries with back-off; `dast` runs non-destructive templates only, without out-of-band servers or redirects, with a rate limit ([dast.md](dast.md)) | done |
| 2(j) | Limited attack surface | No listening ports; scanners run as subprocesses without a shell | done |
| 2(k) | Exploitation mitigation | Pinned scanner versions; minimal base image | partial |
| 2(l) | Recording relevant activity | The CI log of every run; reports kept locally | done |
| 2(m) | Removal of data | With an upload, reports are written to a temporary directory and removed after the run; kept only without an upload or with an explicit `--output-dir`, git-ignored in a directory the agent creates | done |

## Annex I, Part II — vulnerability handling

| Point | Requirement | How | Status |
| --- | --- | --- | --- |
| 1 | SBOM | The release workflow attaches the CycloneDX 1.6 SBOM of the image to each GitHub release | done |
| 2 | Remediate without delay | The image is scanned before every release and installs its distribution's security updates; Dependabot proposes new versions weekly; what is left is listed under Known vulnerabilities | partial — the scan is manual |
| 3 | Regular security testing | CI runs `make check` on every push and pull request; `make rules-test` and `cra-agent sast` on this repository (`make sast-self`) | partial — `sast-self` and `rules-test` are not in CI yet |
| 4 | Public disclosure of fixed vulnerabilities | GitHub security advisories with every security release ([SECURITY.md](../SECURITY.md)) | done |
| 5 | Coordinated vulnerability disclosure policy | [SECURITY.md](../SECURITY.md) | done |
| 6 | Contact for reporting vulnerabilities | Private vulnerability reporting of this repository ([SECURITY.md](../SECURITY.md)) | done |
| 7 | Secure distribution of updates | Releases from this repository only, pinned by commit; signed images: see Known deviations | partial |
| 8 | Free security updates with advisories | Apache 2.0; advisories with every security release | not started |

## Other obligations

| Article | Obligation | Status |
| --- | --- | --- |
| 13(2)–(4) | Documented cybersecurity risk assessment ([risk-assessment.md](risk-assessment.md)) | done |
| 13(8), 13(19) | Support period: 5 years from each release, its end date in [CHANGELOG.md](../CHANGELOG.md) and [SECURITY.md](../SECURITY.md) | done |
| 13(12), 28, 30 | Technical documentation, EU declaration of conformity, CE marking on the website | not started — by 11 December 2027 at the latest |
| 14 | Report actively exploited vulnerabilities (24 h / 72 h / 14 days) | applies from the first public release |

## Known deviations

Choices that weaken a default on purpose, with the reason. Each one is revisited when the
reason goes away.

- **The image runs as root.** GitHub container actions need the default user to access
  `GITHUB_WORKSPACE`. Git's `safe.directory` is set to `*` in the image for the same reason:
  the mounted workspace belongs to another uid. The agent opens no ports and runs scanners
  as subprocesses without a shell (Annex I, Part I, point 2(j)).
- **`action.yml` builds the image on every run**, from the `Dockerfile` of the commit the user
  pins, until an image is published to a registry; then it switches to `docker://<image>:<tag>`
  with a signed, pinned image (Annex I, Part I, point 2(f); Part II, point 7). Until then the
  commit pin and the pinned, checked scanners stand in for the signature.

## Known vulnerabilities

Critical or exploited vulnerabilities in the scanners bundled with 0.1.1, checked on 2026-12-23.
Neither gitleaks nor nuclei has a release with the fixes yet; we ship one as soon as they do.

| Vulnerability | Where | Does it affect cra-agent? |
| --- | --- | --- |
| CVE-2026-111497, memory exhaustion in `andybalholm/brotli` (exploited) | gitleaks 8.30.1 | No. gitleaks decompresses only when it looks into archives, and the agent leaves that off (`--max-archive-depth` 0) |
| CVE-2026-111497, the same library | nuclei 3.11.1 | Only in `dast`, and only if the target itself answers with a crafted brotli stream: that CI job may run out of memory. Nothing leaks and no other job is touched. Scan only your own deployment, and set a memory limit for the job if in doubt |
| CVE-2026-78663, flow control of the Go HTTP/2 server | gitleaks 8.30.1, nuclei 3.11.1 | No. The agent and its scanners open no ports and serve nothing |
