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
| 2(a) | No known exploitable vulnerabilities at release | SBOM of every release image (`make sbom-self`), scanned before release | partial — release scan not automated |
| 2(b) | Secure by default | Nothing is uploaded unless a platform URL is set; the token goes over plain HTTP only to a local address | done |
| 2(c) | Security updates | Patch releases; image tags per version | not started — *before first release* |
| 2(d) | Protection from unauthorised access | Token read from the environment, never logged or written to reports | done |
| 2(e) | Confidentiality | HTTPS to the platform; source code never sent ([ingest contract](ingest-api-v1.md)) | done |
| 2(f) | Integrity | Signed release images (cosign) | not started — *before first release* |
| 2(g) | Data minimisation | Only build metadata, SBOM and allowlist-sanitized SARIF are uploaded | done (SBOM), partial (SARIF sanitizer ready, `sast` pending) |
| 2(h)–(i) | Availability, no harm to other services | Bounded retries with back-off; `dast` uses non-destructive templates only | partial |
| 2(j) | Limited attack surface | No listening ports; scanners run as subprocesses without a shell | done |
| 2(k) | Exploitation mitigation | Pinned scanner versions; minimal base image | partial |
| 2(l) | Recording relevant activity | The CI log of every run; reports kept locally | done |
| 2(m) | Removal of data | With an upload, reports are written to a temporary directory and removed after the run; kept only without an upload or with an explicit `--output-dir`, git-ignored in a directory the agent creates | done |

## Annex I, Part II — vulnerability handling

| Point | Requirement | How | Status |
| --- | --- | --- | --- |
| 1 | SBOM | `make sbom-self` produces the CycloneDX 1.6 SBOM of the agent image | partial — not yet published with releases |
| 2 | Remediate without delay | Dependency and image scans on every release | not started |
| 3 | Regular security testing | `make check` (lint, types, tests); `cra-agent sast` on this repository once available | partial |
| 4 | Public disclosure of fixed vulnerabilities | Security advisories in this repository | not started — *before first release* |
| 5 | Coordinated vulnerability disclosure policy | `SECURITY.md` | not started — *before first release* |
| 6 | Contact for reporting vulnerabilities | `SECURITY.md` and `security.txt` | not started — *before first release* |
| 7 | Secure distribution of updates | Signed images from one registry | not started — *before first release* |
| 8 | Free security updates with advisories | Apache 2.0; advisories with every security release | not started |

## Other obligations

| Article | Obligation | Status |
| --- | --- | --- |
| 13(2)–(4) | Documented cybersecurity risk assessment | not started — *before first release* |
| 13(8), 13(19) | Support period (at least 5 years) with its end date published | not started — *before first release* |
| 13(12), 28, 30 | Technical documentation, EU declaration of conformity, CE marking on the website | not started — by 11 December 2027 at the latest |
| 14 | Report actively exploited vulnerabilities (24 h / 72 h / 14 days) | applies from the first public release |

## Known deviations

Choices that weaken a default on purpose, with the reason. Each one is revisited when the
reason goes away.

- **The image runs as root.** GitHub container actions need the default user to access
  `GITHUB_WORKSPACE`. Git's `safe.directory` is set to `*` in the image for the same reason:
  the mounted workspace belongs to another uid. The agent opens no ports and runs scanners
  as subprocesses without a shell (Annex I, Part I, point 2(j)).
- **`action.yml` builds the image on every run** until the first image is published to a
  registry; then it switches to `docker://<image>:<tag>` with a signed, pinned image (Annex I,
  Part I, point 2(f)).
