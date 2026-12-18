# Cybersecurity risk assessment of cra-agent

Article 13(2)–(4) of Regulation (EU) 2024/2847. Version for release 0.1.0, 2026-12-17; reviewed
with every minor release and after any security incident. The outcome decides how the
essential requirements of Annex I, Part I apply ([cra-conformity.md](cra-conformity.md)).

## Intended purpose and use

cra-agent runs in a manufacturer's CI pipeline, as a container, on runners the manufacturer
controls. It reads the source tree or a built image, runs bundled scanners and optionally
uploads an SBOM and sanitized SARIF reports to a CRA platform over HTTPS with a product ingest
token. `dast` sends HTTP requests to a staging URL the user gives. It opens no ports and keeps
no state between runs.

Foreseeable misuse: pointing `dast` at a system the user is not allowed to test; passing the
token inline instead of from a secret; running it on an untrusted pull request with secrets.

## Assets

| Asset | Why it matters |
| --- | --- |
| The manufacturer's source code and secrets in the workspace | Confidentiality (Art. 63); the agent must never send them |
| The ingest token | Lets anyone upload to the manufacturer's product |
| The integrity of the SBOM and reports | The manufacturer's documentation (Annex VII) relies on them |
| The CI runner and the staging target | Must not be harmed by the agent |

## Threats and how they are treated

| Threat | Treatment | Annex I, Part I(2) |
| --- | --- | --- |
| Code, secrets or personal data leave the runner in a report | SARIF reduced by an allowlist; messages replaced by rule descriptions; paths relative; `dast` reports built from template, severity and path only; the platform refuses what the allowlist drops | (e), (g) |
| The token leaks | Read from the environment only, never logged or written; refused over plain HTTP to a non-local host | (d) |
| Upload to a wrong or spoofed platform | Only to an explicit URL, over HTTPS with certificate checks | (b), (e) |
| A compromised or changed scanner | Scanner images and versions pinned in the `Dockerfile`; nuclei templates pinned to a commit and checked at build; the Action pinned by commit | (f), (k) |
| A malicious repository exploits a scanner | Scanners run as subprocesses with an argument list, no shell; no network for `sast` rules (offline); the runner's isolation is the CI provider's | (j), (k) |
| `dast` harms the target or reaches others | Non-destructive templates only, intrusive tags excluded, no out-of-band servers, no redirects, rate limit; documented: scan only what you may test | (h), (i) |
| Reports land in the repository and get committed | Temporary directory with an upload, a git-ignored folder otherwise | (m) |
| A known vulnerability in the agent or a scanner | SBOM of the image; patch releases; private reporting in SECURITY.md | (a), (c) |

## Residual risks and deviations

Listed in [cra-conformity.md](cra-conformity.md#known-deviations): the image runs as root
(needed by GitHub container actions), and the image is built from the `Dockerfile` of the pinned
commit rather than distributed as a signed image. The user's runner, secrets handling and the
choice of `dast` target remain the user's responsibility.
