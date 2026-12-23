# Security policy

cra-agent is a product with digital elements under the Cyber Resilience Act, Regulation (EU)
2024/2847, and we handle its vulnerabilities as Annex I, Part II asks of a manufacturer.

## Reporting a vulnerability

Report it privately through GitHub: **Security → Report a vulnerability** in this repository
(private vulnerability reporting). Please do not open a public issue for a vulnerability.

Include what you found, the version (`cra-agent --version` or the tag you use) and how to
reproduce it. You do not need to have a fix.

## What happens next

| Step | When |
| --- | --- |
| We confirm we received the report | within 3 working days |
| We assess it and tell you whether we accept it | within 10 working days |
| A fix, as a patch release | as soon as possible; for a critical issue within 30 days |
| A security advisory with a CVE, crediting you if you wish | together with the fix |

We coordinate the date of publication with you. If a vulnerability in cra-agent is actively
exploited, we notify it as Article 14 of the CRA requires.

## Supported versions

Every release gets security fixes for **5 years from its release date** (Article 13(8)). A fix
ships as a patch release of the latest minor version of the same major version, so updating
never breaks your pipeline. The end of support of each release is listed in
[CHANGELOG.md](CHANGELOG.md).

| Version | Released | Security fixes until |
| --- | --- | --- |
| 0.1.1 | 2026-12-23 | 2031-12-23 |
| 0.1.0 | 2026-12-17 | 2031-12-17 |

## Scope

The agent code, its `Dockerfile` and `action.yml`. Vulnerabilities in a bundled scanner (syft,
gitleaks, semgrep, nuclei) belong to its project; tell us as well, and we ship a patch release
with the fixed version.
