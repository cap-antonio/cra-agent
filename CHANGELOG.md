# Changelog

All notable changes. Versions follow [Semantic Versioning](https://semver.org); each release
gets security fixes for 5 years from its release date ([SECURITY.md](SECURITY.md)).

## 0.1.1 — 2026-12-23

Security fixes until 2031-12-23.

- `cra-agent sast`: a suppression by rule (`rule: cra.python.*`) works. semgrep prefixed the ids
  with the path of the installed rules, so it matched nothing; reports now carry the ids as the
  rule files write them, for your own `--semgrep-config` rules too.
- `cra-agent sast`: a semgrep result is titled with the message of its rule ("TLS certificate
  verification is switched off"), not "Semgrep Finding: opt.agent.lib…".
- `cra-agent dast` fails when the target does not answer. It uploaded an empty report, which the
  platform counted as a test.
- `--fail-on`: a dropped connection while waiting for the gate is retried, as uploads are, instead of
  failing the build at once.
- The image installs the security updates of its Linux distribution when it is built. Known
  vulnerabilities left in the bundled scanners, and whether they matter here:
  [docs/cra-conformity.md](docs/cra-conformity.md#known-vulnerabilities).
- Azure Pipelines: the whole branch name is recorded (`feature/tools`, not `tools`), and for a pull
  request its source branch.

## 0.1.0 — 2026-12-17

Security fixes until 2031-12-17.

First release.

- `cra-agent sbom`: CycloneDX 1.6 SBOM of a source tree or a container image (syft), checked
  against the official schema; an empty SBOM is an error.
- `cra-agent sast`: secrets (gitleaks) and code issues (semgrep with the agent's own rules,
  offline), suppressions only with a justification.
- `cra-agent dast`: non-destructive scan of a staging URL (nuclei with pinned templates).
- SARIF reduced by an allowlist before upload: no code, secrets, hosts or scanner messages.
- `--fail-on kev|critical|high`: fail the build on the platform's release gate.
- Upload to a CRA platform through ingest API v1; CI detection for GitHub Actions, GitLab CI,
  Azure DevOps, Bitbucket Pipelines and Jenkins.
- GitHub Action building the image from this repository's `Dockerfile`.
