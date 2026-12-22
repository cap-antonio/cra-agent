# Changelog

All notable changes. Versions follow [Semantic Versioning](https://semver.org); each release
gets security fixes for 5 years from its release date ([SECURITY.md](SECURITY.md)).

## Unreleased

- `cra-agent sast`: a suppression by rule (`rule: cra.python.*`) works. semgrep prefixed the ids
  with the path of the installed rules, so it matched nothing; reports now carry the ids as the
  rule files write them, for your own `--semgrep-config` rules too.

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
