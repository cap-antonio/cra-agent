# cra-agent

Open-source CI agent for the **EU Cyber Resilience Act** (Regulation (EU) 2024/2847).
It runs on your own CI runners, produces a CycloneDX SBOM and security reports in SARIF,
and can send them to a CRA compliance platform.

**Your source code never leaves the runner.** Only build metadata, the SBOM and sanitized
SARIF are uploaded. The exact payload is documented in
[docs/ingest-api-v1.md](docs/ingest-api-v1.md).

> Version 0.1.1. Every release gets security fixes for 5 years ([SECURITY.md](SECURITY.md));
> changes are in [CHANGELOG.md](CHANGELOG.md).

## Using the GitHub Action

Pin the Action to the commit of a release tag, not to a branch: a commit cannot be moved, so
what runs in your pipeline is exactly what was released. The image is built from that
commit's `Dockerfile`, with every scanner pinned to a version.

```yaml
- uses: cap-antonio/cra-agent@<commit of v0.1.1>  # v0.1.1
  with:
    command: sbom
    api-url: ${{ vars.CRA_API_URL }}
    api-token: ${{ secrets.CRA_API_TOKEN }}
```

The commit of each tag is listed on its release page.

## Commands

| Command | What it does | Tools |
| --- | --- | --- |
| `cra-agent context` | Print the build metadata detected from the CI environment | — |
| `cra-agent sbom` | CycloneDX 1.6 SBOM of a source tree or a container image | syft |
| `cra-agent sast` | Secrets and code issues, optionally only in the diff | gitleaks, semgrep |
| `cra-agent dast` | Non-destructive scan of a staging URL | nuclei |

Supported CI: GitHub Actions, GitLab CI, Azure DevOps, Bitbucket Pipelines, Jenkins, and
plain `docker run` locally.

## `cra-agent sbom`

```bash
# Source tree (lockfiles and manifests)
docker run --rm -v "$PWD:/workspace" cra-agent:dev sbom

# The image you ship — the most accurate SBOM for a containerised product
docker save my-app:1.4.2 -o my-app.tar
docker run --rm -v "$PWD:/workspace" cra-agent:dev sbom --target docker-archive:my-app.tar
```

The SBOM is uploaded only when `CRA_API_URL` is set. It is build output, not source, so the
agent does not leave it in your repository unless you ask:

| Run | Where `bom.json` goes |
| --- | --- |
| With an upload | A temporary directory outside the working tree, removed after the run |
| Without an upload (a local check) | `cra-reports/`, git-ignored by a `.gitignore` the agent puts there |
| `--output-dir DIR` | `DIR`. A directory the agent creates gets the same `.gitignore`; an existing one is left as it is |

Do not commit SBOMs: a committed one drifts from the build it describes. To keep it next to
a CI run, store it as a build artifact:

```yaml
- uses: cap-antonio/cra-agent@<commit of v0.1.1>  # v0.1.1
  with:
    command: sbom
    api-url: ${{ vars.CRA_API_URL }}
    api-token: ${{ secrets.CRA_API_TOKEN }}
    output-dir: cra-reports
- uses: actions/upload-artifact@v4
  with:
    name: sbom
    path: cra-reports/bom.json
```

| Option | Environment | Default |
| --- | --- | --- |
| `--target` | `CRA_SBOM_TARGET` | `dir:.` — any syft source: `dir:`, `docker-archive:`, `oci-archive:`, `registry:` |
| `--product-name` | `CRA_PRODUCT_NAME` | Repository name from CI, else from `git remote origin` |
| `--release-version` | `CRA_RELEASE_VERSION` | The tag of a tag build, else the short commit SHA |
| `--exclude` | `CRA_SBOM_EXCLUDE` | Added to the defaults `**/node_modules/**`, `**/.venv/**`, `**/.git/**` |
| `--allow-empty` | `CRA_SBOM_ALLOW_EMPTY` | Off |
| `--output-dir` | `CRA_OUTPUT_DIR` | See above: `cra-reports/` without an upload, a temporary directory with one |
| `--api-url`, `--api-token` | `CRA_API_URL`, `CRA_API_TOKEN` | Unset — reports stay local |
| `--insecure-http` | `CRA_INSECURE_HTTP` | Off |
| `--fail-on kev\|critical\|high` | `CRA_FAIL_ON` | Off. With it the agent waits for the platform's release gate and fails the build when it blocks at that threshold |
| `--gate-timeout` | `CRA_GATE_TIMEOUT` | 900 seconds |

What to expect:

- **Shipped dependencies only.** For source trees syft reads lockfiles and manifests;
  development-only packages (e.g. npm `devDependencies`) are not listed. Installed
  dependency folders are excluded by default.
- **An empty SBOM is an error.** It almost always means a missing lockfile — Python projects
  with only `pyproject.toml` are the common case. Commit a lockfile or scan the built image.
- **Packages, not files.** Per-file entries that syft emits for images are removed.
- **Valid CycloneDX 1.6.** Licence ids that are not SPDX identifiers (common in Debian
  packages) move to the licence name, and the SBOM is checked against the official schema
  before it is written.
- **Secure by default.** The ingest token goes over plain HTTP only to a local address
  (`localhost`, `127.0.0.1`, `host.docker.internal`); anything else needs HTTPS or an
  explicit `--insecure-http`.

### Failing the build on the release gate

The platform scans every uploaded SBOM and computes a release gate: `blocked` while a finding
without a VEX decision of `not_affected` or `fixed` is known exploited or Critical/High.
`--fail-on` is off by default, so the agent never breaks a pipeline unless you ask:

| `--fail-on` | Fails on |
| --- | --- |
| `kev` | Known exploited vulnerabilities only |
| `critical` | Known exploited, or Critical |
| `high` | Any blocking finding |

The agent waits while the scan runs (up to `--gate-timeout`), lists the findings that block,
and exits with code 1. A decision on the platform clears a finding without a new build.

## `cra-agent sast`

Secrets with gitleaks and code issues with semgrep, on the runner; only a sanitized SARIF
report of each is uploaded — no code, secret or scanner message leaves the runner. See
[docs/sast.md](docs/sast.md) for the rules, suppressions and what is sent.

```bash
docker run --rm -v "$PWD:/workspace" cra-agent:dev sast
docker run --rm -v "$PWD:/workspace" cra-agent:dev sast --baseline-ref origin/main
```

## `cra-agent dast`

A non-destructive nuclei scan of a staging URL: misconfiguration, exposed files, TLS and
security headers, with pinned templates and nothing that logs in, writes or loads the target.
Only the template, severity and the path that matched are uploaded. Scan only what you are
allowed to test. See [docs/dast.md](docs/dast.md).

```bash
docker run --rm cra-agent:dev dast --target https://staging.example.com/
```

## Development

```bash
make install   # .venv with dev dependencies
make check     # ruff, mypy, pytest
make image-smoke
make rules-test # the agent's semgrep rules against tests/semgrep
make sbom-self # SBOM of the agent's own image (we follow the CRA ourselves)
```

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md). How this project
itself meets the CRA is tracked in [docs/cra-conformity.md](docs/cra-conformity.md), its risk
assessment in [docs/risk-assessment.md](docs/risk-assessment.md).

## License

Apache License 2.0 — see [LICENSE](LICENSE).
