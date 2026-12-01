# cra-agent

Open-source CI agent for the **EU Cyber Resilience Act** (Regulation (EU) 2024/2847).
It runs on your own CI runners, produces a CycloneDX SBOM and security reports in SARIF,
and can send them to a CRA compliance platform.

**Your source code never leaves the runner.** Only build metadata, the SBOM and sanitized
SARIF are uploaded. The exact payload is documented in
[docs/ingest-api-v1.md](docs/ingest-api-v1.md).

> Status: early development. `context` and `sbom` work; `sast` and `dast` are not
> implemented yet and exit with code 3.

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

The SBOM is written to `cra-reports/bom.json` and uploaded only when `CRA_API_URL` is set.

| Option | Environment | Default |
| --- | --- | --- |
| `--target` | `CRA_SBOM_TARGET` | `dir:.` — any syft source: `dir:`, `docker-archive:`, `oci-archive:`, `registry:` |
| `--product-name` | `CRA_PRODUCT_NAME` | Repository name from CI, else from `git remote origin` |
| `--release-version` | `CRA_RELEASE_VERSION` | The tag of a tag build, else the short commit SHA |
| `--exclude` | `CRA_SBOM_EXCLUDE` | Added to the defaults `**/node_modules/**`, `**/.venv/**`, `**/.git/**` |
| `--allow-empty` | `CRA_SBOM_ALLOW_EMPTY` | Off |
| `--output-dir` | `CRA_OUTPUT_DIR` | `cra-reports` |
| `--api-url`, `--api-token` | `CRA_API_URL`, `CRA_API_TOKEN` | Unset — reports stay local |
| `--insecure-http` | `CRA_INSECURE_HTTP` | Off |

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

## Development

```bash
make install   # .venv with dev dependencies
make check     # ruff, mypy, pytest
make image-smoke
make sbom-self # SBOM of the agent's own image (we follow the CRA ourselves)
```

## Security

How this project itself meets the CRA is tracked in
[docs/cra-conformity.md](docs/cra-conformity.md).

## License

Apache License 2.0 — see [LICENSE](LICENSE).
