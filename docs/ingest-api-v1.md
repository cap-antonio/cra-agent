# Ingest API v1

This is the complete list of what `cra-agent` sends to a CRA platform. It is published so
that anyone can check that **source code never leaves the CI runner**. Anything not
described here is not sent.

## Endpoints

| Method and path | Body |
| --- | --- |
| `POST /api/v1/ingest/sbom` | CycloneDX 1.6 JSON SBOM |
| `POST /api/v1/ingest/sarif` | Sanitized SARIF 2.1.0 log |

Both take `multipart/form-data` with two parts:

| Part | Content type | Content |
| --- | --- | --- |
| `metadata` | `application/json` | Build metadata (below) |
| `file` | `application/json` | The SBOM or SARIF document, at most 50 MiB |

The SBOM is syft's CycloneDX 1.6 output as the agent writes it to `bom.json`, with three
changes: per-file entries (`"type": "file"`) are removed, licence identifiers that are not
on the SPDX list move from `license.id` to `license.name`, and `cra-agent` is added to
`metadata.tools`. The agent validates the result against the official CycloneDX 1.6 JSON
schema before writing it; the platform validates it again and rejects anything invalid
with `422`. It lists package names, versions, licences, purl/cpe identifiers and the
paths of the manifests they were found in — no file contents.

Authentication: `Authorization: Bearer <token>`. The token is an ingest token issued per
product on the platform; it identifies the tenant and the product.

## Build metadata

```json
{
  "schema_version": "1",
  "agent_version": "0.1.0",
  "release_version": "v1.4.2",
  "commit_sha": "4f2c…",
  "ref": "v1.4.2",
  "ref_type": "tag",
  "ci_provider": "github",
  "pipeline_url": "https://github.com/acme/router-fw/actions/runs/42",
  "tool": { "name": "syft", "version": "1.57.2" },
  "scan_kind": null
}
```

| Field | Meaning |
| --- | --- |
| `release_version` | The tag name for tag builds, the `--release-version` override if given, otherwise `null` (a non-release build). The platform trims surrounding white space (`" 1.0"` is the release `1.0`); a version of white space only is refused with `422` |
| `ref`, `ref_type` | Branch or tag name; `branch`, `tag` or `null` |
| `ci_provider` | `github`, `gitlab`, `azure`, `bitbucket`, `jenkins` or `local` |
| `pipeline_url` | Link to the CI run, when the provider exposes one |
| `tool` | Scanner that produced the file |
| `scan_kind` | SARIF only: `secrets`, `sast` or `dast`; `null` for SBOMs |

These values come only from the CI variables listed in `src/cra_agent/ci.py` or, outside
CI, from `git rev-parse` / `git describe`. No other environment variable is read for
upload.

## What a sanitized SARIF log contains

The agent keeps the full report locally and uploads a copy reduced by an allowlist
(`src/cra_agent/sarif.py`):

- **Kept:** tool name and version; of each rule only its id, name, short and full description
  (plain text, at most 2000 characters), help URI, default level, and the tags, precision and
  security-severity properties; rule ID, level, file path relative to the scanned directory, line
  and column numbers, fingerprints that look like hashes or identifiers (and commit SHA),
  suppressions that carry a justification.
- **Removed:** code snippets and context regions, result messages (replaced by the rule's
  own description, because scanners interpolate matched code and secrets into them), rule help
  and examples, fixes,
  code flows, stacks, logical locations (function names), artifact contents, command lines
  and environment, web requests and responses, commit author / e-mail / date / message.

## Responses

| Status | Meaning |
| --- | --- |
| `201 Created` | Stored |
| `200 OK` | The same file (same SHA-256) was already stored for this build or, with `release_version`, in that release; nothing changed |
| `401` | Missing or invalid token |
| `403` | The platform's plan does not include this: SARIF reports, the release gate, or an SBOM without `release_version` on a plan that takes releases only. `detail` says what to do |
| `413` | File larger than 50 MiB |
| `422` | Not a CycloneDX 1.6 document or a sanitized SARIF 2.1.0 log, or invalid metadata. The platform checks a SARIF log against the same allowlist and refuses, rather than drops, any other field: a report that did not go through the agent is never kept. Also an SBOM with more than 50,000 components, or a file with more than 2 million JSON values |
| `429` | The company reached its daily ceiling of files or megabytes; the message says when uploads start again. Not retried |
| `502`, `503`, `504` | Temporary (`503` also while the platform receives too many files at once); the agent retries up to 3 times |

Body of `200` and `201`:

```json
{ "artifact_id": "…", "release_id": "…", "sha256": "…", "duplicate": false }
```

`release_id` is `null` for non-release builds.

## Release gate (read-only)

Used only when the agent runs with `--fail-on`. It sends nothing beyond the token; it
reads the platform's verdict on an SBOM the agent has just uploaded.

`GET /api/v1/ingest/sbom/{artifact_id}/gate`

```json
{
  "status": "blocked",
  "blocking": [
    { "vulnerability_id": "CVE-2024-3094", "component": "pkg:deb/debian/xz-utils@5.6.0", "exploited": true, "severity": "critical" }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `status` | `pending` (scan not finished), `passed` or `blocked` |
| `blocking` | Findings without a VEX status of `not_affected` or `fixed` that are known to be exploited or have severity `critical` or `high` |
| `exploited` | Listed as exploited in CISA KEV or ENISA EUVD |
| `severity` | `critical`, `high`, `medium`, `low` or `unknown` |

The agent applies its own threshold to `blocking`: `--fail-on kev` fails only on
`exploited: true`, `critical` also on `severity: critical`, `high` on any entry. It polls
while the status is `pending` and fails if the verdict does not arrive before its timeout.
Without `--fail-on` the agent never calls this endpoint.

## Versioning

Additive changes (new optional fields) stay in v1. Anything that would break an existing
agent goes to `/api/v2/`, and the platform keeps serving v1.
