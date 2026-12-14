# `cra-agent sast`

Security tests of the source on your CI runner: secrets with
[gitleaks](https://github.com/gitleaks/gitleaks) and code issues with
[semgrep](https://github.com/semgrep/semgrep). CRA Annex I, Part II, point 3 asks for effective and
regular tests and reviews of the product's security; Annex VII, point 6 puts their reports into
the technical documentation. These reports are one input, not proof of compliance: whether the
product meets the essential requirements is the manufacturer's assessment.

## What leaves the runner

Each scanner writes its full report; the agent then

1. makes every file path relative to the scanned directory,
2. applies your suppressions (below),
3. reduces the report by an allowlist (`src/cra_agent/sarif.py`) and writes the sanitized copy.

Only the sanitized copy is uploaded, as described in [ingest-api-v1.md](ingest-api-v1.md): rule
ids and descriptions, levels, file paths and line numbers, hash fingerprints and suppressions with
their justification. Code snippets, scanner messages (they quote the matched code or secret),
rule help, command lines and environment never leave the runner. gitleaks also redacts secret
values in its own report. With an upload the full reports live in a temporary directory removed
after the run; without one they stay in the git-ignored `cra-reports/` for you to read.

## Rules

semgrep runs **offline** with the agent's own rules, `src/cra_agent/resources/semgrep/`
(Apache-2.0), tested by `make rules-test`. Rules of the Semgrep registry are not bundled. Each rule
names the CWE and the essential requirement of Annex I Part I(2) it serves:

| Language | Rules |
| --- | --- |
| Python | command through a shell, `os.system`, `eval`/`exec`, unsafe deserialization (pickle, marshal, `yaml.load`), MD5/SHA-1, TLS verification off, SQL built from strings, debug web server, `tempfile.mktemp` |
| JavaScript, TypeScript | `eval`/`new Function`, `child_process.exec` with a computed command, TLS verification off, MD5/SHA-1, `innerHTML`/`document.write` with a computed value |
| Go | `InsecureSkipVerify`, MD5/SHA-1, `sh -c` with a computed command, SQL built with `fmt.Sprintf` |
| Java | MD5/SHA-1, DES/RC4/ECB ciphers, `Runtime.exec` with a computed command, SQL built by concatenation, `ObjectInputStream.readObject` |

Add your own with `--semgrep-config PATH` (a local file or directory, repeatable); registry
names such as `p/python` are refused, since they would download rules. Metrics and version checks
are off. Code analysis skips `tests`, `test`, `docs`, `mocks`, `node_modules`, `.venv` and
`cra-reports` (`--exclude` adds more); secrets are looked for everywhere.

`--baseline-ref origin/main` reports only what changed since that ref: semgrep compares with the
commit, gitleaks scans only the commits after it. Fetch the ref first in shallow clones.

## Suppressions, only with a reason

A finding is suppressed only in `.cra-agent/suppressions.yml` of the scanned directory (or
`--suppressions PATH`), and every entry needs a justification:

```yaml
suppressions:
  - rule: cra.python.subprocess-shell   # a rule id, or a glob such as cra.python.*
    path: tools/**                      # optional glob of paths
    justification: Build scripts only; every argument is a constant.
  - fingerprint: 3f9a1c0b               # one finding exactly, from the report
    justification: Test key for the public sandbox, revoked.
```

The finding stays in the report, marked suppressed with your justification, so it can be shown
to an assessor. Suppressions without a reason are not honoured: `nosemgrep` comments
(`--disable-nosem`), `gitleaks:allow` comments (`--ignore-gitleaks-allow`) and `.gitleaksignore`.
A file with an entry that lacks a justification, or names neither a rule nor a fingerprint, fails
the run.

## Options

| Option | Environment | Default |
| --- | --- | --- |
| `--target` | `CRA_SAST_TARGET` | `.` |
| `--semgrep-config` | `CRA_SEMGREP_CONFIG` | none; the agent's rules always run |
| `--exclude` | `CRA_SAST_EXCLUDE` | added to the defaults above |
| `--baseline-ref` | `CRA_BASELINE_REF` | none: the whole tree |
| `--suppressions` | `CRA_SUPPRESSIONS` | `TARGET/.cra-agent/suppressions.yml` |
| `--release-version`, `--output-dir`, `--api-url`, `--api-token`, `--insecure-http` | as for `sbom` | |

The command exits with 0 whatever the findings: it reports, it does not gate. A scanner that
fails, or an invalid suppressions file, exits with 1.
