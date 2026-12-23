"""Security tests on the source, on the runner: secrets with gitleaks and code issues with semgrep
(CRA Annex I, Part II, point 3; docs/sast.md).

Each scanner writes its full SARIF report into the report directory; the agent applies the
repository's suppressions and writes a sanitized copy next to it (`sarif.py`). Only the sanitized
copy is ever uploaded: no code, no secret, no message of the scanner's own leaves the runner.
"""

import json
import re
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any, Literal

import yaml

from cra_agent.sarif import sanitize_sarif
from cra_agent.suppressions import Suppression, apply
from cra_agent.tools import ToolError, ToolRunner, last_lines
from cra_agent.upload import ToolInfo

# Tests, documentation and mocks are not shipped code; secrets are looked for everywhere.
DEFAULT_EXCLUDES = ("tests", "test", "docs", "mocks", "node_modules", ".venv", "cra-reports")

ScanKind = Literal["secrets", "sast"]
_VERSION = re.compile(r"(\d+\.\d+\.\d+)")


class SastError(Exception):
    pass


@dataclass(frozen=True)
class SastReport:
    kind: ScanKind
    tool: ToolInfo
    raw_path: Path
    path: Path  # the sanitized copy, the only one uploaded
    results: int
    suppressed: int


def rules_dir() -> Path:
    """The agent's own semgrep rules (Apache-2.0), shipped in the package."""
    return Path(str(resources.files("cra_agent") / "resources" / "semgrep"))


def _version(runner: ToolRunner, argv: list[str]) -> str:
    completed = runner(argv)
    match = _VERSION.search(completed.stdout + completed.stderr)
    if completed.returncode != 0 or match is None:
        raise ToolError(f"Could not read the version of `{argv[0]}`")
    return match.group(1)


def _relative(uri: str, root: Path) -> str:
    """A path relative to the scanned directory: an absolute one would show the runner's (or a
    developer's) home directory, and suppressions are written relative to the repository."""
    path = uri.removeprefix("file://")
    if not path.startswith("/"):
        return path.removeprefix("./")
    try:
        return Path(path).resolve().relative_to(root).as_posix()
    except ValueError:
        return Path(path).name


def _rule_ids(configs: list[Path]) -> set[str]:
    """The ids as the rule files write them. A file that does not parse is semgrep's to refuse."""
    ids: set[str] = set()
    for config in configs:
        files = [config] if config.is_file() else [*config.rglob("*.yml"), *config.rglob("*.yaml")]
        for file in files:
            try:
                document = yaml.safe_load(file.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, yaml.YAMLError):
                continue
            rules = document.get("rules") if isinstance(document, dict) else None
            for rule in rules if isinstance(rules, list) else []:
                if isinstance(rule, dict) and isinstance(rule.get("id"), str):
                    ids.add(rule["id"])
    return ids


def _restore_rule_texts(log: dict[str, Any], ids: set[str]) -> None:
    """semgrep puts the path of the rule file before a local rule's id (`opt.agent.….cra.go.x`).
    Suppressions and the report use the id its author wrote, which is the same on every runner."""

    def written(rule_id: object) -> object:
        if not isinstance(rule_id, str) or rule_id in ids:
            return rule_id
        parts = rule_id.split(".")
        tails = (".".join(parts[i:]) for i in range(1, len(parts)))
        return next((tail for tail in tails if tail in ids), rule_id)

    for run in log.get("runs", []):
        for rule in run.get("tool", {}).get("driver", {}).get("rules", []):
            for key in ("id", "name"):
                if key in rule:
                    rule[key] = written(rule[key])
            # semgrep's short text is only "Semgrep Finding: <path of the rule file>"; the message
            # its author wrote is the full one.
            short = rule.get("shortDescription", {}).get("text")
            if isinstance(short, str) and short.startswith("Semgrep Finding: "):
                rule["shortDescription"] = rule.get("fullDescription", {"text": rule.get("id")})
        for result in run.get("results", []):
            if "ruleId" in result:
                result["ruleId"] = written(result["ruleId"])


def _relativize(log: dict[str, Any], target: Path) -> None:
    root = target.resolve()
    for run in log.get("runs", []):
        for result in run.get("results", []):
            for location in result.get("locations", []):
                artifact = location.get("physicalLocation", {}).get("artifactLocation", {})
                if isinstance(artifact.get("uri"), str):
                    artifact["uri"] = _relative(artifact["uri"], root)
                    artifact.pop("uriBaseId", None)


def _finish(
    kind: ScanKind,
    tool: ToolInfo,
    raw: Path,
    target: Path,
    suppressions: list[Suppression],
    rule_ids: set[str] | None = None,
) -> SastReport:
    try:
        log: dict[str, Any] = json.loads(raw.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SastError(f"{tool.name} did not write a SARIF report") from exc
    _relativize(log, target)
    _restore_rule_texts(log, rule_ids or set())
    suppressed = apply(log, suppressions)
    sanitized = sanitize_sarif(log)
    path = raw.with_name(raw.name.replace(".raw.sarif", ".sarif"))
    path.write_text(json.dumps(sanitized, indent=2), encoding="utf-8")
    results = sum(len(run.get("results", [])) for run in sanitized["runs"])
    return SastReport(kind, tool, raw, path, results, suppressed)


def scan_secrets(
    target: Path,
    reports: Path,
    *,
    runner: ToolRunner,
    suppressions: list[Suppression],
    baseline_ref: str | None = None,
) -> SastReport:
    """gitleaks, values redacted; `gitleaks:allow` and `.gitleaksignore` are not honoured,
    since they carry no reason."""
    tool = ToolInfo(name="gitleaks", version=_version(runner, ["gitleaks", "version"]))
    raw = reports / "gitleaks.raw.sarif"
    common = [
        "--report-format",
        "sarif",
        "--report-path",
        str(raw),
        "--redact",
        "--no-banner",
        "--exit-code",
        "0",
        "--ignore-gitleaks-allow",
        "--gitleaks-ignore-path",
        str(reports / "no.gitleaksignore"),
    ]
    if baseline_ref:
        argv = ["gitleaks", "git", str(target), "--log-opts", f"{baseline_ref}..HEAD", *common]
    else:
        argv = ["gitleaks", "dir", str(target), *common]
    completed = runner(argv)
    if completed.returncode != 0:
        raise SastError(
            f"gitleaks failed (exit {completed.returncode}):\n{last_lines(completed.stderr)}"
        )
    return _finish("secrets", tool, raw, target, suppressions)


def scan_code(
    target: Path,
    reports: Path,
    *,
    runner: ToolRunner,
    suppressions: list[Suppression],
    configs: list[str],
    excludes: list[str],
    baseline_commit: str | None = None,
) -> SastReport:
    """semgrep with the agent's rules and the customer's own, offline and without metrics;
    `nosemgrep` comments do not hide findings, since they carry no reason."""
    tool = ToolInfo(name="semgrep", version=_version(runner, ["semgrep", "--version"]))
    raw = reports / "semgrep.raw.sarif"
    argv = ["semgrep", "scan", "--config", str(rules_dir())]
    for config in configs:
        if config.startswith(("p/", "r/", "s/")) or "://" in config or config == "auto":
            raise SastError(
                f"--semgrep-config {config!r} would download rules from the Semgrep registry; "
                "give a local file or directory"
            )
        argv += ["--config", config]
    argv += [
        "--sarif",
        "--output",
        str(raw),
        "--metrics",
        "off",
        "--disable-version-check",
        "--disable-nosem",
        "--quiet",
    ]
    for pattern in excludes:
        argv += ["--exclude", pattern]
    if baseline_commit:
        argv += ["--baseline-commit", baseline_commit]
    argv.append(str(target))
    completed = runner(argv)
    # 0: done; 1: findings with --error, which is not passed. Anything else is a failure.
    if completed.returncode not in (0, 1):
        raise SastError(
            f"semgrep failed (exit {completed.returncode}):\n{last_lines(completed.stderr)}"
        )
    rule_ids = _rule_ids([rules_dir(), *map(Path, configs)])
    return _finish("sast", tool, raw, target, suppressions, rule_ids)


def resolve_commit(runner: ToolRunner, target: Path, ref: str) -> str:
    completed = runner(["git", "-C", str(target), "rev-parse", "--verify", f"{ref}^{{commit}}"])
    if completed.returncode != 0:
        raise SastError(
            f"--baseline-ref {ref!r} is not a commit here; fetch it first "
            f"(for example `git fetch origin {ref}`):\n{last_lines(completed.stderr)}"
        )
    return completed.stdout.strip()
