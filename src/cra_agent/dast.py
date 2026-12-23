"""Security tests of a running deployment: a non-destructive nuclei scan of a staging URL
(CRA Annex I, Part II, point 3; docs/dast.md).

nuclei writes one JSON line per match into the report directory. Its own SARIF is not used: it
loses the path of a match and puts the host into the rule descriptions. The agent builds the
SARIF itself from the lines, keeping per match only the template, its severity and the path
(without host, port or query), then applies the suppressions and the same allowlist as `sast`.
Requests, responses and extracted values never reach the report that is uploaded.
"""

import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import httpx

from cra_agent.sarif import sanitize_sarif
from cra_agent.suppressions import Suppression, apply
from cra_agent.tools import ToolError, ToolRunner, last_lines
from cra_agent.upload import ToolInfo

# Template tags that run: misconfiguration, exposed files and panels, TLS, technology and
# version disclosure. Tags that change state or load the target are excluded even when a
# template also carries an included tag.
INCLUDED_TAGS = ("misconfig", "exposure", "ssl", "tech", "headers")
EXCLUDED_TAGS = (
    "intrusive",
    "dos",
    "fuzz",
    "fuzzing",
    "brute-force",
    "bruteforce",
    "default-login",
    "rce",
    "sqli",
    "xss",
    "oast",
)
PROTOCOLS = "http,ssl"
DEFAULT_RATE_LIMIT = 50
# CVSS-style numbers so the platform orders DAST results with SAST ones.
_SEVERITY = {
    "critical": ("error", "9.5"),
    "high": ("error", "8.0"),
    "medium": ("warning", "5.5"),
    "low": ("note", "3.0"),
    "info": ("note", "0.0"),
    "unknown": ("note", "0.0"),
}
_VERSION = re.compile(r"(\d+\.\d+\.\d+)")


class DastError(Exception):
    pass


@dataclass(frozen=True)
class DastReport:
    kind: Literal["dast"]
    tool: ToolInfo
    raw_path: Path
    path: Path  # the SARIF built from the matches, the only file uploaded
    results: int
    suppressed: int


def templates_dir() -> Path:
    """The pinned nuclei-templates in the image (Dockerfile); overridable for local runs."""
    return Path(os.environ.get("CRA_NUCLEI_TEMPLATES", "/opt/nuclei-templates"))


def check_target(target: str) -> str:
    """Only an http(s) URL; no credentials in it, since the URL is passed to the scanner."""
    parts = urlsplit(target)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise DastError(f"--target must be an http or https URL, got {target!r}")
    if parts.username or parts.password:
        raise DastError("--target must not contain credentials")
    return target


def check_reachable(target: str) -> None:
    """nuclei finds nothing on an address that does not answer and calls it a success: the
    platform would record a test that never took place. Any HTTP answer will do."""
    try:
        # The certificate is for the scan to judge, not for this check.
        with (
            httpx.Client(verify=False, timeout=15) as client,  # noqa: S501
            client.stream("GET", target),
        ):
            pass
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        raise DastError(f"{target} does not answer, so nothing was scanned: {exc}") from exc


def _version(runner: ToolRunner) -> str:
    completed = runner(["nuclei", "-version"])
    match = _VERSION.search(completed.stdout + completed.stderr)
    if completed.returncode != 0 or match is None:
        raise ToolError("Could not read the version of `nuclei`")
    return match.group(1)


def _path_of(match: dict[str, Any]) -> str:
    """The path that matched: no scheme, host, port, query or fragment."""
    matched = match.get("matched-at")
    path = urlsplit(matched).path if isinstance(matched, str) and "://" in matched else ""
    path = re.sub(r"/{2,}", "/", path)
    return path or "/"


def _rule_id(match: dict[str, Any]) -> str:
    template = str(match.get("template-id", "unknown"))
    matcher = match.get("matcher-name")
    return f"{template}:{matcher}" if isinstance(matcher, str) and matcher else template


def to_sarif(lines: list[dict[str, Any]], version: str) -> dict[str, Any]:
    """SARIF 2.1.0 from nuclei's JSON lines: rules from the templates, one result per match."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for match in lines:
        raw_info = match.get("info")
        info: dict[str, Any] = raw_info if isinstance(raw_info, dict) else {}
        rule_id = _rule_id(match)
        severity = str(info.get("severity", "unknown")).lower()
        level, score = _SEVERITY.get(severity, _SEVERITY["unknown"])
        name = str(info.get("name") or rule_id)
        matcher = match.get("matcher-name")
        title = f"{name}: {matcher}" if isinstance(matcher, str) and matcher else name
        tags = [t for t in info.get("tags", []) if isinstance(t, str)]
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": title,
                "shortDescription": {"text": title},
                "defaultConfiguration": {"level": level},
                "properties": {"tags": ["security", "dast", *tags], "security-severity": score},
            }
        path = _path_of(match)
        digest = hashlib.sha256(f"{rule_id}\n{path}".encode()).hexdigest()[:32]
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": title},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}}}],
                "partialFingerprints": {"nucleiMatch/v1": digest},
            }
        )
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "nuclei",
                        "version": version,
                        "informationUri": "https://github.com/projectdiscovery/nuclei",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def _read_lines(raw: Path) -> list[dict[str, Any]]:
    if not raw.exists():
        return []  # nuclei writes no file when nothing matched
    lines = []
    for number, line in enumerate(raw.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as exc:
            raise DastError(f"nuclei wrote an unreadable line {number}") from exc
        if isinstance(value, dict):
            lines.append(value)
    return lines


def scan(
    target: str,
    reports: Path,
    *,
    runner: ToolRunner,
    suppressions: list[Suppression],
    rate_limit: int = DEFAULT_RATE_LIMIT,
) -> DastReport:
    """nuclei with the pinned templates, no out-of-band servers, no redirects off the target and
    no update checks. Only the target URL is contacted."""
    check_target(target)
    check_reachable(target)
    tool = ToolInfo(name="nuclei", version=_version(runner))
    raw = reports / "nuclei.raw.jsonl"
    argv = [
        "nuclei",
        "-target",
        target,
        "-templates",
        str(templates_dir()),
        "-tags",
        ",".join(INCLUDED_TAGS),
        "-exclude-tags",
        ",".join(EXCLUDED_TAGS),
        "-type",
        PROTOCOLS,
        "-no-interactsh",
        "-disable-redirects",
        "-disable-update-check",
        "-omit-raw",
        "-omit-template",
        "-rate-limit",
        str(rate_limit),
        "-concurrency",
        "10",
        "-timeout",
        "10",
        "-retries",
        "1",
        "-silent",
        "-no-color",
        "-jsonl",
        "-output",
        str(raw),
    ]
    completed = runner(argv)
    if completed.returncode != 0:
        raise DastError(
            f"nuclei failed (exit {completed.returncode}):\n{last_lines(completed.stderr)}"
        )
    log = to_sarif(_read_lines(raw), tool.version)
    suppressed = apply(log, suppressions)
    sanitized = sanitize_sarif(log)
    path = reports / "nuclei.sarif"
    path.write_text(json.dumps(sanitized, indent=2), encoding="utf-8")
    results = sum(len(run.get("results", [])) for run in sanitized["runs"])
    return DastReport("dast", tool, raw, path, results, suppressed)
