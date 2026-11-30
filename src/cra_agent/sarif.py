"""Reduce a SARIF 2.1.0 log to what the platform may see.

Zero Source Code Access: the uploaded copy keeps rule metadata, file paths, line numbers,
fingerprints and suppressions. Everything else is dropped by an allowlist, so a field added
by a future scanner version is removed by default instead of leaking. In particular:

- code snippets (`region.snippet`, `contextRegion`), fixes, code flows, stacks, logical
  locations and artifact contents are removed;
- result messages are replaced by the rule's own description, because scanners interpolate
  matched code (and gitleaks, the matched secret) into them;
- commit author, e-mail, date and message that gitleaks puts into fingerprints are removed;
- invocations (command lines, environment) and web requests/responses are removed.

The local, unsanitized report is never uploaded.
"""

import re
from typing import Any

JSON = dict[str, Any]

_LOG_KEYS = {"version", "$schema", "runs"}
_RUN_KEYS = {"tool", "results", "automationDetails", "columnKind"}
_DRIVER_KEYS = {
    "name",
    "fullName",
    "version",
    "semanticVersion",
    "informationUri",
    "organization",
    "rules",
}
_RESULT_KEYS = {
    "ruleId",
    "ruleIndex",
    "rule",
    "kind",
    "level",
    "rank",
    "baselineState",
    "fingerprints",
    "suppressions",
}
_REGION_KEYS = {
    "startLine",
    "startColumn",
    "endLine",
    "endColumn",
    "charOffset",
    "charLength",
    "byteOffset",
    "byteLength",
}
_ARTIFACT_LOCATION_KEYS = {"uri", "uriBaseId", "index"}
_SUPPRESSION_KEYS = {"kind", "status", "justification", "guid"}
# Keep hash-style fingerprints ("matchBasedId/v1") and the commit; drop personal data.
_PARTIAL_FINGERPRINT_KEY = re.compile(r"^(?:.+/v\d+|commitSha)$")


def _pick(source: JSON, keys: set[str]) -> JSON:
    return {key: source[key] for key in keys if key in source}


def _rule_descriptions(driver: JSON) -> dict[str, str]:
    descriptions: dict[str, str] = {}
    for rule in driver.get("rules", []):
        rule_id = rule.get("id")
        if not isinstance(rule_id, str):
            continue
        short = rule.get("shortDescription", {}).get("text")
        descriptions[rule_id] = short if isinstance(short, str) else rule.get("name", rule_id)
    return descriptions


def _sanitize_location(location: JSON) -> JSON:
    physical = location.get("physicalLocation", {})
    sanitized: JSON = {}
    if "artifactLocation" in physical:
        sanitized["artifactLocation"] = _pick(physical["artifactLocation"], _ARTIFACT_LOCATION_KEYS)
    if "region" in physical:
        sanitized["region"] = _pick(physical["region"], _REGION_KEYS)
    return {"physicalLocation": sanitized} if sanitized else {}


def _sanitize_result(result: JSON, descriptions: dict[str, str]) -> JSON:
    sanitized = _pick(result, _RESULT_KEYS)
    rule_id = result.get("ruleId")
    text = descriptions.get(rule_id, rule_id) if isinstance(rule_id, str) else None
    sanitized["message"] = {"text": text or "Finding"}
    locations = [_sanitize_location(loc) for loc in result.get("locations", [])]
    sanitized["locations"] = [loc for loc in locations if loc]
    if "partialFingerprints" in result:
        sanitized["partialFingerprints"] = {
            key: value
            for key, value in result["partialFingerprints"].items()
            if _PARTIAL_FINGERPRINT_KEY.match(key)
        }
    if "suppressions" in result:
        sanitized["suppressions"] = [_pick(s, _SUPPRESSION_KEYS) for s in result["suppressions"]]
    return sanitized


def _sanitize_run(run: JSON) -> JSON:
    driver = run.get("tool", {}).get("driver", {})
    descriptions = _rule_descriptions(driver)
    sanitized = _pick(run, _RUN_KEYS)
    sanitized["tool"] = {"driver": _pick(driver, _DRIVER_KEYS)}
    sanitized["results"] = [_sanitize_result(r, descriptions) for r in run.get("results", [])]
    return sanitized


def sanitize_sarif(log: JSON) -> JSON:
    sanitized = _pick(log, _LOG_KEYS)
    sanitized["runs"] = [_sanitize_run(run) for run in log.get("runs", [])]
    return sanitized
