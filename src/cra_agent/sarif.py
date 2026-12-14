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
}
# Rules are the scanner's own, but rule help and examples are free text: only the identity,
# short descriptions and the classification are kept (docs/ingest-api-v1.md).
_RULE_KEYS = {"id", "name", "helpUri"}
_RULE_PROPERTY_KEYS = {"tags", "precision", "security-severity"}
_RULE_REFERENCE_KEYS = {"id", "index", "guid"}
_AUTOMATION_KEYS = {"id", "guid", "correlationGuid"}
_LEVELS = {"none", "note", "warning", "error"}
# The platform refuses longer texts; descriptions are cut rather than the report refused.
MAX_TEXT = 2000
MAX_TAGS = 50
MAX_TAG = 200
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
# A fingerprint is kept only if it looks like a hash or an identifier; a scanner may put text
# there ("requires login"). The platform refuses anything else.
_FINGERPRINT_VALUE = re.compile(r"^[A-Za-z0-9:+/=._@-]{1,256}$")


def _pick(source: JSON, keys: set[str]) -> JSON:
    return {key: source[key] for key in keys if key in source}


def _text(value: object) -> JSON | None:
    """A SARIF message string: its plain text only, cut to MAX_TEXT (no markdown)."""
    if isinstance(value, dict) and isinstance(value.get("text"), str):
        return {"text": value["text"][:MAX_TEXT]}
    return None


def _sanitize_rule(rule: JSON) -> JSON:
    sanitized = _pick(rule, _RULE_KEYS)
    for key in ("shortDescription", "fullDescription"):
        text = _text(rule.get(key))
        if text is not None:
            sanitized[key] = text
    level = rule.get("defaultConfiguration", {}).get("level")
    if level in _LEVELS:
        sanitized["defaultConfiguration"] = {"level": level}
    properties = _pick(rule.get("properties", {}), _RULE_PROPERTY_KEYS)
    if "tags" in properties:
        properties["tags"] = [tag[:MAX_TAG] for tag in properties["tags"] if isinstance(tag, str)][
            :MAX_TAGS
        ]
    for key in ("precision", "security-severity"):
        if key in properties and not isinstance(properties[key], str):
            properties[key] = str(properties[key])
    if properties:
        sanitized["properties"] = properties
    return sanitized


def _rule_descriptions(driver: JSON) -> dict[str, str]:
    descriptions: dict[str, str] = {}
    for rule in driver.get("rules", []):
        rule_id = rule.get("id")
        if not isinstance(rule_id, str):
            continue
        short = rule.get("shortDescription", {}).get("text")
        name = rule.get("name")
        text = short if isinstance(short, str) else name if isinstance(name, str) else rule_id
        descriptions[rule_id] = text[:MAX_TEXT]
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
    if "fingerprints" in result:
        sanitized["fingerprints"] = {
            key: value
            for key, value in result["fingerprints"].items()
            if isinstance(value, str) and _FINGERPRINT_VALUE.match(value)
        }
    if "partialFingerprints" in result:
        sanitized["partialFingerprints"] = {
            key: value
            for key, value in result["partialFingerprints"].items()
            if _PARTIAL_FINGERPRINT_KEY.match(key)
            and isinstance(value, str)
            and _FINGERPRINT_VALUE.match(value)
        }
    if "suppressions" in result:
        # Only suppressions with a justification count (ADR: suppressed only with a reason).
        sanitized["suppressions"] = [
            _pick(s, _SUPPRESSION_KEYS) for s in result["suppressions"] if s.get("justification")
        ]
        if not sanitized["suppressions"]:
            del sanitized["suppressions"]
    if isinstance(result.get("rule"), dict):
        sanitized["rule"] = _pick(result["rule"], _RULE_REFERENCE_KEYS)
    return sanitized


def _sanitize_run(run: JSON) -> JSON:
    driver = run.get("tool", {}).get("driver", {})
    descriptions = _rule_descriptions(driver)
    sanitized = _pick(run, _RUN_KEYS)
    sanitized["tool"] = {"driver": _pick(driver, _DRIVER_KEYS)}
    rules = [r for r in driver.get("rules", []) if isinstance(r, dict) and "id" in r]
    if rules:
        sanitized["tool"]["driver"]["rules"] = [_sanitize_rule(rule) for rule in rules]
    if isinstance(run.get("automationDetails"), dict):
        sanitized["automationDetails"] = _pick(run["automationDetails"], _AUTOMATION_KEYS)
    sanitized["results"] = [_sanitize_result(r, descriptions) for r in run.get("results", [])]
    return sanitized


def sanitize_sarif(log: JSON) -> JSON:
    sanitized = _pick(log, _LOG_KEYS)
    sanitized["runs"] = [_sanitize_run(run) for run in log.get("runs", [])]
    return sanitized
