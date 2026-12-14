"""Suppressions with a reason (docs/sast.md).

A finding is suppressed only from `.cra-agent/suppressions.yml`, each entry with a justification;
it stays in the report, marked suppressed with that justification, so the manufacturer can show
why it was accepted. Scanner-native ignores without a reason (`nosemgrep`, `.gitleaksignore`,
`gitleaks:allow`) are switched off.
"""

from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

DEFAULT_PATH = Path(".cra-agent/suppressions.yml")

JSON = dict[str, Any]


class SuppressionError(Exception):
    pass


class Suppression(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # The rule id, or a glob of rule ids (`python.lang.security.*`).
    rule: str | None = Field(default=None, min_length=1)
    # A glob of paths relative to the scanned directory (`tools/**`).
    path: str | None = Field(default=None, min_length=1)
    # One finding exactly: a fingerprint value from the report.
    fingerprint: str | None = Field(default=None, min_length=1)
    justification: str = Field(min_length=1, max_length=2000)

    @model_validator(mode="after")
    def _narrow(self) -> "Suppression":
        if not self.justification.strip():
            raise ValueError("justification must not be blank")
        if self.rule is None and self.fingerprint is None:
            raise ValueError("give a rule or a fingerprint")
        return self

    def matches(self, rule_id: str | None, path: str | None, fingerprints: list[str]) -> bool:
        if self.fingerprint is not None and self.fingerprint not in fingerprints:
            return False
        if self.rule is not None and not fnmatchcase(rule_id or "", self.rule):
            return False
        return self.path is None or (path is not None and fnmatchcase(path, self.path))


class SuppressionFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    suppressions: list[Suppression] = Field(default_factory=list)


def load(path: Path) -> list[Suppression]:
    """The suppressions of a repository; none when the file does not exist."""
    if not path.is_file():
        return []
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        return SuppressionFile.model_validate(data).suppressions
    except yaml.YAMLError as exc:
        raise SuppressionError(f"{path} is not valid YAML: {exc}") from exc
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in exc.errors()[:5]
        )
        raise SuppressionError(
            f"{path}: {problems}. Every suppression needs a justification."
        ) from exc


def _path_of(result: JSON) -> str | None:
    for location in result.get("locations", []):
        uri = location.get("physicalLocation", {}).get("artifactLocation", {}).get("uri")
        if isinstance(uri, str):
            return uri.removeprefix("file://").removeprefix("./")
    return None


def _fingerprints(result: JSON) -> list[str]:
    values: list[str] = []
    for key in ("fingerprints", "partialFingerprints"):
        values += [v for v in result.get(key, {}).values() if isinstance(v, str)]
    return values


def apply(log: JSON, suppressions: list[Suppression]) -> int:
    """Mark matching results suppressed with the justification; drop any suppression the
    scanner made without one. Returns how many results are suppressed."""
    count = 0
    for run in log.get("runs", []):
        for result in run.get("results", []):
            result.pop("suppressions", None)
            entry = next(
                (
                    s
                    for s in suppressions
                    if s.matches(result.get("ruleId"), _path_of(result), _fingerprints(result))
                ),
                None,
            )
            if entry is not None:
                result["suppressions"] = [
                    {"kind": "external", "status": "accepted", "justification": entry.justification}
                ]
                count += 1
    return count
