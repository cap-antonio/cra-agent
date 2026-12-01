"""Offline CycloneDX 1.6 schema validation and SPDX licence-id clean-up."""

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

import jsonschema_rs

MAX_REPORTED_ERRORS = 10

_SCHEMA_DIR = Path(__file__).resolve().parent / "resources" / "cyclonedx" / "1.6"
_ROOT_SCHEMA_ID = "http://cyclonedx.org/schema/bom-1.6.schema.json"
_SPDX_SCHEMA_ID = "http://cyclonedx.org/schema/spdx.schema.json"


@lru_cache
def _schemas() -> dict[str, Any]:
    schemas: dict[str, Any] = {}
    for path in _SCHEMA_DIR.glob("*.json"):
        document = json.loads(path.read_text(encoding="utf-8"))
        schemas[document["$id"]] = document
    return schemas


@lru_cache
def spdx_license_ids() -> frozenset[str]:
    return frozenset(_schemas()[_SPDX_SCHEMA_ID]["enum"])


@lru_cache
def _validator() -> jsonschema_rs.Validator:
    schemas = _schemas()

    def local_only(uri: str) -> Any:
        if uri not in schemas:
            raise ValueError(f"schema {uri} is not bundled; refusing to fetch it")
        return schemas[uri]

    return jsonschema_rs.Draft7Validator(schemas[_ROOT_SCHEMA_ID], retriever=local_only)


def validation_errors(document: Any) -> list[str]:
    """Schema violations as `path: message` (at most MAX_REPORTED_ERRORS); empty when valid."""
    errors: list[str] = []
    for error in _validator().iter_errors(document):
        path = "/".join(str(part) for part in error.instance_path) or "(document)"
        message = error.message if len(error.message) <= 200 else f"{error.message[:200]}…"
        errors.append(f"{path}: {message}")
        if len(errors) == MAX_REPORTED_ERRORS:
            break
    return errors


def move_unknown_license_ids_to_names(bom: dict[str, Any]) -> int:
    """`license.id` must be an SPDX identifier; syft sometimes puts distro-specific values
    there (e.g. Debian's `SMAIL-GPL`). Such values move to `license.name`, which accepts any
    text, so nothing is lost and the document stays valid. Returns how many were moved."""
    known = spdx_license_ids()
    moved = 0

    def fix(component: dict[str, Any]) -> None:
        nonlocal moved
        for entry in component.get("licenses", []):
            license_ = entry.get("license")
            if isinstance(license_, dict) and "id" in license_ and license_["id"] not in known:
                license_["name"] = license_.pop("id")
                moved += 1
        for child in component.get("components", []):
            fix(child)

    root = bom.get("metadata", {}).get("component")
    if isinstance(root, dict):
        fix(root)
    for component in bom.get("components", []):
        fix(component)
    return moved
