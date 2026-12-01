"""CycloneDX 1.6 SBOM generation with syft (CRA Annex I, Part II, point 1)."""

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cra_agent import __version__
from cra_agent.cyclonedx import move_unknown_license_ids_to_names, validation_errors
from cra_agent.tools import ToolError, ToolRunner, last_lines
from cra_agent.upload import ToolInfo

SPEC_VERSION = "1.6"

# Installed dependency trees are not what ships: lockfiles and manifests are the source of
# truth for a directory scan, and these folders would add dev-only packages.
DEFAULT_EXCLUDES = ("**/node_modules/**", "**/.venv/**", "**/.git/**")


class SbomError(Exception):
    pass


@dataclass(frozen=True)
class SbomResult:
    path: Path
    component_count: int
    sha256: str
    tool: ToolInfo


def syft_version(runner: ToolRunner) -> str:
    completed = runner(["syft", "version", "-o", "json"])
    if completed.returncode != 0:
        raise ToolError(f"`syft version` failed:\n{last_lines(completed.stderr)}")
    try:
        version = json.loads(completed.stdout)["version"]
    except (json.JSONDecodeError, KeyError) as exc:
        raise ToolError("Could not read the syft version") from exc
    return str(version)


def _validate(bom: Any) -> dict[str, Any]:
    if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX":
        raise SbomError("syft did not produce a CycloneDX document")
    if bom.get("specVersion") != SPEC_VERSION:
        raise SbomError(f"Expected CycloneDX {SPEC_VERSION}, got {bom.get('specVersion')}")
    return bom


def _drop_file_components(bom: dict[str, Any]) -> None:
    """Remove `file` entries: syft lists every file owned by a package, which are not
    dependencies and inflate an image SBOM several times over."""
    components = bom.get("components", [])
    file_refs = {c.get("bom-ref") for c in components if c.get("type") == "file"}
    if not file_refs:
        return
    bom["components"] = [c for c in components if c.get("type") != "file"]
    dependencies = []
    for dependency in bom.get("dependencies", []):
        if dependency.get("ref") in file_refs:
            continue
        if "dependsOn" in dependency:
            dependency["dependsOn"] = [r for r in dependency["dependsOn"] if r not in file_refs]
        dependencies.append(dependency)
    if "dependencies" in bom:
        bom["dependencies"] = dependencies


def _enrich(bom: dict[str, Any], *, is_directory: bool) -> None:
    """Record the agent as a tool, and describe a scanned directory as an application."""
    metadata = bom.setdefault("metadata", {})
    component = metadata.get("component")
    if is_directory and isinstance(component, dict) and component.get("type") == "file":
        component["type"] = "application"
    tools = metadata.setdefault("tools", {})
    if isinstance(tools, dict):
        tools.setdefault("components", []).append(
            {"type": "application", "name": "cra-agent", "version": __version__}
        )


def generate_sbom(
    target: str,
    output: Path,
    *,
    product_name: str,
    product_version: str | None,
    excludes: list[str],
    runner: ToolRunner,
    allow_empty: bool = False,
) -> SbomResult:
    """Run syft on `target` (any syft source, e.g. `dir:.` or `registry:image:tag`)."""
    version = syft_version(runner)
    output.parent.mkdir(parents=True, exist_ok=True)
    argv = [
        "syft",
        "scan",
        target,
        "--quiet",
        "--output",
        f"cyclonedx-json@{SPEC_VERSION}={output}",
        "--source-name",
        product_name,
    ]
    if product_version:
        argv += ["--source-version", product_version]
    for pattern in excludes:
        argv += ["--exclude", pattern]

    completed = runner(argv)
    if completed.returncode != 0:
        details = last_lines(completed.stderr)
        raise SbomError(f"syft failed (exit {completed.returncode}):\n{details}")
    try:
        bom = _validate(json.loads(output.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError) as exc:
        raise SbomError(f"syft did not write a readable SBOM to {output}") from exc

    _drop_file_components(bom)
    if not bom.get("components") and not allow_empty:
        raise SbomError(
            "the SBOM has no components, which almost always means the dependencies were not "
            "found. Commit a lockfile (package-lock.json, poetry.lock, uv.lock, "
            "requirements.txt with pinned versions, go.sum, Cargo.lock, ...) or scan the built "
            "image instead (--target registry:IMAGE or docker-archive:FILE). "
            "Pass --allow-empty if the product really has no dependencies."
        )

    _enrich(bom, is_directory=target.startswith("dir:"))
    move_unknown_license_ids_to_names(bom)
    errors = validation_errors(bom)
    if errors:
        listed = "\n".join(f"  - {error}" for error in errors)
        raise SbomError(f"the SBOM is not valid CycloneDX {SPEC_VERSION}:\n{listed}")
    content = json.dumps(bom, indent=2, ensure_ascii=False).encode("utf-8")
    output.write_bytes(content)
    return SbomResult(
        path=output,
        component_count=len(bom.get("components", [])),
        sha256=hashlib.sha256(content).hexdigest(),
        tool=ToolInfo(name="syft", version=version),
    )
