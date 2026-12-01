import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from cra_agent import __version__
from cra_agent.cyclonedx import move_unknown_license_ids_to_names
from cra_agent.sbom import DEFAULT_EXCLUDES, SbomError, generate_sbom
from tests.fakes import SYFT_VERSION, FakeSyft, cyclonedx_bom


def _generate(tmp_path: Path, syft: FakeSyft, target: str = "dir:.") -> Path:
    output = tmp_path / "out" / "bom.json"
    generate_sbom(
        target,
        output,
        product_name="router-fw",
        product_version="v1.4.2",
        excludes=list(DEFAULT_EXCLUDES),
        runner=syft,
    )
    return output


def test_runs_syft_for_cyclonedx_16_with_name_version_and_excludes(tmp_path: Path) -> None:
    syft = FakeSyft()

    output = _generate(tmp_path, syft)

    argv = syft.scan_argv
    assert argv[2] == "dir:."
    assert f"cyclonedx-json@1.6={output}" in argv
    assert argv[argv.index("--source-name") + 1] == "router-fw"
    assert argv[argv.index("--source-version") + 1] == "v1.4.2"
    assert [argv[i + 1] for i, a in enumerate(argv) if a == "--exclude"] == list(DEFAULT_EXCLUDES)


def test_result_reports_components_tool_and_hash_of_written_file(tmp_path: Path) -> None:
    syft = FakeSyft(cyclonedx_bom(components=5))
    output = tmp_path / "bom.json"

    result = generate_sbom(
        "dir:.", output, product_name="x", product_version=None, excludes=[], runner=syft
    )

    assert result.component_count == 5
    assert result.tool.name == "syft"
    assert result.tool.version == SYFT_VERSION
    assert result.sha256 == hashlib.sha256(output.read_bytes()).hexdigest()
    assert "--source-version" not in syft.scan_argv


def test_directory_scan_is_described_as_application_and_agent_is_listed(tmp_path: Path) -> None:
    bom = json.loads(_generate(tmp_path, FakeSyft()).read_text())

    assert bom["metadata"]["component"]["type"] == "application"
    tools = bom["metadata"]["tools"]["components"]
    assert {"type": "application", "name": "cra-agent", "version": __version__} in tools


def test_image_scan_keeps_component_type(tmp_path: Path) -> None:
    bom_in = cyclonedx_bom()
    bom_in["metadata"]["component"]["type"] = "container"

    bom = json.loads(_generate(tmp_path, FakeSyft(bom_in), target="registry:app:1").read_text())

    assert bom["metadata"]["component"]["type"] == "container"


def test_syft_failure_is_reported_with_its_stderr(tmp_path: Path) -> None:
    syft = FakeSyft(scan_exit_code=1, stderr="could not determine source")

    with pytest.raises(SbomError, match="could not determine source"):
        _generate(tmp_path, syft)


def test_wrong_cyclonedx_version_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(SbomError, match=r"Expected CycloneDX 1\.6"):
        _generate(tmp_path, FakeSyft(cyclonedx_bom(spec_version="1.5")))


def test_empty_sbom_fails_by_default(tmp_path: Path) -> None:
    with pytest.raises(SbomError, match="no components"):
        _generate(tmp_path, FakeSyft(cyclonedx_bom(components=0)))


def test_empty_sbom_is_accepted_when_allowed(tmp_path: Path) -> None:
    result = generate_sbom(
        "dir:.",
        tmp_path / "bom.json",
        product_name="x",
        product_version=None,
        excludes=[],
        runner=FakeSyft(cyclonedx_bom(components=0)),
        allow_empty=True,
    )

    assert result.component_count == 0


def test_file_entries_are_dropped_with_their_dependency_references(tmp_path: Path) -> None:
    bom_in = cyclonedx_bom(components=1)
    lib_ref = "pkg:deb/debian/libc6@2.41"
    bom_in["components"] = [
        {"bom-ref": lib_ref, "type": "library", "name": "libc6"},
        {"bom-ref": "file-1", "type": "file", "name": "/usr/lib/libc.so.6"},
    ]
    bom_in["dependencies"] = [
        {"ref": lib_ref, "dependsOn": ["file-1"]},
        {"ref": "file-1", "dependsOn": []},
    ]

    bom = json.loads(_generate(tmp_path, FakeSyft(bom_in)).read_text())

    assert [c["name"] for c in bom["components"]] == ["libc6"]
    assert bom["dependencies"] == [{"ref": lib_ref, "dependsOn": []}]


def test_sbom_with_only_file_entries_counts_as_empty(tmp_path: Path) -> None:
    bom_in = cyclonedx_bom(components=0)
    bom_in["components"] = [{"bom-ref": "f", "type": "file", "name": "/etc/hosts"}]

    with pytest.raises(SbomError, match="no components"):
        _generate(tmp_path, FakeSyft(bom_in))


def test_non_spdx_license_ids_become_names_and_result_is_valid(tmp_path: Path) -> None:
    bom_in = cyclonedx_bom(components=1)
    bom_in["components"][0]["licenses"] = [
        {"license": {"id": "MIT"}},
        {"license": {"id": "SMAIL-GPL"}},
    ]

    bom = json.loads(_generate(tmp_path, FakeSyft(bom_in)).read_text())

    assert bom["components"][0]["licenses"] == [
        {"license": {"id": "MIT"}},
        {"license": {"name": "SMAIL-GPL"}},
    ]


def test_schema_invalid_sbom_is_rejected_with_the_offending_path(tmp_path: Path) -> None:
    bom_in = cyclonedx_bom(components=1)
    bom_in["components"][0]["type"] = "not-a-type"

    with pytest.raises(SbomError, match=r"components/0/type"):
        _generate(tmp_path, FakeSyft(bom_in))


def test_license_ids_are_fixed_in_nested_and_root_components() -> None:
    bom: dict[str, Any] = {
        "metadata": {"component": {"licenses": [{"license": {"id": "Custom-Root"}}]}},
        "components": [
            {
                "licenses": [{"expression": "MIT OR Apache-2.0"}],
                "components": [
                    {
                        "licenses": [
                            {"license": {"id": "GPL-2.0-only"}},
                            {"license": {"id": "Distro-X"}},
                        ]
                    }
                ],
            }
        ],
    }

    moved = move_unknown_license_ids_to_names(bom)

    assert moved == 2
    assert bom["metadata"]["component"]["licenses"] == [{"license": {"name": "Custom-Root"}}]
    assert bom["components"][0]["licenses"] == [{"expression": "MIT OR Apache-2.0"}]  # untouched
    assert bom["components"][0]["components"][0]["licenses"] == [
        {"license": {"id": "GPL-2.0-only"}},
        {"license": {"name": "Distro-X"}},
    ]
