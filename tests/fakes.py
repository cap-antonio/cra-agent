import json
import subprocess
from pathlib import Path
from typing import Any

SYFT_VERSION = "1.57.2"


def cyclonedx_bom(spec_version: str = "1.6", components: int = 2) -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "metadata": {
            "tools": {"components": [{"type": "application", "name": "syft"}]},
            "component": {"type": "file", "name": "app", "version": "1.0.0"},
        },
        "components": [
            {
                "bom-ref": f"lib{i}",
                "type": "library",
                "name": f"lib{i}",
                "purl": f"pkg:npm/lib{i}@1.0.{i}",
            }
            for i in range(components)
        ],
    }


class FakeSyft:
    """Stands in for the syft binary: records argv and writes the requested SBOM."""

    def __init__(
        self, bom: dict[str, Any] | None = None, scan_exit_code: int = 0, stderr: str = ""
    ) -> None:
        self.bom = bom if bom is not None else cyclonedx_bom()
        self.scan_exit_code = scan_exit_code
        self.stderr = stderr
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str]) -> subprocess.CompletedProcess[str]:
        self.calls.append(argv)
        if argv[:2] == ["syft", "version"]:
            return subprocess.CompletedProcess(argv, 0, json.dumps({"version": SYFT_VERSION}), "")
        if argv[:2] == ["syft", "scan"]:
            if self.scan_exit_code == 0:
                output = argv[argv.index("--output") + 1].split("=", 1)[1]
                Path(output).write_text(json.dumps(self.bom))
            return subprocess.CompletedProcess(argv, self.scan_exit_code, "", self.stderr)
        raise AssertionError(f"unexpected tool call: {argv}")

    @property
    def scan_argv(self) -> list[str]:
        return next(call for call in self.calls if call[:2] == ["syft", "scan"])
