"""Running the bundled scanners as subprocesses (never through a shell)."""

import subprocess
from collections.abc import Callable

ToolRunner = Callable[[list[str]], subprocess.CompletedProcess[str]]

DEFAULT_TIMEOUT_SECONDS = 1800


class ToolError(Exception):
    pass


def run_tool(argv: list[str]) -> subprocess.CompletedProcess[str]:
    """Run a scanner. argv[0] is a bundled binary resolved from PATH; no shell is involved."""
    try:
        return subprocess.run(  # noqa: S603
            argv,
            capture_output=True,
            text=True,
            check=False,
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )
    except FileNotFoundError as exc:
        raise ToolError(
            f"`{argv[0]}` is not installed. Use the cra-agent Docker image, "
            f"or install {argv[0]} and put it on PATH."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise ToolError(f"`{argv[0]}` did not finish in {DEFAULT_TIMEOUT_SECONDS} s") from exc


def last_lines(text: str, count: int = 20) -> str:
    return "\n".join(text.strip().splitlines()[-count:])
