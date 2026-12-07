"""Running local commands."""

from __future__ import annotations

import logging
import subprocess
from dataclasses import dataclass

from .config import DmarcLabError

log = logging.getLogger(__name__)


class CommandError(DmarcLabError):
    """A command could not be started or did not finish in time."""


@dataclass(frozen=True)
class CommandResult:
    args: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str


def run(args: list[str], timeout: float = 15) -> CommandResult:
    """Run a command without a shell. A non-zero exit code is returned, not raised."""
    log.debug("Pokretanje: %s", " ".join(args))
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        raise CommandError(f"Naredba '{args[0]}' nije pronađena na ovom sustavu.") from None
    except subprocess.TimeoutExpired:
        raise CommandError(f"Naredba '{' '.join(args)}' nije završila unutar {timeout} s.") from None
    return CommandResult(tuple(args), proc.returncode, proc.stdout, proc.stderr)

