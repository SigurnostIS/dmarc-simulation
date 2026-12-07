"""Running local commands, read-only system status checks and safety gates.

Status checks never change the VM. Any command that does change a VM must
first pass require_role().
"""

from __future__ import annotations

import logging
import socket
import subprocess
from dataclasses import dataclass

from .config import DmarcLabError, Identity, LabConfig, LabRestrictionError, VmConfig, detect_role

log = logging.getLogger(__name__)

# Status levels (Croatian labels are shown to the user).
OK = "OK"
INFO = "INFO"
WARNING = "UPOZORENJE"
ERROR = "GREŠKA"

MAIL_PORTS = (25, 143, 993)


class CommandError(DmarcLabError):
    """A command could not be started or did not finish in time."""


@dataclass(frozen=True)
class CommandResult:
    args: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class StatusLine:
    level: str
    category: str
    message: str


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


def local_identity(cfg: LabConfig) -> Identity:
    hostnames = {socket.gethostname(), socket.getfqdn()}
    result = run(["hostname", "-I"])
    if result.returncode != 0:
        raise CommandError(f"Nije moguće dohvatiti lokalne IP adrese: {result.stderr.strip()}")
    return detect_role(cfg, hostnames, result.stdout.split())


def require_role(cfg: LabConfig, role: str) -> VmConfig:
    """Refuse to continue unless BOTH hostname and IP confirm that this VM has `role`."""
    identity = local_identity(cfg)
    if identity.confirmed and identity.vm is not None and identity.vm.role == role:
        return identity.vm
    expected = cfg.vms[role]
    raise LabRestrictionError(
        f"Ova naredba mijenja konfiguraciju i smije se pokrenuti samo na stroju '{role}' "
        f"({expected.hostname}, {expected.ip}). {identity.detail}"
    )


def service_state(name: str) -> tuple[str, str]:
    """Return (active state, enabled state) as reported by systemctl."""
    active = run(["systemctl", "is-active", name]).stdout.strip() or "nepoznato"
    enabled = run(["systemctl", "is-enabled", name]).stdout.strip() or "nepoznato"
    return active, enabled


def port_open(ip: str, port: int, timeout: float = 3) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def status(cfg: LabConfig) -> list[StatusLine]:
    """Read-only status of this VM: identity, services, milters and mail ports.

    DNS checks are provided separately by dns_records.status().
    """
    lines: list[StatusLine] = []

    try:
        identity = local_identity(cfg)
    except CommandError as exc:
        lines.append(StatusLine(ERROR, "Identitet", str(exc)))
        identity = None

    if identity is not None:
        level = OK if identity.confirmed else WARNING
        lines.append(StatusLine(level, "Identitet", identity.detail))

    vm = identity.vm if identity is not None and identity.confirmed else None
    if vm is not None:
        lines.extend(_service_lines(vm.services_active, vm.services_inactive))
        if vm.is_mail_server:
            lines.extend(_milter_lines())
    elif identity is not None:
        lines.append(StatusLine(INFO, "Servisi", "Provjera servisa preskočena jer uloga stroja nije potvrđena."))

    for server in cfg.mail_servers():
        for port in MAIL_PORTS:
            reachable = port_open(str(server.ip), port)
            lines.append(StatusLine(
                OK if reachable else ERROR,
                "Mreža",
                f"{server.hostname} ({server.ip}) port {port}: {'dostupan' if reachable else 'nedostupan'}",
            ))
    return lines


def _service_lines(active: tuple[str, ...], inactive: tuple[str, ...]) -> list[StatusLine]:
    lines: list[StatusLine] = []
    for name in active:
        try:
            state, enabled = service_state(name)
        except CommandError as exc:
            lines.append(StatusLine(ERROR, "Servisi", f"{name}: {exc}"))
            continue
        level = OK if state == "active" else ERROR
        lines.append(StatusLine(level, "Servisi", f"{name}: {state} ({enabled}) – mora biti aktivan"))

    for name in inactive:
        try:
            state, enabled = service_state(name)
        except CommandError as exc:
            lines.append(StatusLine(INFO, "Servisi", f"{name}: stanje nije moguće utvrditi ({exc})"))
            continue
        lines.append(StatusLine(
            INFO,
            "Servisi",
            f"{name}: {state} ({enabled}) – instaliran, namjerno neaktivan u ovoj fazi projekta",
        ))
    return lines


def _milter_lines() -> list[StatusLine]:
    params = ("smtpd_milters", "non_smtpd_milters")
    try:
        result = run(["postconf", "-h", *params])
    except CommandError as exc:
        return [StatusLine(ERROR, "Postfix", str(exc))]
    if result.returncode != 0:
        return [StatusLine(ERROR, "Postfix", f"postconf nije uspio: {result.stderr.strip()}")]

    values = result.stdout.splitlines()
    lines = []
    for param, value in zip(params, values + [""] * len(params)):
        shown = value.strip() or "(nije postavljeno)"
        lines.append(StatusLine(INFO, "Postfix", f"{param} = {shown}"))
    return lines
