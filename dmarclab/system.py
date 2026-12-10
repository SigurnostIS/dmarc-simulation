"""Running local commands, read-only system status checks and safety gates.

Status checks never change the VM. Any command that does change a VM must
first pass require_role().
"""

from __future__ import annotations

import difflib
import logging
import os
import shutil
import socket
import subprocess
import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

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


def run(
    args: list[str],
    timeout: float = 15,
    *,
    input: str | None = None,
    env: Mapping[str, str] | None = None,
    cwd: Path | None = None,
) -> CommandResult:
    """Run a command without a shell. A non-zero exit code is returned, not raised.

    `input` is written to the command's stdin and `env` is added to the
    current environment of the child only. Both are the way to hand a secret
    to a command without putting it into its arguments (visible in ps); for
    the same reason they are never logged, only the arguments are.
    """
    log.debug("Pokretanje: %s", " ".join(args))
    try:
        proc = subprocess.run(
            args,
            input=input,
            env=None if env is None else {**os.environ, **env},
            cwd=cwd,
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


def require_role(cfg: LabConfig, *roles: str) -> VmConfig:
    """Refuse to continue unless BOTH hostname and IP confirm that this VM has one of `roles`.

    Returns the confirmed VM, so a command allowed on several roles knows where it runs.
    """
    if not roles:
        raise ValueError("require_role needs at least one role")
    identity = local_identity(cfg)
    if identity.confirmed and identity.vm is not None and identity.vm.role in roles:
        return identity.vm
    allowed = ", ".join(f"'{role}' ({cfg.vms[role].hostname}, {cfg.vms[role].ip})" for role in roles)
    where = "na stroju" if len(roles) == 1 else "na jednom od strojeva"
    raise LabRestrictionError(
        f"Ova naredba mijenja konfiguraciju i smije se pokrenuti samo {where} {allowed}. {identity.detail}"
    )


def unified_diff(old: str, new: str, path: str) -> str:
    """Readable diff of a planned file change (empty if nothing changes)."""
    return "".join(difflib.unified_diff(
        old.splitlines(keepends=True),
        new.splitlines(keepends=True),
        fromfile=f"{path} (trenutno)",
        tofile=f"{path} (novo)",
    ))


def backup_file(source: Path, backup_root: Path, now: datetime | None = None) -> Path:
    """Copy `source` to <backup_root>/<UTC time>/<name>, keeping its metadata.

    An existing backup is never overwritten, and the copy is compared with the
    original before it is trusted.
    """
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    target = backup_root / stamp / source.name
    if target.exists():
        raise DmarcLabError(f"Sigurnosna kopija {target} već postoji; pokušajte ponovno za sekundu.")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    except OSError as exc:
        raise DmarcLabError(f"Sigurnosnu kopiju datoteke {source} nije moguće izraditi: {exc}") from None
    if target.read_bytes() != source.read_bytes():
        raise DmarcLabError(f"Sigurnosna kopija {target} ne odgovara izvorniku {source}.")
    return target


def write_in_place(path: Path, content: bytes) -> None:
    """Overwrite an existing file's content without replacing the file itself.

    The file keeps its owner, group and permissions, which services such as
    BIND or OpenDKIM rely on.
    """
    with path.open("r+b") as handle:
        handle.seek(0)
        handle.write(content)
        handle.truncate()


@dataclass(frozen=True)
class CreatedFile:
    """Proof that this run created `path`: its identity and content right after creation."""

    path: Path
    device: int
    inode: int
    content: bytes


def create_file(path: Path, content: bytes, mode: int = 0o644) -> CreatedFile:
    """Create a NEW file with `content` and `mode`; an existing file is never touched.

    O_EXCL makes the creation fail if anything (also a symlink) already has
    this name. The mode is set on the open descriptor, so it applies to the
    file this call created, whatever the umask. If anything fails, the
    partly written file is removed and the original error is raised; if even
    the removal fails, the error says so and keeps the original as its cause.
    The returned record lets remove_created_file() undo exactly this
    creation and nothing else.
    """
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        try:
            handle = os.fdopen(fd, "wb")
        except BaseException:
            os.close(fd)                          # fdopen did not take the descriptor over
            raise
        with handle:
            os.fchmod(handle.fileno(), mode)      # before the content is written
            handle.write(content)
            handle.flush()
            info = os.fstat(handle.fileno())      # identity of the file we opened, not of the name
    except BaseException as exc:
        cleanup_error = _remove_partial_file(path)
        if cleanup_error is None:
            raise
        message = f"Djelomično stvorena datoteka {path} nije uklonjena ({cleanup_error}); uklonite je ručno."
        if not isinstance(exc, Exception):        # Ctrl+C and the like are never turned into errors
            exc.add_note(message)
            raise
        raise DmarcLabError(f"Datoteku {path} nije moguće stvoriti ({exc}). {message}") from exc
    return CreatedFile(path, info.st_dev, info.st_ino, content)


def _remove_partial_file(path: Path) -> OSError | None:
    """Remove a file create_file() made a moment ago (O_EXCL); return the error if that fails."""
    try:
        path.unlink()
    except OSError as exc:
        return exc
    return None


def remove_created_file(created: CreatedFile) -> None:
    """Remove a file made by create_file(), but only if it is still that same file.

    A file that was replaced (other inode) or edited since (other content)
    is not ours to delete, so it is refused instead.
    """
    try:
        info = created.path.lstat()
    except FileNotFoundError:
        return
    same_file = (info.st_dev, info.st_ino) == (created.device, created.inode)
    if not same_file or created.path.read_bytes() != created.content:
        raise DmarcLabError(f"{created.path} više nije datoteka koju je stvorio ovaj postupak; nije uklonjena.")
    created.path.unlink()


def confirm(
    question: str,
    ask: Callable[[str], str] = input,
    is_interactive: Callable[[], bool] = lambda: sys.stdin.isatty(),
) -> bool:
    """Ask a [y/N] question. Without a terminal there is nobody to ask, so refuse."""
    if not is_interactive():
        raise DmarcLabError("Izmjena zahtijeva potvrdu, ali ulaz nije terminal. Naredba je prekinuta.")
    try:
        answer = ask(f"{question} [y/N]: ")
    except EOFError:
        return False
    return answer.strip().lower() in ("y", "yes", "d", "da")


def service_state(name: str) -> tuple[str, str]:
    """Return (active state, enabled state) as reported by systemctl."""
    active = run(["systemctl", "is-active", name]).stdout.strip() or "nepoznato"
    enabled = run(["systemctl", "is-enabled", name]).stdout.strip() or "nepoznato"
    return active, enabled


def enable_and_restart(name: str) -> None:
    """Start a service at boot and (re)start it now; raise if systemctl fails."""
    _systemctl("enable", name)
    _systemctl("restart", name)


def restore_service(name: str, active: str, enabled: str) -> None:
    """Return a service to a state recorded by service_state(), e.g. after a failed change.

    Only the plain enabled/disabled boot states are restored; others (static,
    masked, ...) are never changed by dmarclab and are left as they are.
    """
    if enabled in ("enabled", "disabled"):
        _systemctl("enable" if enabled == "enabled" else "disable", name)
    _systemctl("restart" if active == "active" else "stop", name)


def _systemctl(action: str, name: str) -> None:
    result = run(["systemctl", action, name], timeout=60)
    if result.returncode != 0:
        raise DmarcLabError(f"systemctl {action} {name} nije uspio: {(result.stdout + result.stderr).strip()}")


def port_open(ip: str, port: int, timeout: float = 3) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def wait_for_port(ip: str, port: int, attempts: int = 10, delay: float = 1.0) -> None:
    """Wait until something accepts TCP connections on ip:port (e.g. a restarted milter)."""
    for attempt in range(attempts):
        if port_open(ip, port, timeout=1):
            return
        if attempt < attempts - 1:
            time.sleep(delay)
    raise DmarcLabError(f"Na {ip}:{port} ništa ne prihvaća veze ni nakon {attempts} pokušaja.")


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
            lines.append(_opendkim_listener_line(vm))
            if vm.role == "receiver":
                lines.append(_opendmarc_listener_line(vm))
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


OPENDKIM_MILTER_PORT = 8891   # same as dkim.MILTER_PORT (system must not import dkim)
OPENDMARC_MILTER_PORT = 8893  # same as dmarc.MILTER_PORT


def _opendkim_listener_line(vm: VmConfig) -> StatusLine:
    """Is the OpenDKIM milter reachable where Postfix expects it (127.0.0.1:8891)?"""
    return _listener_line(vm, "opendkim", "OpenDKIM", OPENDKIM_MILTER_PORT)


def _opendmarc_listener_line(vm: VmConfig) -> StatusLine:
    """Receiver only: is the OpenDMARC milter reachable at 127.0.0.1:8893?"""
    return _listener_line(vm, "opendmarc", "OpenDMARC", OPENDMARC_MILTER_PORT)


def _listener_line(vm: VmConfig, service: str, label: str, port: int) -> StatusLine:
    listening = port_open("127.0.0.1", port, timeout=1)
    text = f"milter na 127.0.0.1:{port}: {'sluša' if listening else 'ne sluša'}"
    if service in vm.services_active:
        return StatusLine(OK if listening else ERROR, label, text)
    return StatusLine(INFO, label, f"{text} ({service} još nije označen kao aktivan u lab.toml)")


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
