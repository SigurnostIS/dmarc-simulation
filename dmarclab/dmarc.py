"""OpenDMARC configuration on the Receiver.

OpenDMARC evaluates DMARC for incoming mail; this module never does. It
plans the changes to /etc/opendmarc.conf (the "dmarclab dmarc" block, edited
with the same helper as opendkim.conf), checks from file metadata that the
daemon can read its configuration and write its HistoryFile, lets OpenDMARC
itself check the candidate (opendmarc -n), and applies the change with a
backup and a full rollback. Planning and checking never write anything.
"""

from __future__ import annotations

import re
import stat
from datetime import datetime, timezone
from pathlib import Path

from . import dkim, system
from .config import DmarcLabError, LabConfig

CONFIG_PATH = Path("/etc/opendmarc.conf")
SERVICE = "opendmarc"
USER = "opendmarc"
MILTER_PORT = 8893
# TCP on loopback, like OpenDKIM: Postfix's smtpd runs chrooted and cannot
# reach the package's default socket under /run/opendmarc.
SOCKET = f"inet:{MILTER_PORT}@127.0.0.1"
HISTORY_DIR = Path("/var/lib/opendmarc")
HISTORY_FILE = HISTORY_DIR / "opendmarc.dat"
CONFIG_BLOCK = "dmarc"
# PIDFile= of the packaged systemd unit (Type=forking, checked in the lab):
# systemd waits for this file, so opendmarc.conf must keep writing it there.
SYSTEMD_PID_FILE = "/run/opendmarc/opendmarc.pid"
HISTORY_DIR_FIX = f"sudo install -d -o {USER} -g {USER} -m 750 {HISTORY_DIR.as_posix()}"
# Only used if a setting is ever None (commented out); none is today.
DISABLED_NOTE = "disabled by dmarclab"


class OpenDmarcConfigError(DmarcLabError):
    """opendmarc.conf cannot be planned or changed safely."""


def opendmarc_settings(cfg: LabConfig) -> dict[str, str | None]:
    """opendmarc.conf options for the Receiver.

    AuthservID is the Receiver's hostname, the same value OpenDKIM writes into
    Authentication-Results, so OpenDMARC trusts exactly those headers. The
    policy itself (none/quarantine/reject) comes from the DMARC record in DNS:
    RejectFailures and HoldQuarantinedMessages only let OpenDMARC act on it.
    PidFile, PublicSuffixList, Syslog, UMask and UserID are left as they are.
    """
    receiver = cfg.vms["receiver"].hostname
    return {
        "Socket": SOCKET,
        "AuthservID": receiver,
        "TrustedAuthservIDs": receiver,
        "SPFSelfValidate": "true",
        "SPFIgnoreResults": "true",
        "HistoryFile": HISTORY_FILE.as_posix(),
        "RejectFailures": "true",
        "HoldQuarantinedMessages": "true",
        "FailureReports": "false",
    }


def plan_opendmarc_config(cfg: LabConfig, path: Path = CONFIG_PATH) -> dkim.ConfigChange:
    """Compute the new opendmarc.conf without writing anything.

    Refused, with the command that fixes it, when the daemon (which systemd
    starts as user opendmarc) could not read the file or write its
    HistoryFile, or when PidFile no longer matches the systemd unit.
    dmarclab never changes ownership or permissions itself.
    """
    problems = config_file_problems(path)
    if problems:
        raise OpenDmarcConfigError(
            f"Datoteka {path} nije sigurna ili je {USER} ne može čitati:\n- " + "\n- ".join(problems)
            + f"\ndmarclab je ne mijenja sam. Ako je sadržaj ispravan:\n"
              f"  sudo chown root:root {path} && sudo chmod 644 {path}"
        )
    try:
        old_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise OpenDmarcConfigError(f"Datoteku {path} nije moguće pročitati: {exc}") from None
    check_pid_file(old_text, path)

    problems = history_problems(HISTORY_DIR, HISTORY_FILE)
    if problems:
        raise OpenDmarcConfigError(
            f"OpenDMARC (korisnik {USER}) ne bi mogao sigurno pisati HistoryFile:\n- " + "\n- ".join(problems)
            + f"\ndmarclab ne stvara niti mijenja mapu sam. Stvorite je ili popravite ručno:\n  {HISTORY_DIR_FIX}"
        )
    new_text = dkim.set_config_keys(old_text, opendmarc_settings(cfg), DISABLED_NOTE, block=CONFIG_BLOCK)
    return dkim.ConfigChange(path, old_text, new_text)


def config_file_problems(path: Path, user: str = USER) -> list[str]:
    """What makes opendmarc.conf unsafe or unreadable for the daemon; empty if nothing.

    Same rules as for the OpenDKIM Unbound file: a regular file (no symlink)
    owned by root, not writable by group or others, and readable by `user`.
    """
    return dkim.unbound_file_problems(path, user)


def check_pid_file(text: str, path: Path = CONFIG_PATH) -> None:
    """Refuse unless opendmarc.conf has exactly one active PidFile equal to the systemd unit's.

    The plan never changes PidFile; this only makes sure the daemon will
    write the PID file where systemd (Type=forking) waits for it.
    """
    values = []
    for line in text.splitlines():
        if dkim._option_name(line) == "pidfile":
            parts = line.split(None, 1)
            values.append(parts[1].strip() if len(parts) > 1 else "")
    if values == [SYSTEMD_PID_FILE]:
        return
    if not values:
        found = "PidFile nije postavljen"
    elif len(values) > 1:
        found = f"PidFile je postavljen {len(values)} puta"
    else:
        found = f"PidFile je '{values[0]}'"
    raise OpenDmarcConfigError(
        f"U {path} {found}, a systemd jedinica opendmarc čeka PID datoteku {SYSTEMD_PID_FILE}. "
        f"dmarclab ne mijenja PidFile; ispravite ručno na 'PidFile {SYSTEMD_PID_FILE}'."
    )


def history_problems(directory: Path = HISTORY_DIR, file: Path = HISTORY_FILE, user: str = USER) -> list[str]:
    """What prevents `user` from safely writing the HistoryFile; empty if nothing.

    The folder must be a real folder (no symlink) owned by `user`, with rwx
    for the owner and no write for group or others. An existing HistoryFile
    must be a regular file (no symlink) owned by `user`. Only metadata is
    inspected; nothing is created or changed.
    """
    try:
        info = directory.lstat()
    except FileNotFoundError:
        return [f"{directory} ne postoji"]
    except OSError as exc:
        return [f"{directory} nije moguće provjeriti: {exc}"]
    if not stat.S_ISDIR(info.st_mode):
        return [f"{directory} mora biti obična mapa, a ne simbolička veza ili nešto drugo"]
    mode = stat.S_IMODE(info.st_mode)
    problems = []
    owner = dkim._owner_name(info.st_uid)
    if owner != user:
        problems.append(f"{directory} mora pripadati korisniku {user} (trenutno: {owner})")
    if mode & 0o700 != 0o700:
        problems.append(f"vlasnik mape {directory} mora imati dozvole rwx (dozvole {mode:o})")
    if mode & 0o022:
        problems.append(f"{directory} ne smije biti zapisiva za grupu ni ostale (dozvole {mode:o})")

    try:
        file_info = file.lstat()
    except FileNotFoundError:
        return problems                    # OpenDMARC creates it on first use
    except OSError as exc:
        return [*problems, f"{file} nije moguće provjeriti: {exc}"]
    if not stat.S_ISREG(file_info.st_mode):
        problems.append(f"{file} mora biti obična datoteka, a ne simbolička veza ili nešto drugo")
    else:
        file_owner = dkim._owner_name(file_info.st_uid)
        if file_owner != user:
            problems.append(f"{file} mora pripadati korisniku {user} (trenutno: {file_owner})")
    return problems


# --------------------------------------------------------------------------
# The systemd unit must not override opendmarc.conf
# --------------------------------------------------------------------------
# The packaged unit runs plain /usr/sbin/opendmarc (checked in the lab, step
# 0d). A drop-in or an ExecStart with -p (socket), -c (config file) or -P (PID
# file) would silently override what this module writes, so it is refused.

UNIT_PROPERTIES = ("ExecStart", "DropInPaths", "PIDFile")
OVERRIDING_OPTIONS = ("-p", "-c", "-P")
_ARGV_RE = re.compile(r"argv\[\]=([^;]*)")


def unit_problems(show_output: str) -> list[str]:
    """What in `systemctl show opendmarc` output would override opendmarc.conf; empty if nothing."""
    values = dict(line.split("=", 1) for line in show_output.splitlines() if "=" in line)
    problems = []
    commands = _ARGV_RE.findall(values.get("ExecStart", ""))
    if len(commands) != 1:
        problems.append(f"ExecStart jedinice opendmarc nije moguće pouzdano pročitati ('{values.get('ExecStart', '')}')")
    for command in commands:
        args = command.split()[1:]
        overriding = [arg for arg in args if arg.startswith(OVERRIDING_OPTIONS)]
        if overriding:
            problems.append(f"ExecStart predaje {' '.join(overriding)} i time nadjačava opendmarc.conf ({command.strip()})")
    if values.get("DropInPaths", "").strip():
        problems.append(f"jedinica opendmarc ima drop-in datoteke: {values['DropInPaths'].strip()}")
    if values.get("PIDFile", "").strip() != SYSTEMD_PID_FILE:
        problems.append(f"PIDFile jedinice je '{values.get('PIDFile', '').strip()}', a očekivano je {SYSTEMD_PID_FILE}")
    return problems


def check_unit() -> None:
    """Refuse when the systemd unit would override the socket, config file or PID file."""
    result = system.run(["systemctl", "show", SERVICE, *(f"--property={name}" for name in UNIT_PROPERTIES)])
    if result.returncode != 0:
        raise OpenDmarcConfigError(f"systemctl show {SERVICE} nije uspio: {(result.stdout + result.stderr).strip()}")
    problems = unit_problems(result.stdout)
    if problems:
        raise OpenDmarcConfigError(
            f"systemd jedinica {SERVICE} nije u očekivanom stanju:\n- " + "\n- ".join(problems)
            + "\ndmarclab ne mijenja jedinicu. Pregledajte 'systemctl cat opendmarc' i uklonite nadjačavanje ručno."
        )


# --------------------------------------------------------------------------
# Checking and applying the configuration (the caller checks the VM role)
# --------------------------------------------------------------------------

def check_config(path: Path) -> None:
    """Let OpenDMARC itself parse the configuration (opendmarc -n -c) and raise if it refuses."""
    result = system.run(["opendmarc", "-n", "-c", str(path)])
    if result.returncode != 0:
        output = (result.stdout + result.stderr).strip()
        raise OpenDmarcConfigError(f"opendmarc -n je odbio konfiguraciju {path}:\n{output}")


def validate_candidate(change: dkim.ConfigChange) -> None:
    """Check the NEW configuration in a temporary, world-readable file before the live file is touched.

    The candidate holds no secret, only option values; the folder and file
    modes are the same as for the OpenDKIM candidate (755/644).
    """
    with dkim._readable_temp_dir() as folder:
        candidate = folder / change.path.name
        dkim._write_readable(candidate, change.new_text)
        check_config(candidate)


def apply_opendmarc_config(change: dkim.ConfigChange, backup_root: Path, attempts: int = 10,
                           delay: float = 1.0) -> Path:
    """Back up, write, check, enable + restart and wait for port 8893; undo everything on failure.

    On failure opendmarc.conf is restored from the backup and the service
    returns to the state it had before (for the first run: stopped and
    disabled). Every restore step is attempted even if one fails, and the
    error names only what is left to do by hand. Returns the backup path.
    """
    active, enabled = system.service_state(SERVICE)
    backup = system.backup_file(change.path, backup_root, datetime.now(timezone.utc))
    try:
        system.write_in_place(change.path, change.new_text.encode("utf-8"))
        check_config(change.path)
        system.enable_and_restart(SERVICE)
        system.wait_for_port("127.0.0.1", MILTER_PORT, attempts, delay)
    except (DmarcLabError, OSError) as exc:
        steps = [
            (lambda: system.write_in_place(change.path, backup.read_bytes()),
             f"vratite {change.path} iz sigurnosne kopije {backup}"),
            (lambda: system.restore_service(SERVICE, active, enabled),
             f"vratite servis {SERVICE} u prethodno stanje ({active}, {enabled})"),
        ]
        failures = []
        for step, instruction in steps:
            try:
                step()
            except (DmarcLabError, OSError) as restore_exc:
                failures.append((str(restore_exc), instruction))
        if failures:
            raise OpenDmarcConfigError(
                f"Izmjena nije uspjela ({exc}) i VRAĆANJE NIJE USPJELO "
                f"({'; '.join(error for error, _ in failures)}). Ostali koraci vraćanja su uspjeli. "
                f"Ručno: {'; '.join(todo for _, todo in failures)}."
            ) from None
        raise OpenDmarcConfigError(
            f"Izmjena nije uspjela; {change.path} je vraćen iz {backup}, a servis {SERVICE} "
            f"u prethodno stanje ({active}, {enabled}). Razlog: {exc}"
        ) from None
    return backup
