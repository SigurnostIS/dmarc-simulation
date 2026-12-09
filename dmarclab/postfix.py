"""Postfix milter settings, changed only through Postfix's own tools.

main.cf is never edited as text by dmarclab: the planned change is produced
by `postconf -e` on a temporary copy of the configuration, shown as a diff,
and only then written to the live file.
"""

from __future__ import annotations

import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

from . import dkim, system
from .config import DmarcLabError, LabConfig

CONFIG_DIR = Path("/etc/postfix")
DKIM_MILTER = f"inet:127.0.0.1:{dkim.MILTER_PORT}"
PARAMS = ("smtpd_milters", "non_smtpd_milters", "mynetworks", "milter_default_action")


class PostfixConfigError(DmarcLabError):
    """The Postfix configuration cannot be changed safely."""


@dataclass(frozen=True)
class PostfixChange:
    path: Path
    old_text: str
    new_text: str
    settings: dict[str, str]

    @property
    def changed(self) -> bool:
        return self.old_text != self.new_text


def read_params(names: tuple[str, ...], config_dir: Path = CONFIG_DIR) -> dict[str, str]:
    """Current values (as written, not expanded) of Postfix parameters."""
    result = system.run(["postconf", "-c", str(config_dir), "-h", *names])
    values = result.stdout.splitlines()
    if result.returncode != 0 or len(values) != len(names):
        raise PostfixConfigError(f"postconf nije uspio: {(result.stdout + result.stderr).strip()}")
    return dict(zip(names, (value.strip() for value in values)))


def milter_settings(cfg: LabConfig, role: str, current: dict[str, str]) -> dict[str, str]:
    """Settings that connect Postfix to OpenDKIM on this role.

    Existing milters are never replaced: if another milter is already set, the
    change is refused. milter_default_action is left at Postfix's 'tempfail',
    so mail waits in the queue instead of passing unchecked when OpenDKIM is down.
    """
    for name in ("smtpd_milters", "non_smtpd_milters"):
        if current[name] not in ("", DKIM_MILTER, "$smtpd_milters"):
            raise PostfixConfigError(
                f"{name} je već postavljen na '{current[name]}'; dmarclab ne mijenja postojeće milter postavke."
            )
    if role == "receiver":
        return {"smtpd_milters": DKIM_MILTER}
    if role == "sender":
        networks = current["mynetworks"].replace(",", " ").split()
        own = f"{cfg.vms['sender'].ip}/32"
        if own not in networks:
            networks.append(own)     # mail submitted on the Sender itself may be relayed (and signed)
        return {"smtpd_milters": DKIM_MILTER, "non_smtpd_milters": "$smtpd_milters",
                "mynetworks": " ".join(networks)}
    raise PostfixConfigError(f"Postfix milteri se postavljaju samo na Senderu i Receiveru, ne na '{role}'.")


def plan_milter_change(cfg: LabConfig, role: str, config_dir: Path = CONFIG_DIR) -> PostfixChange:
    """Produce the new main.cf with postconf on a temporary copy; the live file is not touched."""
    main_cf = config_dir / "main.cf"
    current = read_params(PARAMS, config_dir)
    settings = milter_settings(cfg, role, current)
    try:
        old_text = main_cf.read_text(encoding="utf-8")
    except OSError as exc:
        raise PostfixConfigError(f"Datoteku {main_cf} nije moguće pročitati: {exc}") from None

    to_change = {name: value for name, value in settings.items() if current.get(name) != value}
    if not to_change:
        return PostfixChange(main_cf, old_text, old_text, settings)
    with tempfile.TemporaryDirectory() as tmp:
        for name in ("main.cf", "master.cf"):
            shutil.copy2(config_dir / name, Path(tmp) / name)
        result = system.run(["postconf", "-c", tmp, "-e", *(f"{k}={v}" for k, v in to_change.items())])
        if result.returncode != 0:
            raise PostfixConfigError(f"postconf -e nije uspio: {(result.stdout + result.stderr).strip()}")
        new_text = (Path(tmp) / "main.cf").read_text(encoding="utf-8")
    return PostfixChange(main_cf, old_text, new_text, settings)


def apply_milter_change(change: PostfixChange, backup_root: Path) -> Path:
    """Back up, write, postfix check, reload and confirm the values; restore on any failure.

    Returns the backup path. main.cf is written in place (owner and mode kept).
    """
    backup = system.backup_file(change.path, backup_root)
    try:
        system.write_in_place(change.path, change.new_text.encode("utf-8"))
        _postfix("check")
        _postfix("reload")
        now = read_params(tuple(change.settings), change.path.parent)
        if now != change.settings:
            raise PostfixConfigError(f"Postfix nakon ponovnog učitavanja prijavljuje {now}, a očekivano je {change.settings}.")
    except (DmarcLabError, OSError) as exc:
        try:
            system.write_in_place(change.path, backup.read_bytes())
            _postfix("reload")
        except (DmarcLabError, OSError) as restore_exc:
            raise PostfixConfigError(
                f"Izmjena nije uspjela ({exc}) i VRAĆANJE NIJE USPJELO ({restore_exc}). "
                f"Ručno vratite {change.path} iz sigurnosne kopije {backup} i pokrenite 'postfix reload'."
            ) from None
        raise PostfixConfigError(f"Izmjena nije uspjela, {change.path} je vraćen iz {backup}. Razlog: {exc}") from None
    return backup


def _postfix(action: str) -> None:
    result = system.run(["postfix", action], timeout=60)
    if result.returncode != 0:
        raise PostfixConfigError(f"postfix {action} nije uspio: {(result.stdout + result.stderr).strip()}")
