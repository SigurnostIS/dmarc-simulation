"""DKIM keys and OpenDKIM configuration.

OpenDKIM does all DKIM cryptography (signing and verification). This module
never signs or verifies a message and never reads a private key: it handles
the PUBLIC key record published as <selector>._domainkey.<domain>, asks
opendkim-genkey to create the key pair, and edits opendkim.conf.
"""

from __future__ import annotations

import binascii
import logging
import os
import re
import shutil
import stat
import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import dns_records, system
from .config import DmarcLabError, LabConfig

log = logging.getLogger(__name__)

KEY_BITS = 2048
KEY_DIR = Path("/etc/dkimkeys")   # Ubuntu's OpenDKIM key directory (opendkim:opendkim, 700)
KEY_OWNER = "opendkim"

_ALLOWED_TAGS = ("v", "h", "k", "p")
_QUOTED_RE = re.compile(r'"([^"]*)"')
_KEY_BITS_RE = re.compile(r"Public-Key:\s*\((\d+) bit\)")


class DkimKeyError(DmarcLabError):
    """A DKIM public key record is missing, malformed or not the agreed key type."""


def record_from_genkey_txt(text: str) -> str:
    """Join the quoted strings of an opendkim-genkey .txt file into one TXT value.

    The file looks like: mail._domainkey IN TXT ( "v=DKIM1; ..." "p=..." "..." ) ; comment
    """
    if "(" not in text or ")" not in text:
        raise DkimKeyError("Datoteka nije u obliku koji stvara opendkim-genkey (nedostaju zagrade).")
    inside = text[text.index("(") + 1:text.index(")")]
    parts = _QUOTED_RE.findall(inside)
    if not parts:
        raise DkimKeyError("Datoteka ne sadrži navodnicima omeđen DKIM zapis.")
    return "".join(parts)


def parse_tags(value: str) -> dict[str, str]:
    """Split 'v=DKIM1; k=rsa; p=...' into tags, keeping their order."""
    tags: dict[str, str] = {}
    for item in value.split(";"):
        item = item.strip()
        if not item:
            continue
        name, sep, tag_value = item.partition("=")
        name = name.strip()
        if not sep or not name:
            raise DkimKeyError(f"Neispravna oznaka '{item}' u DKIM zapisu.")
        if name in tags:
            raise DkimKeyError(f"Oznaka '{name}' se u DKIM zapisu pojavljuje više puta.")
        tags[name] = tag_value.strip()
    return tags


def normalize_public_record(value: str) -> str:
    """Validate a DKIM public key record and return it in one canonical form.

    Accepted: v=DKIM1 as the first tag, optional h=sha256 and k=rsa, and a
    2048-bit RSA public key in p=. Anything else is refused.
    """
    tags = parse_tags(value)
    if list(tags)[:1] != ["v"] or tags["v"] != "DKIM1":
        raise DkimKeyError("DKIM zapis mora počinjati oznakom v=DKIM1.")
    unknown = sorted(set(tags) - set(_ALLOWED_TAGS))
    if unknown:
        raise DkimKeyError(f"DKIM zapis sadrži nedopuštene oznake: {', '.join(unknown)}.")
    if tags.get("k", "rsa") != "rsa":
        raise DkimKeyError(f"Vrsta ključa mora biti k=rsa, a ne k={tags['k']}.")
    if tags.get("h", "sha256") != "sha256":
        raise DkimKeyError(f"Hash algoritam mora biti h=sha256, a ne h={tags['h']}.")

    key = re.sub(r"\s+", "", tags.get("p", ""))
    if not key:
        raise DkimKeyError("DKIM zapis ne sadrži javni ključ (p= je prazan ili nedostaje).")
    try:
        der = binascii.a2b_base64(key, strict_mode=True)
    except binascii.Error:
        raise DkimKeyError("Javni ključ (p=) nije ispravan base64 zapis.") from None

    bits = rsa_key_bits(der)
    if bits != KEY_BITS:
        raise DkimKeyError(f"Javni ključ ima {bits} bita, a dogovoreno je {KEY_BITS}.")
    return f"v=DKIM1; h=sha256; k=rsa; p={key}"


MAX_RECORD_FILE_BYTES = 8192


def read_public_record_file(path: Path) -> str:
    """Read a public key record file (dkim export output or opendkim-genkey .txt).

    A file that looks like a private key is refused without showing its content.
    """
    try:
        size = path.stat().st_size
        if size > MAX_RECORD_FILE_BYTES:
            raise DkimKeyError(f"Datoteka {path} je prevelika za DKIM zapis ({size} bajtova).")
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise DkimKeyError(f"Datoteku {path} nije moguće pročitati kao tekst: {exc}") from None
    if "PRIVATE KEY" in text:
        raise DkimKeyError(f"Datoteka {path} sadrži PRIVATNI ključ; on nikad ne smije napustiti Sender.")
    value = record_from_genkey_txt(text) if "(" in text else text.strip()
    return normalize_public_record(value)


def rsa_key_bits(der: bytes) -> int:
    """Size of an RSA public key (DER SubjectPublicKeyInfo), as reported by openssl."""
    with tempfile.TemporaryDirectory() as tmp:
        key_file = Path(tmp) / "public.der"
        key_file.write_bytes(der)
        result = system.run(["openssl", "pkey", "-pubin", "-inform", "DER", "-in", str(key_file),
                             "-noout", "-text"])
    if result.returncode != 0:
        raise DkimKeyError("openssl ne prepoznaje p= kao javni ključ.")
    match = _KEY_BITS_RE.search(result.stdout)
    if match is None or "Modulus:" not in result.stdout:
        raise DkimKeyError("Javni ključ nije RSA ključ.")
    return int(match.group(1))


# --------------------------------------------------------------------------
# Key pair on the Sender (the private key is never read by Python)
# --------------------------------------------------------------------------

def key_paths(selector: str, key_dir: Path = KEY_DIR) -> tuple[Path, Path]:
    """(private key, public record) as named by opendkim-genkey."""
    return key_dir / f"{selector}.private", key_dir / f"{selector}.txt"


def generate_key(domain: str, selector: str, key_dir: Path = KEY_DIR, owner: str = KEY_OWNER) -> Path:
    """Create a 2048-bit RSA key pair with opendkim-genkey and return the public record path.

    The pair is generated in a private temporary folder inside key_dir, checked,
    given to `owner` (private key mode 600) and only then moved into place. An
    existing key is never overwritten; key rotation is out of scope.
    """
    private, public = key_paths(selector, key_dir)
    for path in (private, public):
        if path.exists():
            raise DkimKeyError(f"{path} već postoji; postojeći ključ se nikad ne prepisuje.")

    work = Path(tempfile.mkdtemp(prefix=".dmarclab-", dir=key_dir))
    try:
        result = system.run(["opendkim-genkey", "-b", str(KEY_BITS), "-h", "sha256",
                             "-d", domain, "-s", selector, "-D", str(work)])
        new_private, new_public = key_paths(selector, work)
        if result.returncode != 0 or not new_private.is_file() or not new_public.is_file():
            raise DkimKeyError(f"opendkim-genkey nije uspio: {(result.stdout + result.stderr).strip()}")
        normalize_public_record(record_from_genkey_txt(new_public.read_text(encoding="utf-8")))

        _set_owner_and_mode(new_private, owner, 0o600)
        _set_owner_and_mode(new_public, owner, 0o644)
        _move_without_overwriting(new_public, public)
        try:
            _move_without_overwriting(new_private, private)
        except OSError:
            public.unlink()
            raise
    except OSError as exc:
        raise DkimKeyError(f"DKIM ključ nije moguće spremiti u {key_dir}: {exc}") from None
    finally:
        try:
            shutil.rmtree(work)
        except OSError as exc:
            log.warning("Privremenu mapu %s nije moguće ukloniti: %s", work, exc)
    return public


def private_key_problems(path: Path, owner: str = KEY_OWNER) -> list[str]:
    """What is wrong with the private key file (missing, owner, mode); empty if nothing.

    Only the file's metadata is inspected, never its content.
    """
    try:
        info = path.stat()
    except FileNotFoundError:
        return [f"{path} ne postoji"]
    except OSError as exc:
        return [f"{path} nije moguće provjeriti: {exc}"]
    problems = []
    if _owner_name(info.st_uid) != owner:
        problems.append(f"{path} mora pripadati korisniku {owner}")
    if stat.S_IMODE(info.st_mode) != 0o600:
        problems.append(f"{path} mora imati dozvole 600 (trenutno {stat.S_IMODE(info.st_mode):o})")
    return problems


def _set_owner_and_mode(path: Path, owner: str, mode: int) -> None:
    shutil.chown(path, owner, owner)
    os.chmod(path, mode)


def _move_without_overwriting(source: Path, target: Path) -> None:
    """A hard link fails if the target exists, so a key appearing meanwhile is never replaced."""
    os.link(source, target)
    source.unlink()


def _owner_name(uid: int) -> str:
    import pwd  # Unix only; the key checks run on the Sender VM

    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def _primary_gid(user: str) -> int | None:
    import pwd  # Unix only; runs on the mail VMs

    try:
        return pwd.getpwnam(user).pw_gid
    except KeyError:
        return None


# --------------------------------------------------------------------------
# opendkim.conf editing (pure text; nothing is written here)
# --------------------------------------------------------------------------

CONFIG_BLOCK = "dkim"


class OpenDkimConfigError(DmarcLabError):
    """opendkim.conf cannot be edited safely."""


def set_config_keys(
    text: str, settings: dict[str, str | None], disabled_note: str, block: str = CONFIG_BLOCK
) -> str:
    """Set milter options ("Key value" lines) and return the new configuration text.

    An option that is already active outside the '# BEGIN dmarclab <block>'
    block is changed in place; a missing one is added to that block. A value
    of None disables an active option by commenting it out, with
    `disabled_note` as the reason. Options that are active more than once are
    refused, so the milter never sees two different values. `block` defaults
    to the OpenDKIM block; opendmarc.conf uses its own "dmarc" block.
    """
    lines = text.splitlines(keepends=True)
    inside = _block_line_numbers(lines, block)
    block_records: list[str] = []

    for key, value in settings.items():
        if value is not None and (not value.strip() or "\n" in value or "\r" in value):
            raise OpenDkimConfigError(f"Neispravna vrijednost za opciju {key}: '{value}'.")
        hits = [i for i, line in enumerate(lines) if i not in inside and _option_name(line) == key.lower()]
        if len(hits) > 1:
            raise OpenDkimConfigError(f"Opcija {key} je postavljena više puta; uklonite višak ručno.")
        if not hits:
            if value is not None:
                block_records.append(f"{key} {value}")
            continue

        index = hits[0]
        ending = "\n" if lines[index].endswith("\n") else ""
        body = lines[index].rstrip("\r\n")
        if value is None:
            lines[index] = f"#{body}  # {disabled_note}{ending}"
            continue
        match = re.match(r"^(\s*\S+\s+)(.*?)\s*$", body)
        if match is None:
            lines[index] = f"{body} {value}{ending}"
        elif match.group(2) != value:
            lines[index] = f"{match.group(1)}{value}{ending}"

    return dns_records.set_managed_block("".join(lines), block, block_records, None, comment="#")


def _option_name(line: str) -> str | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    return stripped.split(None, 1)[0].lower()


def _block_line_numbers(lines: list[str], block: str = CONFIG_BLOCK) -> set[int]:
    begins = [i for i, line in enumerate(lines) if line.startswith(f"# BEGIN dmarclab {block}")]
    ends = [i for i, line in enumerate(lines) if line.startswith(f"# END dmarclab {block}")]
    if not begins and not ends:
        return set()
    if len(begins) == 1 and len(ends) == 1 and begins[0] < ends[0]:
        return set(range(begins[0], ends[0] + 1))
    raise OpenDkimConfigError(f"Oznake bloka 'dmarclab {block}' nisu ispravne (nedostaju ili su udvostručene).")


# --------------------------------------------------------------------------
# Unbound configuration for OpenDKIM's own resolver
# --------------------------------------------------------------------------
# Ubuntu's OpenDKIM is built with USE_UNBOUND. libunbound serves "test." as a
# built-in local zone (RFC 6761) and answers NXDOMAIN for every name below it
# without asking BIND, so OpenDKIM reports "record not found" for
# mail._domainkey.tvrtka.test. "nodefault" turns off only that built-in zone.

UNBOUND_CONFIG_PATH = Path("/etc/opendkim-unbound.conf")
UNBOUND_ZONE = "test"
UNBOUND_RECORDS = ["server:", f'local-zone: "{UNBOUND_ZONE}." nodefault']
_CLAUSE_RE = re.compile(r"^([a-z][a-z0-9-]*):$", re.IGNORECASE)
_LOCAL_ZONE_RE = re.compile(r'^local-zone:\s*"?([^"\s]+?)\.?"?\s+(\S+)$', re.IGNORECASE)


def unbound_config_text(text: str) -> str:
    """Make sure the Unbound file turns off the built-in "test." zone; return the new text.

    A hand-written `local-zone: "test." nodefault` in a server: clause is
    accepted as it is (nothing changes). Any other type for "test.", a
    duplicate, or the line in another clause is refused instead of guessed.
    Otherwise the setting is kept in the '# BEGIN dmarclab dkim' block.
    """
    lines = text.splitlines(keepends=True)
    inside = _block_line_numbers(lines)
    clause = None
    manual: list[str] = []
    for index, line in enumerate(lines):
        content = line.split("#", 1)[0].strip()
        if not content:
            continue
        header = _CLAUSE_RE.match(content)
        if header:
            clause = header.group(1).lower()
            continue
        zone = _LOCAL_ZONE_RE.match(content)
        if index in inside or zone is None or zone.group(1).lower() != UNBOUND_ZONE:
            continue
        if clause != "server" or zone.group(2).lower() != "nodefault":
            raise OpenDkimConfigError(
                f"U Unbound konfiguraciji već postoji '{content}' "
                f"({f'odjeljak {clause}:' if clause else 'izvan svakog odjeljka'}); "
                f"potreban je 'local-zone: \"{UNBOUND_ZONE}.\" nodefault' u odjeljku server:. Uredite ručno."
            )
        manual.append(content)

    if len(manual) > 1:
        raise OpenDkimConfigError(f"local-zone \"{UNBOUND_ZONE}.\" postavljen je više puta; uklonite višak ručno.")
    if manual:
        if inside:
            raise OpenDkimConfigError(
                f"local-zone \"{UNBOUND_ZONE}.\" postavljen je i ručno i u bloku dmarclab; uklonite jedno od toga."
            )
        return text
    new_text = dns_records.set_managed_block(text, CONFIG_BLOCK, UNBOUND_RECORDS, None, comment="#")
    return new_text.lstrip("\n") if not text.strip() else new_text


# --------------------------------------------------------------------------
# OpenDKIM settings for each mail server role
# --------------------------------------------------------------------------

CONFIG_PATH = Path("/etc/opendkim.conf")
MILTER_PORT = 8891
# TCP on loopback: Postfix's smtpd and cleanup run chrooted in /var/spool/postfix
# and cannot reach the package's default socket under /run/opendkim.
OPENDKIM_SOCKET = f"inet:{MILTER_PORT}@127.0.0.1"
TRUST_ANCHOR_NOTE = "disabled by dmarclab: the isolated lab has no DNSSEC and cannot reach the DNS root"


# Receiver only, after the S7 baseline: remove incoming Authentication-Results
# headers that claim to come from the Receiver itself, so that OpenDMARC can
# trust only what OpenDKIM writes. The effect is proven by S7, not assumed.
REMOVE_AR_KEYS = ("RemoveARFrom", "RemoveARAll")


def opendkim_settings(cfg: LabConfig, role: str, remove_ar: bool = False) -> dict[str, str | None]:
    """opendkim.conf options for the Sender (sign only) or the Receiver (verify only).

    With `remove_ar` the Receiver also gets RemoveARFrom <its hostname> and
    RemoveARAll yes (forged Authentication-Results protection, S7).
    """
    if remove_ar and role != "receiver":
        raise OpenDkimConfigError("Uklanjanje Authentication-Results zaglavlja postavlja se samo na Receiveru.")
    common: dict[str, str | None] = {
        "Socket": OPENDKIM_SOCKET,
        # OpenDKIM resolves DNS with its own libunbound. Nameservers only ADDS
        # BIND as a forwarder (next to the resolv.conf stub 127.0.0.53); it does
        # not lift the built-in "test." zone, which ResolverConfiguration does.
        "Nameservers": str(cfg.dns_server),
        "TrustAnchorFile": None,
    }
    # Last in the block, so the line added by hand at the end of the block is not reordered.
    resolver = {"ResolverConfiguration": UNBOUND_CONFIG_PATH.as_posix()}
    if role == "sender":
        sender = cfg.vms["sender"]
        assert sender.domain is not None
        return {
            **common,
            "Mode": "s",
            "Domain": sender.domain,
            "Selector": cfg.dkim_selector,
            "KeyFile": f"{KEY_DIR.as_posix()}/{cfg.dkim_selector}.private",
            # Only mail submitted on the Sender itself is signed; the Tester stays untrusted.
            "InternalHosts": f"127.0.0.1,{sender.ip}",
            **resolver,
        }
    if role == "receiver":
        receiver = cfg.vms["receiver"].hostname
        remove: dict[str, str | None] = {"RemoveARFrom": receiver, "RemoveARAll": "yes"} if remove_ar else {}
        return {**common, "Mode": "v", "AuthservID": receiver, **remove, **resolver}
    raise OpenDkimConfigError(f"OpenDKIM se konfigurira samo na Senderu i Receiveru, ne na '{role}'.")


# --------------------------------------------------------------------------
# Applying the OpenDKIM configuration (the caller checks the VM role)
# --------------------------------------------------------------------------

SERVICE = "opendkim"


@dataclass(frozen=True)
class ConfigChange:
    path: Path
    old_text: str
    new_text: str
    exists: bool = True          # False: the file is new and will be created

    @property
    def changed(self) -> bool:
        return not self.exists or self.old_text != self.new_text


def plan_opendkim_config(cfg: LabConfig, role: str, path: Path = CONFIG_PATH, remove_ar: bool = False) -> ConfigChange:
    """Compute the new opendkim.conf for this role without writing anything.

    Once the Authentication-Results protection is in the file, a later run
    without `remove_ar` keeps it (it is never dropped silently).
    """
    try:
        old_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise OpenDkimConfigError(f"Datoteku {path} nije moguće pročitati: {exc}") from None
    remove_ar = remove_ar or (role == "receiver" and remove_ar_active(old_text))
    settings = opendkim_settings(cfg, role, remove_ar)
    return ConfigChange(path, old_text, set_config_keys(old_text, settings, TRUST_ANCHOR_NOTE))


def remove_ar_active(text: str) -> bool:
    """Is RemoveARFrom or RemoveARAll set (not commented out) in this opendkim.conf text?"""
    names = {key.lower() for key in REMOVE_AR_KEYS}
    return any(_option_name(line) in names for line in text.splitlines())


def plan_unbound_config(path: Path = UNBOUND_CONFIG_PATH) -> ConfigChange:
    """Compute the Unbound file for OpenDKIM (a missing file is to be created) without writing.

    An existing file must pass unbound_file_problems(); an unsafe one is
    refused with the commands that fix it, and never changed by dmarclab.
    """
    try:
        info = path.lstat()
    except FileNotFoundError:
        return ConfigChange(path, "", unbound_config_text(""), exists=False)
    except OSError as exc:
        raise OpenDkimConfigError(f"Datoteku {path} nije moguće provjeriti: {exc}") from None
    problems = unbound_file_problems(path)
    if problems:
        if stat.S_ISREG(info.st_mode):
            fix = (f"Ako je sadržaj ispravan, popravite vlasnika i dozvole:\n"
                   f"  sudo chown root:root {path} && sudo chmod 644 {path}")
        else:
            fix = (f"Uklonite je ručno ({path} nije obična datoteka), pa ponovno pokrenite "
                   f"'dkim configure', koji će stvoriti ispravnu datoteku.")
        raise OpenDkimConfigError(
            f"Postojeća datoteka {path} nije sigurna za OpenDKIM:\n- " + "\n- ".join(problems)
            + f"\ndmarclab je ne mijenja sam. {fix}"
        )
    try:
        old_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise OpenDkimConfigError(f"Datoteku {path} nije moguće pročitati: {exc}") from None
    return ConfigChange(path, old_text, unbound_config_text(old_text))


def unbound_file_problems(path: Path, user: str = KEY_OWNER) -> list[str]:
    """What makes an existing Unbound file unsafe or unreadable for OpenDKIM; empty if nothing.

    The file decides how OpenDKIM looks up DKIM keys, so only root may own and
    change it, and OpenDKIM must still read it after switching to UserID
    `user` (readable by others, or by the user's primary group). Only the
    file's metadata is inspected; a symlink is not followed.
    """
    try:
        info = path.lstat()
    except OSError as exc:
        return [f"{path} nije moguće provjeriti: {exc}"]
    if not stat.S_ISREG(info.st_mode):
        return [f"{path} mora biti obična datoteka, a ne simbolička veza ili nešto drugo"]
    mode = stat.S_IMODE(info.st_mode)
    problems = []
    if info.st_uid != 0:
        problems.append(f"{path} mora pripadati korisniku root (trenutno: {_owner_name(info.st_uid)})")
    if mode & 0o022:
        problems.append(f"{path} ne smije biti zapisiva za grupu ni ostale (dozvole {mode:o})")
    group_can_read = bool(mode & 0o040) and info.st_gid == _primary_gid(user)
    if not (mode & 0o004 or group_can_read):
        problems.append(f"{path} mora biti čitljiva korisniku {user} (dozvole {mode:o}, potrebno npr. 644)")
    return problems


def check_config(path: Path) -> None:
    """Let OpenDKIM itself parse the configuration (opendkim -n) and raise if it refuses."""
    result = system.run(["opendkim", "-n", "-x", str(path)])
    if result.returncode != 0:
        output = (result.stdout + result.stderr).strip()
        raise OpenDkimConfigError(f"opendkim -n je odbio konfiguraciju {path}:\n{output}")


def validate_candidate(change: ConfigChange, unbound: ConfigChange | None = None) -> None:
    """Check the NEW configuration in a temporary file, before the live file is touched.

    With `unbound`, the candidate's ResolverConfiguration names a temporary
    copy of the NEW Unbound file, which may not exist on the VM yet.
    """
    with _readable_temp_dir() as folder:
        candidate = folder / change.path.name
        text = change.new_text
        if unbound is not None:
            unbound_file = folder / unbound.path.name
            _write_readable(unbound_file, unbound.new_text)
            text = _point_resolver_to(text, unbound_file)
        _write_readable(candidate, text)
        check_config(candidate)


UNBOUND_FILE_MODE = 0o644      # root:root; OpenDKIM reads it after dropping to UserID opendkim


def apply_opendkim_config(
    change: ConfigChange,
    backup_root: Path,
    attempts: int = 10,
    delay: float = 1.0,
    unbound: ConfigChange | None = None,
    verify: Callable[[], object] | None = None,
) -> Path:
    """Back up, write, check, enable + restart and wait for the milter; undo everything on failure.

    `unbound` is the plan for /etc/opendkim-unbound.conf: an existing file is
    backed up and changed in place, a missing one is created. Both backups go
    into the same <backup_root>/<UTC time>/ folder. On failure every file is
    restored, a file created by THIS run is removed (never one that existed
    before), and the service returns to the state it had before. `verify`
    runs last, against the live configuration (dkim configure passes the
    opendkim-testkey lookup); if it fails, everything is undone as well.
    Returns the backup path of opendkim.conf.
    """
    active, enabled = system.service_state(SERVICE)
    now = datetime.now(timezone.utc)
    backup = system.backup_file(change.path, backup_root, now)
    unbound_backup: Path | None = None
    if unbound is not None and unbound.exists and unbound.changed:
        unbound_backup = system.backup_file(unbound.path, backup_root, now)
    created: system.CreatedFile | None = None
    try:
        if unbound is not None and unbound.changed:
            content = unbound.new_text.encode("utf-8")
            if unbound.exists:
                system.write_in_place(unbound.path, content)
            else:
                created = system.create_file(unbound.path, content, UNBOUND_FILE_MODE)
        system.write_in_place(change.path, change.new_text.encode("utf-8"))
        check_config(change.path)
        system.enable_and_restart(SERVICE)
        system.wait_for_port("127.0.0.1", MILTER_PORT, attempts, delay)
        if verify is not None:
            verify()
    except (DmarcLabError, OSError) as exc:
        failures = _undo_opendkim_apply(change, backup, unbound, unbound_backup, created, active, enabled)
        if failures:
            errors = "; ".join(error for error, _ in failures)
            todo = "; ".join(instruction for _, instruction in failures)
            raise OpenDkimConfigError(
                f"Izmjena nije uspjela ({exc}) i VRAĆANJE NIJE USPJELO ({errors}). "
                f"Ostali koraci vraćanja su uspjeli. Ručno: {todo}."
            ) from None
        restored = f"{change.path} je vraćen iz {backup}"
        if unbound_backup is not None:
            restored += f", {unbound.path} iz {unbound_backup}"
        if created is not None:
            restored += f", novostvorena datoteka {created.path} je uklonjena"
        raise OpenDkimConfigError(
            f"Izmjena nije uspjela; {restored}, a servis {SERVICE} "
            f"u prethodno stanje ({active}, {enabled}). Razlog: {exc}"
        ) from None
    return backup


def _undo_opendkim_apply(
    change: ConfigChange,
    backup: Path,
    unbound: ConfigChange | None,
    unbound_backup: Path | None,
    created: system.CreatedFile | None,
    active: str,
    enabled: str,
) -> list[tuple[str, str]]:
    """Try every restore step, even after one fails.

    Returns (error, what to do by hand) for each step that failed, so the
    message names only what is really left: a backup to copy back, a created
    file to look at (it has no backup), or the service state to restore.
    """
    steps = [(lambda: system.write_in_place(change.path, backup.read_bytes()),
              f"vratite {change.path} iz sigurnosne kopije {backup}")]
    if unbound is not None and unbound_backup is not None:
        steps.append((lambda: system.write_in_place(unbound.path, unbound_backup.read_bytes()),
                      f"vratite {unbound.path} iz sigurnosne kopije {unbound_backup}"))
    if created is not None:
        steps.append((lambda: system.remove_created_file(created),
                      f"datoteku {created.path} stvorio je ovaj postupak, ali je u međuvremenu promijenjena, "
                      f"pa nije uklonjena (nema sigurnosne kopije); pregledajte je i uklonite ručno ako je višak"))
    steps.append((lambda: system.restore_service(SERVICE, active, enabled),
                  f"vratite servis {SERVICE} u prethodno stanje ({active}, {enabled})"))
    failures = []
    for step, instruction in steps:
        try:
            step()
        except (DmarcLabError, OSError) as exc:
            failures.append((str(exc), instruction))
    return failures


def check_sender_key_ready(cfg: LabConfig) -> str:
    """Refuse to enable signing until the key exists safely AND the same public key is in DNS.

    This keeps the agreed order: nothing is signed before receivers can verify
    it. Returns the published record.
    """
    private, public = key_paths(cfg.dkim_selector)
    problems = private_key_problems(private)
    if problems:
        raise DkimKeyError("Privatni ključ nije spreman (najprije 'dkim keygen'): " + "; ".join(problems))
    local_record = read_public_record_file(public)

    domain = cfg.vms["sender"].domain
    name = f"{dns_records.dkim_record_owner(cfg)}.{domain}"
    result = dns_records.lookup(str(cfg.dns_server), name, "TXT")
    if result.status is not dns_records.LookupStatus.FOUND:
        raise DkimKeyError(
            f"Javni ključ {name} nije objavljen u DNS-u ({result.status.value}: {result.detail}); "
            "najprije 'dkim export' na Senderu i 'dkim publish' na Receiveru."
        )
    published = [value for value in result.values if value.startswith("v=DKIM1")]
    if not any(_same_record(value, local_record) for value in published):
        raise DkimKeyError(f"Javni ključ objavljen kao {name} ne odgovara ključu u {public}.")
    return local_record


def _same_record(published: str, local_record: str) -> bool:
    try:
        return normalize_public_record(published) == local_record
    except DkimKeyError:
        return False


# --------------------------------------------------------------------------
# Key lookup through OpenDKIM itself (opendkim-testkey)
# --------------------------------------------------------------------------
# A Python DNS query straight to BIND cannot see problems inside OpenDKIM's
# own resolver (such as libunbound's built-in "test." zone), so the decisive
# check asks opendkim-testkey, which reads the same Nameservers and
# ResolverConfiguration as the service. OpenDKIM reads the private key; this
# module only passes its path.

TESTKEY_TIMEOUT = 30


def run_key_lookup(cfg: LabConfig, role: str, config_path: Path) -> str:
    """Let opendkim-testkey fetch <selector>._domainkey.<domain> with `config_path`.

    The Sender also checks that the private key matches the published key
    (-k); the Receiver, which has no key, only checks that the record can be
    fetched and parsed. Returns a short result, raises DkimKeyError otherwise.
    """
    domain = cfg.vms["sender"].domain
    assert domain is not None
    name = f"{dns_records.dkim_record_owner(cfg)}.{domain}"
    args = ["opendkim-testkey", "-x", config_path.as_posix(), "-d", domain, "-s", cfg.dkim_selector, "-vvv"]
    if role == "sender":
        args += ["-k", f"{KEY_DIR.as_posix()}/{cfg.dkim_selector}.private"]
    result = system.run(args, timeout=TESTKEY_TIMEOUT)
    output = (result.stdout + result.stderr).strip()
    if result.returncode != 0:
        hint = ""
        if "record not found" in output:
            hint = (f"\nOpenDKIM ne vidi {name}. Ako dig prema BIND-u zapis vraća, provjerite "
                    f"ResolverConfiguration i {UNBOUND_CONFIG_PATH.as_posix()} "
                    f"(local-zone: \"{UNBOUND_ZONE}.\" nodefault).")
        raise DkimKeyError(f"opendkim-testkey nije uspio dohvatiti ključ {name}:\n{output}{hint}")
    if "key OK" in output:
        return "key OK"
    if "key not secure" in output:
        return "key not secure (zapis nije zaštićen DNSSEC-om; u laboratoriju očekivano)"
    return "provjera je prošla"


def check_candidate_key_lookup(cfg: LabConfig, role: str, change: ConfigChange, unbound: ConfigChange) -> str:
    """Run run_key_lookup() on the NEW opendkim.conf and Unbound file before anything is written.

    Both candidates go into a temporary folder that is readable by everyone
    (see _readable_temp_dir). They hold no secret: only option values and
    the path of the private key.
    """
    with _readable_temp_dir() as folder:
        unbound_file = folder / UNBOUND_CONFIG_PATH.name
        config_file = folder / CONFIG_PATH.name
        _write_readable(unbound_file, unbound.new_text)
        _write_readable(config_file, _point_resolver_to(change.new_text, unbound_file))
        return run_key_lookup(cfg, role, config_file)


# Candidate files for opendkim -n and opendkim-testkey: OpenDKIM may switch to
# the configured UserID (opendkim) and must still be able to read them, so the
# folder is 755 and the files 644 whatever the umask. Both checks use these two
# helpers, so their permissions cannot drift apart.
TEMP_DIR_MODE = 0o755
TEMP_FILE_MODE = 0o644


@contextmanager
def _readable_temp_dir() -> Iterator[Path]:
    """A temporary folder (TEMP_DIR_MODE) that is removed with everything in it afterwards."""
    with tempfile.TemporaryDirectory(prefix="dmarclab-dkim-") as tmp:
        folder = Path(tmp)
        os.chmod(folder, TEMP_DIR_MODE)
        yield folder


def _write_readable(path: Path, text: str) -> None:
    """Write a candidate file with TEMP_FILE_MODE."""
    path.write_text(text, encoding="utf-8", newline="\n")
    os.chmod(path, TEMP_FILE_MODE)


def _point_resolver_to(text: str, unbound_file: Path) -> str:
    """Return opendkim.conf text whose single active ResolverConfiguration names `unbound_file`."""
    lines = text.splitlines(keepends=True)
    hits = [i for i, line in enumerate(lines) if _option_name(line) == "resolverconfiguration"]
    if len(hits) != 1:
        raise OpenDkimConfigError("Nova konfiguracija mora imati točno jednu opciju ResolverConfiguration.")
    ending = "\n" if lines[hits[0]].endswith("\n") else ""
    lines[hits[0]] = f"ResolverConfiguration {unbound_file.as_posix()}{ending}"
    return "".join(lines)
