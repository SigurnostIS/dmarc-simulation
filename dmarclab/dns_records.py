"""DNS inspection through `dig` against the lab DNS server, and DNS record builders.

Record builders only produce record text. They do not evaluate SPF, DKIM or
DMARC; that is left to the mail servers.

A lookup has three distinct outcomes:
  FOUND      - the server answered NOERROR with at least one record of the type
  NOT_FOUND  - the server answered authoritatively that there is no such record
               (NXDOMAIN, or NOERROR with an empty answer = NODATA)
  ERROR      - no usable answer (timeout, SERVFAIL, REFUSED, dig missing, ...)
Only NOT_FOUND is evidence that a record does not exist.
"""

from __future__ import annotations

import ipaddress
import re
import tempfile
import time
from dataclasses import dataclass
from datetime import date
from enum import Enum
from pathlib import Path

from . import system
from .config import DmarcLabError, LabConfig, check_lab_address
from .system import ERROR, INFO, OK, StatusLine

RECORD_TYPES = ("A", "AAAA", "MX", "TXT", "PTR", "NS", "SOA", "CNAME")

_STATUS_RE = re.compile(r"status:\s*([A-Z]+)")
_TXT_STRING_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')


class LookupStatus(Enum):
    FOUND = "pronađen"
    NOT_FOUND = "nije pronađen"
    ERROR = "greška pri DNS upitu"


@dataclass(frozen=True)
class LookupResult:
    name: str
    rtype: str
    status: LookupStatus
    values: tuple[str, ...]
    detail: str


def lookup(server: str, name: str, rtype: str) -> LookupResult:
    rtype = rtype.upper()
    args = ["dig", f"@{server}", "+time=3", "+tries=1", "+nocmd", "+nostats", name, rtype]
    try:
        result = system.run(args, timeout=15)
    except system.CommandError as exc:
        return LookupResult(name, rtype, LookupStatus.ERROR, (), str(exc))
    return parse_dig_output(name, rtype, result.returncode, result.stdout, result.stderr)


def parse_dig_output(name: str, rtype: str, returncode: int, stdout: str, stderr: str) -> LookupResult:
    def error(detail: str) -> LookupResult:
        return LookupResult(name, rtype, LookupStatus.ERROR, (), detail)

    if returncode != 0:
        message = (stderr.strip() or stdout.strip()).splitlines()
        return error(message[-1] if message else f"dig je završio s kodom {returncode}")

    match = _STATUS_RE.search(stdout)
    if match is None:
        lines = [line for line in stdout.splitlines() if line.startswith(";;")]
        return error(lines[-1].lstrip("; ") if lines else "odgovor DNS poslužitelja nije moguće protumačiti")

    rcode = match.group(1)
    if rcode == "NXDOMAIN":
        return LookupResult(name, rtype, LookupStatus.NOT_FOUND, (), "NXDOMAIN – ime ne postoji")
    if rcode != "NOERROR":
        return error(f"DNS poslužitelj je odgovorio {rcode}")

    values = []
    for line in stdout.splitlines():
        if not line.strip() or line.startswith(";"):
            continue
        parts = line.split(None, 4)
        if len(parts) == 5 and parts[3].upper() == rtype:
            values.append(_rdata(rtype, parts[4]))

    if not values:
        return LookupResult(name, rtype, LookupStatus.NOT_FOUND, (), "NOERROR bez zapisa traženog tipa (NODATA)")
    return LookupResult(name, rtype, LookupStatus.FOUND, tuple(values), "NOERROR")


def _rdata(rtype: str, rdata: str) -> str:
    if rtype == "TXT":
        # A TXT record may be split into several quoted strings; join them.
        strings = _TXT_STRING_RE.findall(rdata)
        if strings:
            return "".join(strings)
    return rdata.strip()


def reverse_name(ip: str) -> str:
    return ipaddress.ip_address(ip).reverse_pointer


# --------------------------------------------------------------------------
# Record builders
# --------------------------------------------------------------------------

def build_spf_record(cfg: LabConfig) -> str:
    """SPF TXT value authorising only the Sender VM to send mail for its domain.

    The Sender IP comes from lab.toml, where it is already restricted to the
    lab network. '-all' makes every other sender fail SPF.
    """
    return f"v=spf1 ip4:{cfg.vms['sender'].ip} -all"


DMARC_POLICIES = ("none", "quarantine", "reject")
DMARC_ALIGNMENTS = ("r", "s")        # relaxed / strict, used for both adkim and aspf
DMARC_REPORT_USER = "reports"        # aggregate reports go to reports@<Sender domain>
DMARC_RECORD_OWNER = "_dmarc"


def build_dmarc_record(cfg: LabConfig, policy: str, alignment: str) -> str:
    """DMARC TXT value for the Sender domain, e.g.
    'v=DMARC1; p=none; rua=mailto:reports@tvrtka.test; adkim=r; aspf=r'.

    Only the three policies and the two alignment modes are accepted. The
    report address is fixed to the Sender's own 'reports' mailbox, which must
    be listed in lab.toml, so aggregate reports never leave the lab.
    """
    if policy not in DMARC_POLICIES:
        raise ZoneEditError(f"Nepodržana DMARC politika '{policy}' (dopušteno: {', '.join(DMARC_POLICIES)}).")
    if alignment not in DMARC_ALIGNMENTS:
        raise ZoneEditError(f"Nepodržan način usklađivanja '{alignment}' (dopušteno: r ili s).")
    sender = cfg.vms["sender"]
    if sender.domain is None or DMARC_REPORT_USER not in sender.mail_users:
        raise ZoneEditError(
            f"Za DMARC izvještaje Sender mora imati domenu i korisnika '{DMARC_REPORT_USER}' u lab.toml."
        )
    report_address = check_lab_address(f"{DMARC_REPORT_USER}@{sender.domain}")
    return f"v=DMARC1; p={policy}; rua=mailto:{report_address}; adkim={alignment}; aspf={alignment}"


# --------------------------------------------------------------------------
# Zone file editing
# --------------------------------------------------------------------------

# The SOA serial: first number after "IN SOA <mname> <rname>", with an optional
# "(". Lines starting with a ";" comment are never matched.
_SOA_SERIAL_RE = re.compile(
    r"^([^;\n]*\bIN\s+SOA\s+\S+\s+\S+\s*\(?\s*)(\d+)",
    re.IGNORECASE | re.MULTILINE,
)
_MAX_SERIAL = 2**32 - 1


class ZoneEditError(DmarcLabError):
    """A zone file cannot be edited safely."""


def find_soa_serial(zone_text: str) -> int:
    """Return the SOA serial; refuse anything but exactly one SOA record."""
    matches = _SOA_SERIAL_RE.findall(zone_text)
    if len(matches) != 1:
        raise ZoneEditError(f"Zona mora imati točno jedan SOA zapis (pronađeno: {len(matches)}).")
    return int(matches[0][1])


def next_serial(current: int, today: date) -> int:
    """Next serial in YYYYMMDDnn style; always strictly greater than the current one.

    If the current serial is already today's (or later, e.g. after clock skew
    between VMs), it is simply incremented.
    """
    candidate = max(current + 1, int(today.strftime("%Y%m%d")) * 100 + 1)
    if candidate > _MAX_SERIAL:
        raise ZoneEditError(f"Novi serijski broj {candidate} premašuje 32-bitnu granicu.")
    return candidate


def set_soa_serial(zone_text: str, serial: int) -> str:
    """Replace only the SOA serial digits; everything else stays byte-for-byte identical."""
    find_soa_serial(zone_text)  # exactly one SOA, or ZoneEditError
    return _SOA_SERIAL_RE.sub(lambda m: f"{m.group(1)}{serial}", zone_text, count=1)


# Directives that would change what "@" or relative names mean, or pull in
# other files. dmarclab refuses to edit zones that use them.
_UNSUPPORTED_DIRECTIVE_RE = re.compile(r"^\s*\$(ORIGIN|INCLUDE)\b", re.IGNORECASE | re.MULTILINE)
_BLOCK_NAME_RE = re.compile(r"^[a-z][a-z0-9-]*$")


def txt_record(owner: str, value: str) -> str:
    """Zone file line for a TXT record, split into quoted strings of at most 255 characters."""
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    chunks = [escaped[i:i + 255] for i in range(0, len(escaped), 255)] or [""]
    return f"{owner} IN TXT " + " ".join(f'"{chunk}"' for chunk in chunks)


def set_managed_block(
    zone_text: str,
    name: str,
    records: list[str],
    exclusive_token: str | None = None,
    comment: str = ";",
) -> str:
    """Insert or replace the dmarclab block `name`; all other lines stay unchanged.

    The block is appended at the end of the file the first time. Running it
    again with the same records returns the text unchanged. If
    `exclusive_token` (e.g. "v=spf1") appears anywhere outside the block, the
    edit is refused, so a record is never published twice.

    `comment` is the file's comment character: ";" for zone files, "#" for
    configuration files such as opendkim.conf.
    """
    if not _BLOCK_NAME_RE.match(name):
        raise ZoneEditError(f"Neispravno ime bloka: '{name}'.")
    if comment not in (";", "#"):
        raise ZoneEditError(f"Nepodržani znak komentara: '{comment}'.")
    if _UNSUPPORTED_DIRECTIVE_RE.search(zone_text):
        raise ZoneEditError("Zona koristi $ORIGIN ili $INCLUDE; automatska izmjena nije podržana.")
    for record in records:
        if not record.strip() or "\n" in record or "\r" in record or record[0].isspace():
            # A zone line starting with whitespace silently inherits the previous owner name.
            raise ZoneEditError(f"Zapis mora biti jedan redak s eksplicitnim imenom: '{record}'.")

    begin_re = re.compile(rf"^{comment} BEGIN dmarclab {re.escape(name)}(\s|$)")
    end_re = re.compile(rf"^{comment} END dmarclab {re.escape(name)}(\s|$)")
    lines = zone_text.splitlines(keepends=True)
    begins = [i for i, line in enumerate(lines) if begin_re.match(line)]
    ends = [i for i, line in enumerate(lines) if end_re.match(line)]

    block = [
        f"{comment} BEGIN dmarclab {name} (managed by dmarclab, do not edit by hand)\n",
        *(record + "\n" for record in records),
        f"{comment} END dmarclab {name}\n",
    ]

    if not begins and not ends:
        before, after = lines, []
        if before and not before[-1].endswith("\n"):
            before[-1] += "\n"
        block = ["\n", *block]
    elif len(begins) == 1 and len(ends) == 1 and begins[0] < ends[0]:
        before, after = lines[:begins[0]], lines[ends[0] + 1:]
    else:
        raise ZoneEditError(f"Oznake bloka 'dmarclab {name}' nisu ispravne (nedostaju ili su udvostručene).")

    if exclusive_token is not None:
        outside = [line for line in before + after if not line.lstrip().startswith(comment)]
        if any(exclusive_token.lower() in line.lower() for line in outside):
            raise ZoneEditError(
                f"Zapis '{exclusive_token}' već postoji izvan bloka dmarclab {name}; "
                "uklonite ga ručno prije objave."
            )

    return "".join(before + block + after)


# --------------------------------------------------------------------------
# Publishing zone changes (Receiver only; the caller checks the VM role)
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class ZoneChange:
    domain: str
    path: Path
    old_text: str
    new_text: str
    new_serial: int

    @property
    def changed(self) -> bool:
        return self.old_text != self.new_text


def plan_zone_block(
    domain: str,
    path: Path,
    block_name: str,
    records: list[str],
    exclusive_token: str | None,
    today: date | None = None,
) -> ZoneChange:
    """Compute the new zone text without touching any file.

    If the block already has these records, nothing changes: no new serial.
    """
    journal = path.with_name(path.name + ".jnl")
    if journal.exists():
        raise ZoneEditError(f"Postoji {journal}: zona koristi dinamička ažuriranja i ne smije se mijenjati ručno.")
    try:
        old_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ZoneEditError(f"Datoteku zone {path} nije moguće pročitati: {exc}") from None

    edited = set_managed_block(old_text, block_name, records, exclusive_token)
    old_serial = find_soa_serial(old_text)
    if edited == old_text:
        return ZoneChange(domain, path, old_text, old_text, old_serial)
    serial = next_serial(old_serial, today or date.today())
    return ZoneChange(domain, path, old_text, set_soa_serial(edited, serial), serial)


def plan_spf_publish(cfg: LabConfig, today: date | None = None) -> ZoneChange:
    """Planned change that publishes the SPF record in the Sender domain's zone."""
    domain, path = sender_zone(cfg)
    record = txt_record("@", build_spf_record(cfg))
    return plan_zone_block(domain, path, "spf", [record], "v=spf1", today)


def plan_dkim_publish(cfg: LabConfig, record_value: str, today: date | None = None) -> ZoneChange:
    """Planned change that publishes a (validated) DKIM public key record.

    The record goes to <selector>._domainkey in the Sender domain's zone, in
    its own 'dkim' block; a second v=DKIM1 record outside the block is refused.
    """
    domain, path = sender_zone(cfg)
    record = txt_record(dkim_record_owner(cfg), record_value)
    return plan_zone_block(domain, path, "dkim", [record], "v=DKIM1", today)


def plan_dmarc_publish(cfg: LabConfig, policy: str, alignment: str, today: date | None = None) -> ZoneChange:
    """Planned change that publishes (or replaces) the DMARC record of the Sender domain.

    The record goes to _dmarc in its own 'dmarc' block, so changing the policy
    replaces the block (new serial); the same policy again changes nothing.
    A v=DMARC1 record outside the block is refused.
    """
    domain, path = sender_zone(cfg)
    record = txt_record(DMARC_RECORD_OWNER, build_dmarc_record(cfg, policy, alignment))
    return plan_zone_block(domain, path, "dmarc", [record], "v=DMARC1", today)


def dkim_record_owner(cfg: LabConfig) -> str:
    """Owner name of the DKIM key record, relative to the zone (e.g. mail._domainkey)."""
    return f"{cfg.dkim_selector}._domainkey"


def sender_zone(cfg: LabConfig) -> tuple[str, Path]:
    """The Sender domain and its zone file on the Receiver, from [zones] in lab.toml."""
    domain = cfg.vms["sender"].domain
    if domain is None or domain not in cfg.zones:
        raise ZoneEditError(f"Datoteka zone za domenu '{domain}' nije navedena u [zones] u lab.toml.")
    return domain, Path(str(cfg.zones[domain]))


def check_zone(domain: str, path: Path) -> None:
    """Validate a zone file with named-checkzone; raise if BIND would reject it."""
    result = system.run(["named-checkzone", domain, str(path)])
    if result.returncode != 0:
        output = (result.stdout + result.stderr).strip()
        raise ZoneEditError(f"named-checkzone je odbio zonu {domain} ({path}):\n{output}")


def validate_candidate(change: ZoneChange) -> None:
    """Check the NEW zone text in a temporary file, before the live file is touched."""
    with tempfile.TemporaryDirectory() as tmp:
        candidate = Path(tmp) / change.path.name
        candidate.write_text(change.new_text, encoding="utf-8", newline="\n")
        check_zone(change.domain, candidate)


def apply_zone_change(
    change: ZoneChange,
    backup_root: Path,
    dns_server: str,
    verify_name: str,
    verify_value: str,
    attempts: int = 5,
    delay: float = 1.0,
) -> Path:
    """Back up, write, validate, reload and verify; restore the backup on any failure.

    Returns the backup path. The live file is written in place, so BIND keeps
    its owner and permissions.
    """
    backup = system.backup_file(change.path, backup_root)
    try:
        system.write_in_place(change.path, change.new_text.encode("utf-8"))
        check_zone(change.domain, change.path)
        _rndc_reload(change.domain)
        _wait_until_served(dns_server, change.domain, change.new_serial, verify_name, verify_value, attempts, delay)
    except (DmarcLabError, OSError) as exc:
        try:
            system.write_in_place(change.path, backup.read_bytes())
            _rndc_reload(change.domain)
        except (DmarcLabError, OSError) as restore_exc:
            raise ZoneEditError(
                f"Izmjena nije uspjela ({exc}) i VRAĆANJE NIJE USPJELO ({restore_exc}). "
                f"Ručno vratite {change.path} iz sigurnosne kopije {backup}."
            ) from None
        raise ZoneEditError(f"Izmjena nije uspjela, izvorna zona vraćena je iz {backup}. Razlog: {exc}") from None
    return backup


def _rndc_reload(domain: str) -> None:
    result = system.run(["rndc", "reload", domain])
    if result.returncode != 0:
        raise ZoneEditError(f"rndc reload {domain} nije uspio: {(result.stdout + result.stderr).strip()}")


def _wait_until_served(
    server: str, domain: str, serial: int, name: str, value: str, attempts: int, delay: float
) -> None:
    """Wait until BIND serves the new serial and the expected TXT value."""
    for attempt in range(attempts):
        soa = lookup(server, domain, "SOA")
        txt = lookup(server, name, "TXT")
        served_serial = soa.values[0].split()[2] if soa.status is LookupStatus.FOUND and soa.values else None
        if served_serial == str(serial) and value in txt.values:
            return
        if attempt < attempts - 1:
            time.sleep(delay)
    raise ZoneEditError(
        f"Nakon ponovnog učitavanja DNS poslužitelj ne poslužuje očekivani zapis "
        f"(serijski broj {serial}, TXT '{value}' za {name})."
    )


# --------------------------------------------------------------------------
# Status
# --------------------------------------------------------------------------

def status(cfg: LabConfig) -> list[StatusLine]:
    """Basic DNS records (must exist) and authentication records (may be absent in Phase 1)."""
    server = str(cfg.dns_server)
    lines: list[StatusLine] = []

    for vm in cfg.mail_servers():
        assert vm.domain is not None
        lines.append(_required(lookup(server, vm.hostname, "A")))
        lines.append(_required(lookup(server, vm.domain, "MX")))
        lines.append(_required(lookup(server, reverse_name(str(vm.ip)), "PTR")))

    sender_domain = cfg.vms["sender"].domain
    if sender_domain is not None:
        checks = (
            ("SPF", sender_domain, "v=spf1"),
            ("DKIM", f"{cfg.dkim_selector}._domainkey.{sender_domain}", "v=DKIM1"),
            ("DMARC", f"_dmarc.{sender_domain}", "v=DMARC1"),
        )
        for label, name, prefix in checks:
            lines.append(_auth_record(label, lookup(server, name, "TXT"), prefix))
    return lines


def _required(result: LookupResult) -> StatusLine:
    text = f"{result.rtype} {result.name}: {result.status.value}"
    if result.status is LookupStatus.FOUND:
        return StatusLine(OK, "DNS", f"{text} → {', '.join(result.values)}")
    return StatusLine(ERROR, "DNS", f"{text} ({result.detail})")


def _auth_record(label: str, result: LookupResult, prefix: str) -> StatusLine:
    category = f"DNS {label}"
    if result.status is LookupStatus.ERROR:
        return StatusLine(ERROR, category, f"{result.name}: {result.status.value} ({result.detail})")
    if result.status is LookupStatus.NOT_FOUND:
        return StatusLine(INFO, category, f"{result.name}: {result.status.value} ({result.detail}) – još nije objavljen")

    matching = [value for value in result.values if value.lower().startswith(prefix.lower())]
    if matching:
        return StatusLine(OK, category, f"{result.name}: {LookupStatus.FOUND.value} → {' | '.join(matching)}")
    return StatusLine(
        INFO,
        category,
        f"{result.name}: TXT zapisi postoje, ali nijedan ne počinje s '{prefix}' – {label} zapis nije objavljen",
    )
