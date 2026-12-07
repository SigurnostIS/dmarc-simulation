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
from dataclasses import dataclass
from datetime import date
from enum import Enum

from . import system
from .config import DmarcLabError, LabConfig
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
