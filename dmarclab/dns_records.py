"""DNS inspection through `dig` against the lab DNS server.

Phase 1: lookups only. Record builders and BIND zone edits are added in Phase 2.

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
from enum import Enum

from . import system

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
