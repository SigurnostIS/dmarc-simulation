"""Loading and validating lab.toml."""

from __future__ import annotations

import ipaddress
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Fixed lab restrictions. Deliberately NOT read from lab.toml, so that editing
# the config file cannot widen them.
LAB_NETWORK = ipaddress.ip_network("192.168.50.0/24")
LAB_DOMAINS = frozenset({"tvrtka.test", "primatelj.test"})

REQUIRED_ROLES = ("sender", "receiver", "tester")
DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "lab.toml"

_LABEL = r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?"
_HOSTNAME_RE = re.compile(rf"^(?=.{{1,253}}$){_LABEL}(\.{_LABEL})*$")
_USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")
_SERVICE_RE = re.compile(r"^[a-z0-9][a-z0-9@._-]*$")


class DmarcLabError(Exception):
    """Base error. Its message is shown to the user as-is (in Croatian)."""


class ConfigError(DmarcLabError):
    """lab.toml is missing, unreadable or invalid."""


@dataclass(frozen=True)
class VmConfig:
    role: str
    hostname: str
    ip: ipaddress.IPv4Address
    domain: str | None
    mail_users: tuple[str, ...]
    services_active: tuple[str, ...]
    services_inactive: tuple[str, ...]

    @property
    def is_mail_server(self) -> bool:
        return self.domain is not None


@dataclass(frozen=True)
class LabConfig:
    dns_server: ipaddress.IPv4Address
    dkim_selector: str
    results_dir: Path
    vms: dict[str, VmConfig]


# --------------------------------------------------------------------------
# Loading and validation
# --------------------------------------------------------------------------

def load_config(path: Path = DEFAULT_CONFIG_PATH) -> LabConfig:
    try:
        with path.open("rb") as handle:
            data = tomllib.load(handle)
    except FileNotFoundError:
        raise ConfigError(f"Konfiguracijska datoteka nije pronađena: {path}") from None
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Neispravan TOML u {path}: {exc}") from None
    return parse_config(data, base_dir=path.parent)


def parse_config(data: dict[str, Any], base_dir: Path) -> LabConfig:
    dns_server = _lab_ip(data.get("dns_server"), "dns_server")

    selector = data.get("dkim_selector")
    if not isinstance(selector, str) or not _HOSTNAME_RE.match(selector):
        raise ConfigError("dkim_selector mora biti valjana DNS oznaka (npr. 'mail').")

    results_dir = data.get("results_dir", "results")
    if not isinstance(results_dir, str) or not results_dir:
        raise ConfigError("results_dir mora biti neprazan tekst.")
    results_path = Path(results_dir)
    if not results_path.is_absolute():
        results_path = base_dir / results_path

    raw_vms = data.get("vms")
    if not isinstance(raw_vms, dict):
        raise ConfigError("Nedostaje sekcija [vms] u lab.toml.")
    missing = [role for role in REQUIRED_ROLES if role not in raw_vms]
    if missing:
        raise ConfigError(f"Nedostaju uloge u [vms]: {', '.join(missing)}")
    unknown = sorted(set(raw_vms) - set(REQUIRED_ROLES))
    if unknown:
        raise ConfigError(f"Nepoznate uloge u [vms]: {', '.join(unknown)}")

    vms = {role: _parse_vm(role, raw_vms[role]) for role in REQUIRED_ROLES}

    for attr in ("hostname", "ip"):
        values = [getattr(vm, attr) for vm in vms.values()]
        if len(set(values)) != len(values):
            raise ConfigError(f"Vrijednosti '{attr}' u [vms] moraju biti jedinstvene.")

    return LabConfig(
        dns_server=dns_server,
        dkim_selector=selector,
        results_dir=results_path,
        vms=vms,
    )


def _parse_vm(role: str, raw: Any) -> VmConfig:
    where = f"[vms.{role}]"
    if not isinstance(raw, dict):
        raise ConfigError(f"{where} mora biti tablica.")

    hostname = _lab_hostname(raw.get("hostname"), f"{where} hostname")
    ip = _lab_ip(raw.get("ip"), f"{where} ip")

    domain = raw.get("domain")
    if domain is not None:
        if domain not in LAB_DOMAINS:
            raise ConfigError(f"{where} domain mora biti jedna od: {', '.join(sorted(LAB_DOMAINS))}")
        if not hostname.endswith("." + domain):
            raise ConfigError(f"{where} hostname '{hostname}' nije unutar domene '{domain}'.")

    mail_users = _string_list(raw.get("mail_users", []), f"{where} mail_users", _USERNAME_RE)
    if mail_users and domain is None:
        raise ConfigError(f"{where} ima mail_users, ali nema domain.")

    return VmConfig(
        role=role,
        hostname=hostname,
        ip=ip,
        domain=domain,
        mail_users=mail_users,
        services_active=_string_list(raw.get("services_active", []), f"{where} services_active", _SERVICE_RE),
        services_inactive=_string_list(raw.get("services_inactive", []), f"{where} services_inactive", _SERVICE_RE),
    )


def _lab_ip(value: Any, where: str) -> ipaddress.IPv4Address:
    try:
        ip = ipaddress.IPv4Address(value)
    except (ipaddress.AddressValueError, ValueError):
        raise ConfigError(f"{where}: '{value}' nije valjana IPv4 adresa.") from None
    if ip not in LAB_NETWORK:
        raise ConfigError(f"{where}: {ip} nije unutar laboratorijske mreže {LAB_NETWORK}.")
    return ip


def _lab_hostname(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _HOSTNAME_RE.match(value.lower()):
        raise ConfigError(f"{where}: '{value}' nije valjano ime računala.")
    hostname = value.lower()
    if not any(hostname.endswith("." + domain) for domain in LAB_DOMAINS):
        raise ConfigError(f"{where}: '{hostname}' nije unutar laboratorijskih domena.")
    return hostname


def _string_list(value: Any, where: str, pattern: re.Pattern[str]) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ConfigError(f"{where} mora biti popis tekstualnih vrijednosti.")
    for item in value:
        if not pattern.match(item):
            raise ConfigError(f"{where}: neispravna vrijednost '{item}'.")
    return tuple(value)
