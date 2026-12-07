"""Loading lab.toml, VM identity checks and the fixed lab restrictions.

All restrictions on where mail may be sent or fetched live in this module, so
there is exactly one place to review them. They have no bypass option.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import tomllib
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

# Fixed lab restrictions. Deliberately NOT read from lab.toml, so that editing
# the config file cannot widen them.
LAB_NETWORK = ipaddress.ip_network("192.168.50.0/24")
LAB_DOMAINS = frozenset({"tvrtka.test", "primatelj.test"})
# Zone files dmarclab may edit must live directly in this directory.
BIND_DIR = PurePosixPath("/etc/bind")

REQUIRED_ROLES = ("sender", "receiver", "tester")
DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "lab.toml"

_LABEL = r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?"
_HOSTNAME_RE = re.compile(rf"^(?=.{{1,253}}$){_LABEL}(\.{_LABEL})*$")
_USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")
_SERVICE_RE = re.compile(r"^[a-z0-9][a-z0-9@._-]*$")
_LOCAL_PART_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]{1,64}$")

Resolver = Callable[..., list[tuple[Any, ...]]]


class DmarcLabError(Exception):
    """Base error. Its message is shown to the user as-is (in Croatian)."""


class ConfigError(DmarcLabError):
    """lab.toml is missing, unreadable or invalid."""


class LabRestrictionError(DmarcLabError):
    """An operation would leave the isolated lab (domains or network)."""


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
    # Paths on the Ubuntu VMs, so they are POSIX paths even when loaded on Windows.
    backup_dir: PurePosixPath
    zones: dict[str, PurePosixPath]
    vms: dict[str, VmConfig]

    def mail_servers(self) -> list[VmConfig]:
        return [vm for vm in self.vms.values() if vm.is_mail_server]

    def mail_server(self, name: str) -> VmConfig:
        """Return the configured mail server matching a hostname or IP."""
        key = name.strip().lower().rstrip(".")
        for vm in self.mail_servers():
            if key in (vm.hostname, str(vm.ip)):
                return vm
        allowed = ", ".join(vm.hostname for vm in self.mail_servers())
        raise LabRestrictionError(
            f"'{name}' nije konfigurirani poslužitelj elektroničke pošte "
            f"(dopušteno: {allowed})."
        )

    def mail_server_for_domain(self, domain: str) -> VmConfig:
        for vm in self.mail_servers():
            if vm.domain == domain:
                return vm
        raise LabRestrictionError(f"Za domenu '{domain}' nije konfiguriran poslužitelj.")

    def mail_server_for_user(self, user: str) -> VmConfig:
        matches = [vm for vm in self.mail_servers() if user in vm.mail_users]
        if not matches:
            raise LabRestrictionError(f"Korisnik '{user}' nije naveden u lab.toml.")
        if len(matches) > 1:
            raise DmarcLabError(
                f"Korisnik '{user}' postoji na više poslužitelja; navedite --server."
            )
        return matches[0]

    def trusted_authserv_ids(self) -> frozenset[str]:
        """Hostnames whose Authentication-Results headers come from our own servers."""
        return frozenset(vm.hostname for vm in self.mail_servers())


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

    backup_dir = _absolute_vm_path(data.get("backup_dir"), "backup_dir")
    zones = _parse_zones(data.get("zones", {}))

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
        backup_dir=backup_dir,
        zones=zones,
        vms=vms,
    )


def _parse_zones(raw: Any) -> dict[str, PurePosixPath]:
    if not isinstance(raw, dict):
        raise ConfigError("[zones] mora biti tablica oblika \"domena\" = \"putanja\".")
    zones = {}
    for domain, value in raw.items():
        where = f"[zones] \"{domain}\""
        if domain not in LAB_DOMAINS:
            raise ConfigError(f"{where}: domena mora biti jedna od: {', '.join(sorted(LAB_DOMAINS))}")
        path = _absolute_vm_path(value, where)
        if path.parent != BIND_DIR:
            raise ConfigError(f"{where}: datoteka zone mora biti izravno u {BIND_DIR}.")
        zones[domain] = path
    return zones


def _absolute_vm_path(value: Any, where: str) -> PurePosixPath:
    """An absolute path on a lab VM, without '..' components."""
    if not isinstance(value, str) or not value:
        raise ConfigError(f"{where} mora biti neprazna putanja.")
    path = PurePosixPath(value)
    if not path.is_absolute() or ".." in path.parts or path == PurePosixPath("/"):
        raise ConfigError(f"{where}: '{value}' mora biti apsolutna putanja bez '..'.")
    return path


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


# --------------------------------------------------------------------------
# Lab restrictions (central, no bypass)
# --------------------------------------------------------------------------

def check_lab_address(address: str) -> str:
    """Validate a bare e-mail address and require a lab domain.

    Returns the address with the domain lower-cased.
    """
    if not isinstance(address, str) or address.count("@") != 1:
        raise LabRestrictionError(f"'{address}' nije valjana adresa elektroničke pošte.")
    local, domain = address.strip().split("@")
    domain = domain.lower()
    if not _LOCAL_PART_RE.match(local) or not _HOSTNAME_RE.match(domain):
        raise LabRestrictionError(f"'{address}' nije valjana adresa elektroničke pošte.")
    if domain not in LAB_DOMAINS:
        raise LabRestrictionError(
            f"Adresa '{address}' nije u laboratorijskoj domeni "
            f"({', '.join(sorted(LAB_DOMAINS))}). Slanje izvan laboratorija nije dopušteno."
        )
    return f"{local}@{domain}"


def resolve_lab_server(
    cfg: LabConfig,
    name: str,
    resolver: Resolver = socket.getaddrinfo,
) -> tuple[VmConfig, str]:
    """Resolve a mail server name and verify the result before any connection.

    The name must belong to a configured mail server, and EVERY address it
    resolves to must be inside the lab network and equal the configured IP.
    The caller must connect to the returned IP, not re-resolve the name.
    """
    vm = cfg.mail_server(name)
    try:
        infos = resolver(name.strip().rstrip("."), None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as exc:
        raise DmarcLabError(f"Ime '{name}' nije moguće razriješiti: {exc}") from None

    addresses = {info[4][0] for info in infos}
    if not addresses:
        raise DmarcLabError(f"Ime '{name}' nije razriješeno ni u jednu adresu.")

    for address in sorted(addresses):
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            raise LabRestrictionError(f"'{name}' je razriješen u neispravnu adresu '{address}'.") from None
        if ip not in LAB_NETWORK:
            raise LabRestrictionError(
                f"'{name}' je razriješen u {ip}, što nije unutar laboratorijske mreže {LAB_NETWORK}."
            )
        if ip != vm.ip:
            raise LabRestrictionError(
                f"'{name}' je razriješen u {ip}, a u lab.toml je za {vm.hostname} navedeno {vm.ip}."
            )
    return vm, str(vm.ip)


# --------------------------------------------------------------------------
# VM identity
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Identity:
    vm: VmConfig | None
    ip_match: bool
    hostname_match: bool
    detail: str

    @property
    def confirmed(self) -> bool:
        return self.vm is not None and self.ip_match and self.hostname_match


def detect_role(cfg: LabConfig, hostnames: Iterable[str], local_ips: Iterable[str]) -> Identity:
    """Match the local hostname(s) and IP addresses against the configured roles."""
    names = {name.strip().lower().rstrip(".") for name in hostnames if name.strip()}
    ips: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    for value in local_ips:
        try:
            ips.add(ipaddress.ip_address(value))
        except ValueError:
            continue

    candidates = [vm for vm in cfg.vms.values() if vm.ip in ips]
    if not candidates:
        shown = ", ".join(sorted(str(ip) for ip in ips)) or "nijedna"
        return Identity(None, False, False, f"Nijedna lokalna IP adresa ({shown}) ne odgovara ulozi iz lab.toml.")
    if len(candidates) > 1:
        roles = ", ".join(vm.role for vm in candidates)
        return Identity(None, True, False, f"Lokalne adrese odgovaraju više uloga ({roles}).")

    vm = candidates[0]
    short_name = vm.hostname.split(".")[0]
    hostname_match = vm.hostname in names or short_name in names
    if hostname_match:
        detail = f"Uloga '{vm.role}': ime {vm.hostname} i adresa {vm.ip} odgovaraju."
    else:
        shown = ", ".join(sorted(names)) or "nepoznato"
        detail = (
            f"Adresa {vm.ip} odgovara ulozi '{vm.role}', ali ime računala ({shown}) "
            f"ne odgovara očekivanom {vm.hostname}."
        )
    return Identity(vm, True, hostname_match, detail)
