import socket
import tomllib
from pathlib import Path, PurePosixPath

import pytest

from dmarclab.config import (
    DEFAULT_CONFIG_PATH,
    ConfigError,
    LabRestrictionError,
    check_lab_address,
    detect_role,
    load_config,
    parse_config,
    resolve_lab_server,
)


def fake_resolver(*addresses):
    def resolver(host, port, type=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0)) for address in addresses]
    return resolver


@pytest.fixture
def cfg():
    return load_config(DEFAULT_CONFIG_PATH)


def test_repository_lab_toml_is_valid(cfg):
    assert cfg.vms["receiver"].hostname == "mail.primatelj.test"
    assert cfg.vms["sender"].mail_users == ("zaposlenik", "direktor", "reports")
    assert "opendmarc" in cfg.vms["receiver"].services_inactive
    assert "opendmarc" not in cfg.vms["receiver"].services_active              # Phase 4 not started
    for role in ("sender", "receiver"):                                          # Phase 3 verified in the lab
        assert "opendkim" in cfg.vms[role].services_active
        assert "opendkim" not in cfg.vms[role].services_inactive
    assert cfg.backup_dir == PurePosixPath("/home/vboxuser/DMARC_projekt/backups")
    assert cfg.zones == {"tvrtka.test": PurePosixPath("/etc/bind/db.tvrtka.test")}


@pytest.mark.parametrize(
    "change, message",
    [
        (lambda d: d["vms"].pop("tester"), "Nedostaju uloge"),
        (lambda d: d["vms"]["sender"].update(ip="10.0.0.5"), "laboratorijske mreže"),
        (lambda d: d["vms"]["sender"].update(domain="example.com"), "domain"),
        (lambda d: d["vms"]["receiver"].update(hostname="mail.example.com"), "laboratorijskih domena"),
        (lambda d: d.update(dns_server="8.8.8.8"), "laboratorijske mreže"),
        (lambda d: d.update(backup_dir="backups"), "apsolutna putanja"),
        (lambda d: d.update(backup_dir="/home/vboxuser/../../etc"), "apsolutna putanja"),
        (lambda d: d.pop("backup_dir"), "backup_dir"),
        (lambda d: d["zones"].update({"example.com": "/etc/bind/db.example.com"}), "domena mora biti"),
        (lambda d: d["zones"].update({"tvrtka.test": "/tmp/db.tvrtka.test"}), "izravno u /etc/bind"),
        (lambda d: d["zones"].update({"tvrtka.test": "/etc/bind/../passwd"}), "apsolutna putanja"),
    ],
)
def test_invalid_config_is_rejected(change, message):
    data = tomllib.loads(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
    change(data)
    with pytest.raises(ConfigError, match=message):
        parse_config(data, base_dir=Path("."))


def test_check_lab_address():
    assert check_lab_address("korisnik@PRIMATELJ.test") == "korisnik@primatelj.test"
    for bad in ("victim@gmail.com", "korisnik@primatelj.test.evil.com", "a@b@primatelj.test",
                "korisnik@primatelj.test\r\nBcc: x@gmail.com", "no-at-sign"):
        with pytest.raises(LabRestrictionError):
            check_lab_address(bad)


def test_resolve_lab_server_checks_resolved_ip(cfg):
    vm, ip = resolve_lab_server(cfg, "mail.primatelj.test", fake_resolver("192.168.50.20"))
    assert (vm.role, ip) == ("receiver", "192.168.50.20")

    with pytest.raises(LabRestrictionError, match="laboratorijske mreže"):
        resolve_lab_server(cfg, "mail.primatelj.test", fake_resolver("192.168.50.20", "203.0.113.7"))
    with pytest.raises(LabRestrictionError, match="lab.toml"):
        resolve_lab_server(cfg, "mail.primatelj.test", fake_resolver("192.168.50.10"))
    with pytest.raises(LabRestrictionError, match="konfigurirani poslužitelj"):
        resolve_lab_server(cfg, "smtp.gmail.com", fake_resolver("192.168.50.20"))


def test_detect_role(cfg):
    identity = detect_role(cfg, ["mail"], ["192.168.50.20", "10.0.2.15"])
    assert identity.confirmed and identity.vm.role == "receiver"

    wrong_name = detect_role(cfg, ["tester"], ["192.168.50.20"])
    assert wrong_name.vm.role == "receiver" and not wrong_name.confirmed

    assert detect_role(cfg, ["mail.primatelj.test"], ["192.168.1.5"]).vm is None
