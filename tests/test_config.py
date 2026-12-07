import tomllib
from pathlib import Path

import pytest

from dmarclab.config import (
    DEFAULT_CONFIG_PATH,
    ConfigError,
    load_config,
    parse_config,
)


@pytest.fixture
def cfg():
    return load_config(DEFAULT_CONFIG_PATH)


def test_repository_lab_toml_is_valid(cfg):
    assert cfg.vms["receiver"].hostname == "mail.primatelj.test"
    assert cfg.vms["sender"].mail_users == ("zaposlenik", "direktor", "reports")
    assert "opendmarc" in cfg.vms["receiver"].services_inactive


@pytest.mark.parametrize(
    "change, message",
    [
        (lambda d: d["vms"].pop("tester"), "Nedostaju uloge"),
        (lambda d: d["vms"]["sender"].update(ip="10.0.0.5"), "laboratorijske mreže"),
        (lambda d: d["vms"]["sender"].update(domain="example.com"), "domain"),
        (lambda d: d["vms"]["receiver"].update(hostname="mail.example.com"), "laboratorijskih domena"),
        (lambda d: d.update(dns_server="8.8.8.8"), "laboratorijske mreže"),
    ],
)
def test_invalid_config_is_rejected(change, message):
    data = tomllib.loads(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
    change(data)
    with pytest.raises(ConfigError, match=message):
        parse_config(data, base_dir=Path("."))

