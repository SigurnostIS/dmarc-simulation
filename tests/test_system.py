import pytest

from dmarclab import system
from dmarclab.config import DEFAULT_CONFIG_PATH, LabRestrictionError, detect_role, load_config


@pytest.fixture
def cfg():
    return load_config(DEFAULT_CONFIG_PATH)


def pretend_to_be(monkeypatch, hostname, ip):
    """Replace the real hostname/IP lookup with fixed values."""
    monkeypatch.setattr(system, "local_identity", lambda c: detect_role(c, [hostname], [ip]))


def test_require_role_accepts_the_confirmed_receiver(monkeypatch, cfg):
    pretend_to_be(monkeypatch, "mail.primatelj.test", "192.168.50.20")
    assert system.require_role(cfg, "receiver").hostname == "mail.primatelj.test"


@pytest.mark.parametrize(
    "hostname, ip",
    [
        ("tester.primatelj.test", "192.168.50.30"),   # another lab VM
        ("tester.primatelj.test", "192.168.50.20"),   # right IP, wrong hostname
        ("mail.primatelj.test", "10.0.2.15"),         # right hostname, IP outside the lab
    ],
)
def test_require_role_refuses_anything_else(monkeypatch, cfg, hostname, ip):
    pretend_to_be(monkeypatch, hostname, ip)
    with pytest.raises(LabRestrictionError, match="samo na stroju 'receiver'"):
        system.require_role(cfg, "receiver")
