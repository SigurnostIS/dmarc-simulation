from datetime import date
from pathlib import Path

import pytest

from dmarclab import __main__ as cli
from dmarclab import dns_records, system
from dmarclab.config import LabRestrictionError

ZONE = (Path(__file__).parent / "fixtures" / "db.tvrtka.test.synthetic").read_text(encoding="utf-8")


@pytest.fixture
def receiver(monkeypatch, tmp_path):
    """Pretend to be the confirmed Receiver with a temporary zone; any real apply fails the test."""
    zone = tmp_path / "db.tvrtka.test"
    zone.write_text(ZONE, encoding="utf-8", newline="\n")
    monkeypatch.setattr(system, "require_role", lambda cfg, role: cfg.vms[role])
    monkeypatch.setattr(
        dns_records, "plan_spf_publish",
        lambda cfg: dns_records.plan_zone_block(
            "tvrtka.test", zone, "spf", ['@ IN TXT "v=spf1 ip4:192.168.50.10 -all"'], "v=spf1", date(2026, 12, 7)),
    )
    monkeypatch.setattr(dns_records, "validate_candidate", lambda change: None)
    monkeypatch.setattr(dns_records, "apply_zone_change", lambda *a, **k: pytest.fail("apply must not run"))
    return zone


def test_spf_publish_refuses_outside_the_receiver(monkeypatch, capsys):
    def refuse(cfg, role):
        raise LabRestrictionError("samo na stroju 'receiver'")

    monkeypatch.setattr(system, "require_role", refuse)
    monkeypatch.setattr(dns_records, "plan_spf_publish", lambda cfg: pytest.fail("must not plan"))
    assert cli.main(["spf", "publish"]) == cli.EXIT_ERROR
    assert "receiver" in capsys.readouterr().err


def test_spf_publish_dry_run_shows_the_diff_and_changes_nothing(receiver, capsys):
    assert cli.main(["spf", "publish"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert '+@ IN TXT "v=spf1 ip4:192.168.50.10 -all"' in out and "+ 2026120701" in out
    assert "dry-run" in out
    assert receiver.read_text(encoding="utf-8") == ZONE


def test_spf_publish_apply_requires_root_before_asking(receiver, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_running_as_root", lambda: False)
    monkeypatch.setattr(system, "confirm", lambda question: pytest.fail("must not ask"))
    assert cli.main(["spf", "publish", "--apply"]) == cli.EXIT_ERROR
    assert "sudo" in capsys.readouterr().err
    assert receiver.read_text(encoding="utf-8") == ZONE


def test_spf_publish_apply_stops_when_not_confirmed(receiver, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_running_as_root", lambda: True)
    monkeypatch.setattr(system, "confirm", lambda question: False)
    assert cli.main(["spf", "publish", "--apply"]) == cli.EXIT_ERROR
    assert "Odustano" in capsys.readouterr().out
    assert receiver.read_text(encoding="utf-8") == ZONE


def test_spf_publish_reports_no_change_when_already_published(receiver, capsys):
    receiver.write_text(dns_records.plan_spf_publish(None).new_text, encoding="utf-8", newline="\n")
    assert cli.main(["spf", "publish", "--apply"]) == cli.EXIT_OK      # nothing to apply, no sudo needed
    out = capsys.readouterr().out
    assert "Nema promjene: SPF zapis je već objavljen" in out and "---" not in out
