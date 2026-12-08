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


DKIM_VALUE = "v=DKIM1; h=sha256; k=rsa; p=" + "A" * 392


@pytest.fixture
def dkim_receiver(monkeypatch, tmp_path):
    """The confirmed Receiver with a temporary zone; the record file 'contains' DKIM_VALUE."""
    zone = tmp_path / "db.tvrtka.test"
    zone.write_text(ZONE, encoding="utf-8", newline="\n")
    monkeypatch.setattr(system, "require_role", lambda cfg, *roles: cfg.vms[roles[0]])
    monkeypatch.setattr(cli.dkim, "read_public_record_file", lambda path: DKIM_VALUE)
    monkeypatch.setattr(
        dns_records, "plan_dkim_publish",
        lambda cfg, value: dns_records.plan_zone_block(
            "tvrtka.test", zone, "dkim", [dns_records.txt_record("mail._domainkey", value)], "v=DKIM1",
            date(2026, 12, 7)),
    )
    monkeypatch.setattr(dns_records, "validate_candidate", lambda change: None)
    return zone


def test_dkim_publish_refuses_outside_the_receiver_before_reading_the_file(monkeypatch):
    def refuse(cfg, *roles):
        raise LabRestrictionError("samo na stroju 'receiver'")

    monkeypatch.setattr(system, "require_role", refuse)
    monkeypatch.setattr(cli.dkim, "read_public_record_file", lambda path: pytest.fail("must not read"))
    assert cli.main(["dkim", "publish", "--file", "x.txt"]) == cli.EXIT_ERROR


def test_dkim_publish_dry_run_shows_the_record_and_changes_nothing(dkim_receiver, monkeypatch, capsys):
    monkeypatch.setattr(dns_records, "apply_zone_change", lambda *a, **k: pytest.fail("apply must not run"))
    assert cli.main(["dkim", "publish", "--file", "x.txt"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "DKIM zapis (mail._domainkey.tvrtka.test)" in out
    assert '+mail._domainkey IN TXT "v=DKIM1; h=sha256; k=rsa; p=' in out and "dry-run" in out
    assert dkim_receiver.read_text(encoding="utf-8") == ZONE


def test_dkim_publish_apply_verifies_the_full_record_name(dkim_receiver, monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(cli, "_running_as_root", lambda: True)
    monkeypatch.setattr(system, "confirm", lambda question: True)
    monkeypatch.setattr(dns_records, "apply_zone_change",
                        lambda change, backup_root, server, name, value: calls.append((name, value)) or tmp_backup)
    tmp_backup = dkim_receiver.parent / "backup"
    assert cli.main(["dkim", "publish", "--file", "x.txt", "--apply"]) == cli.EXIT_OK
    assert calls == [("mail._domainkey.tvrtka.test", DKIM_VALUE)]
    assert "DKIM zapis je objavljen" in capsys.readouterr().out


@pytest.fixture
def sender_keys(monkeypatch, tmp_path):
    """The confirmed Sender, run with sudo, with a temporary key directory; real key generation fails the test."""
    state = {"generated": [], "dir": tmp_path}
    monkeypatch.setattr(system, "require_role", lambda cfg, *roles: cfg.vms[roles[0]])
    monkeypatch.setattr(cli, "_running_as_root", lambda: True)
    monkeypatch.setattr(cli.dkim, "key_paths", lambda selector: (tmp_path / f"{selector}.private",
                                                                 tmp_path / f"{selector}.txt"))
    monkeypatch.setattr(cli.dkim, "generate_key",
                        lambda domain, selector: state["generated"].append((domain, selector)))
    return state


def test_dkim_keygen_needs_sudo_even_for_a_dry_run(sender_keys, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_running_as_root", lambda: False)
    assert cli.main(["dkim", "keygen"]) == cli.EXIT_ERROR
    assert "sudo" in capsys.readouterr().err and sender_keys["generated"] == []


def test_dkim_keygen_dry_run_and_apply(sender_keys, monkeypatch, capsys):
    assert cli.main(["dkim", "keygen"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "2048-bitni RSA ključ" in out and "mail.private" in out and "dry-run" in out
    assert sender_keys["generated"] == []

    monkeypatch.setattr(system, "confirm", lambda question: True)
    assert cli.main(["dkim", "keygen", "--apply"]) == cli.EXIT_OK
    assert sender_keys["generated"] == [("tvrtka.test", "mail")]


def test_dkim_keygen_never_replaces_an_existing_key(sender_keys, monkeypatch, capsys):
    (sender_keys["dir"] / "mail.private").write_text("existing\n", encoding="utf-8")
    monkeypatch.setattr(cli.dkim, "private_key_problems", lambda path: [])
    assert cli.main(["dkim", "keygen", "--apply"]) == cli.EXIT_OK
    assert "Nema promjene" in capsys.readouterr().out and sender_keys["generated"] == []

    monkeypatch.setattr(cli.dkim, "private_key_problems", lambda path: ["mora imati dozvole 600"])
    assert cli.main(["dkim", "keygen", "--apply"]) == cli.EXIT_ERROR
    assert "UPOZORENJE: mora imati dozvole 600" in capsys.readouterr().out


def test_dkim_export_writes_only_the_public_record(sender_keys, monkeypatch, tmp_path, capsys):
    read = []
    monkeypatch.setattr(cli.dkim, "read_public_record_file", lambda path: read.append(path.name) or DKIM_VALUE)
    out = tmp_path / "shared" / "dkim-mail.tvrtka.test.txt"
    assert cli.main(["dkim", "export", "--out", str(out)]) == cli.EXIT_OK
    assert read == ["mail.txt"]                                          # never mail.private
    assert out.read_text(encoding="utf-8") == DKIM_VALUE + "\n"
    assert "dkim publish --file" in capsys.readouterr().out

    assert cli.main(["dkim", "export", "--out", str(out)]) == cli.EXIT_OK
    assert "Nema promjene" in capsys.readouterr().out

    assert cli.main(["dkim", "export", "--out", str(tmp_path / "copy.private")]) == cli.EXIT_ERROR
    assert "nije dopušten" in capsys.readouterr().err
