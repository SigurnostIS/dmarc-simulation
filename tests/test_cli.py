from dataclasses import replace
from datetime import date
from pathlib import Path, PurePosixPath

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
def dmarc_receiver(monkeypatch, tmp_path):
    """The confirmed Receiver with a temporary zone; the real lab.toml builds the record."""
    zone = tmp_path / "db.tvrtka.test"
    zone.write_text(ZONE, encoding="utf-8", newline="\n")
    monkeypatch.setattr(system, "require_role", lambda cfg, *roles: cfg.vms[roles[0]])
    real_plan = dns_records.plan_dmarc_publish

    def plan(cfg, policy, alignment):
        cfg = replace(cfg, zones={"tvrtka.test": PurePosixPath(str(zone))})
        return real_plan(cfg, policy, alignment, date(2026, 12, 7))

    monkeypatch.setattr(dns_records, "plan_dmarc_publish", plan)
    monkeypatch.setattr(dns_records, "validate_candidate", lambda change: None)
    return zone


def test_dmarc_publish_refuses_outside_the_receiver(monkeypatch, capsys):
    def refuse(cfg, *roles):
        raise LabRestrictionError("samo na stroju 'receiver'")

    monkeypatch.setattr(system, "require_role", refuse)
    monkeypatch.setattr(dns_records, "plan_dmarc_publish", lambda *a: pytest.fail("must not plan"))
    assert cli.main(["dmarc", "publish", "--policy", "none"]) == cli.EXIT_ERROR
    assert "receiver" in capsys.readouterr().err


@pytest.mark.parametrize("argv", [
    ["dmarc", "publish"],                                        # the policy is never implied
    ["dmarc", "publish", "--policy", "block"],
    ["dmarc", "publish", "--policy", "none", "--alignment", "x"],
])
def test_dmarc_publish_accepts_only_the_allowed_values(argv, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(argv)
    assert exc.value.code == 2 and "usage" in capsys.readouterr().err


def test_dmarc_publish_dry_run_shows_the_initial_record_and_changes_nothing(dmarc_receiver, monkeypatch, capsys):
    monkeypatch.setattr(dns_records, "apply_zone_change", lambda *a, **k: pytest.fail("apply must not run"))
    assert cli.main(["dmarc", "publish", "--policy", "none"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    record = "v=DMARC1; p=none; rua=mailto:reports@tvrtka.test; adkim=r; aspf=r"
    assert f"DMARC zapis (_dmarc.tvrtka.test): {record}" in out
    assert f'+_dmarc IN TXT "{record}"' in out and "+ 2026120701" in out and "dry-run" in out
    assert dmarc_receiver.read_text(encoding="utf-8") == ZONE


def test_dmarc_publish_apply_verifies_the_full_record_name(dmarc_receiver, monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(cli, "_running_as_root", lambda: True)
    monkeypatch.setattr(system, "confirm", lambda question: True)
    monkeypatch.setattr(dns_records, "apply_zone_change",
                        lambda change, backup_root, server, name, value: calls.append((name, value)) or backup)
    backup = dmarc_receiver.parent / "backup"
    assert cli.main(["dmarc", "publish", "--policy", "reject", "--alignment", "s", "--apply"]) == cli.EXIT_OK
    assert calls == [("_dmarc.tvrtka.test",
                      "v=DMARC1; p=reject; rua=mailto:reports@tvrtka.test; adkim=s; aspf=s")]
    assert "DMARC zapis je objavljen" in capsys.readouterr().out


def test_dmarc_publish_apply_requires_root_and_confirmation(dmarc_receiver, monkeypatch, capsys):
    monkeypatch.setattr(dns_records, "apply_zone_change", lambda *a, **k: pytest.fail("apply must not run"))
    monkeypatch.setattr(cli, "_running_as_root", lambda: False)
    monkeypatch.setattr(system, "confirm", lambda question: pytest.fail("must not ask"))
    assert cli.main(["dmarc", "publish", "--policy", "none", "--apply"]) == cli.EXIT_ERROR
    assert "sudo" in capsys.readouterr().err

    monkeypatch.setattr(cli, "_running_as_root", lambda: True)
    monkeypatch.setattr(system, "confirm", lambda question: False)
    assert cli.main(["dmarc", "publish", "--policy", "none", "--apply"]) == cli.EXIT_ERROR
    assert "Odustano" in capsys.readouterr().out
    assert dmarc_receiver.read_text(encoding="utf-8") == ZONE


def test_dmarc_publish_same_policy_again_changes_nothing(dmarc_receiver, capsys):
    planned = dns_records.plan_dmarc_publish(cli.load_config(cli.DEFAULT_CONFIG_PATH), "quarantine", "r")
    dmarc_receiver.write_text(planned.new_text, encoding="utf-8", newline="\n")
    assert cli.main(["dmarc", "publish", "--policy", "quarantine", "--apply"]) == cli.EXIT_OK   # no sudo needed
    out = capsys.readouterr().out
    assert "Nema promjene: DMARC zapis je već objavljen" in out and "---" not in out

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


@pytest.fixture
def opendkim_vm(monkeypatch):
    """Run as root on a VM of the chosen role; planning, checks and apply are stand-ins."""
    state = {"role": "receiver", "changed": True, "unbound": "missing", "service": ("inactive", "disabled"),
             "applied": [], "key_checked": [], "lookups": [], "remove_ar": []}

    def plan(cfg, role, remove_ar=False):
        state["remove_ar"].append(remove_ar)
        new = "Mode v\n" if state["changed"] else "old\n"
        if remove_ar:
            new += "RemoveARFrom mail.primatelj.test\nRemoveARAll yes\n"
        return cli.dkim.ConfigChange(Path("/etc/opendkim.conf"), "old\n", new)

    def plan_unbound():
        path = Path("/etc/opendkim-unbound.conf")
        if state["unbound"] == "missing":
            return cli.dkim.ConfigChange(path, "", "server:\n", exists=False)
        if state["unbound"] == "unsafe":
            raise cli.dkim.OpenDkimConfigError(f"Postojeća datoteka {path} nije sigurna za OpenDKIM")
        return cli.dkim.ConfigChange(path, "server:\n", "server:\n")

    def apply(change, backup_root, unbound=None, verify=None):
        state["applied"].append((change, unbound))
        verify()
        return Path("/backup/20261209T100000Z/opendkim.conf")

    monkeypatch.setattr(system, "require_role", lambda cfg, *roles: cfg.vms[state["role"]])
    monkeypatch.setattr(cli, "_running_as_root", lambda: True)
    monkeypatch.setattr(cli.dkim, "check_sender_key_ready", lambda cfg: state["key_checked"].append(True))
    monkeypatch.setattr(cli.dkim, "plan_opendkim_config", plan)
    monkeypatch.setattr(cli.dkim, "plan_unbound_config", plan_unbound)
    monkeypatch.setattr(system, "service_state", lambda name: state["service"])
    monkeypatch.setattr(cli.dkim, "validate_candidate", lambda change, unbound: None)
    monkeypatch.setattr(cli.dkim, "check_candidate_key_lookup",
                        lambda cfg, role, change, unbound: state["lookups"].append(("candidate", role)) or "key OK")
    monkeypatch.setattr(cli.dkim, "run_key_lookup",
                        lambda cfg, role, path: state["lookups"].append(("live", role, str(path))) or "key OK")
    monkeypatch.setattr(cli.dkim, "apply_opendkim_config", apply)
    monkeypatch.setattr(system, "confirm", lambda question: True)
    return state


def test_dkim_configure_dry_run_shows_the_diff(opendkim_vm, capsys):
    assert cli.main(["dkim", "configure"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "+Mode v" in out and "dry-run" in out and opendkim_vm["applied"] == []
    assert opendkim_vm["key_checked"] == []                       # the Receiver has no key


def test_dkim_configure_on_the_sender_checks_the_key_first(opendkim_vm):
    opendkim_vm["role"] = "sender"
    assert cli.main(["dkim", "configure", "--apply"]) == cli.EXIT_OK
    assert opendkim_vm["key_checked"] == [True] and len(opendkim_vm["applied"]) == 1


def test_dkim_configure_no_change_only_when_file_and_service_are_ready(opendkim_vm, capsys):
    opendkim_vm["changed"] = False
    opendkim_vm["unbound"] = "ready"
    opendkim_vm["service"] = ("active", "enabled")
    assert cli.main(["dkim", "configure", "--apply"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "Nema promjene" in out and "opendkim-testkey: key OK" in out and opendkim_vm["applied"] == []
    assert [lookup[:2] for lookup in opendkim_vm["lookups"]] == [("live", "receiver")]
    opendkim_vm["lookups"].clear()

    opendkim_vm["service"] = ("inactive", "disabled")             # right file, service not running
    assert cli.main(["dkim", "configure", "--apply"]) == cli.EXIT_OK
    assert "bit će pokrenut" in capsys.readouterr().out and len(opendkim_vm["applied"]) == 1


def test_dkim_configure_no_change_but_the_key_lookup_fails(opendkim_vm, monkeypatch, capsys):
    opendkim_vm["changed"], opendkim_vm["unbound"] = False, "ready"
    opendkim_vm["service"] = ("active", "enabled")

    def not_found(cfg, role, path):
        raise cli.dkim.DkimKeyError("opendkim-testkey nije uspio dohvatiti ključ mail._domainkey.tvrtka.test")

    monkeypatch.setattr(cli.dkim, "run_key_lookup", not_found)
    assert cli.main(["dkim", "configure", "--apply"]) == cli.EXIT_ERROR
    captured = capsys.readouterr()
    assert "opendkim-testkey nije uspio" in captured.err and "Nema promjene" not in captured.out
    assert opendkim_vm["applied"] == []                           # nothing is rewritten or restarted


def test_dkim_configure_refuses_on_the_tester(monkeypatch, capsys):
    def refuse(cfg, *roles):
        raise LabRestrictionError("samo na jednom od strojeva 'sender', 'receiver'")

    monkeypatch.setattr(system, "require_role", refuse)
    assert cli.main(["dkim", "configure", "--apply"]) == cli.EXIT_ERROR
    assert "'sender', 'receiver'" in capsys.readouterr().err


@pytest.fixture
def milter_vm(monkeypatch):
    """The confirmed Sender, as root; planning and apply are stand-ins."""
    state = {"changed": True, "milter_up": True, "applied": []}

    def plan(cfg, role):
        settings = {"smtpd_milters": "inet:127.0.0.1:8891"}
        new = "smtpd_milters = inet:127.0.0.1:8891\n" if state["changed"] else "x = 1\n"
        return cli.postfix.PostfixChange(Path("/etc/postfix/main.cf"), "x = 1\n", new, settings)

    monkeypatch.setattr(system, "require_role", lambda cfg, *roles: cfg.vms["sender"])
    monkeypatch.setattr(cli, "_running_as_root", lambda: True)
    monkeypatch.setattr(cli.postfix, "plan_milter_change", plan)
    monkeypatch.setattr(system, "port_open", lambda ip, port, timeout=3: state["milter_up"])
    monkeypatch.setattr(system, "confirm", lambda question: True)
    monkeypatch.setattr(cli.postfix, "apply_milter_change",
                        lambda change, backup_root: state["applied"].append(change) or Path("/backup/main.cf"))
    return state


def test_postfix_milter_dry_run_and_apply(milter_vm, capsys):
    assert cli.main(["postfix", "milter"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "+smtpd_milters = inet:127.0.0.1:8891" in out and "tempfail" in out and "dry-run" in out
    assert milter_vm["applied"] == []
    assert cli.main(["postfix", "milter", "--apply"]) == cli.EXIT_OK
    assert len(milter_vm["applied"]) == 1


def test_postfix_milter_is_refused_while_opendkim_is_not_listening(milter_vm, capsys):
    milter_vm["milter_up"] = False
    assert cli.main(["postfix", "milter"]) == cli.EXIT_OK                  # dry-run only warns
    assert "UPOZORENJE: opendkim ne sluša na 127.0.0.1:8891" in capsys.readouterr().out
    assert cli.main(["postfix", "milter", "--apply"]) == cli.EXIT_ERROR
    assert "bez opendkim" in capsys.readouterr().err and milter_vm["applied"] == []


@pytest.mark.parametrize(("closed", "names"), [({8893}, "opendmarc"), ({8891, 8893}, "opendkim, opendmarc")])
def test_receiver_milter_chain_is_refused_until_both_milters_listen(milter_vm, monkeypatch, capsys, closed, names):
    monkeypatch.setattr(system, "require_role", lambda cfg, *roles: cfg.vms["receiver"])
    monkeypatch.setattr(system, "port_open", lambda ip, port, timeout=3: port not in closed)
    assert cli.main(["postfix", "milter"]) == cli.EXIT_OK
    assert "UPOZORENJE: opendmarc ne sluša na 127.0.0.1:8893; najprije 'dmarc configure --apply'" in \
        capsys.readouterr().out
    assert cli.main(["postfix", "milter", "--apply"]) == cli.EXIT_ERROR
    assert f"bez {names} Postfix" in capsys.readouterr().err and milter_vm["applied"] == []
    monkeypatch.setattr(system, "port_open", lambda ip, port, timeout=3: True)
    assert cli.main(["postfix", "milter", "--apply"]) == cli.EXIT_OK and len(milter_vm["applied"]) == 1


def test_postfix_milter_reports_no_change(milter_vm, capsys):
    milter_vm["changed"] = False
    assert cli.main(["postfix", "milter", "--apply"]) == cli.EXIT_OK
    assert "Nema promjene" in capsys.readouterr().out and milter_vm["applied"] == []


def test_dkim_configure_shows_the_new_unbound_file_and_checks_the_candidate(opendkim_vm, capsys):
    opendkim_vm["changed"] = False                               # the fix is missing only in the Unbound file
    opendkim_vm["service"] = ("active", "enabled")
    assert cli.main(["dkim", "configure"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "ne postoji i bit će stvorena" in out and "+server:" in out and "Nema promjene" not in out
    assert "opendkim-testkey (nova konfiguracija): key OK" in out
    assert opendkim_vm["lookups"] == [("candidate", "receiver")] and opendkim_vm["applied"] == []


def test_dkim_configure_apply_passes_the_unbound_plan_and_the_live_lookup(opendkim_vm, capsys):
    assert cli.main(["dkim", "configure", "--apply"]) == cli.EXIT_OK
    [(change, unbound)] = opendkim_vm["applied"]
    assert not unbound.exists
    assert [lookup[:2] for lookup in opendkim_vm["lookups"]] == [("candidate", "receiver"), ("live", "receiver")]
    assert "prije nije postojala" in capsys.readouterr().out

    opendkim_vm["unbound"] = "ready"
    opendkim_vm["applied"].clear()
    assert cli.main(["dkim", "configure", "--apply"]) == cli.EXIT_OK
    assert "prije nije postojala" not in capsys.readouterr().out


@pytest.mark.parametrize("changed", [True, False])               # also when nothing else would change
def test_dkim_configure_stops_when_the_unbound_file_is_unsafe(opendkim_vm, capsys, changed):
    opendkim_vm["unbound"], opendkim_vm["changed"] = "unsafe", changed
    opendkim_vm["service"] = ("active", "enabled")
    assert cli.main(["dkim", "configure", "--apply"]) == cli.EXIT_ERROR
    captured = capsys.readouterr()
    assert "nije sigurna za OpenDKIM" in captured.err and "Nema promjene" not in captured.out
    assert opendkim_vm["applied"] == [] and opendkim_vm["lookups"] == []


def test_dkim_configure_stops_when_opendkim_cannot_see_the_key(opendkim_vm, monkeypatch, capsys):
    def not_found(cfg, role, change, unbound):
        raise cli.dkim.DkimKeyError("opendkim-testkey nije uspio dohvatiti ključ mail._domainkey.tvrtka.test")

    monkeypatch.setattr(cli.dkim, "check_candidate_key_lookup", not_found)
    assert cli.main(["dkim", "configure", "--apply"]) == cli.EXIT_ERROR
    assert "opendkim-testkey nije uspio" in capsys.readouterr().err and opendkim_vm["applied"] == []


@pytest.fixture
def opendmarc_vm(monkeypatch):
    """The confirmed Receiver, as root; unit check, planning, validation and apply are stand-ins."""
    state = {"changed": True, "service": ("inactive", "disabled"), "listening": False, "calls": []}

    def plan(cfg):
        state["calls"].append("plan")
        new = "Socket inet:8893@127.0.0.1\n" if state["changed"] else "Socket local:x\n"
        return cli.dkim.ConfigChange(Path("/etc/opendmarc.conf"), "Socket local:x\n", new)

    monkeypatch.setattr(system, "require_role", lambda cfg, *roles: cfg.vms[roles[0]])
    monkeypatch.setattr(cli, "_running_as_root", lambda: True)
    monkeypatch.setattr(cli.dmarc, "check_unit", lambda: state["calls"].append("unit"))
    monkeypatch.setattr(cli.dmarc, "plan_opendmarc_config", plan)
    monkeypatch.setattr(system, "service_state", lambda name: state["service"])
    monkeypatch.setattr(system, "port_open", lambda ip, port, timeout=3: state["listening"])
    monkeypatch.setattr(cli.dmarc, "validate_candidate", lambda change: state["calls"].append("validate"))
    monkeypatch.setattr(cli.dmarc, "apply_opendmarc_config",
                        lambda change, root: state["calls"].append("apply") or Path("/b/opendmarc.conf"))
    monkeypatch.setattr(system, "confirm", lambda question: True)
    monkeypatch.setattr(cli.postfix, "plan_milter_change", lambda *a: pytest.fail("Postfix is R3"))
    return state


def test_dmarc_configure_dry_run_checks_everything_and_changes_nothing(opendmarc_vm, capsys):
    assert cli.main(["dmarc", "configure"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "+Socket inet:8893@127.0.0.1" in out and "opendmarc -n" in out and "dry-run" in out
    assert opendmarc_vm["calls"] == ["unit", "plan", "validate"]


def test_dmarc_configure_apply_after_confirmation(opendmarc_vm, capsys):
    assert cli.main(["dmarc", "configure", "--apply"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert opendmarc_vm["calls"] == ["unit", "plan", "validate", "apply"]
    assert "sluša na 127.0.0.1:8893" in out and "postfix milter --apply" in out


def test_dmarc_configure_needs_sudo_even_for_a_dry_run(opendmarc_vm, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_running_as_root", lambda: False)
    assert cli.main(["dmarc", "configure"]) == cli.EXIT_ERROR
    assert "sudo" in capsys.readouterr().err and opendmarc_vm["calls"] == []


def test_dmarc_configure_stops_when_not_confirmed(opendmarc_vm, monkeypatch, capsys):
    monkeypatch.setattr(system, "confirm", lambda question: False)
    assert cli.main(["dmarc", "configure", "--apply"]) == cli.EXIT_ERROR
    assert "Odustano" in capsys.readouterr().out and "apply" not in opendmarc_vm["calls"]


def test_dmarc_configure_no_change_only_when_running_and_listening(opendmarc_vm, capsys):
    opendmarc_vm["changed"] = False
    opendmarc_vm["service"] = ("active", "enabled")
    opendmarc_vm["listening"] = True
    assert cli.main(["dmarc", "configure", "--apply"]) == cli.EXIT_OK
    assert "Nema promjene" in capsys.readouterr().out and opendmarc_vm["calls"] == ["unit", "plan"]

    opendmarc_vm["listening"] = False                              # right file, port 8893 closed
    assert cli.main(["dmarc", "configure", "--apply"]) == cli.EXIT_OK
    assert "bit će pokrenut" in capsys.readouterr().out and opendmarc_vm["calls"][-1] == "apply"


def test_dmarc_configure_stops_on_an_overriding_unit_before_planning(opendmarc_vm, monkeypatch, capsys):
    def overridden():
        raise cli.dmarc.OpenDmarcConfigError("jedinica opendmarc ima drop-in datoteke")

    monkeypatch.setattr(cli.dmarc, "check_unit", overridden)
    assert cli.main(["dmarc", "configure", "--apply"]) == cli.EXIT_ERROR
    assert "drop-in" in capsys.readouterr().err and opendmarc_vm["calls"] == []


def test_dmarc_configure_refuses_outside_the_receiver(monkeypatch, capsys):
    def refuse(cfg, *roles):
        raise LabRestrictionError("samo na stroju 'receiver'")

    monkeypatch.setattr(system, "require_role", refuse)
    monkeypatch.setattr(cli.dmarc, "check_unit", lambda: pytest.fail("must not run"))
    assert cli.main(["dmarc", "configure"]) == cli.EXIT_ERROR
    assert "receiver" in capsys.readouterr().err


def test_dkim_configure_remove_ar_only_on_the_receiver(opendkim_vm, capsys):
    assert cli.main(["dkim", "configure", "--remove-ar"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "+RemoveARFrom mail.primatelj.test" in out and "+RemoveARAll yes" in out and "S7" in out
    assert opendkim_vm["remove_ar"] == [True] and opendkim_vm["applied"] == []

    opendkim_vm["role"] = "sender"
    assert cli.main(["dkim", "configure", "--remove-ar"]) == cli.EXIT_ERROR
    assert "samo na Receiveru" in capsys.readouterr().err and opendkim_vm["remove_ar"] == [True]


def test_dkim_configure_without_remove_ar_does_not_ask_for_it(opendkim_vm, capsys):
    assert cli.main(["dkim", "configure"]) == cli.EXIT_OK
    assert opendkim_vm["remove_ar"] == [False] and "RemoveAR" not in capsys.readouterr().out


@pytest.fixture
def reports_receiver(monkeypatch):
    monkeypatch.setattr(system, "require_role", lambda cfg, *roles: cfg.vms[roles[0]])
    monkeypatch.setattr(cli, "_running_as_root", lambda: True)
    plan = cli.reports.SetupPlan(Path("/usr/share/x/mysql"), "", "ab" * 32, Path("/root/.opendmarc-db"), False)
    monkeypatch.setattr(cli.reports, "plan_db_setup", lambda: plan)
    monkeypatch.setattr(cli.reports, "apply_db_setup", lambda plan: pytest.fail("apply must not run"))


def test_db_setup_requires_root_even_for_the_dry_run(reports_receiver, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_running_as_root", lambda: False)
    monkeypatch.setattr(cli.reports, "plan_db_setup", lambda: pytest.fail("must not plan"))
    assert cli.main(["dmarc", "db-setup"]) == 1
    assert "sudo" in capsys.readouterr().err


def test_db_setup_dry_run_changes_nothing(reports_receiver, capsys):
    assert cli.main(["dmarc", "db-setup"]) == 0
    out = capsys.readouterr().out
    assert "bit će stvorena" in out and "dry-run" in out


def test_db_setup_apply_stops_when_not_confirmed(reports_receiver, monkeypatch, capsys):
    monkeypatch.setattr(system, "confirm", lambda question: False)
    assert cli.main(["dmarc", "db-setup", "--apply"]) == 1
    assert "Odustano" in capsys.readouterr().out


def test_db_setup_apply_runs_after_confirmation(reports_receiver, monkeypatch, capsys):
    monkeypatch.setattr(system, "confirm", lambda question: True)
    monkeypatch.setattr(cli.reports, "apply_db_setup", lambda plan: ("messages", "requests"))
    assert cli.main(["dmarc", "db-setup", "--apply"]) == 0
    assert "messages, requests" in capsys.readouterr().out


@pytest.fixture
def import_receiver(monkeypatch):
    monkeypatch.setattr(system, "require_role", lambda cfg, *roles: cfg.vms[roles[0]])
    monkeypatch.setattr(cli, "_running_as_root", lambda: True)
    archive = cli.reports.HistoryArchive(Path("/var/lib/opendmarc/opendmarc.dat.OLD.6073"), "cd" * 32, 100,
                                         ("A1", "B2"))
    plan = cli.reports.ImportPlan(archive, "none-r-0", Path("/var/lib/opendmarc/archive/none-r-0.dat"), False, 0)
    monkeypatch.setattr(cli.reports, "read_archive", lambda path: archive)
    monkeypatch.setattr(cli.reports, "plan_import", lambda archive, series: plan)
    monkeypatch.setattr(cli.reports, "apply_import", lambda plan: pytest.fail("apply must not run"))
    return plan


def test_import_needs_a_series(capsys):
    with pytest.raises(SystemExit):
        cli.main(["dmarc", "import", "/var/lib/opendmarc/opendmarc.dat.OLD.6073"])


def test_import_dry_run_changes_nothing(import_receiver, capsys):
    assert cli.main(["dmarc", "import", "/var/lib/opendmarc/opendmarc.dat.OLD.6073", "--series", "none-r-0"]) == 0
    out = capsys.readouterr().out
    assert "A1, B2" in out and "dry-run" in out and "--input=" in out and "none-r-0.dat" in out


def test_import_apply_runs_after_confirmation(import_receiver, monkeypatch, capsys):
    monkeypatch.setattr(system, "confirm", lambda question: True)
    result = cli.reports.ImportResult(import_receiver.copy_path, 0, 2, "")
    monkeypatch.setattr(cli.reports, "apply_import", lambda plan: result)
    assert cli.main(["dmarc", "import", "/var/lib/opendmarc/opendmarc.dat.OLD.6073", "--series", "none-r-0",
                     "--apply"]) == 0
    assert "0 -> 2 (+2" in capsys.readouterr().out


@pytest.fixture
def report_receiver(monkeypatch):
    monkeypatch.setattr(system, "require_role", lambda cfg, *roles: cfg.vms[roles[0]])
    monkeypatch.setattr(cli, "_running_as_root", lambda: True)
    summary = cli.reports.DbSummary(7, "2026-12-09 20:14:52", "2026-12-09 21:57:00",
                                    (("tvrtka.test", "mailto:reports@tvrtka.test", "1970-01-01 00:00:01"),))
    monkeypatch.setattr(cli.reports, "db_summary", lambda: summary)
    monkeypatch.setattr(cli.reports, "run_test_reports", lambda *a: pytest.fail("must not run"))
    monkeypatch.setattr(cli.reports, "copy_reports", lambda *a: pytest.fail("must not copy"))


REPORT_ARGS = ["dmarc", "report", "--series", "none-r-0", "--interval", "172800"]


@pytest.mark.parametrize("argv", [
    ["dmarc", "report", "--series", "none-r-0"],
    ["dmarc", "report", "--interval", "86400"],
    REPORT_ARGS + ["--no-test"],
])
def test_report_requires_series_and_interval_and_has_no_send_option(argv):
    with pytest.raises(SystemExit):
        cli.main(argv)


def test_report_dry_run_shows_the_range_and_runs_nothing(report_receiver, capsys):
    assert cli.main(REPORT_ARGS) == 0
    out = capsys.readouterr().out
    assert "7 poruka" in out and "opendmarc-reports --test" in out and "--interval=172800" in out


def test_report_refuses_a_relative_copy_target(report_receiver, capsys):
    assert cli.main(REPORT_ARGS + ["--copy-to", "relativno"]) == 1
    assert "apsolutna" in capsys.readouterr().err


def _report_run(monkeypatch, tmp_path, xml):
    (tmp_path / "r.xml").write_bytes(xml)
    run = cli.reports.ReportRun(tmp_path, (tmp_path / "r.xml",), "")
    monkeypatch.setattr(system, "confirm", lambda question: True)
    monkeypatch.setattr(cli.reports, "run_test_reports", lambda series, interval: run)


def test_report_apply_copies_only_checked_files(report_receiver, monkeypatch, tmp_path, capsys):
    _report_run(monkeypatch, tmp_path, b"<feedback><policy_published><domain>tvrtka.test</domain>"
                                       b"</policy_published></feedback>")
    copied = []
    monkeypatch.setattr(cli.reports, "copy_reports",
                        lambda files, target: copied.append((files, target)) or [(target / "r.xml", "ab" * 32)])
    target = tmp_path.resolve() / "kopija"
    assert cli.main(REPORT_ARGS + ["--apply", "--copy-to", str(target)]) == 0
    assert copied and "Kopirano" in capsys.readouterr().out


def test_report_apply_copies_nothing_when_a_check_fails(report_receiver, monkeypatch, tmp_path, capsys):
    _report_run(monkeypatch, tmp_path, b"<feedback><policy_published><domain>example.com</domain>"
                                       b"</policy_published></feedback>")
    target = tmp_path.resolve() / "kopija"
    assert cli.main(REPORT_ARGS + ["--apply", "--copy-to", str(target)]) == 1
    assert "example.com" in capsys.readouterr().out and not target.exists()
