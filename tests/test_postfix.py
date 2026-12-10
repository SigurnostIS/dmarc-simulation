from pathlib import Path

import pytest

from dmarclab import postfix, system
from dmarclab.config import DEFAULT_CONFIG_PATH, load_config

# Synthetic main.cf with the settings that matter here (as found on both lab mail servers).
MAIN_CF = (
    "compatibility_level = 3.6\n"
    "myhostname = mail.tvrtka.test\n"
    "mynetworks = 127.0.0.0/8\n"
    "smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination\n"
)


@pytest.fixture
def cfg():
    return load_config(DEFAULT_CONFIG_PATH)


@pytest.fixture
def postfix_dir(monkeypatch, tmp_path):
    """A temporary Postfix config dir; postconf is a stand-in that reads and edits its main.cf."""
    config_dir = tmp_path / "postfix"
    config_dir.mkdir()
    (config_dir / "main.cf").write_text(MAIN_CF, encoding="utf-8", newline="\n")
    (config_dir / "master.cf").write_text("smtp inet n - y - - smtpd\n", encoding="utf-8", newline="\n")
    state = {"commands": [], "dir": config_dir}

    def fake_run(args, timeout=15):
        state["commands"].append(" ".join(a for a in args if not a.startswith(("/", "C:", str(tmp_path)))))
        main_cf = Path(args[2]) / "main.cf"
        lines = main_cf.read_text(encoding="utf-8").splitlines()
        values = {line.split(" = ", 1)[0]: line.split(" = ", 1)[1] for line in lines if " = " in line}
        if args[3] == "-h":
            defaults = {"milter_default_action": "tempfail"}
            out = "".join(values.get(name, defaults.get(name, "")) + "\n" for name in args[4:])
            return system.CommandResult(tuple(args), 0, out, "")
        for item in args[4:]:                                  # -e name=value
            name, value = item.split("=", 1)
            lines = [line for line in lines if not line.startswith(f"{name} =")] + [f"{name} = {value}"]
        main_cf.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        return system.CommandResult(tuple(args), 0, "", "")

    monkeypatch.setattr(system, "run", fake_run)
    return state


@pytest.mark.parametrize("before", ["", "inet:127.0.0.1:8891", "inet:127.0.0.1:8891, inet:127.0.0.1:8893",
                                    "inet:127.0.0.1:8891,inet:127.0.0.1:8893"])
def test_receiver_gets_opendkim_then_opendmarc(cfg, before):
    current = {"smtpd_milters": before, "non_smtpd_milters": "", "mynetworks": "127.0.0.0/8",
               "milter_default_action": "tempfail"}
    assert postfix.milter_settings(cfg, "receiver", current) == {
        "smtpd_milters": "inet:127.0.0.1:8891, inet:127.0.0.1:8893"}       # non_smtpd_milters is not touched


@pytest.mark.parametrize("before", ["inet:127.0.0.1:8893, inet:127.0.0.1:8891", "inet:127.0.0.1:8893",
                                    "inet:127.0.0.1:8891, inet:127.0.0.1:8893, inet:127.0.0.1:9999"])
def test_wrong_order_or_extra_milters_are_refused(cfg, before):
    current = {"smtpd_milters": before, "non_smtpd_milters": "", "mynetworks": "127.0.0.0/8",
               "milter_default_action": "tempfail"}
    with pytest.raises(postfix.PostfixConfigError, match="ne mijenja postojeće milter"):
        postfix.milter_settings(cfg, "receiver", current)


def test_required_milters_per_role():
    assert postfix.required_milters("receiver") == [("opendkim", 8891), ("opendmarc", 8893)]
    assert postfix.required_milters("sender") == [("opendkim", 8891)]


def test_receiver_plan_moves_from_opendkim_only_to_the_chain(cfg, postfix_dir):
    main_cf = postfix_dir["dir"] / "main.cf"
    main_cf.write_text(MAIN_CF + "smtpd_milters = inet:127.0.0.1:8891\n", encoding="utf-8", newline="\n")
    change = postfix.plan_milter_change(cfg, "receiver", postfix_dir["dir"])
    assert change.changed and "smtpd_milters = inet:127.0.0.1:8891, inet:127.0.0.1:8893\n" in change.new_text
    assert "non_smtpd_milters" not in change.new_text and "inet:127.0.0.1:8891\n" not in change.new_text
    main_cf.write_text(change.new_text, encoding="utf-8", newline="\n")
    assert not postfix.plan_milter_change(cfg, "receiver", postfix_dir["dir"]).changed


def test_sender_signs_local_mail_and_relays_only_for_itself(cfg):
    current = {"smtpd_milters": "", "non_smtpd_milters": "", "mynetworks": "127.0.0.0/8",
               "milter_default_action": "tempfail"}
    assert postfix.milter_settings(cfg, "sender", current) == {
        "smtpd_milters": "inet:127.0.0.1:8891",
        "non_smtpd_milters": "$smtpd_milters",
        "mynetworks": "127.0.0.0/8 192.168.50.10/32",            # not the Tester
    }
    current["mynetworks"] = "127.0.0.0/8 192.168.50.10/32"
    assert postfix.milter_settings(cfg, "sender", current)["mynetworks"] == "127.0.0.0/8 192.168.50.10/32"


@pytest.mark.parametrize("role", ["sender", "receiver"])
def test_existing_foreign_milters_are_never_replaced(cfg, role):
    current = {"smtpd_milters": "inet:127.0.0.1:9999", "non_smtpd_milters": "", "mynetworks": "127.0.0.0/8",
               "milter_default_action": "tempfail"}
    with pytest.raises(postfix.PostfixConfigError, match="ne mijenja postojeće milter"):
        postfix.milter_settings(cfg, role, current)
    with pytest.raises(postfix.PostfixConfigError, match="tester"):
        postfix.milter_settings(cfg, "tester", {**current, "smtpd_milters": ""})


def test_plan_uses_postconf_on_a_copy_and_is_idempotent(cfg, postfix_dir):
    change = postfix.plan_milter_change(cfg, "sender", postfix_dir["dir"])
    assert change.changed and "mynetworks = 127.0.0.0/8 192.168.50.10/32\n" in change.new_text
    assert "smtpd_milters = inet:127.0.0.1:8891\n" in change.new_text
    assert (postfix_dir["dir"] / "main.cf").read_text(encoding="utf-8") == MAIN_CF     # live file untouched

    (postfix_dir["dir"] / "main.cf").write_text(change.new_text, encoding="utf-8", newline="\n")
    postfix_dir["commands"].clear()
    again = postfix.plan_milter_change(cfg, "sender", postfix_dir["dir"])
    assert not again.changed and postfix_dir["commands"] == [
        "postconf -c -h smtpd_milters non_smtpd_milters mynetworks milter_default_action"]   # no -e


@pytest.fixture
def live_postfix(postfix_dir, monkeypatch):
    """Like postfix_dir, plus stand-ins for 'postfix check' and 'postfix reload' that can fail."""
    plain_run = system.run
    postfix_dir["fail"] = {}

    def run(args, timeout=15):
        if args[0] != "postfix":
            return plain_run(args, timeout)
        postfix_dir["commands"].append(" ".join(args))
        failures = postfix_dir["fail"].get(args[1], 0)
        if failures:
            postfix_dir["fail"][args[1]] = failures - 1
        return system.CommandResult(tuple(args), 1 if failures else 0, "", "fake failure" if failures else "")

    monkeypatch.setattr(system, "run", run)
    return postfix_dir


def test_apply_writes_checks_reloads_and_keeps_a_backup(cfg, live_postfix, tmp_path):
    change = postfix.plan_milter_change(cfg, "receiver", live_postfix["dir"])
    live_postfix["commands"].clear()
    backup = postfix.apply_milter_change(change, tmp_path / "backups")
    assert (live_postfix["dir"] / "main.cf").read_text(encoding="utf-8") == change.new_text
    assert backup.read_text(encoding="utf-8") == MAIN_CF
    assert live_postfix["commands"][:2] == ["postfix check", "postfix reload"]


@pytest.mark.parametrize("failure", ["check", "reload"])
def test_apply_restores_main_cf_on_failure(cfg, live_postfix, tmp_path, failure):
    change = postfix.plan_milter_change(cfg, "sender", live_postfix["dir"])
    live_postfix["fail"][failure] = 1
    with pytest.raises(postfix.PostfixConfigError, match="je vraćen iz"):
        postfix.apply_milter_change(change, tmp_path / "backups")
    assert (live_postfix["dir"] / "main.cf").read_text(encoding="utf-8") == MAIN_CF
    assert live_postfix["commands"][-1] == "postfix reload"                 # restored config is loaded


def test_failed_restore_points_to_the_backup(cfg, live_postfix, tmp_path):
    change = postfix.plan_milter_change(cfg, "receiver", live_postfix["dir"])
    live_postfix["fail"]["reload"] = 2
    with pytest.raises(postfix.PostfixConfigError, match="VRAĆANJE NIJE USPJELO.*sigurnosne kopije"):
        postfix.apply_milter_change(change, tmp_path / "backups")
