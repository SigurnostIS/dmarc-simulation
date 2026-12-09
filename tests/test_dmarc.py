import os
import re
import stat
from dataclasses import replace
from pathlib import Path

import pytest

from dmarclab import dkim, dmarc
from dmarclab.config import DEFAULT_CONFIG_PATH, load_config

CONF = (Path(__file__).parent / "fixtures" / "opendmarc.conf.synthetic").read_text(encoding="utf-8")
CFG = load_config(DEFAULT_CONFIG_PATH)
SOCKET_LINE = "Socket local:/run/opendmarc/opendmarc.sock\n"
BLOCK = (
    "# BEGIN dmarclab dmarc (managed by dmarclab, do not edit by hand)\n"
    "AuthservID mail.primatelj.test\n"
    "TrustedAuthservIDs mail.primatelj.test\n"
    "SPFSelfValidate true\n"
    "SPFIgnoreResults true\n"
    "HistoryFile /var/lib/opendmarc/opendmarc.dat\n"
    "RejectFailures true\n"
    "HoldQuarantinedMessages true\n"
    "FailureReports false\n"
    "# END dmarclab dmarc\n"
)
EXPECTED = CONF.replace(SOCKET_LINE, "Socket inet:8893@127.0.0.1\n") + "\n" + BLOCK
KEPT_LINES = (
    "PidFile /run/opendmarc/opendmarc.pid\n",
    "PublicSuffixList /usr/share/publicsuffix\n",
    "Syslog true\n",
    "UMask 0002\n",
    "UserID opendmarc\n",
    "# RejectFailures false\n",          # commented package defaults stay comments
    "# AuthservID name\n",
)


# --- opendmarc_settings ---

def test_settings_use_the_receiver_hostname_and_the_agreed_values():
    assert dmarc.opendmarc_settings(CFG) == {
        "Socket": "inet:8893@127.0.0.1",
        "AuthservID": "mail.primatelj.test",
        "TrustedAuthservIDs": "mail.primatelj.test",
        "SPFSelfValidate": "true",
        "SPFIgnoreResults": "true",
        "HistoryFile": "/var/lib/opendmarc/opendmarc.dat",
        "RejectFailures": "true",
        "HoldQuarantinedMessages": "true",
        "FailureReports": "false",
    }


def test_authserv_id_follows_lab_toml_and_matches_opendkim():
    receiver = replace(CFG.vms["receiver"], hostname="mx.primatelj.test")
    cfg = replace(CFG, vms={**CFG.vms, "receiver": receiver})
    settings = dmarc.opendmarc_settings(cfg)
    assert settings["AuthservID"] == settings["TrustedAuthservIDs"] == "mx.primatelj.test"
    assert settings["AuthservID"] == dkim.opendkim_settings(cfg, "receiver")["AuthservID"]


def test_settings_never_touch_options_that_must_stay():
    names = {name.lower() for name in dmarc.opendmarc_settings(CFG)}
    assert names.isdisjoint({"pidfile", "publicsuffixlist", "syslog", "umask", "userid"})


# --- plan_opendmarc_config (file metadata checks replaced; pwd is Unix only) ---

@pytest.fixture
def conf_file(tmp_path, monkeypatch):
    """A synthetic opendmarc.conf whose metadata and HistoryFile folder count as safe."""
    path = tmp_path / "opendmarc.conf"
    path.write_text(CONF, encoding="utf-8", newline="\n")
    monkeypatch.setattr(dmarc, "config_file_problems", lambda p: [])
    monkeypatch.setattr(dmarc, "history_problems", lambda d, f: [])
    return path


def test_socket_changes_in_place_and_the_rest_goes_to_the_dmarc_block(conf_file):
    change = dmarc.plan_opendmarc_config(CFG, conf_file)
    assert change.path == conf_file and change.exists and change.changed
    assert change.old_text == CONF
    assert change.new_text == EXPECTED
    assert [line for line in change.new_text.splitlines() if line.startswith("Socket")] == [
        "Socket inet:8893@127.0.0.1"]


def test_unrelated_settings_comments_and_lines_by_hand_are_kept(conf_file):
    by_hand = CONF + "\n# my note\nIgnoreHosts /etc/opendmarc/ignore.hosts\n"
    conf_file.write_text(by_hand, encoding="utf-8", newline="\n")
    new_text = dmarc.plan_opendmarc_config(CFG, conf_file).new_text
    for line in (*KEPT_LINES, "# my note\n", "IgnoreHosts /etc/opendmarc/ignore.hosts\n"):
        assert new_text.count(line) == by_hand.count(line) == 1, line
    # Apart from the Socket line, the old text is unchanged and the block is only appended.
    assert new_text == by_hand.replace(SOCKET_LINE, "Socket inet:8893@127.0.0.1\n") + "\n" + BLOCK


def test_a_dkim_block_in_the_file_is_left_alone(conf_file):
    dkim_block = "# BEGIN dmarclab dkim (managed by dmarclab, do not edit by hand)\nMode v\n# END dmarclab dkim\n"
    conf_file.write_text(CONF + dkim_block, encoding="utf-8", newline="\n")
    new_text = dmarc.plan_opendmarc_config(CFG, conf_file).new_text
    assert new_text.count(dkim_block) == 1 and new_text.endswith(BLOCK)


def test_planning_writes_nothing(conf_file):
    before = (conf_file.read_bytes(), conf_file.stat().st_mtime_ns)
    dmarc.plan_opendmarc_config(CFG, conf_file)
    assert (conf_file.read_bytes(), conf_file.stat().st_mtime_ns) == before
    assert list(conf_file.parent.iterdir()) == [conf_file]


def test_applied_plan_is_idempotent(conf_file):
    conf_file.write_text(dmarc.plan_opendmarc_config(CFG, conf_file).new_text, encoding="utf-8", newline="\n")
    change = dmarc.plan_opendmarc_config(CFG, conf_file)
    assert not change.changed and change.new_text == EXPECTED


def test_correct_value_set_by_hand_outside_the_block_is_not_duplicated(conf_file):
    by_hand = CONF.replace("# RejectFailures false\n", "RejectFailures true\n").replace(
        "# AuthservID name\n", "AuthservID mail.primatelj.test\n")
    conf_file.write_text(by_hand, encoding="utf-8", newline="\n")
    new_text = dmarc.plan_opendmarc_config(CFG, conf_file).new_text
    assert new_text.count("RejectFailures true") == 1 and new_text.count("AuthservID mail.primatelj.test") == 1
    assert "\nRejectFailures true\n# END" not in new_text and "dmarc)\nAuthservID" not in new_text
    # A wrong value set by hand is corrected in place, not duplicated either.
    conf_file.write_text(CONF.replace("# RejectFailures false\n", "RejectFailures false\n"),
                         encoding="utf-8", newline="\n")
    new_text = dmarc.plan_opendmarc_config(CFG, conf_file).new_text
    assert "RejectFailures false" not in new_text and new_text.count("RejectFailures true") == 1


@pytest.mark.parametrize(("text", "message"), [
    (CONF + "Socket inet:9999@127.0.0.1\n", "više puta"),
    (CONF + "HistoryFile /tmp/a.dat\nHistoryFile /tmp/b.dat\n", "više puta"),
    (CONF + "# BEGIN dmarclab dmarc\n", "Oznake bloka 'dmarclab dmarc'"),
    (CONF + BLOCK + BLOCK, "Oznake bloka 'dmarclab dmarc'"),
    (CONF + "# END dmarclab dmarc\n# BEGIN dmarclab dmarc\n", "Oznake bloka 'dmarclab dmarc'"),
])
def test_duplicate_options_and_broken_block_markers_are_refused(conf_file, text, message):
    conf_file.write_text(text, encoding="utf-8", newline="\n")
    with pytest.raises(dkim.OpenDkimConfigError, match=message):
        dmarc.plan_opendmarc_config(CFG, conf_file)
    assert conf_file.read_text(encoding="utf-8") == text


def test_missing_config_file_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(dmarc, "config_file_problems", lambda p: [])
    with pytest.raises(dmarc.OpenDmarcConfigError, match="nije moguće pročitati"):
        dmarc.plan_opendmarc_config(CFG, tmp_path / "missing.conf")


# --- PidFile stays as the systemd unit expects ---

@pytest.mark.parametrize(("text", "message"), [
    (CONF.replace("PidFile /run/opendmarc/opendmarc.pid\n", ""), "PidFile nije postavljen"),
    (CONF.replace("PidFile /run/opendmarc/opendmarc.pid\n", "#PidFile /run/opendmarc/opendmarc.pid\n"),
     "PidFile nije postavljen"),
    (CONF.replace("/run/opendmarc/opendmarc.pid", "/run/other.pid"), "PidFile je '/run/other.pid'"),
    (CONF.replace("PidFile /run/opendmarc/opendmarc.pid\n", "PidFile\n"), "PidFile je ''"),
    (CONF + "PidFile /run/opendmarc/opendmarc.pid\n", "PidFile je postavljen 2 puta"),
])
def test_pid_file_that_does_not_match_systemd_is_refused(conf_file, text, message):
    conf_file.write_text(text, encoding="utf-8", newline="\n")
    with pytest.raises(dmarc.OpenDmarcConfigError, match=re.escape(message)) as error:
        dmarc.plan_opendmarc_config(CFG, conf_file)
    assert "/run/opendmarc/opendmarc.pid" in str(error.value) and "ručno" in str(error.value)


def test_pid_file_with_other_spacing_is_accepted_and_kept(conf_file):
    text = CONF.replace("PidFile /run/opendmarc/opendmarc.pid", "PidFile\t\t/run/opendmarc/opendmarc.pid  ")
    conf_file.write_text(text, encoding="utf-8", newline="\n")
    assert "PidFile\t\t/run/opendmarc/opendmarc.pid  \n" in dmarc.plan_opendmarc_config(CFG, conf_file).new_text


# --- the plan refuses before reading or editing anything unsafe ---

def test_unreadable_or_unsafe_config_file_is_refused_with_the_fix(conf_file, monkeypatch):
    monkeypatch.setattr(dmarc, "config_file_problems", lambda p: ["mora biti čitljiva korisniku opendmarc"])
    monkeypatch.setattr(dmarc, "history_problems", lambda d, f: pytest.fail("config is checked first"))
    with pytest.raises(dmarc.OpenDmarcConfigError, match="čitljiva korisniku opendmarc") as error:
        dmarc.plan_opendmarc_config(CFG, conf_file)
    assert f"sudo chown root:root {conf_file} && sudo chmod 644 {conf_file}" in str(error.value)


def test_history_problems_stop_the_plan_with_the_install_command(conf_file, monkeypatch):
    checked = []
    monkeypatch.setattr(dmarc, "history_problems",
                        lambda d, f: checked.append((d, f)) or ["/var/lib/opendmarc ne postoji"])
    with pytest.raises(dmarc.OpenDmarcConfigError, match="ne postoji") as error:
        dmarc.plan_opendmarc_config(CFG, conf_file)
    assert checked == [(Path("/var/lib/opendmarc"), Path("/var/lib/opendmarc/opendmarc.dat"))]
    assert "sudo install -d -o opendmarc -g opendmarc -m 750 /var/lib/opendmarc" in str(error.value)
    assert conf_file.read_text(encoding="utf-8") == CONF


# --- config_file_problems: opendmarc.conf readable by the opendmarc user ---

class FakeNode:
    """Stand-in for a path: lstat() returns the given metadata, or raises if missing."""

    def __init__(self, name, uid=0, gid=0, mode=0o644, kind=stat.S_IFREG, missing=False):
        self.name, self.uid, self.gid, self.mode, self.kind, self.missing = name, uid, gid, mode, kind, missing

    def lstat(self):
        if self.missing:
            raise FileNotFoundError(2, "No such file or directory", self.name)
        return os.stat_result((self.kind | self.mode, 0, 0, 1, self.uid, self.gid, 0, 0, 0, 0))

    def __str__(self):
        return self.name


OPENDMARC_UID, OPENDMARC_GID = 116, 118     # as on the Receiver (getent passwd opendmarc)


@pytest.fixture
def lab_users(monkeypatch):
    names = {0: "root", 1000: "vboxuser", OPENDMARC_UID: "opendmarc"}
    monkeypatch.setattr(dkim, "_owner_name", lambda uid: names.get(uid, str(uid)))
    monkeypatch.setattr(dkim, "_primary_gid", lambda user: OPENDMARC_GID if user == "opendmarc" else None)


def conf_node(**kwargs):
    return FakeNode("/etc/opendmarc.conf", **kwargs)


@pytest.mark.parametrize("node", [
    conf_node(mode=0o644),                                   # package default
    conf_node(mode=0o444),
    conf_node(gid=OPENDMARC_GID, mode=0o640),                # readable through the opendmarc group
])
def test_config_readable_by_opendmarc_has_no_problems(lab_users, node):
    assert dmarc.config_file_problems(node) == []


@pytest.mark.parametrize(("node", "message"), [
    (conf_node(mode=0o600), r"čitljiva korisniku opendmarc \(dozvole 600"),
    (conf_node(gid=0, mode=0o640), r"čitljiva korisniku opendmarc \(dozvole 640"),
    (conf_node(uid=OPENDMARC_UID), r"mora pripadati korisniku root \(trenutno: opendmarc\)"),
    (conf_node(mode=0o664), r"zapisiva za grupu ni ostale \(dozvole 664\)"),
    (conf_node(mode=0o777, kind=stat.S_IFLNK), "mora biti obična datoteka"),
])
def test_config_unsafe_or_unreadable_for_opendmarc_is_reported(lab_users, node, message):
    problems = dmarc.config_file_problems(node)
    assert len(problems) == 1 and re.search(message, problems[0])


# --- history_problems: the folder and file the daemon (user opendmarc) writes ---

def history_dir(**kwargs):
    kwargs = {"uid": OPENDMARC_UID, "gid": OPENDMARC_GID, "mode": 0o750, "kind": stat.S_IFDIR, **kwargs}
    return FakeNode("/var/lib/opendmarc", **kwargs)


def history_file(**kwargs):
    kwargs = {"uid": OPENDMARC_UID, "gid": OPENDMARC_GID, "mode": 0o664, **kwargs}
    return FakeNode("/var/lib/opendmarc/opendmarc.dat", **kwargs)


@pytest.mark.parametrize(("directory", "file"), [
    (history_dir(), history_file(missing=True)),            # after install -d, before the first message
    (history_dir(), history_file()),
    (history_dir(mode=0o700), history_file(mode=0o644)),
    (history_dir(mode=0o755), history_file(missing=True)),
])
def test_safe_history_folder_and_file_have_no_problems(lab_users, directory, file):
    assert dmarc.history_problems(directory, file) == []


@pytest.mark.parametrize(("directory", "file", "message"), [
    (history_dir(missing=True), history_file(missing=True), r"/var/lib/opendmarc ne postoji"),
    (history_dir(kind=stat.S_IFLNK, mode=0o777), history_file(), r"mora biti obična mapa"),
    (history_dir(kind=stat.S_IFREG, mode=0o644), history_file(), r"mora biti obična mapa"),
    (history_dir(uid=0), history_file(), r"pripadati korisniku opendmarc \(trenutno: root\)"),
    (history_dir(uid=1000), history_file(), r"pripadati korisniku opendmarc \(trenutno: vboxuser\)"),
    (history_dir(mode=0o550), history_file(), r"vlasnik mape .* rwx \(dozvole 550\)"),
    (history_dir(mode=0o770), history_file(), r"zapisiva za grupu ni ostale \(dozvole 770\)"),
    (history_dir(mode=0o757), history_file(), r"zapisiva za grupu ni ostale \(dozvole 757\)"),
    (history_dir(), history_file(kind=stat.S_IFLNK, mode=0o777), r"opendmarc.dat mora biti obična datoteka"),
    (history_dir(), history_file(kind=stat.S_IFDIR, mode=0o755), r"opendmarc.dat mora biti obična datoteka"),
    (history_dir(), history_file(uid=0), r"opendmarc.dat mora pripadati korisniku opendmarc \(trenutno: root\)"),
])
def test_unsafe_history_folder_or_file_is_reported(lab_users, directory, file, message):
    problems = dmarc.history_problems(directory, file)
    assert len(problems) == 1 and re.search(message, problems[0]), problems


def test_history_check_only_reads_metadata(tmp_path, lab_users, monkeypatch):
    missing = tmp_path / "opendmarc"
    assert dmarc.history_problems(missing, missing / "opendmarc.dat") == [f"{missing} ne postoji"]
    assert not missing.exists()
