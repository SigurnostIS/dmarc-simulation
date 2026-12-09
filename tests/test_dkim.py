import base64
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from dmarclab import dkim, system
from dmarclab.config import DEFAULT_CONFIG_PATH, DmarcLabError, load_config
from dmarclab.dns_records import LookupResult, LookupStatus
from dmarclab.dkim import DkimKeyError, normalize_public_record, parse_tags, record_from_genkey_txt

# Throwaway 2048-bit PUBLIC key in opendkim-genkey format; its private key was never kept.
GENKEY_TXT = (Path(__file__).parent / "fixtures" / "mail.txt.synthetic").read_text(encoding="utf-8")
RECORD = record_from_genkey_txt(GENKEY_TXT)
KEY = RECORD.split("p=", 1)[1]


def openssl_reports(stdout, returncode=0):
    """Replace openssl with a stand-in that reports the given key description."""
    def fake_run(args, timeout=15):
        assert args[:3] == ["openssl", "pkey", "-pubin"]
        return system.CommandResult(tuple(args), returncode, stdout, "")
    return fake_run


RSA_2048 = "Public-Key: (2048 bit)\nModulus:\n    00:bb:4c\nExponent: 65537 (0x10001)\n"


def test_genkey_file_is_joined_into_one_value():
    assert RECORD.startswith("v=DKIM1; h=sha256; k=rsa; p=MIIB")
    assert '"' not in RECORD and "\n" not in RECORD and "tvrtka.test" not in RECORD   # comment ignored
    assert len(KEY) == 392


def test_valid_record_is_normalized_and_stays_stable(monkeypatch):
    monkeypatch.setattr(system, "run", openssl_reports(RSA_2048))
    loose = f"v=DKIM1;k=rsa;  p={KEY[:200]} {KEY[200:]}"          # no h=, extra whitespace
    expected = f"v=DKIM1; h=sha256; k=rsa; p={KEY}"
    assert normalize_public_record(loose) == expected
    assert normalize_public_record(expected) == expected


@pytest.mark.parametrize(("value", "message"), [
    (f"k=rsa; p={KEY}", "počinjati oznakom v=DKIM1"),
    (f"k=rsa; v=DKIM1; p={KEY}", "počinjati oznakom v=DKIM1"),
    (f"v=DKIM2; p={KEY}", "počinjati oznakom v=DKIM1"),
    (f"v=DKIM1; t=y; p={KEY}", "nedopuštene oznake: t"),
    (f"v=DKIM1; k=ed25519; p={KEY}", "k=rsa"),
    (f"v=DKIM1; h=sha1; p={KEY}", "h=sha256"),
    ("v=DKIM1; k=rsa; p=", "p= je prazan"),
    ("v=DKIM1; k=rsa; p=not*base64", "base64"),
    (f"v=DKIM1; p={KEY}; p={KEY}", "više puta"),
    (f"v=DKIM1; garbage; p={KEY}", "Neispravna oznaka"),
])
def test_malformed_records_are_refused(monkeypatch, value, message):
    monkeypatch.setattr(system, "run", openssl_reports(RSA_2048))
    with pytest.raises(DkimKeyError, match=message):
        normalize_public_record(value)


@pytest.mark.parametrize(("stdout", "returncode", "message"), [
    ("Public-Key: (1024 bit)\nModulus:\n", 0, "1024 bita"),
    ("Public-Key: (4096 bit)\nModulus:\n", 0, "4096 bita"),
    ("ED25519 Public-Key:\npub:\n", 0, "nije RSA"),
    ("", 1, "ne prepoznaje"),
])
def test_only_2048_bit_rsa_keys_are_accepted(monkeypatch, stdout, returncode, message):
    monkeypatch.setattr(system, "run", openssl_reports(stdout, returncode))
    with pytest.raises(DkimKeyError, match=message):
        normalize_public_record(RECORD)


def test_text_that_is_not_a_genkey_file_is_refused():
    with pytest.raises(DkimKeyError, match="zagrade"):
        record_from_genkey_txt("v=DKIM1; k=rsa; p=ABC")
    with pytest.raises(DkimKeyError, match="navodnicima"):
        record_from_genkey_txt("mail._domainkey IN TXT ( )")


def test_tags_keep_their_order():
    assert list(parse_tags("v=DKIM1; h=sha256; k=rsa; p=AB")) == ["v", "h", "k", "p"]


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl nije instaliran")
def test_real_openssl_reports_the_fixture_as_2048_bit_rsa():
    assert dkim.rsa_key_bits(base64.b64decode(KEY)) == 2048


def test_record_file_may_be_an_export_or_a_genkey_file(monkeypatch, tmp_path):
    monkeypatch.setattr(system, "run", openssl_reports(RSA_2048))
    expected = f"v=DKIM1; h=sha256; k=rsa; p={KEY}"
    export = tmp_path / "dkim-mail.tvrtka.test.txt"
    export.write_text(expected + "\n", encoding="utf-8")
    genkey = tmp_path / "mail.txt"
    genkey.write_text(GENKEY_TXT, encoding="utf-8")
    assert dkim.read_public_record_file(export) == expected
    assert dkim.read_public_record_file(genkey) == expected


def test_record_file_with_a_private_key_or_junk_is_refused(monkeypatch, tmp_path):
    monkeypatch.setattr(system, "run", openssl_reports(RSA_2048))
    secret = tmp_path / "mail.private"
    fake_pem_header = "-----BEGIN " + " ".join(["PRIVATE", "KEY"]) + "-----"    # built at run time, no key
    secret.write_text(fake_pem_header + "\nMIIEvQ...\n", encoding="utf-8")
    with pytest.raises(DkimKeyError, match="PRIVATNI ključ") as excinfo:
        dkim.read_public_record_file(secret)
    assert "MIIEvQ" not in str(excinfo.value)                     # content is never echoed

    big = tmp_path / "big.txt"
    big.write_bytes(b"v" * (dkim.MAX_RECORD_FILE_BYTES + 1))
    with pytest.raises(DkimKeyError, match="prevelika"):
        dkim.read_public_record_file(big)
    with pytest.raises(DkimKeyError, match="nije moguće pročitati"):
        dkim.read_public_record_file(tmp_path / "missing.txt")


# --- Key generation: opendkim-genkey, chown and openssl are replaced by stand-ins ---

@pytest.fixture
def genkey(monkeypatch, tmp_path):
    """Fake opendkim-genkey that writes a dummy private file and the fixture public record."""
    state = {"commands": [], "owner_calls": [], "fail": False, "bits": "2048"}

    def fake_run(args, timeout=15):
        state["commands"].append(args[0])
        if args[0] == "openssl":
            return system.CommandResult(tuple(args), 0, RSA_2048.replace("2048", state["bits"]), "")
        if state["fail"]:
            return system.CommandResult(tuple(args), 1, "", "genkey failed")
        out = Path(args[args.index("-D") + 1])
        selector = args[args.index("-s") + 1]
        (out / f"{selector}.private").write_text("dummy, not a key\n", encoding="utf-8")
        (out / f"{selector}.txt").write_text(GENKEY_TXT, encoding="utf-8")
        return system.CommandResult(tuple(args), 0, "", "")

    monkeypatch.setattr(system, "run", fake_run)
    monkeypatch.setattr(dkim, "_set_owner_and_mode",
                        lambda path, owner, mode: state["owner_calls"].append((path.name, owner, oct(mode))))
    key_dir = tmp_path / "dkimkeys"
    key_dir.mkdir()
    state["key_dir"] = key_dir
    return state


def test_key_is_generated_checked_and_moved_into_place(genkey):
    key_dir = genkey["key_dir"]
    public = dkim.generate_key("tvrtka.test", "mail", key_dir)
    assert public == key_dir / "mail.txt"
    assert sorted(p.name for p in key_dir.iterdir()) == ["mail.private", "mail.txt"]   # temp folder removed
    assert genkey["commands"] == ["opendkim-genkey", "openssl"]                       # checked before moving
    assert genkey["owner_calls"] == [("mail.private", "opendkim", "0o600"), ("mail.txt", "opendkim", "0o644")]


def test_existing_key_is_never_overwritten(genkey):
    key_dir = genkey["key_dir"]
    (key_dir / "mail.private").write_text("existing\n", encoding="utf-8")
    with pytest.raises(DkimKeyError, match="nikad ne prepisuje"):
        dkim.generate_key("tvrtka.test", "mail", key_dir)
    assert genkey["commands"] == []
    assert (key_dir / "mail.private").read_text(encoding="utf-8") == "existing\n"


@pytest.mark.parametrize(("problem", "message"), [("fail", "opendkim-genkey nije uspio"), ("bits", "1024 bita")])
def test_failed_or_wrong_key_leaves_nothing_behind(genkey, problem, message):
    if problem == "fail":
        genkey["fail"] = True
    else:
        genkey["bits"] = "1024"
    with pytest.raises(DkimKeyError, match=message):
        dkim.generate_key("tvrtka.test", "mail", genkey["key_dir"])
    assert list(genkey["key_dir"].iterdir()) == []


class FakeKeyFile:
    def __init__(self, uid, mode):
        self.uid, self.mode = uid, mode

    def stat(self):
        return os.stat_result((0o100000 | self.mode, 0, 0, 1, self.uid, self.uid, 0, 0, 0, 0))

    def __str__(self):
        return "/etc/dkimkeys/mail.private"


def test_private_key_metadata_is_checked_without_reading_it(monkeypatch, tmp_path):
    monkeypatch.setattr(dkim, "_owner_name", lambda uid: {112: "opendkim"}.get(uid, "root"))
    assert dkim.private_key_problems(FakeKeyFile(112, 0o600)) == []
    problems = dkim.private_key_problems(FakeKeyFile(0, 0o644))
    assert any("korisniku opendkim" in p for p in problems) and any("dozvole 600 (trenutno 644)" in p for p in problems)
    assert dkim.private_key_problems(tmp_path / "missing.private") == [f"{tmp_path / 'missing.private'} ne postoji"]


# --- opendkim.conf editing ---

CONF = (Path(__file__).parent / "fixtures" / "opendkim.conf.synthetic").read_text(encoding="utf-8")
NOTE = "disabled by dmarclab: no DNSSEC in the lab"


def test_existing_options_change_in_place_and_new_ones_go_to_the_block():
    settings = {"Socket": "inet:8891@127.0.0.1", "TrustAnchorFile": None, "Mode": "v",
                "AuthservID": "mail.primatelj.test"}
    edited = dkim.set_config_keys(CONF, settings, NOTE)
    expected = (
        CONF.replace("Socket\t\t\tlocal:/run/opendkim/opendkim.sock", "Socket\t\t\tinet:8891@127.0.0.1")
            .replace("TrustAnchorFile\t\t/usr/share/dns/root.key",
                     f"#TrustAnchorFile\t\t/usr/share/dns/root.key  # {NOTE}")
        + "\n# BEGIN dmarclab dkim (managed by dmarclab, do not edit by hand)\n"
          "Mode v\nAuthservID mail.primatelj.test\n# END dmarclab dkim\n"
    )
    assert edited == expected                                   # commented "#Mode sv" stays as it was
    assert dkim.set_config_keys(edited, settings, NOTE) == edited     # idempotent


def test_option_moved_out_of_the_block_is_not_duplicated():
    edited = dkim.set_config_keys(CONF, {"Mode": "v"}, NOTE)
    by_hand = edited.replace("Syslog\t\t\tyes", "Syslog\t\t\tyes\nMode sv")
    again = dkim.set_config_keys(by_hand, {"Mode": "v"}, NOTE)
    assert again.count("Mode v") == 1 and "Mode sv" not in again and "\nMode v\n# END" not in again


@pytest.mark.parametrize(("text", "settings", "message"), [
    (CONF + "Socket inet:1@127.0.0.1\n", {"Socket": "inet:8891@127.0.0.1"}, "više puta"),
    (CONF, {"Mode": "v\nKeyFile /tmp/x"}, "Neispravna vrijednost"),
    (CONF + "# BEGIN dmarclab dkim\n", {"Mode": "v"}, "Oznake bloka"),
])
def test_unsafe_config_edits_are_refused(text, settings, message):
    with pytest.raises(dkim.OpenDkimConfigError, match=message):
        dkim.set_config_keys(text, settings, NOTE)


def test_dkim_and_dmarc_blocks_are_edited_independently():
    with_dkim = dkim.set_config_keys(CONF, {"Mode": "v"}, NOTE)
    both = dkim.set_config_keys(with_dkim, {"HistoryFile": "/var/lib/opendmarc/opendmarc.dat"}, NOTE, block="dmarc")
    dkim_block = "# BEGIN dmarclab dkim (managed by dmarclab, do not edit by hand)\nMode v\n# END dmarclab dkim\n"
    dmarc_block = ("# BEGIN dmarclab dmarc (managed by dmarclab, do not edit by hand)\n"
                   "HistoryFile /var/lib/opendmarc/opendmarc.dat\n# END dmarclab dmarc\n")
    assert both.startswith(with_dkim) and both.count(dkim_block) == 1 and both.count(dmarc_block) == 1

    # Changing the dmarc block leaves the dkim block alone, and the other way round.
    dmarc_changed = dkim.set_config_keys(both, {"HistoryFile": "/tmp/h.dat"}, NOTE, block="dmarc")
    assert dkim_block in dmarc_changed and "HistoryFile /tmp/h.dat\n# END dmarclab dmarc" in dmarc_changed
    dkim_changed = dkim.set_config_keys(both, {"Mode": "s"}, NOTE)
    assert dmarc_block in dkim_changed and "Mode s\n# END dmarclab dkim" in dkim_changed
    # Both blocks are idempotent.
    assert dkim.set_config_keys(both, {"HistoryFile": "/var/lib/opendmarc/opendmarc.dat"}, NOTE, block="dmarc") == both
    assert dkim.set_config_keys(both, {"Mode": "v"}, NOTE) == both
    # Broken markers are reported for the block that is being edited.
    with pytest.raises(dkim.OpenDkimConfigError, match="dmarclab dmarc"):
        dkim.set_config_keys(CONF + "# BEGIN dmarclab dmarc\n", {"Mode": "v"}, NOTE, block="dmarc")


# --- /etc/opendkim-unbound.conf: turning off libunbound's built-in "test." zone ---

UNBOUND_BY_HAND = 'server:\n    local-zone: "test." nodefault\n'     # as fixed by hand on both VMs
UNBOUND_BLOCK = ('# BEGIN dmarclab dkim (managed by dmarclab, do not edit by hand)\n'
                 'server:\nlocal-zone: "test." nodefault\n# END dmarclab dkim\n')


def test_unbound_file_fixed_by_hand_is_left_as_it_is():
    assert dkim.unbound_config_text(UNBOUND_BY_HAND) == UNBOUND_BY_HAND
    assert dkim.unbound_config_text('server:\n  local-zone: test nodefault  # lab\n').count("local-zone") == 1


@pytest.mark.parametrize("line", [
    "local-zone: test. nodefault",                                 # without quotes
    'local-zone: "test" nodefault',                                # without the final dot
    'local-zone: "TEST." NODEFAULT',                               # upper case
    'local-zone: "test." nodefault  # lab fix',                    # comment at the end
    'local-zone:\t"test."\tnodefault',                             # tabs
])
def test_hand_written_nodefault_variants_are_accepted(line):
    text = f"server:\n    {line}\n"
    assert dkim.unbound_config_text(text) == text


def test_missing_setting_goes_into_the_block_and_other_lines_stay():
    assert dkim.unbound_config_text("") == UNBOUND_BLOCK                     # new file: no leading blank line
    other = "server:\n    verbosity: 1\n"
    edited = dkim.unbound_config_text(other)
    assert edited == other + "\n" + UNBOUND_BLOCK
    assert dkim.unbound_config_text(edited) == edited                        # idempotent
    wrong_block = UNBOUND_BLOCK.replace("nodefault", "static")
    assert dkim.unbound_config_text(wrong_block) == UNBOUND_BLOCK            # our own block is corrected


@pytest.mark.parametrize(("text", "message"), [
    ('server:\n    local-zone: "test." static\n', "Uredite ručno"),
    ('server:\n    local-zone: "test." transparent\n', "Uredite ručno"),   # only nodefault was tried in the lab
    ('forward-zone:\n    local-zone: "test." nodefault\n', r"odjeljak forward-zone:"),
    ('local-zone: "test." nodefault\n', r"\(izvan svakog odjeljka\)"),
    (UNBOUND_BY_HAND + '    local-zone: "test." nodefault\n', "više puta"),
    (UNBOUND_BY_HAND + "\n" + UNBOUND_BLOCK, "i ručno i u bloku"),
    (UNBOUND_BY_HAND + "# BEGIN dmarclab dkim\n", "Oznake bloka"),
])
def test_conflicting_unbound_settings_are_refused(text, message):
    with pytest.raises(dkim.OpenDkimConfigError, match=message):
        dkim.unbound_config_text(text)


def test_unbound_plan_creates_a_missing_file_and_never_writes(tmp_path, monkeypatch):
    path = tmp_path / "opendkim-unbound.conf"
    monkeypatch.setattr(dkim, "unbound_file_problems", lambda p: pytest.fail("a missing file has nothing to check"))
    change = dkim.plan_unbound_config(path)
    assert not change.exists and change.changed and change.new_text == UNBOUND_BLOCK
    assert not path.exists()

    checked = []
    monkeypatch.setattr(dkim, "unbound_file_problems", lambda p: checked.append(p) or [])
    path.write_text(UNBOUND_BY_HAND, encoding="utf-8", newline="\n")
    change = dkim.plan_unbound_config(path)
    assert change.exists and not change.changed and checked == [path]


# --- Ownership and permissions of an existing Unbound file (metadata only, stand-in files) ---

class FakeUnboundFile:
    def __init__(self, uid=0, gid=0, mode=0o644, kind=stat.S_IFREG):
        self.uid, self.gid, self.mode, self.kind = uid, gid, mode, kind

    def lstat(self):
        return os.stat_result((self.kind | self.mode, 0, 0, 1, self.uid, self.gid, 0, 0, 0, 0))

    def __str__(self):
        return "/etc/opendkim-unbound.conf"


OPENDKIM_UID, OPENDKIM_GID = 112, 113


@pytest.fixture
def lab_users(monkeypatch):
    """User names and the opendkim primary group as on the VMs (pwd is Unix only)."""
    names = {0: "root", 1000: "vboxuser", OPENDKIM_UID: "opendkim"}
    monkeypatch.setattr(dkim, "_owner_name", lambda uid: names.get(uid, str(uid)))
    monkeypatch.setattr(dkim, "_primary_gid", lambda user: OPENDKIM_GID if user == "opendkim" else None)


@pytest.mark.parametrize("fake", [
    FakeUnboundFile(mode=0o644),                                   # what dmarclab creates; the hand-made fix
    FakeUnboundFile(mode=0o444),
    FakeUnboundFile(gid=OPENDKIM_GID, mode=0o640),                 # readable through the opendkim group
])
def test_safe_unbound_files_have_no_problems(lab_users, fake):
    assert dkim.unbound_file_problems(fake) == []


@pytest.mark.parametrize(("fake", "message"), [
    (FakeUnboundFile(uid=1000), r"mora pripadati korisniku root \(trenutno: vboxuser\)"),
    (FakeUnboundFile(uid=OPENDKIM_UID), r"mora pripadati korisniku root \(trenutno: opendkim\)"),
    (FakeUnboundFile(mode=0o664), r"ne smije biti zapisiva za grupu ni ostale \(dozvole 664\)"),
    (FakeUnboundFile(mode=0o646), r"ne smije biti zapisiva za grupu ni ostale \(dozvole 646\)"),
    (FakeUnboundFile(mode=0o600), r"mora biti čitljiva korisniku opendkim \(dozvole 600"),
    (FakeUnboundFile(gid=0, mode=0o640), r"mora biti čitljiva korisniku opendkim \(dozvole 640"),
    (FakeUnboundFile(mode=0o777, kind=stat.S_IFLNK), "mora biti obična datoteka"),
])
def test_unsafe_unbound_files_are_reported(lab_users, fake, message):
    problems = dkim.unbound_file_problems(fake)
    assert len(problems) == 1 and re.search(message, problems[0])


def test_group_read_does_not_count_without_an_opendkim_user(monkeypatch):
    monkeypatch.setattr(dkim, "_primary_gid", lambda user: None)
    problems = dkim.unbound_file_problems(FakeUnboundFile(gid=OPENDKIM_GID, mode=0o640))
    assert len(problems) == 1 and "čitljiva korisniku opendkim" in problems[0]


def test_unbound_plan_refuses_an_unsafe_file_and_shows_the_fix(tmp_path, monkeypatch):
    path = tmp_path / "opendkim-unbound.conf"
    path.write_text(UNBOUND_BY_HAND, encoding="utf-8", newline="\n")
    problem = f"{path} ne smije biti zapisiva za grupu ni ostale (dozvole 666)"
    monkeypatch.setattr(dkim, "unbound_file_problems", lambda p: [problem])
    with pytest.raises(dkim.OpenDkimConfigError) as raised:
        dkim.plan_unbound_config(path)
    message = str(raised.value)
    assert "nije sigurna za OpenDKIM" in message and problem in message and "ne mijenja sam" in message
    assert f"sudo chown root:root {path} && sudo chmod 644 {path}" in message
    assert path.read_text(encoding="utf-8") == UNBOUND_BY_HAND


def test_unbound_plan_does_not_suggest_chmod_for_something_that_is_not_a_file(tmp_path, monkeypatch):
    path = tmp_path / "opendkim-unbound.conf"
    path.mkdir()                                                   # as with a symlink, chmod would be wrong
    monkeypatch.setattr(dkim, "unbound_file_problems", lambda p: [f"{p} mora biti obična datoteka"])
    with pytest.raises(dkim.OpenDkimConfigError, match="Uklonite je ručno") as raised:
        dkim.plan_unbound_config(path)
    assert "chmod" not in str(raised.value) and path.is_dir()


def test_sender_signs_only_its_own_mail_and_receiver_only_verifies():
    cfg = load_config(DEFAULT_CONFIG_PATH)
    sender = dkim.opendkim_settings(cfg, "sender")
    receiver = dkim.opendkim_settings(cfg, "receiver")
    common = {"Socket": "inet:8891@127.0.0.1", "Nameservers": "192.168.50.20",
              "ResolverConfiguration": "/etc/opendkim-unbound.conf", "TrustAnchorFile": None}
    assert sender == {**common, "Mode": "s", "Domain": "tvrtka.test", "Selector": "mail",
                      "KeyFile": "/etc/dkimkeys/mail.private", "InternalHosts": "127.0.0.1,192.168.50.10"}
    assert receiver == {**common, "Mode": "v", "AuthservID": "mail.primatelj.test"}
    assert receiver["AuthservID"] in cfg.trusted_authserv_ids()       # auth_results trusts its results
    with pytest.raises(dkim.OpenDkimConfigError, match="tester"):
        dkim.opendkim_settings(cfg, "tester")


@pytest.mark.parametrize("role", ["sender", "receiver"])
def test_resolver_configuration_added_by_hand_in_the_block_is_not_changed(role):
    settings = dkim.opendkim_settings(load_config(DEFAULT_CONFIG_PATH), role)
    without = {key: value for key, value in settings.items() if key != "ResolverConfiguration"}
    before_fix = dkim.set_config_keys(CONF, without, NOTE)                 # as Phase 3 first wrote it
    by_hand = before_fix.replace("# END dmarclab dkim",
                                 "ResolverConfiguration /etc/opendkim-unbound.conf\n# END dmarclab dkim")
    assert dkim.set_config_keys(by_hand, settings, NOTE) == by_hand
    assert dkim.set_config_keys(before_fix, settings, NOTE) == by_hand      # a fresh VM gets the same line



def test_receiver_remove_ar_settings_come_before_the_resolver_line():
    cfg = load_config(DEFAULT_CONFIG_PATH)
    settings = dkim.opendkim_settings(cfg, "receiver", remove_ar=True)
    assert settings["RemoveARFrom"] == "mail.primatelj.test" and settings["RemoveARAll"] == "yes"
    assert list(settings)[-3:] == ["RemoveARFrom", "RemoveARAll", "ResolverConfiguration"]
    assert "RemoveARFrom" not in dkim.opendkim_settings(cfg, "receiver")
    with pytest.raises(dkim.OpenDkimConfigError, match="samo na Receiveru"):
        dkim.opendkim_settings(cfg, "sender", remove_ar=True)


def test_remove_ar_protection_is_kept_once_it_is_in_the_file(tmp_path):
    cfg = load_config(DEFAULT_CONFIG_PATH)
    conf = tmp_path / "opendkim.conf"
    conf.write_text(CONF, encoding="utf-8", newline="\n")
    without = dkim.plan_opendkim_config(cfg, "receiver", conf)
    assert not dkim.remove_ar_active(without.new_text)
    protected = dkim.plan_opendkim_config(cfg, "receiver", conf, remove_ar=True)
    assert protected.new_text.count("RemoveARFrom mail.primatelj.test\n") == 1
    assert "RemoveARAll yes\nResolverConfiguration /etc/opendkim-unbound.conf\n# END dmarclab dkim" in protected.new_text

    conf.write_text(protected.new_text, encoding="utf-8", newline="\n")
    again = dkim.plan_opendkim_config(cfg, "receiver", conf)            # a later run without the option
    assert not again.changed and dkim.remove_ar_active(again.new_text)
    assert not dkim.plan_opendkim_config(cfg, "receiver", conf, remove_ar=True).changed


def test_commented_remove_ar_does_not_count_as_active():
    assert not dkim.remove_ar_active("#RemoveARAll yes\n# RemoveARFrom x\n")
    assert dkim.remove_ar_active("removearall yes\n")

# --- Applying opendkim.conf: opendkim -n, systemctl and the milter port are replaced ---

@pytest.fixture
def opendkim_host(monkeypatch, tmp_path):
    """A temporary opendkim.conf on a VM where opendkim starts out stopped and disabled."""
    state = {"commands": [], "fail": set(), "port_up": True, "restored": []}
    conf = tmp_path / "opendkim.conf"
    conf.write_text(CONF, encoding="utf-8", newline="\n")
    state["conf"] = conf

    def fake_run(args, timeout=15):
        name = "opendkim -n" if args[0] == "opendkim" else " ".join(args[:2])
        state["commands"].append(name)
        failed = name in state["fail"]
        return system.CommandResult(tuple(args), 1 if failed else 0, "", "fake failure" if failed else "")

    def fake_wait(ip, port, attempts, delay):
        state["commands"].append(f"wait {ip}:{port}")
        if not state["port_up"]:
            raise DmarcLabError("ništa ne prihvaća veze")

    monkeypatch.setattr(system, "run", fake_run)
    monkeypatch.setattr(system, "service_state", lambda name: ("inactive", "disabled"))
    monkeypatch.setattr(system, "wait_for_port", fake_wait)
    real_restore = system.restore_service
    monkeypatch.setattr(system, "restore_service",
                        lambda name, active, enabled: state["restored"].append((active, enabled))
                        or real_restore(name, active, enabled))
    # Files in tmp_path belong to the test user, not root; ownership checks have their own tests.
    monkeypatch.setattr(dkim, "unbound_file_problems", lambda path: [])
    return state


def receiver_change(conf):
    return dkim.plan_opendkim_config(load_config(DEFAULT_CONFIG_PATH), "receiver", conf)


def test_plan_does_not_write_and_candidate_is_checked_in_a_temporary_file(opendkim_host):
    change = receiver_change(opendkim_host["conf"])
    assert change.changed and "Mode v" in change.new_text and "AuthservID mail.primatelj.test" in change.new_text
    assert opendkim_host["conf"].read_text(encoding="utf-8") == CONF
    opendkim_host["fail"].add("opendkim -n")
    with pytest.raises(dkim.OpenDkimConfigError, match="opendkim -n je odbio"):
        dkim.validate_candidate(change)
    assert opendkim_host["conf"].read_text(encoding="utf-8") == CONF


def test_apply_writes_checks_restarts_and_waits_for_the_milter(opendkim_host, tmp_path):
    change = receiver_change(opendkim_host["conf"])
    backup = dkim.apply_opendkim_config(change, tmp_path / "backups", attempts=1, delay=0)
    assert opendkim_host["conf"].read_text(encoding="utf-8") == change.new_text
    assert backup.read_text(encoding="utf-8") == CONF
    assert opendkim_host["commands"] == ["opendkim -n", "systemctl enable", "systemctl restart",
                                         "wait 127.0.0.1:8891"]


@pytest.mark.parametrize("failure", ["opendkim -n", "systemctl restart", "port"])
def test_apply_restores_file_and_service_state_on_any_failure(opendkim_host, tmp_path, failure):
    if failure == "port":
        opendkim_host["port_up"] = False
    else:
        opendkim_host["fail"].add(failure)
    with pytest.raises(dkim.OpenDkimConfigError, match=r"vraćen iz .* prethodno stanje \(inactive, disabled\)"):
        dkim.apply_opendkim_config(receiver_change(opendkim_host["conf"]), tmp_path / "backups", 1, 0)
    assert opendkim_host["conf"].read_text(encoding="utf-8") == CONF
    assert opendkim_host["restored"] == [("inactive", "disabled")]
    assert opendkim_host["commands"][-2:] == ["systemctl disable", "systemctl stop"]


def test_failed_restore_names_only_what_is_left_to_do(opendkim_host, tmp_path):
    opendkim_host["fail"].update({"systemctl restart", "systemctl stop"})
    with pytest.raises(dkim.OpenDkimConfigError) as raised:
        dkim.apply_opendkim_config(receiver_change(opendkim_host["conf"]), tmp_path / "backups", 1, 0)
    message = str(raised.value)
    assert "VRAĆANJE NIJE USPJELO (systemctl stop opendkim nije uspio" in message
    assert "Ručno: vratite servis opendkim u prethodno stanje (inactive, disabled)." in message
    assert "sigurnosne kopije" not in message                              # the file itself was restored
    assert opendkim_host["conf"].read_text(encoding="utf-8") == CONF


def test_failed_file_restore_points_to_its_backup(opendkim_host, tmp_path, monkeypatch):
    real_write = system.write_in_place
    conf = opendkim_host["conf"]

    def write(path, content):
        if path == conf and content == CONF.encode("utf-8"):               # only the restore fails
            raise PermissionError(13, "Permission denied")
        real_write(path, content)

    monkeypatch.setattr(system, "write_in_place", write)
    opendkim_host["fail"].add("opendkim -n")
    with pytest.raises(dkim.OpenDkimConfigError) as raised:
        dkim.apply_opendkim_config(receiver_change(conf), tmp_path / "backups", 1, 0)
    message = str(raised.value)
    backup = next((tmp_path / "backups").glob("*/opendkim.conf"))
    assert f"Ručno: vratite {conf} iz sigurnosne kopije {backup}." in message
    assert backup.read_text(encoding="utf-8") == CONF


# --- Applying opendkim.conf together with /etc/opendkim-unbound.conf ---

def apply_both(conf, unbound_path, backups):
    unbound = dkim.plan_unbound_config(unbound_path)
    return dkim.apply_opendkim_config(receiver_change(conf), backups, 1, 0, unbound=unbound)


def test_missing_unbound_file_is_created_without_a_backup(opendkim_host, tmp_path):
    unbound_path = tmp_path / "opendkim-unbound.conf"
    backup = apply_both(opendkim_host["conf"], unbound_path, tmp_path / "backups")
    assert unbound_path.read_text(encoding="utf-8") == UNBOUND_BLOCK
    assert sorted(p.name for p in backup.parent.iterdir()) == ["opendkim.conf"]
    if sys.platform != "win32":
        assert stat.S_IMODE(unbound_path.stat().st_mode) == 0o644


def test_existing_unbound_file_is_backed_up_next_to_opendkim_conf(opendkim_host, tmp_path):
    unbound_path = tmp_path / "opendkim-unbound.conf"
    unbound_path.write_text("server:\n    verbosity: 1\n", encoding="utf-8", newline="\n")
    backup = apply_both(opendkim_host["conf"], unbound_path, tmp_path / "backups")
    assert unbound_path.read_text(encoding="utf-8").endswith(UNBOUND_BLOCK)
    assert (backup.parent / "opendkim-unbound.conf").read_text(encoding="utf-8") == "server:\n    verbosity: 1\n"


def test_unbound_file_fixed_by_hand_is_neither_backed_up_nor_written(opendkim_host, tmp_path):
    unbound_path = tmp_path / "opendkim-unbound.conf"
    unbound_path.write_text(UNBOUND_BY_HAND, encoding="utf-8", newline="\n")
    before = unbound_path.stat().st_mtime_ns
    backup = apply_both(opendkim_host["conf"], unbound_path, tmp_path / "backups")
    assert unbound_path.stat().st_mtime_ns == before
    assert sorted(p.name for p in backup.parent.iterdir()) == ["opendkim.conf"]


def test_rollback_removes_only_the_unbound_file_this_run_created(opendkim_host, tmp_path):
    unbound_path = tmp_path / "opendkim-unbound.conf"
    opendkim_host["fail"].add("opendkim -n")
    with pytest.raises(dkim.OpenDkimConfigError, match="novostvorena datoteka .* je uklonjena"):
        apply_both(opendkim_host["conf"], unbound_path, tmp_path / "backups")
    assert not unbound_path.exists()
    assert opendkim_host["conf"].read_text(encoding="utf-8") == CONF


def test_rollback_restores_an_existing_unbound_file(opendkim_host, tmp_path):
    unbound_path = tmp_path / "opendkim-unbound.conf"
    unbound_path.write_text("server:\n    verbosity: 1\n", encoding="utf-8", newline="\n")
    opendkim_host["fail"].add("systemctl restart")
    with pytest.raises(dkim.OpenDkimConfigError, match="opendkim-unbound.conf iz "):
        apply_both(opendkim_host["conf"], unbound_path, tmp_path / "backups")
    assert unbound_path.read_text(encoding="utf-8") == "server:\n    verbosity: 1\n"
    assert opendkim_host["restored"] == [("inactive", "disabled")]


def test_file_that_appeared_after_the_plan_is_never_removed(opendkim_host, tmp_path):
    unbound_path = tmp_path / "opendkim-unbound.conf"
    unbound = dkim.plan_unbound_config(unbound_path)                       # planned as missing
    unbound_path.write_text("someone else's file\n", encoding="utf-8")
    with pytest.raises(dkim.OpenDkimConfigError, match="Izmjena nije uspjela"):
        dkim.apply_opendkim_config(receiver_change(opendkim_host["conf"]), tmp_path / "backups", 1, 0,
                                   unbound=unbound)
    assert unbound_path.read_text(encoding="utf-8") == "someone else's file\n"
    assert opendkim_host["conf"].read_text(encoding="utf-8") == CONF


def test_created_file_changed_by_someone_else_is_kept_and_reported(opendkim_host, tmp_path, monkeypatch):
    unbound_path = tmp_path / "opendkim-unbound.conf"

    def edit_then_fail(path):
        unbound_path.write_text("edited meanwhile\n", encoding="utf-8")
        raise dkim.OpenDkimConfigError("opendkim -n je odbio konfiguraciju")

    monkeypatch.setattr(dkim, "check_config", edit_then_fail)
    with pytest.raises(dkim.OpenDkimConfigError) as raised:
        apply_both(opendkim_host["conf"], unbound_path, tmp_path / "backups")
    message = str(raised.value)
    assert "VRAĆANJE NIJE USPJELO" in message and "Ostali koraci vraćanja su uspjeli" in message
    assert f"Ručno: datoteku {unbound_path} stvorio je ovaj postupak" in message
    assert "nema sigurnosne kopije" in message and "pregledajte je i uklonite ručno ako je višak." in message
    assert "opendkim.conf iz sigurnosne kopije" not in message           # that one was restored
    assert unbound_path.read_text(encoding="utf-8") == "edited meanwhile\n"
    assert opendkim_host["conf"].read_text(encoding="utf-8") == CONF       # the other steps still ran
    assert opendkim_host["restored"] == [("inactive", "disabled")]


# --- Sender readiness: key metadata, public record and DNS are replaced by stand-ins ---

@pytest.fixture
def sender_key(monkeypatch):
    state = {"problems": [], "served": dns_records_found(f"v=DKIM1; h=sha256; k=rsa; p={KEY}")}
    monkeypatch.setattr(system, "run", openssl_reports(RSA_2048))
    monkeypatch.setattr(dkim, "private_key_problems", lambda path: state["problems"])
    monkeypatch.setattr(dkim, "read_public_record_file", lambda path: f"v=DKIM1; h=sha256; k=rsa; p={KEY}")
    monkeypatch.setattr(dkim.dns_records, "lookup", lambda server, name, rtype: state["served"])
    return state


def dns_records_found(*values):
    return LookupResult("mail._domainkey.tvrtka.test", "TXT", LookupStatus.FOUND, values, "NOERROR")


def test_sender_key_is_ready_when_dns_serves_the_same_key(sender_key):
    cfg = load_config(DEFAULT_CONFIG_PATH)
    assert dkim.check_sender_key_ready(cfg) == f"v=DKIM1; h=sha256; k=rsa; p={KEY}"
    sender_key["served"] = dns_records_found(f"v=DKIM1; k=rsa; p={KEY}")       # other spelling, same key
    assert dkim.check_sender_key_ready(cfg)


@pytest.mark.parametrize(("problem", "message"), [
    ("key", "najprije 'dkim keygen'"),
    ("missing", "nije objavljen u DNS-u"),
    ("other key", "ne odgovara ključu"),
])
def test_signing_is_refused_until_key_and_dns_match(sender_key, problem, message):
    if problem == "key":
        sender_key["problems"] = ["/etc/dkimkeys/mail.private ne postoji"]
    elif problem == "missing":
        sender_key["served"] = LookupResult("mail._domainkey.tvrtka.test", "TXT", LookupStatus.NOT_FOUND, (),
                                            "NXDOMAIN")
    else:
        sender_key["served"] = dns_records_found(f"v=DKIM1; k=rsa; p={KEY[:-8]}AAAAAAAA")
    with pytest.raises(DkimKeyError, match=message):
        dkim.check_sender_key_ready(load_config(DEFAULT_CONFIG_PATH))


def test_candidate_check_uses_the_new_unbound_file_not_the_live_one(opendkim_host, monkeypatch):
    seen = []

    def check(path):
        text = path.read_text(encoding="utf-8")
        resolver = [line.split(None, 1)[1] for line in text.splitlines() if line.startswith("ResolverConfiguration")]
        seen.append((resolver, Path(resolver[0]).read_text(encoding="utf-8")))

    monkeypatch.setattr(dkim, "check_config", check)
    change = receiver_change(opendkim_host["conf"])
    dkim.validate_candidate(change, dkim.ConfigChange(Path("/etc/opendkim-unbound.conf"), "", UNBOUND_BLOCK, False))
    [(resolver, unbound_text)] = seen
    assert resolver[0] != "/etc/opendkim-unbound.conf" and unbound_text == UNBOUND_BLOCK


@pytest.mark.parametrize("check", ["opendkim -n", "opendkim-testkey"])
def test_both_candidate_checks_use_files_readable_after_userid_switch(monkeypatch, check):
    """opendkim -n and opendkim-testkey get the same folder 755 / files 644, whatever the umask."""
    chmods = []
    real_chmod = os.chmod
    monkeypatch.setattr(dkim.os, "chmod", lambda path, mode: chmods.append((Path(path), mode)) or real_chmod(path, mode))
    seen = {}

    def inspect(config):
        text = config.read_text(encoding="utf-8")
        unbound_file = Path(next(line.split(None, 1)[1] for line in text.splitlines()
                                 if line.startswith("ResolverConfiguration")))
        seen.update(folder=config.parent, files=[config, unbound_file])
        if sys.platform != "win32":                                  # what OpenDKIM would actually see
            seen["modes"] = [stat.S_IMODE(p.stat().st_mode) for p in (config.parent, config, unbound_file)]
        return "key OK"

    cfg, change, unbound = candidate("receiver")
    if check == "opendkim -n":
        monkeypatch.setattr(dkim, "check_config", inspect)
        dkim.validate_candidate(change, unbound)
    else:
        monkeypatch.setattr(dkim, "run_key_lookup", lambda cfg, role, config: inspect(config))
        dkim.check_candidate_key_lookup(cfg, "receiver", change, unbound)

    folder = seen["folder"]
    assert sorted(chmods) == sorted([(folder, 0o755), *((path, 0o644) for path in seen["files"])])
    assert all(path.parent == folder for path in seen["files"]) and not folder.exists()
    if sys.platform != "win32":
        assert seen["modes"] == [0o755, 0o644, 0o644]


def test_live_lookup_runs_last_and_a_failure_undoes_everything(opendkim_host, tmp_path):
    unbound_path = tmp_path / "opendkim-unbound.conf"
    seen = []

    def lookup_fails():
        seen.append((opendkim_host["commands"][-1], unbound_path.exists()))
        raise DkimKeyError("opendkim-testkey nije uspio dohvatiti ključ")

    with pytest.raises(dkim.OpenDkimConfigError, match="novostvorena datoteka .* je uklonjena.*testkey"):
        dkim.apply_opendkim_config(receiver_change(opendkim_host["conf"]), tmp_path / "backups", 1, 0,
                                   unbound=dkim.plan_unbound_config(unbound_path), verify=lookup_fails)
    assert seen == [("wait 127.0.0.1:8891", True)]            # after the restart, with both files live
    assert not unbound_path.exists() and opendkim_host["conf"].read_text(encoding="utf-8") == CONF
    assert opendkim_host["restored"] == [("inactive", "disabled")]


@pytest.mark.parametrize("role", ["sender", "receiver"])
@pytest.mark.parametrize("unbound_start", [None, UNBOUND_BY_HAND])      # fresh VM / fixed by hand
def test_apply_then_plan_again_finds_nothing_to_change(opendkim_host, tmp_path, role, unbound_start):
    cfg, conf = load_config(DEFAULT_CONFIG_PATH), opendkim_host["conf"]
    unbound_path = tmp_path / "opendkim-unbound.conf"
    if unbound_start is not None:
        unbound_path.write_text(unbound_start, encoding="utf-8", newline="\n")
    change = dkim.plan_opendkim_config(cfg, role, conf)
    unbound = dkim.plan_unbound_config(unbound_path)
    assert change.changed and unbound.changed == (unbound_start is None)

    dkim.apply_opendkim_config(change, tmp_path / "backups", 1, 0, unbound=unbound)
    assert conf.read_text(encoding="utf-8") == change.new_text
    assert unbound_path.read_text(encoding="utf-8") == unbound.new_text

    again, unbound_again = dkim.plan_opendkim_config(cfg, role, conf), dkim.plan_unbound_config(unbound_path)
    assert not again.changed and not unbound_again.changed
    assert again.new_text.count(f"ResolverConfiguration {dkim.UNBOUND_CONFIG_PATH.as_posix()}") == 1


def test_testkey_timeout_is_a_command_error(monkeypatch):
    def hang(args, **kwargs):
        raise subprocess.TimeoutExpired(args, kwargs["timeout"])

    monkeypatch.setattr(system.subprocess, "run", hang)
    with pytest.raises(system.CommandError, match=r"opendkim-testkey .* nije završila unutar 30 s"):
        dkim.run_key_lookup(load_config(DEFAULT_CONFIG_PATH), "receiver", Path("/etc/opendkim.conf"))


def test_testkey_timeout_after_restart_undoes_everything(opendkim_host, tmp_path, monkeypatch):
    unbound_path = tmp_path / "opendkim-unbound.conf"
    host_run = system.run

    def run(args, timeout=15):
        if args[0] == "opendkim-testkey":
            assert timeout == dkim.TESTKEY_TIMEOUT
            raise system.CommandError(f"Naredba '{' '.join(args)}' nije završila unutar {timeout} s.")
        return host_run(args, timeout)

    monkeypatch.setattr(system, "run", run)
    cfg, conf = load_config(DEFAULT_CONFIG_PATH), opendkim_host["conf"]
    with pytest.raises(dkim.OpenDkimConfigError, match=r"je uklonjena.*nije završila unutar 30 s"):
        dkim.apply_opendkim_config(receiver_change(conf), tmp_path / "backups", 1, 0,
                                   unbound=dkim.plan_unbound_config(unbound_path),
                                   verify=lambda: dkim.run_key_lookup(cfg, "receiver", conf))
    assert not unbound_path.exists() and conf.read_text(encoding="utf-8") == CONF
    assert opendkim_host["restored"] == [("inactive", "disabled")]


def test_rollback_continues_when_opendkim_conf_cannot_be_restored(opendkim_host, tmp_path, monkeypatch):
    unbound_path, conf = tmp_path / "opendkim-unbound.conf", opendkim_host["conf"]
    real_write = system.write_in_place

    def write(path, content):
        if path == conf and content == CONF.encode("utf-8"):               # only the restore fails
            raise PermissionError(13, "Permission denied")
        real_write(path, content)

    monkeypatch.setattr(system, "write_in_place", write)
    opendkim_host["fail"].add("systemctl restart")
    with pytest.raises(dkim.OpenDkimConfigError) as raised:
        apply_both(conf, unbound_path, tmp_path / "backups")
    message = str(raised.value)
    assert "VRAĆANJE NIJE USPJELO (" in message and "Permission denied" in message
    assert f"Ručno: vratite {conf} iz sigurnosne kopije" in message
    assert str(unbound_path) not in message                                # removed: nothing to do there
    assert not unbound_path.exists()                                       # the later steps still ran
    assert opendkim_host["restored"] == [("inactive", "disabled")]


# --- Key lookup through opendkim-testkey: the command is replaced by a stand-in ---

@pytest.fixture
def testkey(monkeypatch):
    """Record each opendkim-testkey call and what it could read from the files it was given."""
    state = {"returncode": 0, "output": "key OK\n", "calls": []}

    def fake_run(args, timeout=15):
        assert args[0] == "opendkim-testkey"
        config = Path(args[args.index("-x") + 1])
        call = {"args": args, "config": config.read_text(encoding="utf-8")}
        resolver = [line.split(None, 1)[1] for line in call["config"].splitlines()
                    if line.startswith("ResolverConfiguration")]
        call["unbound"] = Path(resolver[0]).read_text(encoding="utf-8") if resolver else None
        if sys.platform != "win32":
            call["modes"] = [stat.S_IMODE(p.stat().st_mode) for p in (config.parent, config, Path(resolver[0]))]
        state["calls"].append(call)
        return system.CommandResult(tuple(args), state["returncode"], state["output"], "")

    monkeypatch.setattr(system, "run", fake_run)
    return state


def candidate(role):
    cfg = load_config(DEFAULT_CONFIG_PATH)
    settings = dkim.opendkim_settings(cfg, role)
    change = dkim.ConfigChange(Path("/etc/opendkim.conf"), CONF, dkim.set_config_keys(CONF, settings, NOTE))
    unbound = dkim.ConfigChange(Path("/etc/opendkim-unbound.conf"), "", UNBOUND_BLOCK, exists=False)
    return cfg, change, unbound


def test_sender_candidate_is_checked_with_its_key_before_anything_is_written(testkey):
    cfg, change, unbound = candidate("sender")
    assert dkim.check_candidate_key_lookup(cfg, "sender", change, unbound) == "key OK"
    call = testkey["calls"][0]
    assert call["args"][-2:] == ["-k", "/etc/dkimkeys/mail.private"]
    assert call["args"][3:7] == ["-d", "tvrtka.test", "-s", "mail"]
    assert "Mode s" in call["config"] and "/etc/opendkim-unbound.conf" not in call["config"]
    assert call["unbound"] == UNBOUND_BLOCK                                   # the NEW Unbound file
    assert not Path(call["args"][2]).exists()                                 # temporary folder removed
    if sys.platform != "win32":
        assert call["modes"] == [0o755, 0o644, 0o644]                         # readable after UserID opendkim


def test_receiver_checks_the_record_without_a_key(testkey):
    cfg, change, unbound = candidate("receiver")
    testkey["output"] = "key not secure\n"
    assert "očekivano" in dkim.check_candidate_key_lookup(cfg, "receiver", change, unbound)
    assert "-k" not in testkey["calls"][0]["args"] and "Mode v" in testkey["calls"][0]["config"]


def test_record_not_found_points_to_the_unbound_fix(testkey):
    cfg, change, unbound = candidate("sender")
    testkey["returncode"], testkey["output"] = 1, "'mail._domainkey.tvrtka.test' record not found\n"
    with pytest.raises(DkimKeyError, match=r"(?s)record not found.*local-zone: \"test\.\" nodefault"):
        dkim.check_candidate_key_lookup(cfg, "sender", change, unbound)


@pytest.mark.parametrize("text", [CONF, CONF + "ResolverConfiguration /a\nResolverConfiguration /b\n"])
def test_candidate_needs_exactly_one_resolver_configuration(text):
    with pytest.raises(dkim.OpenDkimConfigError, match="točno jednu opciju ResolverConfiguration"):
        dkim._point_resolver_to(text, Path("/tmp/x.conf"))
