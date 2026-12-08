import base64
import os
import shutil
from pathlib import Path

import pytest

from dmarclab import dkim, system
from dmarclab.config import DEFAULT_CONFIG_PATH, load_config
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


def test_sender_signs_only_its_own_mail_and_receiver_only_verifies():
    cfg = load_config(DEFAULT_CONFIG_PATH)
    sender = dkim.opendkim_settings(cfg, "sender")
    receiver = dkim.opendkim_settings(cfg, "receiver")
    common = {"Socket": "inet:8891@127.0.0.1", "Nameservers": "192.168.50.20", "TrustAnchorFile": None}
    assert sender == {**common, "Mode": "s", "Domain": "tvrtka.test", "Selector": "mail",
                      "KeyFile": "/etc/dkimkeys/mail.private", "InternalHosts": "127.0.0.1,192.168.50.10"}
    assert receiver == {**common, "Mode": "v", "AuthservID": "mail.primatelj.test"}
    assert receiver["AuthservID"] in cfg.trusted_authserv_ids()       # auth_results trusts its results
    with pytest.raises(dkim.OpenDkimConfigError, match="tester"):
        dkim.opendkim_settings(cfg, "tester")
