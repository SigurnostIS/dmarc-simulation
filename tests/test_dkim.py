import base64
import shutil
from pathlib import Path

import pytest

from dmarclab import dkim, system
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
