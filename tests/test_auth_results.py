from pathlib import Path

from dmarclab import auth_results

FIXTURES = Path(__file__).parent / "fixtures"
TRUSTED = frozenset({"mail.primatelj.test", "mail.tvrtka.test"})


def test_parse_header_with_multiple_methods_and_comments():
    header = auth_results.parse_header(
        "mail.primatelj.test 1; spf=pass (sender IP is 192.168.50.10) smtp.mailfrom=tvrtka.test;"
        ' dkim=pass (2048-bit key; secure) header.d=tvrtka.test header.s=mail header.b="AbC=";'
        " dmarc=pass (p=none dis=none) header.from=tvrtka.test"
    )
    assert header.authserv_id == "mail.primatelj.test"
    assert [(r.method, r.result) for r in header.results] == [("spf", "pass"), ("dkim", "pass"), ("dmarc", "pass")]
    assert header.results[0].properties == {"smtp.mailfrom": "tvrtka.test"}
    assert header.results[1].properties["header.s"] == "mail"
    assert header.results[1].properties["header.b"] == "AbC="


def test_parse_header_none_and_reason():
    assert auth_results.parse_header("mail.primatelj.test; none").results == ()
    header = auth_results.parse_header('mail.primatelj.test; dkim=fail reason="signature verification failed" header.d=tvrtka.test')
    assert header.results[0].reason == "signature verification failed"
    assert header.results[0].properties == {"header.d": "tvrtka.test"}


def test_parse_message_marks_forged_header_untrusted():
    message = auth_results.parse_raw_message((FIXTURES / "spoofed_dmarc_fail.eml").read_bytes())
    headers = auth_results.parse_message(message)

    observed = {(h.authserv_id, r.method, r.result) for h in headers for r in h.results}
    assert ("mail.primatelj.test", "dmarc", "fail") in observed
    assert ("mail.primatelj.test", "spf", "fail") in observed
    assert ("mail.primatelj.test", "dkim", "none") in observed

    record = auth_results.message_record(message, headers, TRUSTED, mailbox="korisnik")
    trust = {(h["authserv_id"], h["trusted"]) for h in record["authentication_results"]}
    assert ("attacker.example", False) in trust
    assert ("mail.primatelj.test", True) in trust
