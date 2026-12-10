from dataclasses import replace
from email import message_from_bytes, policy

import pytest

import attack_scenarios as attacks
from dmarclab import mail, system
from dmarclab.config import DEFAULT_CONFIG_PATH, LabRestrictionError, load_config

CFG = load_config(DEFAULT_CONFIG_PATH)

# A delivered S1 message as it lies in the Receiver's Maildir (LF endings, synthetic signature).
DELIVERED = (
    b"Return-Path: <zaposlenik@tvrtka.test>\n"
    b"Delivered-To: korisnik@primatelj.test\n"
    b"Received: from mail.tvrtka.test (mail.tvrtka.test [192.168.50.10])\n"
    b"\tby mail.primatelj.test (Postfix) with ESMTPS id 4AB\n"
    b"\tfor <korisnik@primatelj.test>; Wed,  9 Dec 2026 10:00:00 +0000 (UTC)\n"
    b"Authentication-Results: mail.primatelj.test; dkim=pass (2048-bit key; unprotected)\n"
    b"\theader.d=tvrtka.test header.a=rsa-sha256\n"
    b"Authentication-Results: mail.primatelj.test; dmarc=pass header.from=tvrtka.test\n"
    b"DKIM-Filter: OpenDKIM Filter v2.11.0 mail.primatelj.test 4AB\n"
    b"DKIM-Filter: OpenDKIM Filter v2.11.0 mail.tvrtka.test 1CD\n"
    b"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/simple; d=tvrtka.test; s=mail;\n"
    b"\th=From:To:Subject:Date:Message-ID; bh=AAAA; b=BBBB\n"
    b"Received: from localhost by mail.tvrtka.test (Postfix) id 1CD\n"
    b"From: zaposlenik@tvrtka.test\n"
    b"To: korisnik@primatelj.test\n"
    b"Subject: [S1] legitimna poruka Sendera\n"
    b"Message-ID: <abc@tvrtka.test>\n"
    b"\n"
    b"Kontrolirani scenarij S1.\n"
)
REPLAYED = (
    b"DKIM-Filter: OpenDKIM Filter v2.11.0 mail.tvrtka.test 1CD\n"
    b"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/simple; d=tvrtka.test; s=mail;\n"
    b"\th=From:To:Subject:Date:Message-ID; bh=AAAA; b=BBBB\n"
    b"Received: from localhost by mail.tvrtka.test (Postfix) id 1CD\n"
    b"From: zaposlenik@tvrtka.test\n"
    b"To: korisnik@primatelj.test\n"
    b"Subject: [S1] legitimna poruka Sendera\n"
    b"Message-ID: <abc@tvrtka.test>\n"
    b"\n"
    b"Kontrolirani scenarij S1.\n"
)


def parsed(prepared):
    return message_from_bytes(prepared.raw, policy=policy.default)


# --- what each scenario sends, and from where ---

@pytest.mark.parametrize(("key", "role", "server", "envelope", "header_from"), [
    ("S1", "sender", "mail.tvrtka.test", "zaposlenik@tvrtka.test", "zaposlenik@tvrtka.test"),
    ("S2", "tester", "mail.primatelj.test", "direktor@tvrtka.test", "direktor@tvrtka.test"),
    ("S3", "tester", "mail.primatelj.test", "napadac@primatelj.test", "direktor@tvrtka.test"),
    ("S6", "tester", "mail.primatelj.test", "napadac@primatelj.test",
     '"direktor@tvrtka.test" <napadac@primatelj.test>'),
    ("S7", "tester", "mail.primatelj.test", "direktor@tvrtka.test", "direktor@tvrtka.test"),
    ("S8", "sender", "mail.tvrtka.test", "zaposlenik@tvrtka.test", "zaposlenik@prodaja.tvrtka.test"),
])
def test_built_scenarios(key, role, server, envelope, header_from):
    prepared = attacks.prepare(CFG, key, stamp="20261209T100000Z")
    message = parsed(prepared)
    assert prepared.scenario.role == role and prepared.server == server
    assert prepared.envelope_from == envelope and prepared.recipient == "korisnik@primatelj.test"
    assert str(message["From"]) == header_from and str(message["To"]) == "korisnik@primatelj.test"
    assert str(message["Subject"]).startswith(f"[{key}]")
    assert prepared.raw.count(b"Authentication-Results:") == (1 if key == "S7" else 0)


def test_s7_puts_the_forged_header_first():
    raw = attacks.prepare(CFG, "S7").raw
    assert raw.startswith(b"Authentication-Results: mail.primatelj.test; dkim=pass header.d=tvrtka.test; "
                          b"dmarc=pass header.from=tvrtka.test\r\n")


def test_only_s1_and_s8_use_the_sender():
    assert {key for key, s in attacks.SCENARIOS.items() if s.role == "sender"} == {"S1", "S8"}
    assert all(s.role in ("sender", "tester") for s in attacks.SCENARIOS.values())


# --- S4/S5: a delivered S1 message is sent again ---

@pytest.mark.parametrize("eol", [b"\n", b"\r\n"])
def test_receiver_headers_are_removed_and_the_rest_stays_byte_for_byte(eol):
    source = DELIVERED.replace(b"\n", eol)
    assert attacks.strip_receiver_headers(source, "mail.primatelj.test") == REPLAYED.replace(b"\n", eol)


def test_s5_replays_the_message_unchanged_from_the_original_sender():
    prepared = attacks.prepare(CFG, "S5", DELIVERED)
    assert prepared.raw == REPLAYED and prepared.envelope_from == "zaposlenik@tvrtka.test"
    assert prepared.server == "mail.primatelj.test" and prepared.scenario.role == "tester"


def test_s4_changes_only_the_body():
    prepared = attacks.prepare(CFG, "S4", DELIVERED)
    headers, body = prepared.raw.split(b"\n\n", 1)
    assert headers + b"\n\n" == REPLAYED.split(b"\n\n", 1)[0] + b"\n\n"
    assert body == b"Kontrolirani scenarij S1.\nOvaj redak dodan je nakon potpisivanja (S4).\n"


@pytest.mark.parametrize(("source", "message"), [
    (None, "treba --source"),
    (DELIVERED.replace(b"DKIM-Signature", b"X-Old-Signature"), "nema DKIM-Signature"),
    (DELIVERED.replace(b"From: zaposlenik@tvrtka.test", b"From: x@example.com"), "domeni tvrtka.test"),
    (DELIVERED.replace(b"From: zaposlenik@tvrtka.test\n", b""), "jedan From"),
    (DELIVERED.replace(b"\n\n", b"\n"), "razdvojena zaglavlja"),
])
def test_unusable_sources_are_refused(source, message):
    for key in ("S4", "S5"):
        with pytest.raises(attacks.ScenarioError, match=message):
            attacks.prepare(CFG, key, source)


# --- running a scenario ---

@pytest.fixture
def lab(monkeypatch, tmp_path):
    """Pretend to run on the given role; sending is recorded, not done."""
    state = {"role": None, "sent": []}

    def require_role(cfg, *roles):
        if state["role"] not in roles:
            raise LabRestrictionError(f"samo na stroju '{roles[0]}'")
        return cfg.vms[state["role"]]

    def send_raw(cfg, raw, envelope_from, recipients, *, server=None):
        state["sent"].append((raw, envelope_from, recipients, server))
        return mail.SendOutcome(server, "192.168.50.20", "<x@tvrtka.test>",
                                [mail.SmtpStep("DATA", 250, "2.0.0 Ok: queued as ABC")], accepted=True)

    monkeypatch.setattr(system, "require_role", require_role)
    monkeypatch.setattr(mail, "send_raw", send_raw)
    monkeypatch.setattr(attacks, "load_config", lambda path: replace(CFG, results_dir=tmp_path))
    state["results"] = tmp_path / "scenarios"
    return state


def test_scenario_refuses_the_wrong_machine(lab, capsys):
    lab["role"] = "tester"
    assert attacks.main(["S1"]) == 1
    assert "sender" in capsys.readouterr().err and lab["sent"] == []
    lab["role"] = "sender"
    assert attacks.main(["s2"]) == 1 and lab["sent"] == []


def test_dry_run_saves_the_message_but_sends_nothing(lab, capsys):
    lab["role"] = "tester"
    assert attacks.main(["S2", "--dry-run"]) == 0
    assert lab["sent"] == []
    records = sorted(path.name for path in lab["results"].iterdir())
    assert len(records) == 2 and records[0].endswith("-S2.eml") and records[1].endswith("-S2.txt")
    text = (lab["results"] / records[1]).read_text(encoding="utf-8")
    assert "NIJE poslana" in text and "hipoteza, NIJE rezultat" in text


def test_run_sends_one_message_and_records_the_smtp_reply(lab, capsys):
    lab["role"] = "tester"
    assert attacks.main(["S3"]) == 0
    assert len(lab["sent"]) == 1
    raw, envelope, recipients, server = lab["sent"][0]
    assert envelope == "napadac@primatelj.test" and recipients == ["korisnik@primatelj.test"]
    assert server == "mail.primatelj.test"
    text = next(lab["results"].glob("*-S3.txt")).read_text(encoding="utf-8")
    assert "DATA" in text and "250 2.0.0 Ok: queued as ABC" in text and "PRIHVATIO" in text
    assert next(lab["results"].glob("*-S3.eml")).read_bytes() == raw


def test_replay_reads_the_source_file(lab, tmp_path):
    lab["role"] = "tester"
    source = tmp_path / "s1.eml"
    source.write_bytes(DELIVERED)
    assert attacks.main(["S5", "--source", str(source)]) == 0
    assert lab["sent"][0][0] == REPLAYED


def test_lab_restrictions_still_apply_to_the_real_send(monkeypatch):
    """The script relies on mail.send_raw; an outside address is refused there before any connection."""
    with pytest.raises(LabRestrictionError):
        mail.send_raw(CFG, b"x", "napadac@example.com", ["korisnik@primatelj.test"])
