import socket

import pytest

from dmarclab import mail
from dmarclab.config import DEFAULT_CONFIG_PATH, LabRestrictionError, load_config

CFG = load_config(DEFAULT_CONFIG_PATH)
RAW = (b"From: zaposlenik@tvrtka.test\r\nTo: korisnik@primatelj.test\r\nSubject: x\r\n"
       b"Message-ID: <1@tvrtka.test>\r\nDKIM-Signature: v=1; d=tvrtka.test; b=abc\r\n\r\nbody\r\n")


def lab_resolver(name, port, type=0):
    ips = {"mail.primatelj.test": "192.168.50.20", "mail.tvrtka.test": "192.168.50.10"}
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ips[name], 0))]


class FakeSmtp:
    """Stand-in for smtplib.SMTP that records the dialogue and the DATA bytes."""

    sessions: list["FakeSmtp"] = []
    data_reply = (250, b"2.0.0 Ok: queued as ABC123")

    def __init__(self, timeout=None):
        self.calls, self.data_sent = [], None
        FakeSmtp.sessions.append(self)

    def connect(self, host, port):
        self.calls.append(("connect", host, port))
        return 220, b"mail ESMTP"

    def ehlo(self):
        return 250, b"ok"

    def mail(self, sender):
        self.calls.append(("mail", sender))
        return 250, b"2.1.0 Ok"

    def rcpt(self, rcpt):
        self.calls.append(("rcpt", rcpt))
        return 250, b"2.1.5 Ok"

    def data(self, raw):
        self.data_sent = raw
        return self.data_reply

    def quit(self):
        pass


@pytest.fixture
def smtp(monkeypatch):
    FakeSmtp.sessions = []
    FakeSmtp.data_reply = (250, b"2.0.0 Ok: queued as ABC123")
    monkeypatch.setattr(mail.smtplib, "SMTP", FakeSmtp)
    return FakeSmtp


def test_send_raw_sends_the_bytes_unchanged_to_the_verified_ip(smtp):
    outcome = mail.send_raw(CFG, RAW, "zaposlenik@tvrtka.test", ["korisnik@primatelj.test"], resolver=lab_resolver)
    session = smtp.sessions[0]
    assert session.data_sent == RAW and outcome.accepted
    assert session.calls[0] == ("connect", "192.168.50.20", 25)
    assert outcome.message_id == "<1@tvrtka.test>" and outcome.server == "mail.primatelj.test"


def test_rejection_at_end_of_data_is_an_outcome_not_an_error(smtp):
    smtp.data_reply = (550, b"5.7.1 rejected by DMARC policy for tvrtka.test")
    outcome = mail.send_raw(CFG, RAW, "zaposlenik@tvrtka.test", ["korisnik@primatelj.test"], resolver=lab_resolver)
    assert not outcome.accepted and outcome.steps[-1].code == 550 and "DMARC" in outcome.steps[-1].reply


@pytest.mark.parametrize(("envelope", "recipients"), [
    ("zaposlenik@example.com", ["korisnik@primatelj.test"]),
    ("zaposlenik@tvrtka.test", ["someone@example.com"]),
    ("zaposlenik@tvrtka.test", []),
])
def test_send_raw_refuses_anything_outside_the_lab_before_connecting(smtp, envelope, recipients):
    with pytest.raises(LabRestrictionError):
        mail.send_raw(CFG, RAW, envelope, recipients, resolver=lab_resolver)
    assert smtp.sessions == []


def test_send_builds_the_message_and_uses_send_raw(smtp):
    outcome = mail.send(CFG, "direktor@tvrtka.test", ["korisnik@primatelj.test"], subject="S", body="b\n",
                        resolver=lab_resolver)
    sent = smtp.sessions[0].data_sent
    assert b"From: direktor@tvrtka.test\r\n" in sent and b"Subject: S\r\n" in sent
    assert smtp.sessions[0].calls[1] == ("mail", "direktor@tvrtka.test") and outcome.accepted
    with pytest.raises(LabRestrictionError):
        mail.send(CFG, "direktor@example.com", ["korisnik@primatelj.test"], resolver=lab_resolver)
