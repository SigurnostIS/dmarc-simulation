"""Sending mail over SMTP, restricted to the lab.

Every address and server goes through the central checks in config.py before
any connection is made, and connections use the verified IP address.
"""

from __future__ import annotations

import smtplib
import socket
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from .config import (
    DmarcLabError,
    LabConfig,
    LabRestrictionError,
    Resolver,
    check_lab_address,
    resolve_lab_server,
)

SMTP_PORT = 25
TIMEOUT_SECONDS = 30


class MailError(DmarcLabError):
    """An SMTP operation failed."""


@dataclass
class SmtpStep:
    command: str
    code: int
    reply: str


@dataclass
class SendOutcome:
    server: str
    ip: str
    message_id: str
    steps: list[SmtpStep] = field(default_factory=list)
    accepted: bool = False


def build_message(header_from: str, recipients: list[str], subject: str, body: str) -> EmailMessage:
    message = EmailMessage()
    message["From"] = header_from
    message["To"] = ", ".join(recipients)
    message["Subject"] = subject
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid(domain=header_from.split("@")[1])
    message.set_content(body, cte="quoted-printable")
    return message


def send(
    cfg: LabConfig,
    header_from: str,
    recipients: list[str],
    *,
    envelope_from: str | None = None,
    server: str | None = None,
    subject: str = "DMARC lab test",
    body: str = "Testna poruka laboratorija DMARC-LAB.\n",
    resolver: Resolver = socket.getaddrinfo,
) -> SendOutcome:
    """Send one message to a lab mail server and record the full SMTP dialogue.

    A rejection by the server (e.g. a DMARC reject at end of DATA) is part of
    the outcome, not an exception.
    """
    header_from = check_lab_address(header_from)
    envelope_from = check_lab_address(envelope_from or header_from)
    if not recipients:
        raise LabRestrictionError("Potreban je barem jedan primatelj.")
    recipients = [check_lab_address(address) for address in recipients]

    server_name = server or cfg.mail_server_for_domain(recipients[0].split("@")[1]).hostname
    vm, ip = resolve_lab_server(cfg, server_name, resolver)

    message = build_message(header_from, recipients, subject, body)
    outcome = SendOutcome(server=vm.hostname, ip=ip, message_id=str(message["Message-ID"]))

    client = smtplib.SMTP(timeout=TIMEOUT_SECONDS)
    try:
        _step(outcome, "CONNECT", *client.connect(ip, SMTP_PORT))
        _step(outcome, "EHLO", *client.ehlo())

        code, reply = client.mail(envelope_from)
        _step(outcome, f"MAIL FROM:<{envelope_from}>", code, reply)
        if code != 250:
            return outcome

        accepted_rcpts = 0
        for rcpt in recipients:
            code, reply = client.rcpt(rcpt)
            _step(outcome, f"RCPT TO:<{rcpt}>", code, reply)
            accepted_rcpts += code in (250, 251)
        if not accepted_rcpts:
            return outcome

        try:
            code, reply = client.data(message.as_bytes(policy=policy.SMTP))
        except smtplib.SMTPDataError as exc:
            code, reply = exc.smtp_code, exc.smtp_error
        _step(outcome, "DATA", code, reply)
        outcome.accepted = code == 250
        return outcome
    except (OSError, smtplib.SMTPException) as exc:
        raise MailError(f"SMTP komunikacija s {vm.hostname} ({ip}) nije uspjela: {exc}") from None
    finally:
        try:
            client.quit()
        except (OSError, smtplib.SMTPException):
            client.close()


def _step(outcome: SendOutcome, command: str, code: int, reply: bytes | str) -> None:
    text = reply.decode("utf-8", errors="replace") if isinstance(reply, bytes) else str(reply)
    outcome.steps.append(SmtpStep(command, code, " ".join(text.split())))
