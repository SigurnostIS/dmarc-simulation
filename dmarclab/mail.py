"""Sending mail over SMTP and fetching it over IMAPS, restricted to the lab.

Every address and server goes through the central checks in config.py before
any connection is made, and connections use the verified IP address.
"""

from __future__ import annotations

import imaplib
import smtplib
import socket
import ssl
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage, Message
from email.utils import formatdate, make_msgid

from .auth_results import parse_raw_message
from .config import (
    DmarcLabError,
    LabConfig,
    LabRestrictionError,
    Resolver,
    check_lab_address,
    resolve_lab_server,
)

SMTP_PORT = 25
IMAPS_PORT = 993
TIMEOUT_SECONDS = 30


class MailError(DmarcLabError):
    """An SMTP or IMAP operation failed."""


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


@dataclass(frozen=True)
class FetchedMessage:
    uid: str
    message: Message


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
    if not recipients:
        raise LabRestrictionError("Potreban je barem jedan primatelj.")
    recipients = [check_lab_address(address) for address in recipients]
    message = build_message(header_from, recipients, subject, body)
    return send_raw(cfg, message.as_bytes(policy=policy.SMTP), envelope_from or header_from, recipients,
                    server=server, resolver=resolver)


def send_raw(
    cfg: LabConfig,
    raw: bytes,
    envelope_from: str,
    recipients: list[str],
    *,
    server: str | None = None,
    resolver: Resolver = socket.getaddrinfo,
) -> SendOutcome:
    """Send an already built message (bytes) exactly as given; same checks and outcome as send().

    The envelope sender, every recipient and the server must pass the lab
    checks; the header From is the caller's responsibility (it is never a
    destination). The bytes are not re-serialized, so a DKIM signature in
    them stays as it was.
    """
    envelope_from = check_lab_address(envelope_from)
    if not recipients:
        raise LabRestrictionError("Potreban je barem jedan primatelj.")
    recipients = [check_lab_address(address) for address in recipients]

    server_name = server or cfg.mail_server_for_domain(recipients[0].split("@")[1]).hostname
    vm, ip = resolve_lab_server(cfg, server_name, resolver)

    message_id = parse_raw_message(raw).get("Message-ID", "")
    outcome = SendOutcome(server=vm.hostname, ip=ip, message_id=str(message_id))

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
            code, reply = client.data(raw)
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


def fetch(
    cfg: LabConfig,
    user: str,
    password_provider: Callable[[], str],
    *,
    server: str | None = None,
    last: int = 5,
    resolver: Resolver = socket.getaddrinfo,
) -> tuple[str, list[FetchedMessage]]:
    """Fetch the last N messages from INBOX (read-only, messages stay unread).

    The password is requested only after the user and server have passed the
    lab checks. Returns the server hostname and the messages.
    """
    if last < 1:
        raise DmarcLabError("Broj poruka (--last) mora biti barem 1.")
    server_name = server or cfg.mail_server_for_user(user).hostname
    configured = cfg.mail_server(server_name)
    if user not in configured.mail_users:
        raise LabRestrictionError(f"Korisnik '{user}' nije naveden za {configured.hostname} u lab.toml.")
    vm, ip = resolve_lab_server(cfg, server_name, resolver)
    password = password_provider()

    print(
        f"UPOZORENJE: IMAPS veza prema {vm.hostname} ({ip}) uspostavlja se BEZ provjere "
        "TLS certifikata. To je prihvatljivo isključivo u izoliranom laboratoriju DMARC-LAB.",
        file=sys.stderr,
    )
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    try:
        imap = imaplib.IMAP4_SSL(ip, IMAPS_PORT, ssl_context=context, timeout=TIMEOUT_SECONDS)
    except (OSError, imaplib.IMAP4.error) as exc:
        raise MailError(f"IMAPS veza prema {vm.hostname} ({ip}) nije uspjela: {exc}") from None

    try:
        try:
            imap.login(user, password)
        except imaplib.IMAP4.error:
            # Never include the password or the raw server reply in the message.
            raise MailError(f"Prijava korisnika '{user}' na {vm.hostname} nije uspjela.") from None

        status, _ = imap.select("INBOX", readonly=True)
        if status != "OK":
            raise MailError(f"Sandučić INBOX nije moguće otvoriti na {vm.hostname}.")

        status, data = imap.uid("SEARCH", None, "ALL")
        if status != "OK":
            raise MailError("IMAP pretraživanje nije uspjelo.")
        uids = data[0].split()[-last:] if data and data[0] else []

        messages = []
        for uid in uids:
            status, data = imap.uid("FETCH", uid, "(BODY.PEEK[])")
            raw = next((part[1] for part in data if isinstance(part, tuple)), None)
            if status != "OK" or raw is None:
                raise MailError(f"Poruku UID {uid.decode()} nije moguće dohvatiti.")
            messages.append(FetchedMessage(uid.decode(), parse_raw_message(raw)))
        return vm.hostname, messages
    except (OSError, imaplib.IMAP4.error) as exc:
        raise MailError(f"IMAP komunikacija s {vm.hostname} nije uspjela: {exc}") from None
    finally:
        try:
            imap.logout()
        except (OSError, imaplib.IMAP4.error):
            pass
