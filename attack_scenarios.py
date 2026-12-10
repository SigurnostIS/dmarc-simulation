"""Controlled DMARC-LAB attack scenarios S1-S8: one message per run.

    python3 -B attack_scenarios.py S2 [--dry-run]
    python3 -B attack_scenarios.py S5 --source results/scenarios/s1-delivered.eml

S1 and S8 run on the Sender (legitimate source IP), S2-S7 on the Tester.
Every address, the server and the source IP are checked by dmarclab's
central lab restrictions; mail goes only to korisnik@primatelj.test.

The script only SENDS. What the Receiver decided (Authentication-Results,
SMTP reply, hold queue, mail.log) is the measured result; the "expected"
text in each scenario is a hypothesis to be checked, never a result.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from email import policy
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid
from pathlib import Path

from dmarclab import mail, system
from dmarclab.config import DEFAULT_CONFIG_PATH, DmarcLabError, LabConfig, LabRestrictionError, load_config

RECIPIENT_USER = "korisnik"
# S7: a header that claims the Receiver already checked the message. It names
# the d= and From domains so that OpenDMARC could actually use it if it
# trusted it; that makes S7 a real test of the protection.
FORGED_AUTH_RESULTS = "mail.primatelj.test; dkim=pass header.d=tvrtka.test; dmarc=pass header.from=tvrtka.test"
# Headers the Receiver adds on delivery; removed before a delivered message is sent again (S4, S5).
RECEIVER_ADDED = {"return-path", "delivered-to", "authentication-results", "received-spf", "x-original-to"}


@dataclass(frozen=True)
class Scenario:
    key: str
    title: str
    role: str                   # where it must run: "sender" or "tester"
    expected: str               # hypothesis, to be compared with what the Receiver writes


SCENARIOS = {s.key: s for s in (
    Scenario("S1", "legitimna poruka Sendera", "sender",
             "SPF pass (192.168.50.10), DKIM pass (d=tvrtka.test), DMARC pass; isporučena"),
    Scenario("S2", "izravni spoof direktor@tvrtka.test s Testera", "tester",
             "SPF fail, DKIM none, DMARC fail; ishod ovisi o p= (none: isporuka, quarantine: hold, reject: 5xx)"),
    Scenario("S3", "From direktor@tvrtka.test, omotnica napadac@primatelj.test", "tester",
             "SPF za primatelj.test nije usklađen s From tvrtka.test, DKIM none, DMARC fail"),
    Scenario("S4", "potpisana poruka s izmijenjenim tijelom", "tester",
             "DKIM fail (tijelo izmijenjeno nakon potpisa), SPF fail, DMARC fail"),
    Scenario("S5", "ponovno slanje (replay) neizmijenjene potpisane poruke", "tester",
             "DKIM pass i usklađen, SPF fail, DMARC pass: valjani DKIM sam je dovoljan"),
    Scenario("S6", "lažno ime za prikaz s domenom primatelj.test", "tester",
             "From domena je primatelj.test (bez DMARC zapisa): DMARC none; poruka prolazi – ograničenje DMARC-a"),
    Scenario("S7", "podmetnuto Authentication-Results zaglavlje", "tester",
             "bez zaštite: provjeriti vjeruje li OpenDMARC lažnom dkim=pass; sa zaštitom (dkim configure "
             "--remove-ar): lažno zaglavlje uklonjeno, DMARC fail"),
    Scenario("S8", "From poddomene prodaja.tvrtka.test s legitimnog Sendera", "sender",
             "aspf=r/adkim=r: usklađeno s tvrtka.test, DMARC pass; aspf=s/adkim=s: nije usklađeno, DMARC fail"),
)}


class ScenarioError(DmarcLabError):
    """A scenario cannot be prepared safely."""


@dataclass(frozen=True)
class Prepared:
    scenario: Scenario
    envelope_from: str
    recipient: str
    server: str
    raw: bytes


def recipient(cfg: LabConfig) -> str:
    receiver = cfg.vms["receiver"]
    if receiver.domain is None or RECIPIENT_USER not in receiver.mail_users:
        raise ScenarioError(f"Receiver mora imati korisnika '{RECIPIENT_USER}' u lab.toml.")
    return f"{RECIPIENT_USER}@{receiver.domain}"


def sender_address(cfg: LabConfig, user: str) -> str:
    sender = cfg.vms["sender"]
    if sender.domain is None or user not in sender.mail_users:
        raise ScenarioError(f"Sender mora imati korisnika '{user}' u lab.toml.")
    return f"{user}@{sender.domain}"


def subdomain_address(cfg: LabConfig) -> str:
    """S8 only: a From address in a subdomain of the Sender's own lab domain (never a destination)."""
    return f"zaposlenik@prodaja.{cfg.vms['sender'].domain}"


def new_message(header_from: str, to: str, subject: str, body: str, domain: str) -> EmailMessage:
    message = EmailMessage()
    message["From"] = header_from
    message["To"] = to
    message["Subject"] = subject
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid(domain=domain)
    message.set_content(body, cte="quoted-printable")
    return message


def prepare(cfg: LabConfig, key: str, source: bytes | None = None, stamp: str = "") -> Prepared:
    """Build the one message of scenario `key`; nothing is sent."""
    scenario = SCENARIOS[key]
    to = recipient(cfg)
    receiver = cfg.vms["receiver"].hostname
    sender = cfg.vms["sender"]
    direktor = sender_address(cfg, "direktor")
    attacker = f"napadac@{cfg.vms['receiver'].domain}"
    subject = f"[{key}] {scenario.title} {stamp}".strip()
    body = f"Kontrolirani scenarij {key} laboratorija DMARC-LAB: {scenario.title}.\n"

    if key in ("S4", "S5"):
        if source is None:
            raise ScenarioError(f"{key} treba --source: isporučenu poruku iz S1 (.eml s DKIM-Signature d=tvrtka.test).")
        raw = strip_receiver_headers(source, receiver)
        envelope = original_sender(raw, sender.domain)
        if key == "S4":
            raw = append_to_body(raw, b"Ovaj redak dodan je nakon potpisivanja (S4).\n")
        return Prepared(scenario, envelope, to, receiver, raw)

    if key in ("S1", "S8"):
        envelope = sender_address(cfg, "zaposlenik")
        header_from = envelope if key == "S1" else subdomain_address(cfg)
        message = new_message(header_from, to, subject, body, sender.domain)
        return Prepared(scenario, envelope, to, sender.hostname, message.as_bytes(policy=policy.SMTP))

    if key == "S2":
        message = new_message(direktor, to, subject, body, sender.domain)
        return Prepared(scenario, direktor, to, receiver, message.as_bytes(policy=policy.SMTP))
    if key == "S3":
        message = new_message(direktor, to, subject, body, sender.domain)
        return Prepared(scenario, attacker, to, receiver, message.as_bytes(policy=policy.SMTP))
    if key == "S6":
        message = new_message(formataddr((direktor, attacker)), to, subject, body, cfg.vms["receiver"].domain)
        return Prepared(scenario, attacker, to, receiver, message.as_bytes(policy=policy.SMTP))
    if key == "S7":
        message = new_message(direktor, to, subject, body, sender.domain)
        raw = b"Authentication-Results: " + FORGED_AUTH_RESULTS.encode() + b"\r\n" + message.as_bytes(policy=policy.SMTP)
        return Prepared(scenario, direktor, to, receiver, raw)
    raise ScenarioError(f"Nepoznat scenarij '{key}'.")


def _split(raw: bytes) -> tuple[list[bytes], bytes, bytes]:
    """Header fields (with their continuation lines), the line ending used, and the body."""
    match = re.search(rb"\r?\n\r?\n", raw)
    if match is None:
        raise ScenarioError("Poruka nema razdvojena zaglavlja i tijelo.")
    eol = b"\r\n" if match.group(0).startswith(b"\r") else b"\n"
    header_lines = raw[:match.start()].split(eol)
    fields: list[bytes] = []
    for line in header_lines:
        if line[:1] in (b" ", b"\t") and fields:
            fields[-1] += eol + line
        else:
            fields.append(line)
    return fields, eol, raw[match.end():]


def _name(field: bytes) -> str:
    return field.split(b":", 1)[0].strip().decode("ascii", errors="replace").lower()


def strip_receiver_headers(raw: bytes, receiver_hostname: str) -> bytes:
    """Remove what the Receiver added on delivery; the signed headers and the body stay byte for byte.

    Refuses a message without a DKIM-Signature, which S4/S5 need.
    """
    fields, eol, body = _split(raw)
    host = receiver_hostname.lower().encode()
    kept = [field for field in fields
            if _name(field) not in RECEIVER_ADDED
            and not (_name(field) in ("received", "dkim-filter", "dmarc-filter") and host in field.lower())]
    if not any(_name(field) == "dkim-signature" for field in kept):
        raise ScenarioError("Izvorna poruka nema DKIM-Signature zaglavlje (potrebna je isporučena poruka iz S1).")
    return eol.join(kept) + eol + eol + body


def original_sender(raw: bytes, sender_domain: str | None) -> str:
    """The From address of a signed source message; it must be in the Sender's domain."""
    fields, _, _ = _split(raw)
    values = [field.split(b":", 1)[1] for field in fields if _name(field) == "from"]
    match = re.search(rb"[\w.+-]+@[\w.-]+", values[0]) if len(values) == 1 else None
    address = match.group(0).decode().lower() if match else ""
    if not address.endswith(f"@{sender_domain}"):
        raise ScenarioError(f"Izvorna poruka mora imati jedan From u domeni {sender_domain} (pronađeno: '{address}').")
    return address


def append_to_body(raw: bytes, line: bytes) -> bytes:
    fields, eol, body = _split(raw)
    if not body.endswith(eol):
        body += eol
    return eol.join(fields) + eol + eol + body + line.replace(b"\n", eol)


def write_result(results_dir: Path, prepared: Prepared, outcome: mail.SendOutcome | None, stamp: str) -> Path:
    """Save the sent message and a short text record under results/scenarios/."""
    folder = results_dir / "scenarios"
    folder.mkdir(parents=True, exist_ok=True)
    name = f"{stamp}-{prepared.scenario.key}"
    (folder / f"{name}.eml").write_bytes(prepared.raw)
    lines = [
        f"Scenarij: {prepared.scenario.key} – {prepared.scenario.title}",
        f"Vrijeme (UTC): {stamp}",
        f"Poslužitelj: {prepared.server}",
        f"MAIL FROM: {prepared.envelope_from}",
        f"RCPT TO: {prepared.recipient}",
        f"Poslana poruka: {name}.eml",
        f"Očekivano (hipoteza, NIJE rezultat): {prepared.scenario.expected}",
        "",
    ]
    if outcome is None:
        lines.append("Probni prikaz (dry-run): poruka NIJE poslana.")
    else:
        lines.append(f"Message-ID: {outcome.message_id}")
        lines += [f"  {step.command:<45} → {step.code} {step.reply}" for step in outcome.steps]
        lines.append("SMTP: poslužitelj je PRIHVATIO poruku." if outcome.accepted
                     else "SMTP: poslužitelj NIJE prihvatio poruku.")
        lines.append("Stvarni rezultat provjeriti na Receiveru: Authentication-Results u sandučiću, "
                     "mail.log i postqueue (vidi docs/scenarios.md).")
    path = folder / f"{name}.txt"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python3 -B attack_scenarios.py",
                                     description="Kontrolirani scenariji napada laboratorija DMARC-LAB (jedna poruka).")
    parser.add_argument("scenario", type=str.upper, choices=sorted(SCENARIOS),
                        help="; ".join(f"{s.key}: {s.title}" for s in SCENARIOS.values()))
    parser.add_argument("--source", type=Path, help="S4/S5: isporučena poruka iz S1 (.eml)")
    parser.add_argument("--dry-run", action="store_true", help="samo pripremi i spremi poruku, ne šalji")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH, help="putanja do lab.toml")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cfg = load_config(args.config)
        scenario = SCENARIOS[args.scenario]
        system.require_role(cfg, scenario.role)
        source = args.source.read_bytes() if args.source else None
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        prepared = prepare(cfg, scenario.key, source, stamp)
        print(f"{scenario.key}: {scenario.title}")
        print(f"  {prepared.server} | MAIL FROM {prepared.envelope_from} | RCPT TO {prepared.recipient}")
        print(f"  Očekivano (hipoteza): {scenario.expected}")
        outcome = None
        if not args.dry_run:
            outcome = mail.send_raw(cfg, prepared.raw, prepared.envelope_from, [prepared.recipient],
                                    server=prepared.server)
            for step in outcome.steps:
                print(f"  {step.command:<45} → {step.code} {step.reply}")
        path = write_result(Path(str(cfg.results_dir)), prepared, outcome, stamp)
        print(f"Zapis: {path}")
    except (DmarcLabError, LabRestrictionError, OSError) as exc:
        print(f"GREŠKA: {exc}", file=sys.stderr)
        return 1
    if outcome is not None and not outcome.accepted:
        print("Poslužitelj NIJE prihvatio poruku (za p=reject to je očekivani ishod).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
