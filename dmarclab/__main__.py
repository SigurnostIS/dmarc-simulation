"""Command-line interface: python3 -m dmarclab <naredba> ..."""

from __future__ import annotations

import argparse
import getpass
import logging
import os
import sys
from email.message import Message
from pathlib import Path

from . import auth_results, dkim, dmarc, dns_records, mail, postfix, reports, system
from .config import DEFAULT_CONFIG_PATH, DmarcLabError, LabConfig, load_config

PASSWORD_ENV = "DMARCLAB_PASSWORD"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_NOT_FOUND = 2


def cmd_status(cfg: LabConfig, args: argparse.Namespace) -> int:
    lines = system.status(cfg) + dns_records.status(cfg)
    for line in lines:
        print(f"[{line.level:<10}] {line.category}: {line.message}")
    errors = sum(line.level == system.ERROR for line in lines)
    print(f"\nUkupno grešaka: {errors}")
    return EXIT_ERROR if errors else EXIT_OK


def cmd_dns_show(cfg: LabConfig, args: argparse.Namespace) -> int:
    name = args.name
    if args.type == "PTR":
        try:
            name = dns_records.reverse_name(name)
        except ValueError:
            pass  # already a reverse name such as 10.50.168.192.in-addr.arpa
    if name.startswith("-"):
        raise DmarcLabError(f"Neispravno DNS ime: '{name}'")

    result = dns_records.lookup(str(cfg.dns_server), name, args.type)
    print(f"{result.rtype} {result.name} @ {cfg.dns_server}: {result.status.value} ({result.detail})")
    for value in result.values:
        print(f"  {value}")
    if result.status is dns_records.LookupStatus.FOUND:
        return EXIT_OK
    if result.status is dns_records.LookupStatus.NOT_FOUND:
        return EXIT_NOT_FOUND
    return EXIT_ERROR


def cmd_mail_send(cfg: LabConfig, args: argparse.Namespace) -> int:
    outcome = mail.send(
        cfg,
        args.sender,
        args.to,
        envelope_from=args.envelope_from,
        server=args.server,
        subject=args.subject,
        body=args.body,
    )
    print(f"SMTP poslužitelj: {outcome.server} ({outcome.ip})")
    print(f"Message-ID: {outcome.message_id}")
    for step in outcome.steps:
        print(f"  {step.command:<45} → {step.code} {step.reply}")
    if outcome.accepted:
        print("Rezultat: poslužitelj je PRIHVATIO poruku.")
        return EXIT_OK
    print("Rezultat: poslužitelj NIJE prihvatio poruku (vidi SMTP odgovor iznad).")
    return EXIT_ERROR


def cmd_mail_fetch(cfg: LabConfig, args: argparse.Namespace) -> int:
    def password_provider() -> str:
        return os.environ.get(PASSWORD_ENV) or getpass.getpass(f"Lozinka za korisnika {args.user}: ")

    server, messages = mail.fetch(cfg, args.user, password_provider, server=args.server, last=args.last)

    if not messages:
        print(f"Sandučić {args.user}@{server} je prazan.")
        return EXIT_OK

    trusted = cfg.trusted_authserv_ids()
    for item in messages:
        headers = auth_results.parse_message(item.message)
        _print_message(f"UID {item.uid}", item.message, headers, trusted)
        if args.save:
            record = auth_results.message_record(
                item.message, headers, trusted, server=server, mailbox=args.user, uid=item.uid
            )
            path = auth_results.save_record(cfg.results_dir, record, f"{args.user}_uid{item.uid}")
            print(f"  Spremljeno: {path}")
    return EXIT_OK


def cmd_mail_analyze(cfg: LabConfig, args: argparse.Namespace) -> int:
    path: Path = args.file
    try:
        message = auth_results.parse_raw_message(path.read_bytes())
    except OSError as exc:
        raise DmarcLabError(f"Datoteku '{path}' nije moguće pročitati: {exc}") from None
    headers = auth_results.parse_message(message)
    _print_message(str(path), message, headers, cfg.trusted_authserv_ids())
    return EXIT_OK


def cmd_spf_publish(cfg: LabConfig, args: argparse.Namespace) -> int:
    system.require_role(cfg, "receiver")
    change = dns_records.plan_spf_publish(cfg)
    record = dns_records.build_spf_record(cfg)
    return _publish_zone_change(cfg, args, change, "SPF", change.domain, record)


def cmd_dkim_keygen(cfg: LabConfig, args: argparse.Namespace) -> int:
    sender = system.require_role(cfg, "sender")
    _require_root("/etc/dkimkeys je dostupan samo korisniku root")
    assert sender.domain is not None
    private, public = dkim.key_paths(cfg.dkim_selector)

    if private.exists() or public.exists():
        problems = dkim.private_key_problems(private)
        print(f"Nema promjene: DKIM ključ za selektor '{cfg.dkim_selector}' već postoji ({private}).")
        for problem in problems:
            print(f"  UPOZORENJE: {problem}")
        return EXIT_ERROR if problems else EXIT_OK

    print(f"Bit će stvoren {dkim.KEY_BITS}-bitni RSA ključ (sha256) za domenu {sender.domain}, "
          f"selektor '{cfg.dkim_selector}':")
    print(f"  {private}  (privatni ključ, {dkim.KEY_OWNER}:{dkim.KEY_OWNER}, 600 – ostaje na Senderu)")
    print(f"  {public}  (javni zapis, 644)")
    if not args.apply:
        print("Probni prikaz (dry-run): ništa nije promijenjeno. Za stvaranje ključa pokrenite ponovno s --apply.")
        return EXIT_OK
    if not system.confirm("Stvoriti novi DKIM ključ?"):
        print("Odustano: ništa nije promijenjeno.")
        return EXIT_ERROR

    dkim.generate_key(sender.domain, cfg.dkim_selector)
    print("DKIM ključ je stvoren. Privatni ključ nije ispisan niti kopiran.")
    print("Sljedeći korak: sudo python3 -B -m dmarclab dkim export")
    return EXIT_OK


def cmd_dkim_export(cfg: LabConfig, args: argparse.Namespace) -> int:
    sender = system.require_role(cfg, "sender")
    _require_root("javni zapis je u /etc/dkimkeys, dostupnom samo korisniku root")
    _, public = dkim.key_paths(cfg.dkim_selector)
    record = dkim.read_public_record_file(public)     # reads only the PUBLIC .txt file

    out: Path = args.out or cfg.results_dir / f"dkim-{cfg.dkim_selector}.{sender.domain}.txt"
    if out.suffix == ".private" or dkim.KEY_DIR in out.resolve().parents:
        raise DmarcLabError(f"Izvoz u {out} nije dopušten: javni zapis se ne sprema uz privatni ključ.")
    content = record + "\n"
    if out.exists() and out.read_text(encoding="utf-8") == content:
        print(f"Nema promjene: {out} već sadrži ovaj javni zapis.")
    else:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(content, encoding="utf-8", newline="\n")
        print(f"Javni DKIM zapis spremljen je u {out}.")
    print(f"  {record}")
    print("Privatni ključ nije pročitan niti kopiran. Sljedeći korak na Receiveru:")
    print(f"  python3 -B -m dmarclab dkim publish --file {out}")
    return EXIT_OK


def cmd_dkim_configure(cfg: LabConfig, args: argparse.Namespace) -> int:
    vm = system.require_role(cfg, "sender", "receiver")
    _require_root("provjera ključa u /etc/dkimkeys i upravljanje servisom opendkim")
    if vm.role == "sender":
        dkim.check_sender_key_ready(cfg)
        print("Ključ je spreman: isti javni ključ objavljen je u DNS-u.")

    if args.remove_ar and vm.role != "receiver":
        raise DmarcLabError("--remove-ar je dopušten samo na Receiveru.")
    change = dkim.plan_opendkim_config(cfg, vm.role, remove_ar=args.remove_ar)
    if vm.role == "receiver" and dkim.remove_ar_active(change.new_text):
        print("Zaštita od lažnih Authentication-Results zaglavlja (RemoveARFrom, RemoveARAll) je uključena; "
              "djelovanje dokazuje tek scenarij S7.")
    unbound = dkim.plan_unbound_config()
    active, enabled = system.service_state(dkim.SERVICE)
    print(f"Konfiguracija: {change.path} i {unbound.path} (uloga: {vm.role}, servis opendkim: {active}, {enabled})")
    if not change.changed and not unbound.changed and active == "active" and enabled == "enabled":
        lookup = dkim.run_key_lookup(cfg, vm.role, change.path)
        print(f"opendkim-testkey: {lookup}")
        print("Nema promjene: opendkim je već konfiguriran, aktivan i omogućen.")
        return EXIT_OK
    if change.changed:
        print(system.unified_diff(change.old_text, change.new_text, str(change.path)))
    if unbound.changed:
        if not unbound.exists:
            print(f"Datoteka {unbound.path} ne postoji i bit će stvorena (root:root, 644):")
        print(system.unified_diff(unbound.old_text, unbound.new_text, str(unbound.path)))
    if not change.changed and not unbound.changed:
        print("Datoteke su već ispravne, ali servis opendkim nije aktivan i omogućen; bit će pokrenut.")
    dkim.validate_candidate(change, unbound)
    print("opendkim -n: nova konfiguracija je ispravna.")
    lookup = dkim.check_candidate_key_lookup(cfg, vm.role, change, unbound)
    print(f"opendkim-testkey (nova konfiguracija): {lookup}")

    if not args.apply:
        print("Probni prikaz (dry-run): ništa nije promijenjeno. Za primjenu pokrenite ponovno s --apply.")
        return EXIT_OK
    if not system.confirm("Primijeniti konfiguraciju i (ponovno) pokrenuti opendkim?"):
        print("Odustano: ništa nije promijenjeno.")
        return EXIT_ERROR

    backup = dkim.apply_opendkim_config(
        change, Path(str(cfg.backup_dir)), unbound=unbound,
        verify=lambda: dkim.run_key_lookup(cfg, vm.role, change.path),
    )
    print(f"opendkim je konfiguriran, omogućen i sluša na 127.0.0.1:{dkim.MILTER_PORT}; "
          "opendkim-testkey vidi ključ.")
    print(f"Sigurnosna kopija prethodne konfiguracije: {backup}")
    if not unbound.exists:
        print(f"Stvorena je nova datoteka {unbound.path} (prije nije postojala, nema sigurnosne kopije).")
    elif unbound.changed:
        print(f"Sigurnosna kopija datoteke {unbound.path}: {backup.parent / unbound.path.name}")
    print("Sljedeći korak: sudo python3 -B -m dmarclab postfix milter --apply")
    return EXIT_OK


def cmd_postfix_milter(cfg: LabConfig, args: argparse.Namespace) -> int:
    vm = system.require_role(cfg, "sender", "receiver")
    change = postfix.plan_milter_change(cfg, vm.role)
    print(f"Postfix ({change.path}, uloga: {vm.role}):")
    for name, value in change.settings.items():
        print(f"  {name} = {value}")
    print("  milter_default_action se ne mijenja (tempfail: bez miltera pošta čeka u redu).")
    if not change.changed:
        print("Nema promjene: Postfix je već povezan s milterima.")
        return EXIT_OK
    print(system.unified_diff(change.old_text, change.new_text, str(change.path)))

    down = [(service, port) for service, port in postfix.required_milters(vm.role)
            if not system.port_open("127.0.0.1", port)]
    for service, port in down:
        command = "dkim configure" if service == dkim.SERVICE else "dmarc configure"
        print(f"UPOZORENJE: {service} ne sluša na 127.0.0.1:{port}; najprije '{command} --apply'.")
    if not args.apply:
        print("Probni prikaz (dry-run): ništa nije promijenjeno. Za primjenu pokrenite ponovno s --apply.")
        return EXIT_OK
    if down:
        names = ", ".join(service for service, _ in down)
        raise DmarcLabError(f"Primjena odbijena: bez {names} Postfix bi zadržavao svu poštu (tempfail).")
    _require_root("pisanje main.cf i postfix reload")
    if not system.confirm("Primijeniti ovu izmjenu Postfixa?"):
        print("Odustano: ništa nije promijenjeno.")
        return EXIT_ERROR

    backup = postfix.apply_milter_change(change, Path(str(cfg.backup_dir)))
    print("Postfix je povezan s milterima (postfix check i postfix reload uspješni).")
    print(f"Sigurnosna kopija prethodnog main.cf: {backup}")
    return EXIT_OK


def cmd_dkim_publish(cfg: LabConfig, args: argparse.Namespace) -> int:
    system.require_role(cfg, "receiver")
    record = dkim.read_public_record_file(args.file)
    change = dns_records.plan_dkim_publish(cfg, record)
    name = f"{dns_records.dkim_record_owner(cfg)}.{change.domain}"
    return _publish_zone_change(cfg, args, change, "DKIM", name, record)


def cmd_dmarc_publish(cfg: LabConfig, args: argparse.Namespace) -> int:
    system.require_role(cfg, "receiver")
    record = dns_records.build_dmarc_record(cfg, args.policy, args.alignment)
    change = dns_records.plan_dmarc_publish(cfg, args.policy, args.alignment)
    name = f"{dns_records.DMARC_RECORD_OWNER}.{change.domain}"
    return _publish_zone_change(cfg, args, change, "DMARC", name, record)


def cmd_dmarc_configure(cfg: LabConfig, args: argparse.Namespace) -> int:
    system.require_role(cfg, "receiver")
    _require_root(f"provjera {dmarc.HISTORY_DIR} i upravljanje servisom {dmarc.SERVICE}")
    dmarc.check_unit()
    print(f"systemd jedinica {dmarc.SERVICE}: bez nadjačavanja (ExecStart bez -p/-c/-P, bez drop-in datoteka, "
          f"PIDFile {dmarc.SYSTEMD_PID_FILE}).")
    change = dmarc.plan_opendmarc_config(cfg)
    print(f"Mapa {dmarc.HISTORY_DIR}: vlasnik {dmarc.USER}, dozvole ispravne.")
    active, enabled = system.service_state(dmarc.SERVICE)
    listening = system.port_open("127.0.0.1", dmarc.MILTER_PORT)
    print(f"Konfiguracija: {change.path} (servis {dmarc.SERVICE}: {active}, {enabled}; "
          f"127.0.0.1:{dmarc.MILTER_PORT} {'sluša' if listening else 'ne sluša'})")
    if not change.changed and active == "active" and enabled == "enabled" and listening:
        print(f"Nema promjene: {dmarc.SERVICE} je već konfiguriran, aktivan, omogućen i sluša.")
        return EXIT_OK
    if change.changed:
        print(system.unified_diff(change.old_text, change.new_text, str(change.path)))
    else:
        print(f"Datoteka je već ispravna, ali {dmarc.SERVICE} nije aktivan, omogućen i dostupan; bit će pokrenut.")
    dmarc.validate_candidate(change)
    print("opendmarc -n: nova konfiguracija je ispravna.")
    print("Postfix se ovdje ne mijenja: dok se ne pokrene 'postfix milter', pošta ne prolazi kroz OpenDMARC.")

    if not args.apply:
        print("Probni prikaz (dry-run): ništa nije promijenjeno. Za primjenu pokrenite ponovno s --apply.")
        return EXIT_OK
    if not system.confirm(f"Primijeniti konfiguraciju i (ponovno) pokrenuti {dmarc.SERVICE}?"):
        print("Odustano: ništa nije promijenjeno.")
        return EXIT_ERROR

    backup = dmarc.apply_opendmarc_config(change, Path(str(cfg.backup_dir)))
    print(f"{dmarc.SERVICE} je konfiguriran, omogućen i sluša na 127.0.0.1:{dmarc.MILTER_PORT}.")
    print(f"Sigurnosna kopija prethodne konfiguracije: {backup}")
    print("Sljedeći korak: sudo python3 -B -m dmarclab postfix milter --apply")
    return EXIT_OK


def cmd_dmarc_db_setup(cfg: LabConfig, args: argparse.Namespace) -> int:
    system.require_role(cfg, "receiver")
    _require_root(f"MariaDB kao root i datoteka {reports.PASSWORD_FILE}")
    plan = reports.plan_db_setup()
    print(f"Shema paketa: {plan.schema_path} (SHA-256 {plan.schema_sha256})")
    print(f"MariaDB: baza {reports.DB_NAME} i korisnik {reports.DB_USER} ne postoje.")
    if plan.password_file_exists:
        print(f"Lozinka: {plan.password_file} postoji i ispravna je (root:root 600); koristi se ona. "
              "Sadržaj se ne ispisuje.")
    else:
        print(f"Lozinka: {plan.password_file} ne postoji; bit će stvorena (root:root 600, 48 heksadecimalnih "
              "znakova). Sadržaj se ne ispisuje.")
    print("Plan: 1) učitati shemu paketa, 2) CREATE USER "
          f"'{reports.DB_USER}'@'{reports.DB_HOST}' i GRANT ALL ON {reports.DB_NAME}.* (SQL kroz stdin), "
          f"3) prijava kao {reports.DB_USER} i provjera tablica.")
    if not args.apply:
        print("Probni prikaz (dry-run): ništa nije promijenjeno. Za primjenu pokrenite ponovno s --apply.")
        return EXIT_OK
    if not system.confirm(f"Stvoriti bazu i korisnika {reports.DB_NAME}?"):
        print("Odustano: ništa nije promijenjeno.")
        return EXIT_ERROR
    tables = reports.apply_db_setup(plan)
    print(f"Baza {reports.DB_NAME} je pripremljena; prijava kao {reports.DB_USER} uspjela. "
          f"Tablice: {', '.join(tables)}")
    return EXIT_OK


def cmd_dmarc_import(cfg: LabConfig, args: argparse.Namespace) -> int:
    system.require_role(cfg, "receiver")
    _require_root(f"čitanje {dmarc.HISTORY_DIR}, MariaDB kao root i datoteka {reports.PASSWORD_FILE}")
    archive = reports.read_archive(args.archive)
    print(f"Arhiva: {archive.path} ({archive.size} B, SHA-256 {archive.sha256})")
    print(f"Zapisi (job): {len(archive.jobs)}: {', '.join(archive.jobs)}")
    plan = reports.plan_import(archive, args.series)
    print(f"Serija: {plan.series}; kopija: {plan.copy_path} "
          f"({'već postoji i jednaka je izvorniku' if plan.copy_exists else 'bit će stvorena, root:root 600'})")
    print(f"Baza: {plan.messages_before} poruka; nijedna oznaka iz arhive nije u bazi; arhiva nije na popisu "
          f"{reports.LEDGER_FILE}.")
    print(f"Naredba: opendmarc-import --verbose --input={plan.copy_path} "
          f"(lozinka preko {reports.PASSWORD_ENV}, ne u argumentima)")
    print("Izvorna arhiva se samo čita: ne mijenja se, ne premješta i ne briše.")
    if not args.apply:
        print("Probni prikaz (dry-run): ništa nije promijenjeno. Za uvoz pokrenite ponovno s --apply.")
        return EXIT_OK
    if not system.confirm(f"Uvesti {len(archive.jobs)} zapisa kao seriju '{plan.series}'?"):
        print("Odustano: ništa nije promijenjeno.")
        return EXIT_ERROR
    result = reports.apply_import(plan)
    if result.output:
        print(result.output)
    print(f"Uvezeno: poruka u bazi {result.messages_before} -> {result.messages_after} "
          f"(+{result.messages_after - result.messages_before}, jednako broju zapisa u arhivi).")
    print(f"Kopija: {result.copy_path}; zapisano u {reports.LEDGER_FILE}. Izvornik {archive.path} je nepromijenjen.")
    return EXIT_OK


def cmd_dmarc_report(cfg: LabConfig, args: argparse.Namespace) -> int:
    system.require_role(cfg, "receiver")
    _require_root(f"MariaDB kao root, datoteka {reports.PASSWORD_FILE} i mapa {reports.REPORTS_DIR}")
    reports.check_series(args.series)
    command = reports.report_command(args.interval)
    if args.copy_to is not None and not args.copy_to.is_absolute():
        raise DmarcLabError(f"--copy-to mora biti apsolutna putanja: {args.copy_to}")
    summary = reports.db_summary()
    print(f"Baza: {summary.messages} poruka, od {summary.first} do {summary.last} (vrijeme MariaDB-a).")
    for domain, uri, lastsent in summary.requests:
        print(f"  Zahtjev za izvještaj: {domain} -> {uri} (lastsent {lastsent})")
    if not summary.requests:
        print("  Nema zahtjeva za izvještaj (tablica requests je prazna).")
    print(f"Naredba: {' '.join(command)} (lozinka preko {reports.PASSWORD_ENV}, ne u argumentima)")
    print(f"Radna mapa: {reports.REPORTS_DIR / args.series}/<UTC vrijeme> (nova za svako pokretanje)")
    print("--test: prema skripti paketa bez slanja e-pošte, uz --keepfiles --noupdate; baza se provjerava "
          "prije i poslije.")
    if not args.apply:
        print("Probni prikaz (dry-run): ništa nije pokrenuto. Za izradu izvještaja pokrenite ponovno s --apply.")
        return EXIT_OK
    if not system.confirm("Pokrenuti opendmarc-reports --test (bez slanja)?"):
        print("Odustano: ništa nije pokrenuto.")
        return EXIT_ERROR
    run = reports.run_test_reports(args.series, args.interval)
    if run.output:
        print(run.output)
    print(f"Datoteke u {run.folder}:")
    for path in run.files:
        print(f"  {path.name} ({path.stat().st_size} B)")
    if not run.files:
        print("  (nema) opendmarc-reports nije izradio nijednu datoteku; provjerite --interval i tablicu requests.")
        return EXIT_OK
    problems = [problem for path in run.files for problem in reports.report_file_problems(path)]
    if problems:
        print("Provjera NIJE prošla; ništa nije kopirano, datoteke ostaju u radnoj mapi:")
        for problem in problems:
            print(f"  - {problem}")
        return EXIT_ERROR
    print("Provjera: sve domene su laboratorijske, a sve IP adrese u laboratorijskoj mreži.")
    if args.copy_to is None:
        print("Kopija nije tražena (--copy-to).")
        return EXIT_OK
    for destination, digest in reports.copy_reports(run.files, args.copy_to):
        print(f"Kopirano: {destination} (SHA-256 {digest})")
    return EXIT_OK


def _publish_zone_change(
    cfg: LabConfig,
    args: argparse.Namespace,
    change: dns_records.ZoneChange,
    label: str,
    verify_name: str,
    record: str,
) -> int:
    """Shared flow: show, validate, then (with --apply, sudo and confirmation) publish."""
    print(f"Zona: {change.domain} ({change.path})")
    print(f"{label} zapis ({verify_name}): {record}")

    if not change.changed:
        print(f"Nema promjene: {label} zapis je već objavljen u bloku dmarclab.")
        return EXIT_OK

    print(system.unified_diff(change.old_text, change.new_text, str(change.path)))
    dns_records.validate_candidate(change)
    print("named-checkzone: nova zona je ispravna.")

    if not args.apply:
        print("Probni prikaz (dry-run): ništa nije promijenjeno. Za primjenu pokrenite ponovno s --apply.")
        return EXIT_OK
    _require_root("pisanje zone i rndc reload")
    if not system.confirm("Primijeniti ovu izmjenu zone?"):
        print("Odustano: ništa nije promijenjeno.")
        return EXIT_ERROR

    backup = dns_records.apply_zone_change(
        change, Path(str(cfg.backup_dir)), str(cfg.dns_server), verify_name, record
    )
    print(f"{label} zapis je objavljen. Novi serijski broj: {change.new_serial}.")
    print(f"Sigurnosna kopija prethodne zone: {backup}")
    return EXIT_OK


def _require_root(reason: str) -> None:
    if not _running_as_root():
        raise DmarcLabError(f"Ovu naredbu potrebno je pokrenuti sa sudo ({reason}).")


def _running_as_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _print_message(
    label: str,
    message: Message,
    headers: list[auth_results.AuthResultsHeader],
    trusted: frozenset[str],
) -> None:
    print(f"\n=== {label} ===")
    for name in ("From", "To", "Subject", "Date", "Message-ID"):
        print(f"  {name}: {message.get(name, '')}")
    for line in auth_results.format_summary(headers, trusted):
        print(line)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m dmarclab",
        description="Upravljanje SPF, DKIM i DMARC mehanizmima u laboratoriju DMARC-LAB.",
    )
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH,
                        help="putanja do lab.toml (zadano: %(default)s)")
    parser.add_argument("-v", "--verbose", action="store_true", help="detaljniji ispis")
    commands = parser.add_subparsers(dest="command", required=True, metavar="naredba")

    status = commands.add_parser("status", help="stanje ovog stroja, servisa, mreže i DNS zapisa")
    status.set_defaults(func=cmd_status)

    dns = commands.add_parser("dns", help="DNS upiti prema laboratorijskom DNS poslužitelju")
    dns_commands = dns.add_subparsers(dest="dns_command", required=True, metavar="naredba")
    show = dns_commands.add_parser("show", help="prikaži DNS zapis")
    show.add_argument("name", help="DNS ime (za PTR može i IP adresa)")
    show.add_argument("--type", default="A", type=str.upper, choices=dns_records.RECORD_TYPES,
                      help="vrsta zapisa (zadano: A)")
    show.set_defaults(func=cmd_dns_show)

    mail_parser = commands.add_parser("mail", help="slanje, dohvat i analiza poruka")
    mail_commands = mail_parser.add_subparsers(dest="mail_command", required=True, metavar="naredba")

    send = mail_commands.add_parser("send", help="pošalji testnu poruku laboratorijskom poslužitelju")
    send.add_argument("--from", dest="sender", required=True, help="adresa u zaglavlju From")
    send.add_argument("--envelope-from", help="adresa omotnice (MAIL FROM); zadano: ista kao --from")
    send.add_argument("--to", required=True, action="append", help="primatelj (može se navesti više puta)")
    send.add_argument("--server", help="SMTP poslužitelj; zadano: poslužitelj domene prvog primatelja")
    send.add_argument("--subject", default="DMARC lab test", help="predmet poruke")
    send.add_argument("--body", default="Testna poruka laboratorija DMARC-LAB.\n", help="tekst poruke")
    send.set_defaults(func=cmd_mail_send)

    fetch = mail_commands.add_parser("fetch", help="dohvati poruke putem IMAPS-a i prikaži rezultate provjere")
    fetch.add_argument("--user", required=True, help="korisnik iz lab.toml (npr. korisnik)")
    fetch.add_argument("--server", help="IMAP poslužitelj; zadano: poslužitelj na kojem je korisnik")
    fetch.add_argument("--last", type=int, default=5, help="broj posljednjih poruka (zadano: 5)")
    fetch.add_argument("--save", action="store_true", help="spremi rezultate kao JSON u results/")
    fetch.set_defaults(func=cmd_mail_fetch)

    analyze = mail_commands.add_parser("analyze", help="analiziraj spremljenu poruku (.eml)")
    analyze.add_argument("file", type=Path, help="putanja do .eml datoteke")
    analyze.set_defaults(func=cmd_mail_analyze)

    spf = commands.add_parser("spf", help="SPF zapis domene pošiljatelja (samo na Receiveru)")
    spf_commands = spf.add_subparsers(dest="spf_command", required=True, metavar="naredba")
    publish = spf_commands.add_parser("publish", help="objavi SPF zapis u BIND zoni (zadano: samo prikaz izmjene)")
    publish.add_argument("--apply", action="store_true",
                         help="stvarno primijeni izmjenu (potrebni sudo i potvrda)")
    publish.set_defaults(func=cmd_spf_publish)

    dkim_parser = commands.add_parser("dkim", help="DKIM ključ i OpenDKIM (Sender potpisuje, Receiver provjerava)")
    dkim_commands = dkim_parser.add_subparsers(dest="dkim_command", required=True, metavar="naredba")
    keygen = dkim_commands.add_parser(
        "keygen", help="stvori 2048-bitni DKIM ključ (samo Sender, sudo; zadano: samo prikaz)")
    keygen.add_argument("--apply", action="store_true", help="stvarno stvori ključ (potrebna potvrda)")
    keygen.set_defaults(func=cmd_dkim_keygen)

    export = dkim_commands.add_parser(
        "export", help="spremi javni DKIM zapis u zajedničku mapu (samo Sender, sudo)")
    export.add_argument("--out", type=Path,
                        help="izlazna datoteka (zadano: results/dkim-<selektor>.<domena>.txt)")
    export.set_defaults(func=cmd_dkim_export)

    configure = dkim_commands.add_parser(
        "configure", help="konfiguriraj i pokreni opendkim za ulogu ovog stroja (sudo; zadano: samo prikaz)")
    configure.add_argument("--apply", action="store_true",
                           help="stvarno primijeni izmjenu i pokreni opendkim (potrebna potvrda)")
    configure.add_argument("--remove-ar", action="store_true",
                           help="samo Receiver: uklanjaj dolazna Authentication-Results zaglavlja s imenom "
                                "Receivera (RemoveARFrom, RemoveARAll); tek nakon osnovnog mjerenja S7")
    configure.set_defaults(func=cmd_dkim_configure)

    dkim_publish = dkim_commands.add_parser(
        "publish", help="objavi javni DKIM ključ u BIND zoni (samo Receiver; zadano: samo prikaz izmjene)")
    dkim_publish.add_argument("--file", type=Path, required=True,
                              help="datoteka s javnim ključem (izlaz naredbe 'dkim export' na Senderu)")
    dkim_publish.add_argument("--apply", action="store_true",
                              help="stvarno primijeni izmjenu (potrebni sudo i potvrda)")
    dkim_publish.set_defaults(func=cmd_dkim_publish)

    dmarc_parser = commands.add_parser("dmarc", help="DMARC zapis i OpenDMARC (samo na Receiveru)")
    dmarc_commands = dmarc_parser.add_subparsers(dest="dmarc_command", required=True, metavar="naredba")
    dmarc_publish = dmarc_commands.add_parser(
        "publish", help="objavi ili promijeni DMARC zapis u BIND zoni (zadano: samo prikaz izmjene)")
    dmarc_publish.add_argument("--policy", required=True, choices=dns_records.DMARC_POLICIES,
                               help="politika p= (none, quarantine ili reject)")
    dmarc_publish.add_argument("--alignment", default="r", choices=dns_records.DMARC_ALIGNMENTS,
                               help="usklađivanje adkim= i aspf=: r (relaxed, zadano) ili s (strict)")
    dmarc_publish.add_argument("--apply", action="store_true",
                               help="stvarno primijeni izmjenu (potrebni sudo i potvrda)")
    dmarc_publish.set_defaults(func=cmd_dmarc_publish)

    dmarc_configure = dmarc_commands.add_parser(
        "configure", help="konfiguriraj i pokreni OpenDMARC (samo Receiver; zadano: samo prikaz izmjene)")
    dmarc_configure.add_argument("--apply", action="store_true",
                                 help="stvarno primijeni izmjenu i pokreni opendmarc (potrebni sudo i potvrda)")
    dmarc_configure.set_defaults(func=cmd_dmarc_configure)

    db_setup = dmarc_commands.add_parser(
        "db-setup", help="stvori MariaDB bazu i korisnika opendmarc iz sheme paketa (samo Receiver, sudo; "
                         "zadano: samo provjera)")
    db_setup.add_argument("--apply", action="store_true", help="stvarno stvori bazu i korisnika (potrebna potvrda)")
    db_setup.set_defaults(func=cmd_dmarc_db_setup)

    dmarc_import = dmarc_commands.add_parser(
        "import", help="uvezi arhivirani OpenDMARC HistoryFile u bazu preko opendmarc-import (samo Receiver, "
                       "sudo; zadano: samo provjera)")
    dmarc_import.add_argument("archive", type=Path,
                              help=f"arhiva izravno u {dmarc.HISTORY_DIR} (npr. opendmarc.dat.OLD.6073); "
                                   "ostaje nepromijenjena")
    dmarc_import.add_argument("--series", required=True, help="naziv serije mjerenja, npr. none-r-0")
    dmarc_import.add_argument("--apply", action="store_true", help="stvarno uvezi (potrebna potvrda)")
    dmarc_import.set_defaults(func=cmd_dmarc_import)

    dmarc_report = dmarc_commands.add_parser(
        "report", help="izradi agregirane XML izvještaje s opendmarc-reports --test, bez slanja (samo Receiver, "
                       "sudo; zadano: samo prikaz)")
    dmarc_report.add_argument("--series", required=True, help="naziv serije mjerenja, npr. none-r-0")
    dmarc_report.add_argument("--interval", required=True, type=int,
                              help="razdoblje izvještaja u sekundama (opendmarc-reports --interval); obavezno")
    dmarc_report.add_argument("--copy-to", type=Path,
                              help="apsolutna mapa za kopiju provjerenih datoteka, npr. "
                                   "/mnt/dmarc/results/reports/none-r-0")
    dmarc_report.add_argument("--apply", action="store_true",
                              help="stvarno pokreni opendmarc-reports --test (potrebna potvrda)")
    dmarc_report.set_defaults(func=cmd_dmarc_report)

    postfix_parser = commands.add_parser("postfix", help="povezivanje Postfixa s milterima (Sender i Receiver)")
    postfix_commands = postfix_parser.add_subparsers(dest="postfix_command", required=True, metavar="naredba")
    milter = postfix_commands.add_parser(
        "milter", help="poveži Postfix s milterima ove uloge: Sender OpenDKIM, Receiver OpenDKIM pa OpenDMARC (zadano: samo prikaz izmjene)")
    milter.add_argument("--apply", action="store_true",
                        help="stvarno primijeni izmjenu (potrebni sudo i potvrda)")
    milter.set_defaults(func=cmd_postfix_milter)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )
    try:
        cfg = load_config(args.config)
        return args.func(cfg, args)
    except DmarcLabError as exc:
        print(f"Greška: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("\nPrekinuto.", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
