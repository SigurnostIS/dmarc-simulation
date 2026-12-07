"""Command-line interface: python3 -m dmarclab <naredba> ..."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from . import dns_records, system
from .config import DEFAULT_CONFIG_PATH, DmarcLabError, LabConfig, load_config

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
