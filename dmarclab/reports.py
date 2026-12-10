"""MariaDB database and DMARC aggregate reports with the OpenDMARC package tools (Receiver only).

dmarclab does not build reports itself. The package's own schema and tools
do the work (opendmarc-import, opendmarc-reports); this module only checks
their preconditions, hands them the database password safely and checks
their results.

The password lives only in PASSWORD_FILE (root:root 600). It reaches
MariaDB through stdin and the package tools through their environment
variable OPENDMARC_PASSWORD; it is never put into process arguments,
printed or logged. Read-only database queries run as the MariaDB root user
over the local socket, which needs no password.

opendmarc-importstats is never used: after a successful import it deletes
the HistoryFile archive it imported.
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from . import system
from .config import DmarcLabError

PASSWORD_FILE = Path("/root/.opendmarc-db")
PASSWORD_PATTERN = re.compile(r"[0-9a-f]{48}")
PASSWORD_ENV = "OPENDMARC_PASSWORD"
DB_NAME = "opendmarc"
DB_USER = "opendmarc"
DB_HOST = "localhost"
MARIADB_SERVICE = "mariadb"
REDACTED = "***"


class ReportsError(DmarcLabError):
    """The database or the report tools are not in a safe state for the requested step."""


def password_file_problems(info: os.stat_result) -> list[str]:
    """What is wrong with the password file's metadata (from lstat); empty if nothing."""
    problems = []
    if not stat.S_ISREG(info.st_mode):
        problems.append("nije obična datoteka (simbolička poveznica ili nešto drugo)")
    if (info.st_uid, info.st_gid) != (0, 0):
        problems.append(f"vlasnik je {info.st_uid}:{info.st_gid}, a mora biti root:root")
    if stat.S_IMODE(info.st_mode) != 0o600:
        problems.append(f"dozvole su {stat.S_IMODE(info.st_mode):03o}, a moraju biti 600")
    return problems


def read_db_password(path: Path = PASSWORD_FILE) -> str:
    """Return the database password after checking the file; the value is never part of an error."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise ReportsError(f"{path} ne postoji. Najprije pokrenite: sudo python3 -B -m dmarclab dmarc db-setup") \
            from None
    except OSError as exc:
        raise ReportsError(f"{path} nije moguće provjeriti ({exc.strerror}).") from None
    problems = password_file_problems(info)
    if problems:
        raise ReportsError(f"{path} nije sigurna datoteka s lozinkom: " + "; ".join(problems) + ".")
    try:
        text = path.read_text(encoding="ascii")
    except (OSError, UnicodeError):
        raise ReportsError(f"{path} nije moguće pročitati kao ASCII tekst.") from None
    password = text[:-1] if text.endswith("\n") else text
    if not PASSWORD_PATTERN.fullmatch(password):
        raise ReportsError(f"{path} nema očekivani oblik (48 heksadecimalnih znakova); sadržaj se ne ispisuje.")
    return password


def redact(text: str, secret: str | None) -> str:
    """Hide `secret` in text that a tool printed, in case it ever echoes it."""
    return text.replace(secret, REDACTED) if secret else text


def tool_environment(password: str) -> dict[str, str]:
    """Environment for the OpenDMARC Perl tools: the password plus explicit database settings.

    The tools fall back to the documented default password "opendmarc" when
    OPENDMARC_PASSWORD is missing, so it is always set here; the other
    values are set too, so that a stray variable in root's environment
    cannot point the tools at another database.
    """
    return {
        PASSWORD_ENV: password,
        "OPENDMARC_DBHOST": DB_HOST,
        "OPENDMARC_DB": DB_NAME,
        "OPENDMARC_USER": DB_USER,
        "OPENDMARC_PORT": "3306",
    }


def root_query(sql: str, secret: str | None = None, timeout: float = 60) -> list[tuple[str, ...]]:
    """Run SQL as the MariaDB root user (local socket, no password) and return the rows.

    The SQL goes through stdin, never through the arguments. `secret`, if
    the SQL contains one, is removed from any error text.
    """
    result = system.run(["mariadb", "--batch", "--skip-column-names"], timeout=timeout, input=sql)
    if result.returncode != 0:
        detail = redact((result.stderr or result.stdout).strip(), secret)
        raise ReportsError(f"MariaDB naredba nije uspjela: {detail}")
    return [tuple(line.split("\t")) for line in result.stdout.splitlines() if line]


@dataclass(frozen=True)
class DbState:
    database_exists: bool
    user_exists: bool
    tables: tuple[str, ...]


def db_state() -> DbState:
    """Does the opendmarc database (with which tables) and user exist? Read-only."""
    rows = root_query(
        f"SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = '{DB_NAME}';\n"
        f"SELECT COUNT(*) FROM mysql.user WHERE User = '{DB_USER}';\n"
    )
    if len(rows) != 2:
        raise ReportsError(f"Neočekivan odgovor MariaDB-a pri provjeri baze: {rows!r}")
    database_exists, user_exists = rows[0][0] != "0", rows[1][0] != "0"
    tables: tuple[str, ...] = ()
    if database_exists:
        tables = tuple(row[0] for row in root_query(f"SHOW TABLES FROM `{DB_NAME}`;"))
    return DbState(database_exists, user_exists, tables)


def require_mariadb() -> None:
    active, _ = system.service_state(MARIADB_SERVICE)
    if active != "active":
        raise ReportsError(f"Servis {MARIADB_SERVICE} nije aktivan ({active}).")
