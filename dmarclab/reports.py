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

import hashlib
import os
import re
import secrets
import stat
import tempfile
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
SCHEMA_FILE = Path("/usr/share/dbconfig-common/data/opendmarc/install/mysql")
SCHEMA_MARKER = f"CREATE DATABASE IF NOT EXISTS {DB_NAME};"
# Tables of the package schema that opendmarc-import and opendmarc-reports use.
REQUIRED_TABLES = frozenset({"domains", "ipaddr", "messages", "reporters", "requests", "signatures"})
TABLE_NAME = re.compile(r"[a-z_]+")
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


@dataclass(frozen=True)
class SetupPlan:
    schema_path: Path
    schema_text: str
    schema_sha256: str
    password_file: Path
    password_file_exists: bool


def plan_db_setup(schema_path: Path = SCHEMA_FILE, password_file: Path = PASSWORD_FILE) -> SetupPlan:
    """Check that the database can be set up from scratch; nothing is changed.

    An existing opendmarc database or user is refused, not reused or
    repaired: what it holds and who made it must be agreed on first. An
    existing password file is reused only if it passes read_db_password().
    """
    require_mariadb()
    try:
        info = schema_path.lstat()
        schema_text = schema_path.read_text(encoding="utf-8") if stat.S_ISREG(info.st_mode) else ""
    except (OSError, UnicodeError) as exc:
        raise ReportsError(f"Shemu paketa {schema_path} nije moguće pročitati ({exc}).") from None
    if SCHEMA_MARKER not in schema_text:
        raise ReportsError(f"{schema_path} nije očekivana shema paketa (nema '{SCHEMA_MARKER}').")
    state = db_state()
    existing = [what for what, exists in ((f"baza {DB_NAME}", state.database_exists),
                                          (f"korisnik {DB_USER}", state.user_exists)) if exists]
    if existing:
        raise ReportsError(
            f"MariaDB: {' i '.join(existing)} već postoji. dmarclab ih ne mijenja, ne briše i ne koristi "
            "ponovno; dogovorite se što s njima prije nastavka."
        )
    password_file_exists = os.path.lexists(password_file)
    if password_file_exists:
        read_db_password(password_file)              # must be safe and well-formed to be reused
    return SetupPlan(schema_path, schema_text, hashlib.sha256(schema_text.encode()).hexdigest(),
                     password_file, password_file_exists)


def create_user_sql(password: str) -> str:
    """SQL that creates the database user; it contains the password, so it only ever goes to stdin."""
    if not PASSWORD_PATTERN.fullmatch(password):
        raise ReportsError("Lozinka nema očekivani oblik; korisnik nije stvoren.")
    return (f"CREATE USER '{DB_USER}'@'{DB_HOST}' IDENTIFIED BY '{password}';\n"
            f"GRANT ALL ON `{DB_NAME}`.* TO '{DB_USER}'@'{DB_HOST}';\n")


def apply_db_setup(plan: SetupPlan) -> tuple[str, ...]:
    """Create the password file (if missing), the schema and the user; return the tables.

    The database and the user did not exist when the plan was made, so on
    any failure everything that exists afterwards was made by this run:
    rollback_db_setup() removes the user, the database if it is still
    empty, and the password file only if this run created it.
    """
    created: system.CreatedFile | None = None
    password: str | None = None
    try:
        if not plan.password_file_exists:
            content = (secrets.token_hex(24) + "\n").encode("ascii")
            created = system.create_file(plan.password_file, content, 0o600)
        password = read_db_password(plan.password_file)
        root_query(plan.schema_text, timeout=120)
        root_query(create_user_sql(password), secret=password)
        tables = user_tables(password)
        missing = sorted(REQUIRED_TABLES - set(tables))
        if missing:
            raise ReportsError(f"Nakon učitavanja sheme nedostaju tablice: {', '.join(missing)}")
        return tables
    except BaseException as exc:
        leftovers = rollback_db_setup(created)
        message = ("Vraćanje nije potpuno; ručno provjerite:\n- " + "\n- ".join(leftovers) if leftovers
                   else "Sve što je ovo pokretanje stvorilo je uklonjeno.")
        if not isinstance(exc, Exception):
            exc.add_note(message)
            raise
        raise ReportsError(f"Priprema baze nije uspjela: {redact(str(exc), password)}\n{message}") from None


def user_tables(password: str) -> tuple[str, ...]:
    """Log in as the opendmarc user (as the package tools will) and list the tables.

    The password goes into a client option file in a private temporary
    folder (700, file 600) that is removed right after, not into arguments.
    """
    with tempfile.TemporaryDirectory(prefix="dmarclab-") as folder:
        options = Path(folder) / "client.cnf"
        system.create_file(options, f"[client]\nuser={DB_USER}\npassword={password}\n".encode("ascii"), 0o600)
        result = system.run(["mariadb", f"--defaults-extra-file={options}", f"--host={DB_HOST}",
                             "--batch", "--skip-column-names", DB_NAME], input="SHOW TABLES;\n")
    if result.returncode != 0:
        detail = redact((result.stderr or result.stdout).strip(), password)
        raise ReportsError(f"Prijava kao {DB_USER} nije uspjela: {detail}")
    return tuple(line for line in result.stdout.splitlines() if line)


def rollback_db_setup(created: system.CreatedFile | None) -> list[str]:
    """Undo a failed apply_db_setup(); return what is left to do by hand (empty if nothing).

    Every step is attempted. A database that already holds rows is never
    dropped: something other than this run must have written them.
    """
    leftovers: list[str] = []
    try:
        state = db_state()
    except DmarcLabError as exc:
        state = None
        leftovers.append(f"stanje baze i korisnika nije moguće provjeriti ({exc})")
    if state is not None and state.user_exists:
        try:
            root_query(f"DROP USER '{DB_USER}'@'{DB_HOST}';")
        except DmarcLabError as exc:
            leftovers.append(f"korisnik {DB_USER} nije uklonjen ({exc})")
    if state is not None and state.database_exists:
        leftovers += _drop_empty_database(state.tables)
    if created is not None:
        try:
            system.remove_created_file(created)
        except (DmarcLabError, OSError) as exc:
            leftovers.append(f"{created.path} nije uklonjena ({exc})")
    return leftovers


def _drop_empty_database(tables: tuple[str, ...]) -> list[str]:
    try:
        if not all(TABLE_NAME.fullmatch(table) for table in tables):
            raise ReportsError(f"neočekivana imena tablica: {', '.join(tables)}")
        counts = root_query("".join(f"SELECT COUNT(*) FROM `{DB_NAME}`.`{t}`;\n" for t in tables)) if tables else []
        if any(row[0] != "0" for row in counts):
            return [f"baza {DB_NAME} sadrži podatke, pa nije obrisana"]
        root_query(f"DROP DATABASE `{DB_NAME}`;")
    except DmarcLabError as exc:
        return [f"baza {DB_NAME} nije uklonjena ({exc})"]
    return []
