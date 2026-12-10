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

import gzip
import hashlib
import io
import ipaddress
import os
import re
import secrets
import stat
import tempfile
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import IO
from xml.etree import ElementTree

from . import system
from .config import LAB_DOMAINS, LAB_NETWORK, DmarcLabError
from .dmarc import HISTORY_DIR, HISTORY_FILE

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


# --- Importing an archived HistoryFile -----------------------------------------------------------

LIVE_HISTORY_FILE = HISTORY_FILE
ARCHIVE_DIR = HISTORY_DIR / "archive"
LEDGER_FILE = ARCHIVE_DIR / "imported.txt"
SERIES_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
JOB_ID = re.compile(r"[A-Za-z0-9]{1,128}")
IMPORT_TIMEOUT = 600


def check_series(name: str) -> str:
    if not SERIES_NAME.fullmatch(name):
        raise ReportsError(f"Naziv serije '{name}' nije dopušten: mala slova, brojke i '-', do 40 znakova.")
    return name


@dataclass(frozen=True)
class HistoryArchive:
    path: Path
    sha256: str
    size: int
    jobs: tuple[str, ...]


def read_archive(path: Path, history_dir: Path = HISTORY_DIR) -> HistoryArchive:
    """Read an archived HistoryFile without changing it; refuse anything but a plain archive file.

    Only a regular file directly in the OpenDMARC folder is accepted, and
    never the live HistoryFile, which OpenDMARC may be writing to.
    """
    if path.parent != history_dir or path.name == LIVE_HISTORY_FILE.name:
        raise ReportsError(f"Arhiva mora biti datoteka izravno u {history_dir} (ne živi {LIVE_HISTORY_FILE.name}).")
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise ReportsError(f"{path} nije obična datoteka (simbolička poveznica ili nešto drugo).")
        data = path.read_bytes()
    except OSError as exc:
        raise ReportsError(f"Arhivu {path} nije moguće pročitati ({exc.strerror}).") from None
    jobs = tuple(line[4:].strip() for line in data.decode("ascii", "replace").splitlines() if line.startswith("job "))
    if not jobs:
        raise ReportsError(f"{path} ne sadrži nijedan zapis 'job'; to nije OpenDMARC HistoryFile.")
    bad = [job for job in jobs if not JOB_ID.fullmatch(job)]
    if bad:
        raise ReportsError(f"{path}: neočekivane oznake poruka (job): {', '.join(bad[:5])}")
    if len(set(jobs)) != len(jobs):
        raise ReportsError(f"{path}: ista oznaka poruke (job) pojavljuje se više puta; uvoz se odbija.")
    return HistoryArchive(path, hashlib.sha256(data).hexdigest(), len(data), jobs)


def read_ledger(path: Path = LEDGER_FILE) -> dict[str, str]:
    """SHA-256 -> series of every archive dmarclab has imported (empty if none yet)."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeError) as exc:
        raise ReportsError(f"Popis uvezenih arhiva {path} nije moguće pročitati ({exc}).") from None
    ledger = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 2 or not re.fullmatch(r"[0-9a-f]{64}", fields[0]):
            raise ReportsError(f"{path} ima neočekivan redak: {line!r}")
        ledger[fields[0]] = fields[1]
    return ledger


@dataclass(frozen=True)
class ImportPlan:
    archive: HistoryArchive
    series: str
    copy_path: Path
    copy_exists: bool
    messages_before: int


def plan_import(archive: HistoryArchive, series: str, archive_dir: Path = ARCHIVE_DIR,
                ledger_file: Path = LEDGER_FILE) -> ImportPlan:
    """Check that the archive can be imported exactly once; nothing is changed.

    Three independent guards against a double import, because the
    behaviour of opendmarc-import with rows that already exist is NOT
    verified (the UNIQUE KEY on messages alone is not relied on):
    the ledger of imported SHA-256 values, the job IDs already in the
    database, and the series copy that must be new or byte-identical.
    """
    check_series(series)
    ledger = read_ledger(ledger_file)
    if archive.sha256 in ledger:
        raise ReportsError(f"Arhiva {archive.path} (SHA-256 {archive.sha256}) već je uvezena kao serija "
                           f"'{ledger[archive.sha256]}'. Ponovni uvoz udvostručio bi podatke.")
    if series in ledger.values():
        raise ReportsError(f"Serija '{series}' već postoji u {ledger_file}; odaberite drugi naziv.")
    copy_path = archive_dir / f"{series}.dat"
    copy_exists = os.path.lexists(copy_path)
    if copy_exists:
        if not copy_path.is_file() or copy_path.is_symlink() or \
                hashlib.sha256(copy_path.read_bytes()).hexdigest() != archive.sha256:
            raise ReportsError(f"{copy_path} već postoji i nije ista arhiva; ništa se ne prepisuje.")
    state = db_state()
    if not state.database_exists or "messages" not in state.tables:
        raise ReportsError(f"Baza {DB_NAME} ne postoji ili nema tablicu messages. Najprije: dmarc db-setup")
    found = root_query(f"SELECT DISTINCT jobid FROM `{DB_NAME}`.messages WHERE jobid IN ("
                       + ", ".join(f"'{job}'" for job in archive.jobs) + ");\n")
    if found:
        raise ReportsError("U bazi već postoje poruke s istim oznakama (job): "
                           + ", ".join(row[0] for row in found) + ". Uvoz se odbija.")
    return ImportPlan(archive, series, copy_path, copy_exists, message_count())


def message_count() -> int:
    return int(root_query(f"SELECT COUNT(*) FROM `{DB_NAME}`.messages;\n")[0][0])


def ensure_private_dir(path: Path) -> None:
    """Create `path` as root:root 700, or accept it only if it already is a safe directory."""
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    except OSError as exc:
        raise ReportsError(f"Mapu {path} nije moguće stvoriti ({exc.strerror}).") from None
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or (info.st_uid, info.st_gid) != (0, 0) or info.st_mode & 0o077:
        raise ReportsError(f"{path} mora biti mapa root:root bez prava za grupu i ostale (700).")


@dataclass(frozen=True)
class ImportResult:
    copy_path: Path
    messages_before: int
    messages_after: int
    output: str


def apply_import(plan: ImportPlan, archive_dir: Path = ARCHIVE_DIR, ledger_file: Path = LEDGER_FILE) -> ImportResult:
    """Copy the archive, import the copy with opendmarc-import and check the row count.

    The original archive is only read. The copy is root:root 600 and is
    compared with the original's SHA-256 before it is imported. The ledger
    is written only after the count matched; a partial import still blocks a
    retry, because its job IDs are then in the database.
    """
    original = plan.archive.path.read_bytes()
    if hashlib.sha256(original).hexdigest() != plan.archive.sha256:
        raise ReportsError(f"{plan.archive.path} se promijenila od provjere; ništa nije uvezeno.")
    ensure_private_dir(archive_dir)
    if not plan.copy_exists:
        system.create_file(plan.copy_path, original, 0o600)
    if hashlib.sha256(plan.copy_path.read_bytes()).hexdigest() != plan.archive.sha256:
        raise ReportsError(f"Kopija {plan.copy_path} ne odgovara izvorniku; ništa nije uvezeno.")

    password = read_db_password()
    before = message_count()
    if before != plan.messages_before:
        raise ReportsError(f"Broj poruka u bazi promijenio se od provjere ({plan.messages_before} -> {before}); "
                           "ništa nije uvezeno.")
    result = system.run(["opendmarc-import", "--verbose", f"--input={plan.copy_path}"],
                        timeout=IMPORT_TIMEOUT, env=tool_environment(password))
    output = redact((result.stdout + result.stderr).strip(), password)
    after = message_count()
    if result.returncode != 0:
        raise ReportsError(f"opendmarc-import je završio s kodom {result.returncode} ({after - before} novih "
                           f"poruka u bazi):\n{output}")
    expected = len(plan.archive.jobs)
    if after - before != expected:
        raise ReportsError(f"opendmarc-import je dodao {after - before} poruka, a arhiva ima {expected} zapisa. "
                           f"Serija nije upisana kao uvezena; provjerite bazu ručno.\n{output}")
    with ledger_file.open("a", encoding="utf-8") as ledger:
        os.chmod(ledger_file, 0o600)
        ledger.write(f"{plan.archive.sha256} {plan.series} {plan.archive.path} {plan.copy_path}\n")
    if hashlib.sha256(plan.archive.path.read_bytes()).hexdigest() != plan.archive.sha256:
        raise ReportsError(f"UPOZORENJE: {plan.archive.path} se promijenila tijekom uvoza.")
    return ImportResult(plan.copy_path, before, after, output)


# --- Aggregate reports in test mode --------------------------------------------------------------

REPORTS_DIR = HISTORY_DIR / "reports"
# --test: per the package script's usage text "don't send reports (implies --keepfiles --noupdate)".
REPORT_COMMAND = ("opendmarc-reports", "--test", "--verbose", "--utc")
REPORT_TIMEOUT = 300
MIN_INTERVAL = 60
MAX_INTERVAL = 366 * 86400
MAX_REPORT_BYTES = 20 * 1024 * 1024
DOMAIN_TAGS = frozenset({"domain", "header_from", "envelope_from", "envelope_to", "org_name"})


@dataclass(frozen=True)
class DbSummary:
    messages: int
    first: str
    last: str
    requests: tuple[tuple[str, ...], ...]       # (domain, reporting URI, lastsent)


def db_summary() -> DbSummary:
    """What opendmarc-reports will work from: message count and dates, report requests. Read-only."""
    rows = root_query(
        f"SELECT COUNT(*), IFNULL(MIN(date), '-'), IFNULL(MAX(date), '-') FROM `{DB_NAME}`.messages;\n"
        f"SELECT d.name, r.repuri, r.lastsent FROM `{DB_NAME}`.requests r "
        f"JOIN `{DB_NAME}`.domains d ON d.id = r.domain ORDER BY d.name;\n"
    )
    if not rows or len(rows[0]) != 3:
        raise ReportsError(f"Neočekivan odgovor MariaDB-a pri pregledu baze: {rows[:1]!r}")
    count, first, last = rows[0]
    return DbSummary(int(count), first, last, tuple(rows[1:]))


def check_interval(seconds: int) -> int:
    if not MIN_INTERVAL <= seconds <= MAX_INTERVAL:
        raise ReportsError(f"--interval mora biti između {MIN_INTERVAL} i {MAX_INTERVAL} sekundi.")
    return seconds


def report_command(interval: int) -> list[str]:
    return [*REPORT_COMMAND, f"--interval={check_interval(interval)}"]


@dataclass(frozen=True)
class ReportRun:
    folder: Path
    files: tuple[Path, ...]
    output: str


def run_test_reports(series: str, interval: int, reports_dir: Path = REPORTS_DIR,
                     now: datetime | None = None) -> ReportRun:
    """Run opendmarc-reports --test in a new folder and check that the database did not change.

    Each run gets its own folder (<series>/<UTC time>), so earlier XML files
    are never overwritten. The report requests (including lastsent) and the
    message count are compared before and after: --test is documented to
    imply --noupdate, but that is checked here rather than assumed.
    """
    check_series(series)
    args = report_command(interval)
    password = read_db_password()
    ensure_private_dir(reports_dir)
    ensure_private_dir(reports_dir / series)
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    folder = reports_dir / series / stamp
    try:
        folder.mkdir(mode=0o700)
    except OSError as exc:
        raise ReportsError(f"Mapu {folder} nije moguće stvoriti ({exc.strerror}).") from None
    before = db_summary()
    result = system.run(args, timeout=REPORT_TIMEOUT, env=tool_environment(password), cwd=folder)
    output = redact((result.stdout + result.stderr).strip(), password)
    after = db_summary()
    files = tuple(sorted(path for path in folder.iterdir()))
    if result.returncode != 0:
        raise ReportsError(f"opendmarc-reports je završio s kodom {result.returncode}; datoteke ostaju u "
                           f"{folder}:\n{output}")
    if (before.messages, before.requests) != (after.messages, after.requests):
        raise ReportsError(f"opendmarc-reports --test je promijenio bazu (poruke ili lastsent); to NIJE "
                           f"očekivano. Datoteke ostaju u {folder}:\n{output}")
    return ReportRun(folder, files, output)


def lab_domain(name: str) -> bool:
    name = name.strip().lower().rstrip(".")
    return any(name == domain or name.endswith("." + domain) for domain in LAB_DOMAINS)


def xml_problems(label: str, data: bytes) -> list[str]:
    """Is this aggregate report XML limited to lab domains and lab addresses? Empty list if so.

    This is not a DMARC report parser: it only makes sure that nothing but
    synthetic lab data can be uploaded to dmarcian by hand.
    """
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        return [f"{label}: sadrži DOCTYPE/ENTITY, što izvještaj ne treba; odbijeno"]
    try:
        root = ElementTree.fromstring(data)
    except ElementTree.ParseError as exc:
        return [f"{label}: XML nije ispravan ({exc})"]
    if _local(root.tag) != "feedback":
        return [f"{label}: korijenski element je '{_local(root.tag)}', a ne 'feedback'"]
    problems = []
    for element in root.iter():
        tag, text = _local(element.tag), (element.text or "").strip()
        if not text:
            continue
        if tag in DOMAIN_TAGS and not lab_domain(text):
            problems.append(f"{label}: <{tag}> {text} nije laboratorijska domena")
        elif tag == "email" and not lab_domain(text.removeprefix("mailto:").rpartition("@")[2]):
            problems.append(f"{label}: <email> {text} nije adresa u laboratorijskoj domeni")
        elif tag == "source_ip" and not _lab_ip(text):
            problems.append(f"{label}: <source_ip> {text} nije u mreži {LAB_NETWORK}")
    return problems


def _local(tag: str) -> str:
    return tag.rpartition("}")[2]


def _lab_ip(text: str) -> bool:
    try:
        return ipaddress.ip_address(text) in LAB_NETWORK
    except ValueError:
        return False


def report_file_problems(path: Path) -> list[str]:
    """Check one file made by opendmarc-reports: plain, gzip or zip XML; anything else is refused."""
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            return [f"{path.name}: nije obična datoteka"]
        if info.st_size > MAX_REPORT_BYTES:
            return [f"{path.name}: veća od {MAX_REPORT_BYTES} bajtova"]
        data = path.read_bytes()
    except OSError as exc:
        return [f"{path.name}: nije moguće pročitati ({exc.strerror})"]
    name = path.name.lower()
    try:
        if name.endswith(".xml"):
            documents = [(path.name, data)]
        elif name.endswith(".gz"):
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as handle:
                documents = [(path.name, _limited_read(handle))]
        elif name.endswith(".zip"):
            documents = []
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for member in archive.infolist():
                    if not member.filename.lower().endswith(".xml") or member.file_size > MAX_REPORT_BYTES:
                        return [f"{path.name}: neočekivan sadržaj ZIP-a ({member.filename})"]
                    with archive.open(member) as handle:
                        documents.append((f"{path.name}:{member.filename}", _limited_read(handle)))
            if not documents:
                return [f"{path.name}: ZIP je prazan"]
        else:
            return [f"{path.name}: nepoznata vrsta datoteke (očekuje se .xml, .gz ili .zip)"]
    except (OSError, EOFError, zipfile.BadZipFile, ReportsError) as exc:
        return [f"{path.name}: nije moguće raspakirati ({exc})"]
    return [problem for label, document in documents for problem in xml_problems(label, document)]


def _limited_read(handle: IO[bytes]) -> bytes:
    data = handle.read(MAX_REPORT_BYTES + 1)
    if len(data) > MAX_REPORT_BYTES:
        raise ReportsError(f"raspakirano veće od {MAX_REPORT_BYTES} bajtova")
    return data


def copy_reports(files: tuple[Path, ...], target: Path) -> list[tuple[Path, str]]:
    """Copy checked report files to `target` byte for byte; never overwrite, never touch the originals."""
    if not target.is_absolute():
        raise ReportsError(f"--copy-to mora biti apsolutna putanja: {target}")
    existing = [str(target / source.name) for source in files if os.path.lexists(target / source.name)]
    if existing:
        raise ReportsError(f"Već postoji: {', '.join(existing)}; ništa nije kopirano ni prepisano.")
    target.mkdir(parents=True, exist_ok=True)
    copied = []
    for source in files:
        data = source.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        destination = target / source.name
        try:
            with destination.open("xb") as handle:
                handle.write(data)
        except FileExistsError:
            raise ReportsError(f"{destination} već postoji; ništa se ne prepisuje.") from None
        if hashlib.sha256(destination.read_bytes()).hexdigest() != digest:
            raise ReportsError(f"Kopija {destination} ne odgovara izvorniku {source}.")
        copied.append((destination, digest))
    return copied
