import os
import stat
from datetime import datetime, timezone
from pathlib import Path

import pytest

from dmarclab import reports, system

# A made-up value in the password's format; no real lab password is ever used in tests.
FAKE_PASSWORD = "0123456789abcdef" * 3


def fake_stat(mode=stat.S_IFREG | 0o600, uid=0, gid=0):
    return os.stat_result((mode, 1, 1, 1, uid, gid, 49, 0, 0, 0))


def test_password_file_metadata_accepts_only_a_root_600_regular_file():
    assert reports.password_file_problems(fake_stat()) == []


@pytest.mark.parametrize("info, expected", [
    (fake_stat(mode=stat.S_IFLNK | 0o777), "simbolička poveznica"),
    (fake_stat(mode=stat.S_IFREG | 0o644), "dozvole su 644"),
    (fake_stat(mode=stat.S_IFREG | 0o640), "dozvole su 640"),
    (fake_stat(uid=1000), "vlasnik je 1000:0"),
    (fake_stat(gid=1000), "vlasnik je 0:1000"),
])
def test_password_file_metadata_refuses_unsafe_files(info, expected):
    assert any(expected in problem for problem in reports.password_file_problems(info))


@pytest.fixture
def safe_metadata(monkeypatch):
    """Real files on the Windows test host cannot be root:root 600; the metadata check is tested above."""
    monkeypatch.setattr(reports, "password_file_problems", lambda info: [])


@pytest.mark.parametrize("content", [FAKE_PASSWORD, FAKE_PASSWORD + "\n"])
def test_read_db_password_returns_the_value(tmp_path, safe_metadata, content):
    path = tmp_path / "opendmarc-db"
    path.write_bytes(content.encode())
    assert reports.read_db_password(path) == FAKE_PASSWORD


@pytest.mark.parametrize("content", [
    b"", b"kratko\n", FAKE_PASSWORD.upper().encode(), (FAKE_PASSWORD + "\n\n").encode(),
    (FAKE_PASSWORD + "'; DROP DATABASE x; --").encode(), "č".encode() * 48,
])
def test_read_db_password_refuses_unexpected_content_without_showing_it(tmp_path, safe_metadata, content):
    path = tmp_path / "opendmarc-db"
    path.write_bytes(content)
    with pytest.raises(reports.ReportsError) as error:
        reports.read_db_password(path)
    text = content.decode("utf-8", "replace").strip()
    assert not text or text not in str(error.value)


def test_read_db_password_refuses_unsafe_metadata_before_reading(tmp_path, monkeypatch):
    path = tmp_path / "opendmarc-db"
    path.write_text(FAKE_PASSWORD)
    monkeypatch.setattr(reports, "password_file_problems", lambda info: ["dozvole su 644, a moraju biti 600"])
    with pytest.raises(reports.ReportsError, match="644") as error:
        reports.read_db_password(path)
    assert FAKE_PASSWORD not in str(error.value)


def test_read_db_password_reports_a_missing_file(tmp_path):
    with pytest.raises(reports.ReportsError, match="db-setup"):
        reports.read_db_password(tmp_path / "nema")


def test_redact_hides_the_secret():
    assert reports.redact(f"near '{FAKE_PASSWORD}'", FAKE_PASSWORD) == "near '***'"
    assert reports.redact("ništa", None) == "ništa"


def test_tool_environment_always_sets_the_password_and_the_database():
    env = reports.tool_environment(FAKE_PASSWORD)
    assert env["OPENDMARC_PASSWORD"] == FAKE_PASSWORD
    assert (env["OPENDMARC_DB"], env["OPENDMARC_USER"], env["OPENDMARC_DBHOST"]) == ("opendmarc", "opendmarc",
                                                                                     "localhost")


class FakeMariadb:
    """Stands in for system.run(['mariadb', ...]): records the SQL, answers from a list."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []

    def __call__(self, args, timeout=15, *, input=None, env=None, cwd=None):
        self.calls.append((tuple(args), input, env))
        returncode, stdout, stderr = self.answers.pop(0)
        return system.CommandResult(tuple(args), returncode, stdout, stderr)


def test_root_query_sends_sql_through_stdin_only(monkeypatch):
    fake = FakeMariadb((0, "1\ta\n2\tb\n", ""))
    monkeypatch.setattr(system, "run", fake)
    assert reports.root_query("SELECT 1;") == [("1", "a"), ("2", "b")]
    args, sql, env = fake.calls[0]
    assert args == ("mariadb", "--batch", "--skip-column-names") and sql == "SELECT 1;" and env is None


def test_root_query_error_never_shows_the_secret(monkeypatch):
    monkeypatch.setattr(system, "run", FakeMariadb((1, "", f"ERROR 1064: near '{FAKE_PASSWORD}'")))
    with pytest.raises(reports.ReportsError) as error:
        reports.root_query(f"... '{FAKE_PASSWORD}' ...", secret=FAKE_PASSWORD)
    assert FAKE_PASSWORD not in str(error.value) and "***" in str(error.value)


def test_db_state_reads_database_user_and_tables(monkeypatch):
    monkeypatch.setattr(system, "run", FakeMariadb((0, "1\n0\n", ""), (0, "messages\nrequests\n", "")))
    assert reports.db_state() == reports.DbState(True, False, ("messages", "requests"))


def test_db_state_without_database_does_not_list_tables(monkeypatch):
    fake = FakeMariadb((0, "0\n0\n", ""))
    monkeypatch.setattr(system, "run", fake)
    assert reports.db_state() == reports.DbState(False, False, ())
    assert len(fake.calls) == 1


def test_require_mariadb_refuses_an_inactive_service(monkeypatch):
    monkeypatch.setattr(system, "service_state", lambda name: ("inactive", "enabled"))
    with pytest.raises(reports.ReportsError, match="mariadb"):
        reports.require_mariadb()


# --- dmarc db-setup -------------------------------------------------------------------------------

SCHEMA = "CREATE DATABASE IF NOT EXISTS opendmarc;\nUSE opendmarc;\nCREATE TABLE IF NOT EXISTS messages (id INT);\n"
TABLES = "domains\nipaddr\nmessages\nreporters\nrequests\nsignatures\nselectors\n"


def fake_create_file(path, content, mode=0o644):
    """system.create_file without fchmod (missing on the Windows test host); O_EXCL like the real one."""
    with open(path, "xb") as handle:
        handle.write(content)
    info = path.stat()
    return system.CreatedFile(path, info.st_dev, info.st_ino, content)


@pytest.fixture
def setup_host(monkeypatch, tmp_path, safe_metadata):
    schema = tmp_path / "mysql"
    schema.write_text(SCHEMA, encoding="utf-8")
    monkeypatch.setattr(system, "service_state", lambda name: ("active", "enabled"))
    monkeypatch.setattr(system, "create_file", fake_create_file)
    return schema, tmp_path / "opendmarc-db"


def test_plan_db_setup_for_a_fresh_host(monkeypatch, setup_host):
    schema, password_file = setup_host
    monkeypatch.setattr(reports, "db_state", lambda: reports.DbState(False, False, ()))
    plan = reports.plan_db_setup(schema, password_file)
    assert not plan.password_file_exists and plan.schema_text == SCHEMA and len(plan.schema_sha256) == 64
    assert not password_file.exists()


@pytest.mark.parametrize("state, expected", [
    (reports.DbState(True, False, ("messages",)), "baza opendmarc"),
    (reports.DbState(False, True, ()), "korisnik opendmarc"),
    (reports.DbState(True, True, ()), "baza opendmarc i korisnik opendmarc"),
])
def test_plan_db_setup_refuses_an_existing_database_or_user(monkeypatch, setup_host, state, expected):
    monkeypatch.setattr(reports, "db_state", lambda: state)
    with pytest.raises(reports.ReportsError, match=expected):
        reports.plan_db_setup(*setup_host)


def test_plan_db_setup_refuses_an_unexpected_schema(monkeypatch, setup_host):
    schema, password_file = setup_host
    schema.write_text("DROP DATABASE opendmarc;\n")
    monkeypatch.setattr(reports, "db_state", lambda: pytest.fail("must stop before MariaDB"))
    with pytest.raises(reports.ReportsError, match="nije očekivana shema"):
        reports.plan_db_setup(schema, password_file)


def test_plan_db_setup_reuses_only_a_valid_password_file(monkeypatch, setup_host):
    schema, password_file = setup_host
    monkeypatch.setattr(reports, "db_state", lambda: reports.DbState(False, False, ()))
    password_file.write_text("nije lozinka\n")
    with pytest.raises(reports.ReportsError, match="očekivani oblik"):
        reports.plan_db_setup(schema, password_file)
    password_file.write_text(FAKE_PASSWORD + "\n")
    assert reports.plan_db_setup(schema, password_file).password_file_exists


def test_create_user_sql_refuses_anything_but_the_expected_format():
    assert f"IDENTIFIED BY '{FAKE_PASSWORD}'" in reports.create_user_sql(FAKE_PASSWORD)
    assert "GRANT ALL ON `opendmarc`.* TO 'opendmarc'@'localhost'" in reports.create_user_sql(FAKE_PASSWORD)
    with pytest.raises(reports.ReportsError):
        reports.create_user_sql("x'; DROP DATABASE mysql; --")


def _fresh_plan(monkeypatch, setup_host):
    monkeypatch.setattr(reports, "db_state", lambda: reports.DbState(False, False, ()))
    return reports.plan_db_setup(*setup_host)


def test_apply_db_setup_keeps_the_password_out_of_arguments_and_output(monkeypatch, setup_host):
    plan = _fresh_plan(monkeypatch, setup_host)
    fake = FakeMariadb((0, "", ""), (0, "", ""), (0, TABLES, ""))
    option_files = []

    def recording_run(args, timeout=15, **kwargs):
        option_files.extend(a.split("=", 1)[1] for a in args if a.startswith("--defaults-extra-file="))
        if option_files and args[1].startswith("--defaults-extra-file="):
            assert "password=" in open(option_files[-1]).read()
        return fake(args, timeout, **kwargs)
    monkeypatch.setattr(system, "run", recording_run)

    assert "messages" in reports.apply_db_setup(plan)
    password = setup_host[1].read_text().strip()
    assert reports.PASSWORD_PATTERN.fullmatch(password)
    (schema_args, schema_sql, _), (user_args, user_sql, _), (login_args, login_sql, _) = fake.calls
    assert schema_sql == SCHEMA and f"IDENTIFIED BY '{password}'" in user_sql and login_sql == "SHOW TABLES;\n"
    assert all(password not in " ".join(args) for args, _, _ in fake.calls)
    assert login_args[-1] == "opendmarc" and not os.path.exists(option_files[0])


def test_apply_db_setup_rolls_back_what_this_run_created(monkeypatch, setup_host):
    plan = _fresh_plan(monkeypatch, setup_host)
    fake = FakeMariadb((0, "", ""), (1, "", "ERROR 1396 (HY000): Operation CREATE USER failed"))
    monkeypatch.setattr(system, "run", fake)
    monkeypatch.setattr(reports, "db_state", lambda: reports.DbState(True, False, ("domains", "messages")))
    dropped = []
    real_query = reports.root_query

    def query(sql, secret=None, timeout=60):
        if sql.startswith("SELECT COUNT"):
            return [("0",), ("0",)]
        if sql.startswith("DROP"):
            dropped.append(sql)
            return []
        return real_query(sql, secret, timeout)
    monkeypatch.setattr(reports, "root_query", query)

    with pytest.raises(reports.ReportsError, match="Sve što je ovo pokretanje stvorilo je uklonjeno") as error:
        reports.apply_db_setup(plan)
    assert dropped == ["DROP DATABASE `opendmarc`;"]
    assert not setup_host[1].exists()
    assert "1396" in str(error.value)


def test_rollback_never_drops_a_database_with_rows_and_keeps_an_old_password_file(monkeypatch, setup_host):
    schema, password_file = setup_host
    password_file.write_text(FAKE_PASSWORD + "\n")
    monkeypatch.setattr(reports, "db_state", lambda: reports.DbState(False, False, ()))
    plan = reports.plan_db_setup(schema, password_file)
    monkeypatch.setattr(reports, "db_state", lambda: reports.DbState(True, True, ("messages",)))
    calls = []

    def query(sql, secret=None, timeout=60):
        calls.append(sql)
        if sql.startswith("CREATE USER"):
            raise reports.ReportsError(f"MariaDB naredba nije uspjela: near '{reports.REDACTED}'")
        return [("3",)] if sql.startswith("SELECT COUNT") else []
    monkeypatch.setattr(reports, "root_query", query)

    with pytest.raises(reports.ReportsError, match="sadrži podatke, pa nije obrisana") as error:
        reports.apply_db_setup(plan)
    assert "DROP USER 'opendmarc'@'localhost';" in calls
    assert not any(sql.startswith("DROP DATABASE") for sql in calls)
    assert password_file.read_text() == FAKE_PASSWORD + "\n"
    assert FAKE_PASSWORD not in str(error.value)


def test_user_login_error_hides_the_password(monkeypatch, setup_host):
    monkeypatch.setattr(system, "run", FakeMariadb((1, "", f"Access denied (using password: {FAKE_PASSWORD})")))
    with pytest.raises(reports.ReportsError) as error:
        reports.user_tables(FAKE_PASSWORD)
    assert FAKE_PASSWORD not in str(error.value)


# --- dmarc import ---------------------------------------------------------------------------------

HISTORY = (
    "job 90179404BC\nreporter mail.primatelj.test\nreceived 1796847292\nipaddr 192.168.50.10\nfrom tvrtka.test\n"
    "job C3CAA404BA\nreporter mail.primatelj.test\nreceived 1796847501\nipaddr 192.168.50.30\nfrom tvrtka.test\n"
).encode()


@pytest.fixture
def history(tmp_path, monkeypatch):
    """A fake /var/lib/opendmarc with one archive; the original bytes are kept for comparison."""
    folder = tmp_path / "opendmarc"
    folder.mkdir()
    archive = folder / "opendmarc.dat.OLD.6073"
    archive.write_bytes(HISTORY)
    monkeypatch.setattr(system, "create_file", fake_create_file)
    monkeypatch.setattr(reports, "ensure_private_dir", lambda path: path.mkdir(exist_ok=True))
    return folder, archive


def test_read_archive_counts_jobs_without_changing_the_file(history):
    folder, archive = history
    result = reports.read_archive(archive, folder)
    assert result.jobs == ("90179404BC", "C3CAA404BA") and result.size == len(HISTORY)
    assert archive.read_bytes() == HISTORY


@pytest.mark.parametrize("name", ["opendmarc.dat"])
def test_read_archive_refuses_the_live_history_file(history, name):
    folder, _ = history
    (folder / name).write_bytes(HISTORY)
    with pytest.raises(reports.ReportsError, match="živi"):
        reports.read_archive(folder / name, folder)


def test_read_archive_refuses_files_outside_the_history_folder(history, tmp_path):
    folder, _ = history
    outside = tmp_path / "drugo.dat"
    outside.write_bytes(HISTORY)
    with pytest.raises(reports.ReportsError, match="izravno u"):
        reports.read_archive(outside, folder)


@pytest.mark.parametrize("content, expected", [
    (b"reporter x\n", "nijedan zapis"),
    (b"job A1\njob A1\n", "više puta"),
    (b"job A1'; DROP TABLE messages; --\n", "neočekivane oznake"),
])
def test_read_archive_refuses_unexpected_content(history, content, expected):
    folder, archive = history
    archive.write_bytes(content)
    with pytest.raises(reports.ReportsError, match=expected):
        reports.read_archive(archive, folder)


def test_read_archive_refuses_a_symlink(history):
    folder, archive = history
    link = folder / "veza.dat"
    try:
        link.symlink_to(archive)
    except OSError:
        pytest.skip("simboličke poveznice nisu dostupne na ovom sustavu")
    with pytest.raises(reports.ReportsError, match="nije obična datoteka"):
        reports.read_archive(link, folder)


class FakeDb:
    """The opendmarc database as root_query() sees it: job IDs already stored and the message count."""

    def __init__(self, stored=(), count=0):
        self.stored, self.count, self.queries = set(stored), count, []

    def __call__(self, sql, secret=None, timeout=60):
        self.queries.append(sql)
        if "SCHEMATA" in sql:
            return [("1",), ("1",)]
        if sql.startswith("SHOW TABLES"):
            return [("messages",), ("requests",)]
        if sql.startswith("SELECT DISTINCT jobid"):
            return [(job,) for job in sorted(self.stored) if f"'{job}'" in sql]
        if sql.startswith("SELECT COUNT(*) FROM `opendmarc`.messages"):
            return [(str(self.count),)]
        raise AssertionError(f"unexpected SQL: {sql}")


def _plan(history, db, series="none-r-0"):
    folder, archive = history
    return reports.plan_import(reports.read_archive(archive, folder), series, folder / "archive",
                               folder / "archive" / "imported.txt")


def test_plan_import_checks_the_database_without_changing_anything(history, monkeypatch):
    db = FakeDb(count=5)
    monkeypatch.setattr(reports, "root_query", db)
    plan = _plan(history, db)
    assert plan.messages_before == 5 and plan.copy_path.name == "none-r-0.dat" and not plan.copy_path.exists()
    assert all(sql.startswith(("SELECT", "SHOW")) for sql in db.queries)


def test_plan_import_refuses_job_ids_already_in_the_database(history, monkeypatch):
    monkeypatch.setattr(reports, "root_query", FakeDb(stored={"C3CAA404BA"}))
    with pytest.raises(reports.ReportsError, match="C3CAA404BA"):
        _plan(history, None)


def test_plan_import_refuses_an_archive_in_the_ledger(history, monkeypatch):
    folder, archive = history
    monkeypatch.setattr(reports, "root_query", FakeDb())
    (folder / "archive").mkdir()
    digest = reports.read_archive(archive, folder).sha256
    (folder / "archive" / "imported.txt").write_text(f"{digest} none-r-0 {archive} x\n")
    with pytest.raises(reports.ReportsError, match="već je uvezena"):
        _plan(history, None, "druga")


def test_plan_import_refuses_a_different_existing_copy(history, monkeypatch):
    folder, _ = history
    monkeypatch.setattr(reports, "root_query", FakeDb())
    (folder / "archive").mkdir()
    (folder / "archive" / "none-r-0.dat").write_bytes(b"job X\n")
    with pytest.raises(reports.ReportsError, match="nije ista arhiva"):
        _plan(history, None)


@pytest.mark.parametrize("series", ["None-r", "../x", "", "a" * 41, "none r"])
def test_series_names_are_restricted(series):
    with pytest.raises(reports.ReportsError):
        reports.check_series(series)


def _importing(monkeypatch, db, added, returncode=0, output="imported"):
    calls = []

    def fake_run(args, timeout=15, *, input=None, env=None, cwd=None):
        calls.append((tuple(args), env))
        db.count += added
        return system.CommandResult(tuple(args), returncode, f"{output} {env['OPENDMARC_PASSWORD']}", "")
    monkeypatch.setattr(system, "run", fake_run)
    monkeypatch.setattr(reports, "read_db_password", lambda path=None: FAKE_PASSWORD)
    return calls


def test_apply_import_copies_imports_counts_and_records(history, monkeypatch):
    folder, archive = history
    db = FakeDb(count=3)
    monkeypatch.setattr(reports, "root_query", db)
    plan = _plan(history, db)
    calls = _importing(monkeypatch, db, added=2)
    result = reports.apply_import(plan, folder / "archive", folder / "archive" / "imported.txt")

    assert (result.messages_before, result.messages_after) == (3, 5)
    (args, env), = calls
    assert args == ("opendmarc-import", "--verbose", f"--input={plan.copy_path}")
    assert "importstats" not in " ".join(args) and FAKE_PASSWORD not in " ".join(args)
    assert env["OPENDMARC_PASSWORD"] == FAKE_PASSWORD and FAKE_PASSWORD not in result.output
    assert archive.read_bytes() == HISTORY and plan.copy_path.read_bytes() == HISTORY
    assert reports.read_ledger(folder / "archive" / "imported.txt") == {plan.archive.sha256: "none-r-0"}


def test_apply_import_with_a_wrong_count_keeps_everything_and_writes_no_ledger(history, monkeypatch):
    folder, archive = history
    db = FakeDb()
    monkeypatch.setattr(reports, "root_query", db)
    plan = _plan(history, db)
    _importing(monkeypatch, db, added=1)
    with pytest.raises(reports.ReportsError, match="dodao 1 poruka, a arhiva ima 2") as error:
        reports.apply_import(plan, folder / "archive", folder / "archive" / "imported.txt")
    assert FAKE_PASSWORD not in str(error.value)
    assert archive.read_bytes() == HISTORY and plan.copy_path.exists()
    assert not (folder / "archive" / "imported.txt").exists()
    # the job IDs now in the database still block a second attempt
    db.stored = {"90179404BC"}
    with pytest.raises(reports.ReportsError, match="90179404BC"):
        _plan(history, db)


def test_apply_import_failure_keeps_the_original(history, monkeypatch):
    folder, archive = history
    db = FakeDb()
    monkeypatch.setattr(reports, "root_query", db)
    plan = _plan(history, db)
    _importing(monkeypatch, db, added=0, returncode=1, output="DBI connect failed")
    with pytest.raises(reports.ReportsError, match="kodom 1"):
        reports.apply_import(plan, folder / "archive", folder / "archive" / "imported.txt")
    assert archive.read_bytes() == HISTORY


def test_apply_import_refuses_an_archive_changed_after_the_check(history, monkeypatch):
    folder, archive = history
    db = FakeDb()
    monkeypatch.setattr(reports, "root_query", db)
    plan = _plan(history, db)
    archive.write_bytes(HISTORY + b"job NEW\n")
    monkeypatch.setattr(system, "run", lambda *a, **k: pytest.fail("must not import"))
    with pytest.raises(reports.ReportsError, match="promijenila od provjere"):
        reports.apply_import(plan, folder / "archive", folder / "archive" / "imported.txt")


def test_apply_import_refuses_when_the_database_changed_after_the_check(history, monkeypatch):
    folder, _ = history
    db = FakeDb(count=1)
    monkeypatch.setattr(reports, "root_query", db)
    plan = _plan(history, db)
    db.count = 2
    monkeypatch.setattr(reports, "read_db_password", lambda path=None: FAKE_PASSWORD)
    monkeypatch.setattr(system, "run", lambda *a, **k: pytest.fail("must not import"))
    with pytest.raises(reports.ReportsError, match="promijenio se od provjere"):
        reports.apply_import(plan, folder / "archive", folder / "archive" / "imported.txt")


# --- dmarc report ---------------------------------------------------------------------------------

LAB_XML = b"""<?xml version="1.0" encoding="UTF-8" ?>
<feedback>
  <report_metadata><org_name>primatelj.test</org_name><email>postmaster@mail.primatelj.test</email>
    <report_id>1</report_id></report_metadata>
  <policy_published><domain>tvrtka.test</domain><p>none</p></policy_published>
  <record><row><source_ip>192.168.50.30</source_ip><count>1</count></row>
    <identifiers><header_from>tvrtka.test</header_from></identifiers>
    <auth_results><spf><domain>tvrtka.test</domain><result>fail</result></spf></auth_results></record>
</feedback>
"""


def test_lab_report_xml_passes():
    assert reports.xml_problems("r.xml", LAB_XML) == []


@pytest.mark.parametrize("old, new, expected", [
    (b"<domain>tvrtka.test</domain><p>", b"<domain>example.com</domain><p>", "example.com"),
    (b"192.168.50.30", b"8.8.8.8", "8.8.8.8"),
    (b"postmaster@mail.primatelj.test", b"postmaster@gmail.com", "gmail.com"),
    (b"<header_from>tvrtka.test", b"<header_from>tvrtka.test.example.com", "tvrtka.test.example.com"),
    (b"<org_name>primatelj.test", b"<org_name>Neka tvrtka d.o.o.", "Neka tvrtka"),
    (b"<feedback>", b"<!DOCTYPE x [<!ENTITY a 'b'>]><feedback>", "DOCTYPE"),
    (b"</feedback>", b"", "nije ispravan"),
])
def test_report_xml_outside_the_lab_is_refused(old, new, expected):
    assert any(expected in problem for problem in reports.xml_problems("r.xml", LAB_XML.replace(old, new, 1)))


def test_report_xml_with_another_root_is_refused():
    assert "a ne 'feedback'" in reports.xml_problems("r.xml", b"<html/>")[0]


def test_report_files_in_gzip_and_zip_are_checked(tmp_path):
    import gzip
    import zipfile
    (tmp_path / "a.xml.gz").write_bytes(gzip.compress(LAB_XML))
    with zipfile.ZipFile(tmp_path / "b.zip", "w") as archive:
        archive.writestr("b.xml", LAB_XML.replace(b"192.168.50.30", b"10.0.0.1"))
    with zipfile.ZipFile(tmp_path / "c.zip", "w") as archive:
        archive.writestr("c.exe", b"MZ")
    (tmp_path / "d.txt").write_text("x")
    assert reports.report_file_problems(tmp_path / "a.xml.gz") == []
    assert "10.0.0.1" in reports.report_file_problems(tmp_path / "b.zip")[0]
    assert "neočekivan sadržaj" in reports.report_file_problems(tmp_path / "c.zip")[0]
    assert "nepoznata vrsta" in reports.report_file_problems(tmp_path / "d.txt")[0]


def test_copy_reports_copies_byte_for_byte_and_never_overwrites(tmp_path):
    source = tmp_path / "izvor"
    source.mkdir()
    report = source / "r.xml"
    report.write_bytes(LAB_XML)
    target = tmp_path / "kopija" / "none-r-0"
    (copied, digest), = reports.copy_reports((report,), target)
    assert copied.read_bytes() == LAB_XML and report.read_bytes() == LAB_XML and len(digest) == 64
    with pytest.raises(reports.ReportsError, match="Već postoji"):
        reports.copy_reports((report,), target)
    assert report.read_bytes() == LAB_XML


def test_copy_reports_checks_every_destination_before_copying_any(tmp_path):
    first, second = tmp_path / "a.xml", tmp_path / "b.xml"
    first.write_bytes(LAB_XML)
    second.write_bytes(LAB_XML)
    target = tmp_path / "out"
    target.mkdir()
    (target / "b.xml").write_bytes(b"staro")
    with pytest.raises(reports.ReportsError, match="b.xml"):
        reports.copy_reports((first, second), target)
    assert not (target / "a.xml").exists() and (target / "b.xml").read_bytes() == b"staro"


def test_copy_reports_needs_an_absolute_target(tmp_path):
    with pytest.raises(reports.ReportsError, match="apsolutna"):
        reports.copy_reports((), Path("relativno"))


@pytest.mark.parametrize("interval", [0, 59, 366 * 86400 + 1])
def test_report_interval_is_bounded(interval):
    with pytest.raises(reports.ReportsError):
        reports.report_command(interval)


def test_report_command_always_has_test():
    assert reports.report_command(86400)[:2] == ["opendmarc-reports", "--test"]


SUMMARY = [("7", "2026-12-09 20:14:52", "2026-12-09 21:57:00"),
           ("tvrtka.test", "mailto:reports@tvrtka.test", "1970-01-01 00:00:01")]


def _report_env(monkeypatch, tmp_path, summaries, files=(("r.xml", LAB_XML),), returncode=0):
    monkeypatch.setattr(reports, "read_db_password", lambda path=None: FAKE_PASSWORD)
    monkeypatch.setattr(reports, "ensure_private_dir", lambda path: path.mkdir(exist_ok=True))
    answers = list(summaries)
    monkeypatch.setattr(reports, "root_query", lambda sql, secret=None, timeout=60: answers.pop(0))
    calls = []

    def fake_run(args, timeout=15, *, input=None, env=None, cwd=None):
        calls.append((tuple(args), env, cwd))
        for name, data in files:
            (cwd / name).write_bytes(data)
        return system.CommandResult(tuple(args), returncode, f"ok {FAKE_PASSWORD}", "")
    monkeypatch.setattr(system, "run", fake_run)
    return calls


def test_run_test_reports_uses_test_mode_in_a_new_folder(monkeypatch, tmp_path):
    calls = _report_env(monkeypatch, tmp_path, [SUMMARY, SUMMARY])
    now = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
    run = reports.run_test_reports("none-r-0", 172800, tmp_path / "reports", now)
    (args, env, cwd), = calls
    assert args == ("opendmarc-reports", "--test", "--verbose", "--utc", "--interval=172800")
    assert cwd == tmp_path / "reports" / "none-r-0" / "20261210T120000Z" == run.folder
    assert env["OPENDMARC_PASSWORD"] == FAKE_PASSWORD and FAKE_PASSWORD not in run.output
    assert [p.name for p in run.files] == ["r.xml"]


def test_run_test_reports_refuses_when_lastsent_changed(monkeypatch, tmp_path):
    changed = [SUMMARY[0], ("tvrtka.test", "mailto:reports@tvrtka.test", "2026-12-10 12:00:00")]
    _report_env(monkeypatch, tmp_path, [SUMMARY, changed])
    with pytest.raises(reports.ReportsError, match="promijenio bazu"):
        reports.run_test_reports("none-r-0", 172800, tmp_path / "reports")


def test_run_test_reports_never_reuses_a_folder(monkeypatch, tmp_path):
    _report_env(monkeypatch, tmp_path, [SUMMARY, SUMMARY, SUMMARY, SUMMARY])
    now = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
    reports.run_test_reports("none-r-0", 172800, tmp_path / "reports", now)
    with pytest.raises(reports.ReportsError, match="nije moguće stvoriti"):
        reports.run_test_reports("none-r-0", 172800, tmp_path / "reports", now)
