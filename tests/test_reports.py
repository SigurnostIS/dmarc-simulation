import os
import stat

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
