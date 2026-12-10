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
