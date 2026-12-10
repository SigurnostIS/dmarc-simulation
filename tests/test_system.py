import errno
import os
import stat
import sys
from datetime import datetime, timezone

import pytest

from dmarclab import system
from dmarclab.config import DEFAULT_CONFIG_PATH, DmarcLabError, LabRestrictionError, detect_role, load_config


@pytest.fixture
def cfg():
    return load_config(DEFAULT_CONFIG_PATH)


def pretend_to_be(monkeypatch, hostname, ip):
    """Replace the real hostname/IP lookup with fixed values."""
    monkeypatch.setattr(system, "local_identity", lambda c: detect_role(c, [hostname], [ip]))


def test_require_role_accepts_the_confirmed_receiver(monkeypatch, cfg):
    pretend_to_be(monkeypatch, "mail.primatelj.test", "192.168.50.20")
    assert system.require_role(cfg, "receiver").hostname == "mail.primatelj.test"


@pytest.mark.parametrize(
    "hostname, ip",
    [
        ("tester.primatelj.test", "192.168.50.30"),   # another lab VM
        ("tester.primatelj.test", "192.168.50.20"),   # right IP, wrong hostname
        ("mail.primatelj.test", "10.0.2.15"),         # right hostname, IP outside the lab
    ],
)
def test_require_role_refuses_anything_else(monkeypatch, cfg, hostname, ip):
    pretend_to_be(monkeypatch, hostname, ip)
    with pytest.raises(LabRestrictionError, match="samo na stroju 'receiver'"):
        system.require_role(cfg, "receiver")


def test_backup_copies_into_timestamped_folder_and_never_overwrites(tmp_path):
    source = tmp_path / "db.tvrtka.test"
    source.write_text("zone content\n", encoding="utf-8")
    now = datetime(2026, 12, 7, 15, 30, 0, tzinfo=timezone.utc)

    backup = system.backup_file(source, tmp_path / "backups", now=now)
    assert backup == tmp_path / "backups" / "20261207T153000Z" / "db.tvrtka.test"
    assert backup.read_bytes() == source.read_bytes()

    with pytest.raises(DmarcLabError, match="već postoji"):
        system.backup_file(source, tmp_path / "backups", now=now)


def test_unified_diff_shows_only_the_change():
    diff = system.unified_diff("a\nb\n", "a\nc\n", "/etc/bind/db.tvrtka.test")
    assert "-b\n" in diff and "+c\n" in diff and "\n a\n" in diff
    assert system.unified_diff("same\n", "same\n", "x") == ""


@pytest.mark.parametrize("answer, expected", [("y", True), ("DA", True), ("", False), ("n", False), ("yes please", False)])
def test_confirm_requires_an_explicit_yes(answer, expected):
    assert system.confirm("Primijeniti?", ask=lambda prompt: answer, is_interactive=lambda: True) is expected


def test_confirm_refuses_without_a_terminal():
    with pytest.raises(DmarcLabError, match="nije terminal"):
        system.confirm("Primijeniti?", ask=lambda prompt: "y", is_interactive=lambda: False)


def test_require_role_accepts_any_of_several_roles(monkeypatch, cfg):
    pretend_to_be(monkeypatch, "mail.tvrtka.test", "192.168.50.10")
    assert system.require_role(cfg, "sender", "receiver").role == "sender"
    pretend_to_be(monkeypatch, "tester.primatelj.test", "192.168.50.30")
    with pytest.raises(LabRestrictionError, match="na jednom od strojeva 'sender'.*'receiver'"):
        system.require_role(cfg, "sender", "receiver")


@pytest.fixture
def systemctl(monkeypatch):
    calls, failing = [], set()

    def fake_run(args, timeout=15):
        calls.append(" ".join(args[1:]))
        return system.CommandResult(tuple(args), 1 if args[1] in failing else 0, "", "boom" if args[1] in failing else "")

    monkeypatch.setattr(system, "run", fake_run)
    return calls, failing


def test_enable_and_restart(systemctl):
    calls, failing = systemctl
    system.enable_and_restart("opendkim")
    assert calls == ["enable opendkim", "restart opendkim"]
    failing.add("restart")
    with pytest.raises(DmarcLabError, match="systemctl restart opendkim nije uspio: boom"):
        system.enable_and_restart("opendkim")


@pytest.mark.parametrize(("active", "enabled", "expected"), [
    ("inactive", "disabled", ["disable opendkim", "stop opendkim"]),     # the lab's starting state
    ("active", "enabled", ["enable opendkim", "restart opendkim"]),
    ("failed", "static", ["stop opendkim"]),                             # unusual boot state left alone
])
def test_restore_service_returns_to_the_recorded_state(systemctl, active, enabled, expected):
    calls, _ = systemctl
    system.restore_service("opendkim", active, enabled)
    assert calls == expected


def test_wait_for_port_retries_until_the_listener_is_up(monkeypatch):
    answers = iter([False, False, True])
    monkeypatch.setattr(system, "port_open", lambda ip, port, timeout=3: next(answers))
    system.wait_for_port("127.0.0.1", 8891, attempts=3, delay=0)

    monkeypatch.setattr(system, "port_open", lambda ip, port, timeout=3: False)
    with pytest.raises(DmarcLabError, match="127.0.0.1:8891 ništa ne prihvaća veze ni nakon 2 pokušaja"):
        system.wait_for_port("127.0.0.1", 8891, attempts=2, delay=0)


def test_wait_for_port_with_a_real_listener():
    import socket

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        system.wait_for_port("127.0.0.1", listener.getsockname()[1], attempts=1, delay=0)


def test_write_in_place_replaces_content_but_keeps_the_file(tmp_path):
    target = tmp_path / "opendkim.conf"
    target.write_bytes(b"a much longer original content\n")
    inode = target.stat().st_ino
    system.write_in_place(target, b"short\n")
    assert target.read_bytes() == b"short\n" and target.stat().st_ino == inode
    with pytest.raises(FileNotFoundError):
        system.write_in_place(tmp_path / "missing.conf", b"x")      # never creates a new file


def test_create_file_never_touches_an_existing_file(tmp_path):
    target = tmp_path / "opendkim-unbound.conf"
    created = system.create_file(target, b"server:\n")
    assert target.read_bytes() == b"server:\n" and created.inode == target.lstat().st_ino
    with pytest.raises(FileExistsError):
        system.create_file(target, b"other\n")
    assert target.read_bytes() == b"server:\n"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_create_file_sets_the_mode_regardless_of_umask(tmp_path):
    old_umask = os.umask(0o077)
    try:
        target = tmp_path / "opendkim-unbound.conf"
        system.create_file(target, b"server:\n", mode=0o644)
    finally:
        os.umask(old_umask)
    assert stat.S_IMODE(target.stat().st_mode) == 0o644


def test_create_file_sets_the_mode_on_the_open_descriptor(tmp_path, monkeypatch):
    calls = []
    real_fchmod = os.fchmod
    monkeypatch.setattr(system.os, "fchmod", lambda fd, mode: calls.append(mode) or real_fchmod(fd, mode))
    monkeypatch.setattr(system.os, "chmod", lambda *args: pytest.fail("chmod by name must not be used"))
    system.create_file(tmp_path / "opendkim-unbound.conf", b"server:\n", mode=0o644)
    assert calls == [0o644]


class FailingHandle:
    """Stands in for the file object of create_file(): writing raises `error`."""

    def __init__(self, handle, error):
        self.handle, self.error = handle, error

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.handle.close()

    def fileno(self):
        return self.handle.fileno()

    def write(self, data):
        raise self.error


def fail_writing(monkeypatch, error):
    real_fdopen = os.fdopen
    monkeypatch.setattr(system.os, "fdopen", lambda fd, mode: FailingHandle(real_fdopen(fd, mode), error))


def disk_full():
    return OSError(errno.ENOSPC, "No space left on device")


def test_create_file_removes_the_file_when_writing_fails(tmp_path, monkeypatch):
    target = tmp_path / "opendkim-unbound.conf"
    error = disk_full()
    fail_writing(monkeypatch, error)
    with pytest.raises(OSError) as raised:
        system.create_file(target, b"server:\n")
    assert raised.value is error and not target.exists()


def test_create_file_cleans_up_after_ctrl_c_without_hiding_it(tmp_path, monkeypatch):
    target = tmp_path / "opendkim-unbound.conf"
    fail_writing(monkeypatch, KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        system.create_file(target, b"server:\n")
    assert not target.exists()


def test_create_file_closes_the_descriptor_when_fdopen_fails(tmp_path, monkeypatch):
    target = tmp_path / "opendkim-unbound.conf"
    opened = []
    real_open = os.open
    monkeypatch.setattr(system.os, "open", lambda *args: opened.append(real_open(*args)) or opened[-1])
    monkeypatch.setattr(system.os, "fdopen", lambda fd, mode: (_ for _ in ()).throw(OSError("fdopen failed")))
    with pytest.raises(OSError, match="fdopen failed"):
        system.create_file(target, b"server:\n")
    assert not target.exists()
    with pytest.raises(OSError):                                     # already closed
        os.fstat(opened[0])


def test_create_file_keeps_the_original_error_when_cleanup_fails(tmp_path, monkeypatch):
    target = tmp_path / "opendkim-unbound.conf"
    error = disk_full()
    fail_writing(monkeypatch, error)
    real_unlink = type(target).unlink

    def refuse_unlink(path, *args, **kwargs):
        if path == target:
            raise PermissionError(errno.EACCES, "Permission denied")
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(type(target), "unlink", refuse_unlink)
    with pytest.raises(DmarcLabError) as raised:
        system.create_file(target, b"server:\n")
    message = str(raised.value)
    assert "No space left on device" in message                     # the original error comes first
    assert f"{target} nije uklonjena" in message and "uklonite je ručno" in message
    assert raised.value.__cause__ is error and target.exists()


def test_create_file_adds_a_note_to_ctrl_c_when_cleanup_fails(tmp_path, monkeypatch):
    target = tmp_path / "opendkim-unbound.conf"
    fail_writing(monkeypatch, KeyboardInterrupt())
    monkeypatch.setattr(type(target), "unlink", lambda path, *args, **kwargs: (_ for _ in ()).throw(
        PermissionError(errno.EACCES, "Permission denied")))
    with pytest.raises(KeyboardInterrupt) as raised:
        system.create_file(target, b"server:\n")
    assert any("uklonite je ručno" in note for note in raised.value.__notes__)


def test_remove_created_file_removes_only_the_file_it_created(tmp_path):
    target = tmp_path / "opendkim-unbound.conf"
    created = system.create_file(target, b"server:\n")
    system.remove_created_file(created)
    assert not target.exists()
    system.remove_created_file(created)                             # already gone: nothing to do


@pytest.mark.parametrize("change", ["edited", "replaced"])
def test_remove_created_file_refuses_a_file_changed_since(tmp_path, change):
    target = tmp_path / "opendkim-unbound.conf"
    created = system.create_file(target, b"server:\n")
    if change == "edited":
        target.write_bytes(b"someone else's content\n")
    else:
        (tmp_path / "other").write_bytes(b"server:\n")              # exists alongside: another inode
        (tmp_path / "other").replace(target)                        # same content, another file
    with pytest.raises(DmarcLabError, match="nije uklonjena"):
        system.remove_created_file(created)
    assert target.exists()


@pytest.mark.parametrize(("expected_active", "listening", "level"), [
    (True, True, system.OK),
    (True, False, system.ERROR),
    (False, False, system.INFO),          # opendkim not listed as active: only informational
])
def test_opendkim_listener_line(monkeypatch, cfg, expected_active, listening, level):
    from dataclasses import replace

    sender = cfg.vms["sender"]
    others = tuple(name for name in sender.services_active if name != "opendkim")
    active = (*others, "opendkim") if expected_active else others
    monkeypatch.setattr(system, "port_open", lambda ip, port, timeout=3: listening)
    line = system._opendkim_listener_line(replace(sender, services_active=active))
    assert line.level == level and "127.0.0.1:8891" in line.message


def test_status_port_matches_the_dkim_milter_port():
    from dmarclab import dkim

    assert system.OPENDKIM_MILTER_PORT == dkim.MILTER_PORT


@pytest.mark.parametrize(("listed_active", "listening", "level"), [
    (True, True, system.OK),
    (True, False, system.ERROR),
    (False, True, system.INFO),           # opendmarc still listed as inactive in lab.toml (until R6)
    (False, False, system.INFO),
])
def test_opendmarc_listener_line(monkeypatch, cfg, listed_active, listening, level):
    from dataclasses import replace

    receiver = cfg.vms["receiver"]
    active = (*receiver.services_active, "opendmarc") if listed_active else receiver.services_active
    ports = []
    monkeypatch.setattr(system, "port_open", lambda ip, port, timeout=3: ports.append(port) or listening)
    line = system._opendmarc_listener_line(replace(receiver, services_active=active))
    assert line.level == level and line.category == "OpenDMARC" and "127.0.0.1:8893" in line.message
    assert ports == [8893]


def test_status_port_matches_the_dmarc_milter_port():
    from dmarclab import dmarc

    assert system.OPENDMARC_MILTER_PORT == dmarc.MILTER_PORT


def test_run_keeps_the_old_call_unchanged(monkeypatch):
    seen = {}

    def fake_run(args, **kwargs):
        seen.update(kwargs)
        return system.subprocess.CompletedProcess(args, 0, "izlaz", "")
    monkeypatch.setattr(system.subprocess, "run", fake_run)
    result = system.run(["echo", "x"])
    assert (result.returncode, result.stdout) == (0, "izlaz")
    assert seen["input"] is None and seen["env"] is None and seen["cwd"] is None


def test_run_passes_stdin_environment_and_folder_to_the_child(tmp_path):
    code = ("import os, sys; print(sys.stdin.read() + '|' + os.environ['DMARCLAB_TEST_VALUE'] + '|' + os.getcwd() "
            "+ '|' + str('PATH' in os.environ))")
    result = system.run([sys.executable, "-c", code], input="ulaz", env={"DMARCLAB_TEST_VALUE": "tajna"},
                        cwd=tmp_path)
    stdin_text, value, folder, kept_path = result.stdout.strip().split("|")
    assert (stdin_text, value, kept_path) == ("ulaz", "tajna", "True")
    assert os.path.samefile(folder, tmp_path)


def test_run_never_logs_stdin_or_environment(monkeypatch, caplog):
    monkeypatch.setattr(system.subprocess, "run",
                        lambda args, **kwargs: system.subprocess.CompletedProcess(args, 0, "", ""))
    with caplog.at_level("DEBUG", logger="dmarclab.system"):
        result = system.run(["mariadb"], input="IDENTIFIED BY 'tajna1'", env={"OPENDMARC_PASSWORD": "tajna2"})
    assert "tajna" not in caplog.text and "mariadb" in caplog.text
    assert "tajna" not in " ".join(result.args)
