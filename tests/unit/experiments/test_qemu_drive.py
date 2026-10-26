"""Contract tests for the QEMU serial-console driver.

The driver lives under ``experiments/dumps/``, which is gitignored, so it is
loaded by path and the whole module skips when it is absent.  Every test here
drives the matching and framing logic against a hand-fed receive buffer; none
of them launch QEMU.
"""

from __future__ import annotations

import dataclasses
import importlib.util
import re
import shlex
import sys
from pathlib import Path

import pytest

_DRIVER = Path(__file__).resolve().parents[3] / "experiments" / "dumps" / "qemu_drive.py"

if not _DRIVER.is_file():  # pragma: no cover - depends on a gitignored tree
    pytest.skip(f"{_DRIVER} not present", allow_module_level=True)

_spec = importlib.util.spec_from_file_location("qemu_drive", _DRIVER)
qemu_drive = importlib.util.module_from_spec(_spec)
# Register before executing: @dataclass resolves annotations through
# sys.modules[cls.__module__], which is None for an unregistered module.
sys.modules["qemu_drive"] = qemu_drive
_spec.loader.exec_module(qemu_drive)

CommandResult = qemu_drive.CommandResult
GuestTimeoutError = qemu_drive.GuestTimeoutError
QemuGuest = qemu_drive.QemuGuest
_Match = qemu_drive._Match


@pytest.fixture
def guest(tmp_path):
    """A guest whose sockets and process were never created."""
    g = QemuGuest(argv=["/bin/false"], workdir=tmp_path, name="t", echo=False)
    try:
        yield g
    finally:
        g._teardown()


def feed(g, text):
    with g._lock:
        g._buf.extend(text.encode())


class TestMatchGroups:
    def test_groups_survive_the_truncation_that_follows_the_match(self):
        """The match aliases the live buffer, so groups must be eager.

        Regression: reading ``group(1)`` lazily after ``_wait`` truncated the
        bytearray returned an empty string, and every command's exit status
        decoded as ``int('')``.
        """
        buf = bytearray(b"noise\nPKND_MARK_abc:7\r\n")
        m = re.compile(rb"PKND_MARK_abc:(\d+)").search(buf)
        wrapped = _Match(m, bytes(buf[: m.end()]))
        del buf[: m.end()]
        assert wrapped.group(1) == "7"
        assert wrapped.groups() == ("7",)
        assert wrapped.group(0).endswith("PKND_MARK_abc:7")

    def test_unmatched_optional_group_decodes_to_none(self):
        m = re.compile(rb"a(x)?b").search(bytearray(b"ab"))
        assert _Match(m, b"ab").group(1) is None


class TestExpect:
    def test_consumes_through_the_match(self, guest):
        feed(guest, "boot\nlogin: ")
        assert guest.expect(r"login: ", timeout=1, poll=0.01).group(0) == "login: "
        assert guest.snapshot() == b""

    def test_consume_false_leaves_the_buffer_intact(self, guest):
        feed(guest, "login: ")
        guest.expect(r"login: ", timeout=1, consume=False, poll=0.01)
        assert guest.snapshot() == b"login: "

    def test_timeout_reports_the_serial_tail(self, guest):
        feed(guest, "nothing useful here")
        with pytest.raises(GuestTimeoutError) as excinfo:
            guest.expect(r"never", timeout=0.05, poll=0.01)
        assert "nothing useful here" in str(excinfo.value)

    def test_a_dead_guest_is_reported_rather_than_waited_out(self, guest):
        guest.proc = type("P", (), {"poll": lambda self: 3, "returncode": 3})()
        with pytest.raises(RuntimeError, match="qemu exited with 3"):
            guest.expect(r"never", timeout=30, poll=0.01)


class TestExpectAny:
    def test_earliest_match_wins_not_dict_order(self, guest):
        feed(guest, "Password: then login: ")
        key, _ = guest.expect_any(
            {"login": r"login: ", "password": r"Password: "}, timeout=1, poll=0.01
        )
        assert key == "password"

    def test_returns_the_matched_key_and_its_groups(self, guest):
        feed(guest, "rc=42\n")
        key, m = guest.expect_any({"rc": r"rc=(\d+)"}, timeout=1, poll=0.01)
        assert (key, m.group(1)) == ("rc", "42")


class TestRunFraming:
    def _canned(self, guest, body, rc=0):
        """Answer whatever `run` sends with a realistic echo plus output."""

        def fake_sendline(line, delay=0):
            tag = re.search(r'_BEGIN_(\w+)"', line).group(1)
            # The shell echoes the command back, re-wrapped at the terminal
            # width -- here mid-marker, which is what defeated a naive parser.
            feed(guest, line[:40] + "\r\n" + line[40:] + "\r\n")
            feed(guest, f"PKND_BEGIN_{tag}\r\n{body}\r\nPKND_MARK_{tag}:{rc}\r\n")

        guest.sendline = fake_sendline

    def test_output_excludes_the_echoed_command_and_both_markers(self, guest):
        self._canned(guest, "UID  PID\r\nroot   1")
        result = guest.run("ps -ef", timeout=1)
        assert result.output == "UID  PID\r\nroot   1"
        assert "PKND" not in result.output
        assert result.rc == 0

    def test_exit_status_is_carried_back(self, guest):
        self._canned(guest, "mount: must be superuser", rc=32)
        assert guest.run("mount /dev/sdb /mnt", timeout=1).rc == 32

    def test_stale_output_before_the_begin_marker_is_discarded(self, guest):
        feed(guest, "[  12.3] a late kernel message\r\n")
        self._canned(guest, "ok")
        assert guest.run("true", timeout=1).output == "ok"


class TestSudo:
    def test_whole_compound_command_is_elevated(self, guest):
        """Regression: `sudo -S a && b` elevates only `a`.

        The Arista run lost a full 11-minute boot to this -- the mount half of
        `mkdir -p /mnt/tools && mount ...` ran as the calling user and failed
        with "must be superuser".
        """
        sent = []
        guest.run = lambda cmd, timeout=0: sent.append(cmd)
        guest.sudo("mkdir -p /mnt/tools && mount -t vfat /dev/sdb /mnt/tools")
        assert sent[0] == (
            "echo '' | sudo -S sh -c 'mkdir -p /mnt/tools && mount -t vfat /dev/sdb /mnt/tools'"
        )

    @pytest.mark.parametrize("password", ["", "s3cret", "a b'c$d"])
    def test_password_is_piped_never_typed(self, guest, password):
        """sudo must never reach an interactive prompt.

        A console driver that lets it prompt will feed the prompt the next
        command and burn the retry limit.
        """
        sent = []
        guest.run = lambda cmd, timeout=0: sent.append(cmd)
        guest.sudo("id", password=password)
        piped, _, elevated = sent[0].partition(" | ")
        assert piped == f"echo {shlex.quote(password)}"
        assert elevated == "sudo -S sh -c id"


class TestClearAndDrain:
    def test_clear_empties_the_buffer(self, guest):
        feed(guest, "stale")
        guest.clear()
        assert guest.snapshot() == b""

    def test_drain_returns_and_empties_what_it_saw(self, guest):
        feed(guest, "banner text")
        assert guest.drain(settle=0.05, limit=1.0) == b"banner text"
        assert guest.snapshot() == b""


class TestSnapshot:
    def test_tail_returns_only_the_tail(self, guest):
        feed(guest, "x" * 10_000)
        assert len(guest.snapshot(tail=100)) == 100

    def test_untailed_returns_everything(self, guest):
        feed(guest, "abc")
        assert guest.snapshot() == b"abc"


class TestSocketPaths:
    def test_socket_dir_stays_under_the_af_unix_limit(self, tmp_path):
        """AF_UNIX caps paths at 104 bytes; a scratchpad path alone exceeds it."""
        deep = tmp_path / ("nested/" * 20)
        deep.mkdir(parents=True)
        g = QemuGuest(argv=[], workdir=deep, name="guest")
        try:
            assert len(g.serial_path) < 104
            assert len(g.qmp_path) < 104
        finally:
            g._teardown()


class TestCommandResult:
    def test_is_a_frozen_value_object(self):
        r = CommandResult(cmd="id", output="uid=0", rc=0)
        with pytest.raises(dataclasses.FrozenInstanceError):
            r.rc = 1

    def test_repr_keeps_the_command_and_str_is_the_output(self):
        r = CommandResult(cmd="id", output="uid=0", rc=0)
        assert "id" in repr(r)
        assert str(r) == "uid=0"


class TestTeardown:
    def test_teardown_is_idempotent_and_removes_the_socket_dir(self, tmp_path):
        g = QemuGuest(argv=[], workdir=tmp_path, name="t")
        sockdir = Path(g._sockdir)
        g._teardown()
        g._teardown()
        assert not sockdir.exists()

    def test_shutdown_reports_an_already_dead_guest(self, guest):
        guest.proc = type("P", (), {"poll": lambda self: 0})()
        assert guest.stop() == "already-exited"
