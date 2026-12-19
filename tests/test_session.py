"""Synthetic procfs tests. No privileges or network connections required."""

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from vfwlib import session


_HEADER = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
_V4_LISTEN = "0: 00000000:08AE 00000000:0000 0A 0:0 00:0 0 0 0 90 1\n"
_V4_SSH = "1: 0A0200C0:08AE 087100CB:C001 01 0:0 00:0 0 0 0 123 1\n"
_V6_LISTEN = "0: " + "0"*32 + ":08AE " + "0"*32 + ":0000 0A 0:0 00:0 0 0 0 90 1\n"
_MAPPED = ("1: 0000000000000000FFFF00000A0200C0:08AE "
           "0000000000000000FFFF0000087100CB:C001 01 0:0 00:0 0 0 0 123 1\n")
_IPV6 = ("2: B80D0120000000000000000010000000:08AE "
         "B80D0120000000000000000008000000:C001 01 0:0 00:0 0 0 0 345 1\n")
_HINT = "203.0.113.8 49153 192.0.2.10 2222"


class TestSession(unittest.TestCase):
    def mock(self, patcher):
        value = patcher.start()
        self.addCleanup(patcher.stop)
        return value

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.proc = Path(d.name)
        self.net = self.proc / "net"
        self.net.mkdir()
        self.write("tcp", _V4_LISTEN + _V4_SSH)
        self.mock(patch.object(session, "_PROC", self.proc))
        self.mock(patch.dict(os.environ, {}, clear=True))
        # procfs captures in these fixtures are from little-endian Linux.
        self.mock(patch.object(sys, "byteorder", "little"))
        self.owners = self.mock(patch.object(session, "_ssh_owners", return_value={123: 50}))
        self.mock(patch.object(session, "_boot_id", return_value="boot-A"))
        self.mock(patch.object(session, "_ticks", return_value=100))
        self.policy = {"ssh": {"port": 2222, "allow": ["203.0.113.8/32"]}}

    def write(self, name, body):
        (self.net / name).write_text(_HEADER + body, encoding="ascii")

    def test_sudo_stripped_environment(self):
        self.assertEqual(session.current(), {
            "ip": "203.0.113.8", "client_port": 49153, "port": 2222,
            "inode": 123, "local_ip": "192.0.2.10", "started": 50,
        })

    def test_cross_checks_all_four_fields(self):
        os.environ["SSH_CONNECTION"] = _HINT
        self.assertEqual(session.current()["port"], 2222)
        for actual in (_HINT.replace("113.8", "113.7"), _HINT.replace("49153", "9000"),
                       _HINT.replace("2.10", "2.11"), _HINT.replace("2222", "22"), "bad"):
            with self.subTest(actual=actual), self.assertRaises(RuntimeError):
                os.environ["SSH_CONNECTION"] = actual
                session.current()

    def test_console_and_no_ancestor(self):
        self.owners.return_value = {}
        self.assertIsNone(session.current())
        with self.assertRaises(RuntimeError):
            session.confirm(session.snapshot(), self.policy)
        os.environ["SSH_CONNECTION"] = _HINT
        with self.assertRaises(RuntimeError):
            session.current()

    def test_unknown_or_ambiguous_ancestry_fails_closed(self):
        os.environ["SSH_CONNECTION"] = _HINT
        self.owners.return_value = {9987: 1}
        with self.assertRaises(RuntimeError):
            session.current()
        self.write("tcp6", _V6_LISTEN + _IPV6)
        self.owners.return_value = {123: 50, 345: 50}
        with self.assertRaises(RuntimeError):
            session.current()

    def test_sockets_do_not_select_other_ssh_users_or_outbound_forwards(self):
        self.write("tcp", _V4_LISTEN + _V4_SSH
                   + _V4_SSH.replace("123", "987").replace("C001", "C002")
                   + _V4_SSH.replace("123", "567").replace("08AE", "C003"))
        self.owners.return_value = {123: 50, 567: 50}
        self.assertEqual(session.current()["inode"], 123)

    def test_native_and_mapped_ipv6(self):
        self.write("tcp", "")
        self.write("tcp6", _V6_LISTEN + _MAPPED + _IPV6)
        os.environ["SSH_CONNECTION"] = _HINT
        self.assertEqual(session.current()["ip"], "203.0.113.8")
        self.owners.return_value = {345: 101}
        os.environ["SSH_CONNECTION"] = "2001:db8::8 49153 2001:db8::10 2222"
        self.assertEqual(session.current()["ip"], "2001:db8::8")

    def test_tcp_listener(self):
        self.assertTrue(session.listening(2222))
        self.assertFalse(session.listening(22))
        self.write("tcp", _V4_LISTEN.replace("00000000:08AE", "0100007F:08AE"))
        self.assertFalse(session.listening(2222))
        self.write("tcp6", _V6_LISTEN)
        self.assertTrue(session.listening(2222))

    def test_invalid_table_or_permission(self):
        self.write("tcp", "truncated\n")
        with self.assertRaises(RuntimeError):
            session.snapshot()
        self.owners.side_effect = PermissionError("proc hidden")
        with self.assertRaises(RuntimeError):
            session.current()

    def test_snapshot_rejects_active_socket_or_old_process(self):
        before = json.loads(json.dumps(session.snapshot()))
        self.assertEqual(before["inodes"], [123])
        with self.assertRaises(RuntimeError):
            session.confirm(before, self.policy)
        self.owners.return_value = {123: 101}  # same socket under newer child
        with self.assertRaises(RuntimeError):
            session.confirm(before, self.policy)
        self.new_session(ticks=100)
        with self.assertRaises(RuntimeError):
            session.confirm(before, self.policy)
        self.new_session()
        self.assertEqual(session.confirm(before, self.policy)["inode"], 456)
        with patch.object(session, "_boot_id", return_value="boot-B"):
            with self.assertRaises(RuntimeError):
                session.confirm(before, self.policy)

    def test_snapshot_only_keeps_candidate_ssh_port(self):
        web = _V4_SSH.replace("08AE", "01BB").replace("123", "456")
        self.write("tcp", _V4_LISTEN + _V4_SSH + web)
        self.assertEqual(session.snapshot(2222)["inodes"], [123])

    def new_session(self, ticks=102):
        self.write("tcp", _V4_LISTEN + _V4_SSH.replace("123", "456").replace("C001", "C002"))
        self.owners.return_value = {456: ticks}

    def test_confirm_matches_candidate_and_new_source(self):
        before = session.snapshot()
        self.new_session()
        other = {"ssh": {"port": 2222, "allow": ["203.0.113.9/32"]}}
        both = {"ssh": {"port": 2222, "allow": ["203.0.113.8/32", "203.0.113.9/32"]}}
        with self.assertRaises(RuntimeError):
            session.confirm(before, other)
        with self.assertRaises(RuntimeError):
            session.confirm(before, {"ssh": dict(self.policy["ssh"], port=22)})
        with self.assertRaises(RuntimeError):
            session.confirm(before, both, self.policy)
        self.assertEqual(session.confirm(before, both, other)["ip"], "203.0.113.8")
        self.assertEqual(session.confirm(before, self.policy, both)["port"], 2222)


class TestProcessTree(unittest.TestCase):
    def test_privilege_separation(self):
        with tempfile.TemporaryDirectory() as d:
            proc = Path(d)
            for pid, parent, start in [(33, 32, 77), (32, 31, 50), (31, 1, 45)]:
                node = proc / str(pid)
                (node / "fd").mkdir(parents=True)
                (node / "stat").write_text(
                    f"{pid} (name () with spaces) S {parent} " + "0 "*17 + str(start),
                    encoding="ascii")
                for fd in ("0", "3", "4"):
                    (node / "fd" / fd).touch()
            def readlink(path):
                if path.name == "4":
                    raise FileNotFoundError
                return "socket:[123]" if path.name == "3" else "/dev/null"
            with patch.object(session, "_PROC", proc), patch.object(os, "getppid", return_value=33), \
                    patch.object(session, "_is_openssh", side_effect=lambda p: p.name != "33"), \
                    patch.object(os, "readlink", side_effect=readlink):
                self.assertEqual(session._ssh_owners(), {123: 45})

    def test_executable_identity(self):
        proc = Path("/proc/123")
        for name in ("sshd", "sshd-auth", "sshd-session", "sshd (deleted)"):
            with patch.object(os, "readlink", return_value="/usr/sbin/" + name), \
                    patch.object(Path, "stat") as st:
                st.return_value.st_uid, st.return_value.st_mode = 0, 0o755
                self.assertTrue(session._is_openssh(proc))
                st.return_value.st_uid = 1000
                with self.assertRaises(RuntimeError):
                    session._is_openssh(proc)
        with patch.object(os, "readlink", return_value="/bin/bash"):
            self.assertFalse(session._is_openssh(proc))
