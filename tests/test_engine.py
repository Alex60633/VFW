"""Exercise transactions against a disposable store, without touching the host."""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from io import StringIO
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from vfwlib import cli, engine, policy, session, store


class TransactionTests(unittest.TestCase):
    def setUp(self):
        resources = ExitStack()
        self.addCleanup(resources.close)
        resources.enter_context(redirect_stdout(StringIO()))
        self.stderr = resources.enter_context(redirect_stderr(StringIO()))
        self.db = store.Store(Path(resources.enter_context(TemporaryDirectory())))
        # Production checks root ownership and takes a Linux flock in the caller.
        # These tests run in a private temporary directory, even without root.
        for directory in (self.db.state, self.db.backups, self.db.run):
            directory.mkdir(parents=True)
        if os.name == "nt":
            resources.enter_context(patch.object(store, "syncdir"))
        self.fw = resources.enter_context(patch.object(engine, "firewall", Mock()))
        resources.enter_context(patch.object(cli, "firewall", self.fw))
        self.fw.snapshot.return_value = {"4": ["previous-v4"], "6": ["previous-v6"]}
        self.fw.environment.return_value = []
        self.fw.diagnose.return_value = []
        self.host = resources.enter_context(patch.object(engine, "host", Mock()))
        resources.enter_context(patch.object(cli, "host", self.host))
        self.host.synced.return_value = True
        resources.enter_context(patch.object(engine, "log"))
        self.time = resources.enter_context(patch.object(engine, "time"))
        self.time.monotonic.return_value = 100
        self.clock = resources.enter_context(patch.object(policy, "_now"))
        self.clock.return_value = datetime(2030, 1, 1, tzinfo=timezone.utc)
        self.listening = resources.enter_context(patch.object(session, "listening", return_value=True))
        self.snapshot = resources.enter_context(patch.object(session, "snapshot"))
        self.snapshot.return_value = {"inodes": [10], "ticks": 1200, "boot_id": "boot-a"}
        self.boot_id = resources.enter_context(patch.object(session, "_boot_id", return_value="boot-a"))
        self.ssh = resources.enter_context(patch.object(session, "current"))
        self.ssh.return_value = {"ip": "192.0.2.8", "port": 2222, "inode": 11, "started": 1300}
        self.base = policy.initial("vm", "192.0.2.8", 2222)
        self.web = policy.allow(self.base, "tcp", 443, source="198.51.100.5")

    def seed(self, p=None):
        self.db.commit({"id": "baseline", "policy": p or self.base, "file": None})
        self.db.marker.write_bytes(b"vfw\n")

    def start(self):
        engine.change(self.db, None, self.base, "init", install=True)
        return self.db.transaction()

    def command(self, *argv):
        return cli.dispatch(cli.parser().parse_args(list(argv)), self.db)

    def test_first_install_waits_for_fresh_ssh_before_persisting(self):
        def apply(candidate):
            pending = self.db.transaction()
            self.host.arm.assert_called_once_with(pending["id"], 180)
            self.assertEqual(pending["before"], self.fw.snapshot.return_value)
            self.assertEqual(candidate, self.base)
            self.snapshot.assert_not_called()

        self.fw.apply.side_effect = apply
        tx = self.start()
        self.assertTrue(tx["trial"])
        self.host.stage.assert_called_once_with(self.db)
        self.host.enable.assert_not_called()
        self.assertFalse(self.db.config.exists())
        self.assertFalse(self.db.marker.exists())
        self.assertIsNone(self.db.current())
        self.ssh.return_value["inode"] = 10
        with self.assertRaises(RuntimeError):
            engine.confirm(self.db, tx)
        self.assertEqual(self.db.transaction(), tx)
        self.assertFalse(self.db.good.exists())
        self.ssh.return_value["inode"] = 11
        engine.confirm(self.db, tx)
        self.assertEqual(self.db.confirmed(), (tx["id"], self.base))
        self.assertFalse(self.db.edited(self.base))
        self.assertTrue(self.db.marker.exists())
        self.assertIsNone(self.db.transaction())
        self.assertFalse(self.db.backup_files())
        self.host.enable.assert_called_once()
        self.host.disarm.assert_called_once_with(tx["id"])

    def test_dry_run_preflights_without_installing(self):
        engine.change(self.db, None, self.base, "init", install=True, dry=True)
        self.fw.preflight.assert_called_once_with(self.base)
        self.fw.apply.assert_not_called()
        self.host.stage.assert_not_called()
        self.host.arm.assert_not_called()
        self.assertIsNone(self.db.transaction())
        self.assertIsNone(self.db.current())

    def test_no_changes_without_listener_snapshot_and_timer(self):
        self.listening.return_value = False
        with self.assertRaises(RuntimeError):
            self.start()
        self.listening.return_value = True
        self.fw.snapshot.side_effect = RuntimeError("cannot take snapshot")
        with self.assertRaises(RuntimeError):
            self.start()
        self.host.arm.assert_not_called()
        self.fw.snapshot.side_effect = None
        self.host.arm.side_effect = RuntimeError("timer unavailable")
        with self.assertRaises(RuntimeError):
            self.start()
        self.fw.apply.assert_not_called()
        self.assertFalse(self.db.pending.exists())

    def test_session_snapshot_failure_after_apply_reverts_immediately(self):
        self.snapshot.side_effect = RuntimeError("cannot read procfs")
        with self.assertRaisesRegex(RuntimeError, "procfs"):
            self.start()
        self.fw.apply.assert_called_once_with(self.base)
        self.fw.restore.assert_called_once_with(self.fw.snapshot.return_value)
        self.assertIsNone(self.db.transaction())
        self.assertIsNone(self.db.current())

    def test_oversized_rollback_snapshot_is_refused_before_applying(self):
        self.fw.snapshot.return_value = {"4": ["X" * 4_194_304]}
        with self.assertRaises(ValueError):
            self.start()
        self.fw.apply.assert_not_called()
        self.host.arm.assert_not_called()
        self.assertIsNone(self.db.transaction())

    def test_oversized_session_snapshot_reverts_using_initial_pending_record(self):
        self.snapshot.return_value["inodes"] = ["X" * 4_194_304]
        with self.assertRaises(ValueError):
            self.start()
        self.fw.restore.assert_called_once_with(self.fw.snapshot.return_value)
        self.assertIsNone(self.db.transaction())

    def test_trial_blocks_writes_and_refresh_until_rollback(self):
        tx = self.start()
        with self.assertRaises(RuntimeError):
            engine.change(self.db, None, self.web, "init")
        engine.reconcile(self.db)
        self.fw.apply.assert_called_once()
        self.fw.diagnose.assert_not_called()
        engine.rollback(self.db, tx)
        self.fw.restore.assert_called_once_with(tx["before"])
        self.assertFalse(self.db.pending.exists())
        self.assertFalse(self.db.marker.exists())
        self.assertIsNone(self.db.current())

    def test_rule_drift_prevents_confirm(self):
        tx = self.start()
        self.fw.diagnose.return_value = ["missing IPv6 hook"]
        with self.assertRaisesRegex(RuntimeError, "IPv6"):
            engine.confirm(self.db, tx)
        self.assertEqual(self.db.transaction(), tx)
        self.assertIsNone(self.db.current())
        self.host.disarm.assert_not_called()

    def test_confirm_at_deadline_rolls_back_without_accepting(self):
        tx = self.start()
        self.time.monotonic.return_value = tx["deadline"]
        with self.assertRaises(RuntimeError):
            engine.confirm(self.db, tx)
        self.ssh.assert_not_called()
        self.fw.restore.assert_called_once_with(tx["before"])
        self.assertIsNone(self.db.current())
        self.assertIsNone(self.db.transaction())

    def test_deadline_rechecked_after_firewall_verification(self):
        tx = self.start()

        def slow_check(candidate):
            self.time.monotonic.return_value = tx["deadline"]
            return []

        self.fw.diagnose.side_effect = slow_check
        with self.assertRaises(RuntimeError):
            engine.confirm(self.db, tx)
        self.fw.diagnose.assert_called_once_with(self.base)
        self.fw.restore.assert_called_once_with(tx["before"])
        self.assertIsNone(self.db.current())

    def test_failed_apply_keeps_last_good_and_disarms_after_restore(self):
        self.seed()
        self.fw.apply.side_effect = RuntimeError("IPv6 failed")
        with self.assertRaisesRegex(RuntimeError, "IPv6"):
            engine.change(self.db, self.base, self.web, "allow")
        self.fw.restore.assert_called_once_with(self.fw.snapshot.return_value)
        self.host.disarm.assert_called_once()
        self.assertEqual(self.db.confirmed(), ("baseline", self.base))
        self.assertFalse(self.db.edited(self.base))
        self.assertIsNone(self.db.transaction())

    def test_failed_restore_preserves_pending_data_for_retry(self):
        tx = self.start()
        self.fw.restore.side_effect = RuntimeError("restore failed")
        with self.assertRaisesRegex(RuntimeError, "restore failed"):
            engine.rollback(self.db, tx)
        self.assertEqual(self.db.transaction(), tx)
        self.host.disarm.assert_not_called()
        self.fw.restore.side_effect = None
        engine.rollback(self.db, self.db.transaction())
        self.assertIsNone(self.db.transaction())

    def test_manual_backup_and_restore_require_fresh_confirmation(self):
        self.seed()
        self.command("backup")
        self.assertEqual(self.db.history(1)["reason"], "manual")
        engine.change(self.db, self.base, self.web, "allow")
        self.assertEqual(self.db.current(), self.web)
        self.assertFalse(self.db.edited(self.web))
        self.assertIsNone(self.db.transaction())
        self.assertEqual(self.db.history(2)["policy"], self.base)
        engine.change(self.db, self.web, self.web, "allow")
        self.assertEqual(len(self.db.backup_files()), 2)
        self.command("restore", "1", "--dry-run")
        self.assertIsNone(self.db.transaction())
        self.command("restore", "1")
        self.assertEqual(self.db.history(3)["policy"], self.web)
        self.assertEqual(self.db.current(), self.web)
        self.command("confirm")
        self.assertEqual(self.db.current(), self.base)
        self.assertFalse(self.db.edited(self.base))

    def test_stale_timer_ids_cannot_roll_back_new_or_committed_changes(self):
        tx = self.start()
        self.command("_rollback", "old-id")
        self.assertEqual(self.db.transaction(), tx)
        self.command("confirm")
        # Simulate process death after writing the commit marker but before
        # unlinking pending.json and cancelling the timer.
        self.db.pending.write_bytes(store.encode(tx))
        self.command("_rollback", tx["id"])
        self.assertIsNone(self.db.transaction())
        self.assertEqual(self.db.current(), self.base)
        self.fw.restore.assert_not_called()

    def test_timer_rolls_back_only_matching_pending_transaction(self):
        tx = self.start()
        self.time.monotonic.return_value = tx["deadline"] + 1
        self.command("_rollback", tx["id"])
        self.command("_rollback", tx["id"])
        self.fw.restore.assert_called_once_with(tx["before"])
        self.assertIsNone(self.db.transaction())

    def test_export_uses_confirmed_snapshot_and_refuses_overwrite(self):
        self.seed()
        exported = self.db.root / "export.json"
        self.db.config.write_bytes(store.encode(self.web))
        self.command("export", str(exported))
        self.assertEqual(policy.loads(store.read_data(exported)), self.base)
        with self.assertRaises(FileExistsError):
            self.command("export", str(exported))
        self.fw.apply.assert_not_called()

    def test_import_merges_business_rules_and_full_import_forces_trial(self):
        self.seed()
        path = self.db.root / "other.json"
        remote = policy.initial("docker", "2001:db8::1", 22)
        path.write_bytes(store.encode(policy.allow(remote, "tcp", 443, source="198.51.100.5")))
        self.command("import", str(path), "--dry-run")
        self.assertEqual(self.db.current(), self.base)
        self.command("import", str(path))
        self.assertEqual(self.db.current(), self.web)
        self.assertIsNone(self.db.transaction())
        path.write_bytes(store.encode(self.base))
        self.command("import", str(path), "--full")
        self.assertTrue(self.db.transaction()["trial"])
        self.assertEqual(self.db.current(), self.web)
        self.command("rollback")
        self.assertEqual(self.db.current(), self.web)

    def test_backup_rotation_retains_manual_and_newest_automatic_numbers(self):
        manual = self.db.backup(self.base, "manual")
        for _ in range(31):
            self.db.backup(self.web, "allow")
        self.db.trim()
        self.assertIn(manual, self.db.backup_files())
        self.assertEqual(len(self.db.backup_files()), 31)
        self.assertFalse((self.db.backups / "2.json").exists())
        self.assertEqual(self.db.history(32)["policy"], self.web)
        self.assertEqual(self.db.backup(self.base, "manual").stem, "33")

    def test_pending_hand_edits_survive_boot_and_block_ordinary_writes(self):
        self.seed()
        for edit in (store.encode(self.web), b"{unparseable"):
            self.db.config.write_bytes(edit)
            self.assertTrue(self.db.edited(self.base))
            with self.assertRaises(RuntimeError):
                engine.change(self.db, self.base, self.web, "allow")
            engine.reconcile(self.db, boot=True)
            self.fw.apply.assert_called_with(self.base)
            self.assertEqual(self.db.config.read_bytes(), edit)
        self.assertFalse(self.db.backup_files())
        self.host.arm.assert_not_called()

    def test_reload_with_added_ssh_requires_login_from_added_source(self):
        self.seed()
        candidate = policy.ssh_change(self.base, "add", "2001:db8::3")
        self.db.config.write_bytes(store.encode(candidate))
        engine.change(self.db, self.base, candidate, "reload")
        tx = self.db.transaction()
        with self.assertRaises(RuntimeError):
            engine.confirm(self.db, tx)
        self.assertEqual(self.db.current(), self.base)
        self.ssh.return_value["ip"] = "2001:db8::3"
        engine.confirm(self.db, tx)
        self.assertEqual(self.db.current(), candidate)

    def test_edit_during_trial_prevents_commit_and_preserves_draft(self):
        self.seed()
        engine.change(self.db, self.base, self.web, "restore", trial=True)
        draft = store.encode({**self.base, "allow_ping": True})
        self.db.config.write_bytes(draft)
        with self.assertRaises(RuntimeError):
            engine.confirm(self.db, self.db.transaction())
        self.fw.restore.assert_called_once()
        self.assertEqual(self.db.current(), self.base)
        self.assertEqual(self.db.config.read_bytes(), draft)

    def test_failed_snapshot_write_before_rename_reverts_firewall(self):
        self.seed()
        write = store.atomic

        def disk_full(path, *args, **kwargs):
            if path == self.db.good:
                raise OSError("disk full")
            return write(path, *args, **kwargs)

        with patch.object(store, "atomic", side_effect=disk_full), self.assertRaises(OSError):
            engine.change(self.db, self.base, self.web, "allow")
        self.assertEqual(self.db.current(), self.base)
        self.assertFalse(self.db.edited(self.base))
        self.fw.restore.assert_called_once()
        self.assertIsNone(self.db.transaction())

    def test_failed_first_commit_leaves_no_draft_blocking_retry(self):
        tx = self.start()
        write = store.atomic

        def disk_full(path, *args, **kwargs):
            if path == self.db.good:
                raise OSError("disk full")
            return write(path, *args, **kwargs)

        with patch.object(store, "atomic", side_effect=disk_full), self.assertRaises(OSError):
            engine.confirm(self.db, tx)
        self.assertFalse(self.db.config.exists())
        self.assertFalse(self.db.marker.exists())
        self.assertIsNone(self.db.transaction())
        engine.confirm(self.db, self.start())
        self.assertEqual(self.db.current(), self.base)

    def test_failure_after_snapshot_rename_does_not_undo_visible_commit(self):
        self.seed()
        write = store.atomic

        def directory_sync_failure(path, *args, **kwargs):
            write(path, *args, **kwargs)
            if path == self.db.good:
                raise OSError("directory fsync failed")

        with patch.object(store, "atomic", side_effect=directory_sync_failure):
            engine.change(self.db, self.base, self.web, "allow")
        self.assertEqual(self.db.current(), self.web)
        self.assertIsNone(self.db.transaction())
        self.fw.restore.assert_not_called()

    def test_unsynced_clock_omits_temporary_grants_and_prevents_new_ones(self):
        p = policy.allow(self.web, "tcp", 80, public="both", ttl="2m")
        self.host.synced.return_value = False
        with self.assertRaises(RuntimeError):
            engine.precheck(p)
        self.assertEqual(engine.effective(p), self.web)
        self.host.synced.return_value = True
        self.assertEqual(engine.effective(p), p)
        self.clock.return_value += timedelta(minutes=2)
        self.assertEqual(engine.effective(p), self.web)

    def test_missing_or_corrupt_snapshot_on_cold_boot_uses_emergency(self):
        engine.reconcile(self.db, boot=True)
        self.fw.emergency.assert_not_called()
        self.seed()
        self.db.good.unlink()
        with self.assertRaises(RuntimeError):
            engine.reconcile(self.db, boot=True)
        self.db.good.write_text('{"id": "broken", "policy": {}}', encoding="utf-8")
        with self.assertRaises(ValueError):
            engine.reconcile(self.db, boot=True)
        self.assertEqual(self.fw.emergency.call_count, 2)
        self.fw.apply.assert_not_called()

    def test_stored_metadata_rejects_duplicate_fields(self):
        self.seed()
        history = self.db.backup(self.base, "manual")
        self.db.pending.write_bytes(b'{"id":"x"}')
        for path, read in ((self.db.good, self.db.current), (history, lambda: self.db.history(1)),
                           (self.db.pending, self.db.transaction)):
            with self.subTest(path=path):
                valid = path.read_bytes()
                path.write_bytes(b'{"id":"different",' + valid[1:])
                with self.assertRaises(ValueError):
                    read()
                path.write_bytes(valid)

    def test_damaged_snapshot_after_good_boot_does_not_replace_live_rules(self):
        self.seed()
        engine.reconcile(self.db, boot=True)
        self.db.good.write_text("{", encoding="utf-8")
        for cold in (False, True):
            with self.assertRaises(ValueError):
                engine.reconcile(self.db, boot=cold)
        self.fw.apply.assert_called_once_with(self.base)
        self.fw.emergency.assert_not_called()

    def test_missing_snapshot_restore_requires_console_then_new_ssh(self):
        self.seed()
        self.command("backup")
        self.db.good.unlink()
        with self.assertRaises(RuntimeError):
            self.command("restore", "1")
        fresh = self.ssh.return_value
        self.ssh.return_value = None
        self.command("restore", "1")
        self.assertTrue(self.db.transaction()["trial"])
        with self.assertRaises(RuntimeError):
            self.command("confirm")
        self.assertFalse(self.db.good.exists())
        self.ssh.return_value = fresh
        self.command("confirm")
        self.assertEqual(self.db.current(), self.base)


if __name__ == "__main__":
    unittest.main()
