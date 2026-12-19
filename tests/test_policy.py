"""Portable tests, with no privileges, network access or host firewall changes."""

from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from vfwlib import policy


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.base = policy.initial("vm", "203.0.113.8", 2222)
        self.web = policy.allow(self.base, "tcp", 443, source="192.0.2.5")
        clock = patch.object(policy, "_now", return_value=datetime(2029, 12, 31, 23, 50, tzinfo=timezone.utc))
        self.clock = clock.start()
        self.addCleanup(clock.stop)

    def test_example(self):
        path = Path(__file__).resolve().parents[1] / "policy.example.json"
        text = path.read_text(encoding="utf-8")
        self.assertEqual(policy.loads(text), json.loads(text))

    def test_initial_ipv6(self):
        p = policy.initial("docker", "2001:db8:0::4", 443, True, "internet", 300)
        self.assertEqual(p["ssh"], {"port": 443, "allow": ["2001:db8::4/128"]})
        self.assertEqual(p["rules"], [])
        self.assertEqual(p["default_input"], "DROP")
        self.assertEqual(p["default_output"], "DROP")
        self.assertTrue(p["allow_ping"])

    def test_duplicate_keys_and_nonstandard_json(self):
        for invalid in ('{"x":1,"x":2}', '{"x":{"y":0,"y":1}}',
                        '{"x":[{"y":0,"y":1}]}', '[NaN]', 'Infinity', '[]', 'null', '', None):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                policy.loads(invalid)
        with self.assertRaisesRegex(ValueError, "重复"):
            policy.loads(json.dumps(self.web).replace('"enabled": true', '"enabled": false, "enabled": true'))

    def test_unknown_and_missing_fields(self):
        for obj in (self.web, self.web["ssh"], self.web["rules"][0]):
            with self.subTest(keys=obj.keys()):
                obj["shell"] = "some command"
                with self.assertRaisesRegex(ValueError, "未知"):
                    policy.validate(self.web)
                obj.pop("shell")
                k = next(iter(obj))
                v = obj.pop(k)
                with self.assertRaisesRegex(ValueError, "缺少"):
                    policy.validate(self.web)
                obj[k] = v

    def test_bad_policy_types_and_values(self):
        for field, value in (("schema_version", True), ("schema_version", 2),
                             ("allow_ping", 1), ("default_input", "ACCEPT"), ("egress", "internet"),
                             ("default_output", "DROP"), ("rollback_seconds", 0),
                             ("rollback_seconds", 3601), ("mode", "auto"), ("mode", []),
                             ("egress", {}), ("rules", {}), ("ssh", None)):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                policy.validate({**self.web, field: value})
        for bad in (True, 0, "22", 22.0, -1, 65536):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                policy.initial("vm", "203.0.113.1", bad)

    def test_bad_rule_fields(self):
        for field, value in (("id", "R000"), ("id", "R01"), ("id", "R001\n-A INPUT"),
                             ("protocol", "all"), ("protocol", ["tcp"]), ("port", False),
                             ("port", 1.2), ("port", 65536), ("enabled", 1), ("source", 123),
                             ("expires_at", "2030-02-30T00:00:00Z"), ("expires_at", "2030-01-02T03:04:05"),
                             ("expires_at", True), ("expires_at", "2038-01-19T03:14:08Z"),
                             ("comment", "\n-A INPUT"), ("comment", "\x1b[2J"), ("comment", "\ud800")):
            with self.subTest(field=field, value=repr(value)), self.assertRaises(ValueError):
                policy.validate({**self.web, "rules": [{**self.web["rules"][0], field: value}]})

    def test_duplicate_id_or_normalized_grant_rejected(self):
        for new in ({"port": 80}, {"id": "R009", "source": "192.0.2.5"}):
            other = {**self.web["rules"][0], **new}
            with self.assertRaises(ValueError):
                policy.validate({**self.web, "rules": [*self.web["rules"], other]})

    def test_explicit_public_only(self):
        p = policy.allow(self.base, "tcp", 80, public="both")
        self.assertEqual([r["source"] for r in p["rules"]], ["0.0.0.0/0", "::/0"])
        self.assertEqual([r["id"] for r in p["rules"]], ["R001", "R002"])
        for kwargs in ({}, {"source": "0.0.0.0/0"}, {"source": "::/0"}, {"public": "all"},
                       {"source": "192.0.2.1", "public": "both"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                policy.allow(self.base, "tcp", 80, **kwargs)

    def test_malformed_networks(self):
        for source in ("192.0.2.9/24", "192.0.2.0/255.255.255.0", "192.00.2.1", "10.1.1.1 -j ACCEPT",
                       "192.0.2.0/00", "bad.example.com", "::ffff:192.0.2.3", "fe80::1%eth0"):
            with self.subTest(source=source), self.assertRaises(ValueError):
                policy.allow(self.base, "udp", 53, source=source)

    def test_no_ssh_bypass_even_if_disabled(self):
        with self.assertRaises(ValueError):
            policy.allow(self.base, "tcp", 2222, public="both")
        self.web["rules"][0].update(enabled=False, port=2222)
        with self.assertRaises(ValueError):
            policy.loads(json.dumps(self.web))

    def test_ssh_rejects_unusable_or_nonspecific_sources(self):
        for addr in ("0.0.0.0", "0.0.0.0/0", "::/0", "127.0.0.1", "0.0.0.1", "255.255.255.255",
                     "224.0.0.1", "169.254.2.1", "192.0.2.0/24", "::1", "::", "ff02::1", "fe80::1"):
            with self.subTest(addr=addr), self.assertRaises(ValueError):
                policy.ssh_change(self.base, "add", addr)
        for sources in ([], ["192.0.2.1/32", "192.0.2.1"], "192.0.2.1"):
            with self.subTest(sources=sources), self.assertRaises(ValueError):
                policy.validate({**self.base, "ssh": {"port": 22, "allow": sources}})

    def test_ssh_rotation_and_last_source(self):
        p = policy.ssh_change(self.base, "add", "10.1.2.3")
        self.assertEqual(policy.ssh_change(p, "add", "10.1.2.3"), p)
        q = policy.ssh_change(p, "delete", "203.0.113.8")
        self.assertEqual(q["ssh"]["allow"], ["10.1.2.3/32"])
        with self.assertRaises(ValueError):
            policy.ssh_change(q, "delete", "10.1.2.3")

    def test_no_aliasing_and_stable_ids(self):
        snapshot = deepcopy(self.web)
        p = policy.allow(self.web, "udp", 53, source="2001:db8::/32", comment="DNS")
        q = policy.delete(p, "R001")
        self.assertEqual(q["rules"][0]["id"], "R002")
        with self.assertRaises(ValueError):
            policy.delete(q, "R001")
        p["ssh"]["allow"].clear()
        p["rules"][0]["source"] = "::/0"
        self.assertEqual(self.web, snapshot)

    def test_ttl_and_prune(self):
        p = policy.allow(self.web, "tcp", 80, public="v6", ttl="30m")
        self.assertEqual(p["rules"][1]["expires_at"], "2030-01-01T00:20:00Z")
        self.assertEqual(policy.prune(p), p)
        self.clock.return_value = datetime(2030, 1, 1, 0, 20, tzinfo=timezone.utc)
        self.assertTrue(policy.expired(p["rules"][1]))
        self.assertEqual(policy.prune(p), self.web)
        self.assertEqual(len(p["rules"]), 2)
        readded = policy.allow(p, "tcp", 80, public="v6")
        self.assertIsNone(readded["rules"][-1]["expires_at"])

    def test_invalid_ttl(self):
        for ttl in ("0m", "-1h", "3min", "2", 1, "1.5d", "99999999999w", "5000d", ""):
            with self.subTest(ttl=ttl), self.assertRaises(ValueError):
                policy.allow(self.base, "tcp", 80, public="v4", ttl=ttl)

    def test_duplicate_grant_cannot_extend_a_temporary_authorization(self):
        p = policy.allow(self.base, "tcp", 80, public="v6", ttl="1h")
        with self.assertRaisesRegex(ValueError, "冲突"):
            policy.allow(p, "tcp", 80, public="both")
        self.assertEqual(len(p["rules"]), 1)
        self.assertEqual(p["rules"][0]["expires_at"], "2030-01-01T00:50:00Z")

    def test_merge_preserves_local_settings_and_ids(self):
        remote = policy.initial("docker", "2001:db8::1", 22, True, "internet", 60)
        remote = policy.allow(remote, "udp", 80, source="198.51.100.0/24")
        remote = policy.allow(remote, "tcp", 443, source="192.0.2.5")
        merged, report = policy.merge_report(self.web, remote)
        self.assertIn("R001 → R002", report)
        self.assertIn("跳过", report)
        self.assertEqual(policy.delete(merged, "R002"), self.web)
        self.assertEqual(policy.merge(merged, remote), merged)
        self.assertEqual(policy.allow(self.web, "tcp", 443, source="192.0.2.5"), self.web)

    def test_merge_skips_expired_and_rejects_conflicts(self):
        remote = policy.allow(self.base, "tcp", 443, source="192.0.2.5", ttl="1d")
        with self.assertRaisesRegex(ValueError, "冲突"):
            policy.merge(self.web, remote)
        remote["rules"][0].update(enabled=False, expires_at=None)
        with self.assertRaisesRegex(ValueError, "冲突"):
            policy.merge(self.web, remote)
        remote["rules"][0].update(enabled=True, expires_at="2020-01-02T00:00:00Z")
        self.assertEqual(policy.merge(self.web, remote), self.web)

    def test_merge_cannot_open_target_ssh(self):
        remote = policy.initial("vm", "192.0.2.1", 22)
        remote = policy.allow(remote, "tcp", 2222, public="both")
        with self.assertRaisesRegex(ValueError, "SSH"):
            policy.merge(self.web, remote)

    def test_sensitive_changes(self):
        self.assertTrue(policy.sensitive(None, self.base))
        self.assertFalse(policy.sensitive(self.base, self.web))
        self.assertTrue(policy.sensitive(self.web, policy.ssh_change(self.web, "add", "192.0.2.1")))
        self.assertTrue(policy.sensitive(self.web, {**self.web, "mode": "docker"}))
        self.assertTrue(policy.sensitive(self.web, {**self.web, "egress": "internet", "default_output": "DROP"}))

    def test_diff_includes_remaining_grants(self):
        both = policy.allow(self.web, "tcp", 443, public="both")
        after = policy.delete(both, "R001")
        report = policy.diff(both, after)
        self.assertIn("- R001", report)
        self.assertIn("重叠授权 R002", report)
        self.assertNotIn("R003", report)
        self.assertIn("全网公开", policy.diff(self.web, both))
        self.assertIn("203.0.113.8/32", policy.diff(None, self.web))
        self.assertEqual(policy.diff(self.web, self.web), "无变更")


if __name__ == "__main__":
    unittest.main()
