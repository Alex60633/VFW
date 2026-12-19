"""Offline tests. The fake below refuses any command it cannot model."""
from copy import deepcopy
import ipaddress as ip
import json
from pathlib import Path
import shlex
import unittest
from unittest.mock import patch

from vfwlib import firewall as fw


def config(mode="vm"):
    path = Path(__file__).resolve().parents[1] / "policy.example.json"
    return dict(json.loads(path.read_text(encoding="utf-8")), mode=mode)


def bridge():
    return fw._Network(local={ip.ip_address("192.0.2.5"), ip.ip_address("2001:db8::5")},
                       bridges={"docker0": [ip.ip_network("172.17.0.0/16"), ip.ip_network("fd00::/64")]},
                       docker=True)


class FakeKernel:
    """Exercise the actual save parser, generated commands and compensating writes."""
    def __init__(self):
        self.chains = {f: {"INPUT": [], "OUTPUT": [], "FORWARD": []} for f in ("4", "6")}
        self.writes = []
        self.fail = set()
        self.corrupt = False

    @staticmethod
    def save(chains):
        lines = ["*filter"]
        for name in chains:
            policy = "ACCEPT" if name in ("INPUT", "OUTPUT", "FORWARD") else "-"
            lines.append(f":{name} {policy} [0:0]")
        for name, rules in chains.items():
            lines.extend(f"-A {name} {line}" for line in rules)
        return "\n".join([*lines, "COMMIT", ""])

    @staticmethod
    def replay(chains, batch):
        lines = batch.splitlines()
        assert lines[0] == "*filter" and lines[-1] == "COMMIT"
        for line in lines[1:-1]:
            if line.startswith(":"):
                name = line[1:].split()[0]
                assert name.startswith("VFW_")
                chains[name] = []
                continue
            op, name, *rest = line.split(" ", 2)
            if op == "-N":
                assert name == "DOCKER-USER" and name not in chains
                chains[name] = []
            elif op == "-A":
                assert name.startswith("VFW_")
                chains[name].append(rest[0])
            elif op == "-D":
                assert "--comment vfw" in rest[0]
                chains[name].remove(rest[0])
            elif op == "-I":
                idx, rule = rest[0].split(" ", 1)
                chains[name].insert(int(idx) - 1, rule)
            elif op == "-F":
                assert name.startswith("VFW_")
                chains[name] = []
            elif op == "-X":
                assert not chains[name]
                assert all(rule.split()[-1] != name for rules in chains.values() for rule in rules)
                del chains[name]
            else:
                raise AssertionError("unexpected command " + line)

    def __call__(self, tool, *args, data=None):
        family = "6" if tool.startswith("ip6") else "4"
        if args == ("--version",):
            return tool + " v1.8.9 (nf_tables)"
        if tool == "ip":
            return "[]"
        if tool.endswith("-save"):
            return self.save(self.chains[family])
        if not tool.endswith("-restore") or "--noflush" not in args:
            raise AssertionError("unexpected tool " + tool)
        test = "--test" in args
        self.writes.append((family, test))
        if (family, test) in self.fail:
            raise RuntimeError("simulated restore failure")
        next_state = deepcopy(self.chains[family])
        self.replay(next_state, data)
        if not test:
            self.chains[family] = next_state
            if self.corrupt and family == "6":
                self.corrupt = False
                next_state["VFW_IN"].pop()
        return ""


class Rules(unittest.TestCase):
    def test_ssh_and_defaults(self):
        with patch.object(fw, "_run", side_effect=AssertionError("offline")):
            rules = fw.preview(config())
        four, six = rules.split("# ip6tables")
        self.assertIn("-s 203.0.113.8/32 -p tcp -m tcp --dport 2222", four)
        self.assertNotIn("2222", six)
        self.assertNotIn("--dport 443", rules)  # disabled
        for block in (four, six):
            self.assertIn("--ctstate ESTABLISHED --ctdir REPLY", block)
            self.assertNotIn("ESTABLISHED,RELATED", block)
            self.assertIn("-A VFW_FWD -j DROP", block)
            self.assertIn("-A VFW_OUT -j ACCEPT", block)
            self.assertIn("-A VFW_IN -j DROP", block)
            self.assertNotIn("--limit", block)
        self.assertIn("--icmpv6-type 135 -m hl --hl-eq 255", six)
        self.assertIn("-s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 134", six)
        self.assertIn("--icmpv6-type 2 -m conntrack --ctstate RELATED", six)

    def test_enabled_ipv6_ping_dhcp(self):
        p = config()
        p["ssh"]["allow"] = ["2001:db8::1/128"]
        p["allow_ping"] = True
        net = fw._Network(dhcp={("6", "ens3")})
        v6 = "\n".join(fw._compile(p, "6", net)["VFW_IN"])
        self.assertIn("-s 2001:db8::1/128", v6)
        self.assertIn("--icmpv6-type 128 -m limit", v6)
        self.assertIn("-i ens3 -p udp -m udp --sport 547 --dport 546", v6)
        self.assertNotIn("--sport 67", fw.preview(p))

    def test_ttl_inclusive_stop_second_and_comments(self):
        p = config("docker")
        p["rules"][0].update(expires_at="2037-01-01T00:00:00Z", comment="text\nCOMMIT")
        p["rules"][1]["expires_at"] = "2000-12-01T00:00:00Z"
        net = bridge()
        net.ports.append(("docker0", "192.0.2.5", "tcp", 8080, "172.17.0.2", 80))
        chains = fw._compile(p, "4", net)
        for name in ("VFW_IN", "VFW_FWD"):
            rules = "\n".join(chains[name])
            self.assertIn("--datestop 2036-12-31T23:59:59", rules)
            self.assertNotIn("--dport 161", rules)
            self.assertNotIn("COMMIT", rules)

    def test_dnat_matches_exact_original_and_translated_endpoints(self):
        net = bridge()
        for port in (8080, 9090):
            net.ports.extend(fw._mapping(f"! -i docker0 -p tcp -m tcp --dport {port} "
                                         "-j DNAT --to-destination 172.17.0.2:80", "4", net))
        self.assertEqual(len(net.ports), 2)
        fwd = fw._compile(config("docker"), "4", net)["VFW_FWD"]
        self.assertEqual(fwd[-1], "-j DROP")
        self.assertIn("-i docker0 -j RETURN", fwd)
        self.assertFalse(any("-j ACCEPT" in rule for rule in fwd))
        rules = [rule for rule in fwd if "--ctorigdstport" in rule]
        self.assertEqual(len(rules), 1)
        self.assertIn("-s 198.51.100.0/24 -d 172.17.0.2 -o docker0", rules[0])
        self.assertIn("--dport 80 -m conntrack --ctstate DNAT", rules[0])
        self.assertIn("--ctorigdst 192.0.2.5 --ctorigdstport 8080 --ctdir ORIGINAL -j RETURN", rules[0])
        self.assertFalse(fw._mapping("-p tcp --dport 8080 --to-destination 10.1.1.2:80", "4", net))
        self.assertFalse(fw._mapping("-d 127.0.0.1/32 -p tcp --dport 8080 "
                                     "--to-destination 172.17.0.2:80", "4", net))
        v6 = fw._mapping("-p tcp --dport 8080 --to-destination [fd00::2]:80", "6", net)
        self.assertEqual(v6, [("docker0", "2001:db8::5", "tcp", 8080, "fd00::2", 80)])

    def test_egress_internet(self):
        p = dict(config("docker"), egress="internet", default_output="DROP")
        net = bridge()
        net.dns = ["10.0.0.2", "fd00::53"]
        for version, nameserver in (("4", "10.0.0.2"), ("6", "fd00::53")):
            chains = fw._compile(p, version, net)
            for name in ("VFW_OUT", "VFW_NET"):
                rules = chains[name]
                self.assertEqual(rules[-1], "-j DROP")
                self.assertTrue(any(f"-d {nameserver} -p udp -m udp --dport 53" in line for line in rules))
                if version == "4":
                    self.assertIn("-d 169.254.0.0/16 -j DROP", rules)
                    self.assertIn("-d 10.0.0.0/8 -j DROP", rules)
                else:
                    self.assertIn("-d 2000::/3 -m addrtype --dst-type UNICAST", rules[-2])
            self.assertIn("-i docker0 -g VFW_NET", chains["VFW_FWD"])
            self.assertIn("-i docker0 -m conntrack --ctstate ESTABLISHED --ctdir REPLY -j RETURN",
                          chains["VFW_FWD"])

    def test_unsafe_iptables_fields_rejected(self):
        with self.assertRaises(RuntimeError):
            fw._iface("br+")
        with self.assertRaises(RuntimeError):
            fw._iface("foo\nCOMMIT")
        p = config()
        p["rules"][0]["protocol"] = "tcp -j ACCEPT"
        with self.assertRaises(RuntimeError):
            fw.preview(p)
        with self.assertRaises(RuntimeError):
            fw._batch(fw._Table(), {"chains": {"VFW_IN": ["-j DROP\nCOMMIT"]}, "hooks": []})

    def test_save_normalization(self):
        self.assertEqual(fw._normal("-s 192.0.2.1/32 -m comment --comment vfw -j VFW_IN"),
                         fw._normal('-s 192.0.2.1 -m comment --comment "vfw" -j VFW_IN'))
        self.assertEqual(fw._normal("-p ipv6-icmp -m icmp6 --icmpv6-type 1"),
                         fw._normal("-p icmpv6 -m icmp6 --icmpv6-type 1"))
        self.assertIsNone(fw._hook("FORWARD", "-j DOCKER-USER"))


class Transactions(unittest.TestCase):
    def setUp(self):
        self.kernel = FakeKernel()
        for mock in (patch.object(fw, "_run", side_effect=self.kernel),
                     patch.object(fw.os.path, "exists", return_value=False)):
            mock.start()
            self.addCleanup(mock.stop)

    def test_dry_run_then_repeated_application(self):
        p = config()
        before = fw.snapshot()
        fw.preflight(p)
        self.assertEqual(self.kernel.writes, [("4", True), ("6", True)])
        self.assertEqual(fw.snapshot(), before)
        fw.apply(p)
        self.assertFalse(fw.diagnose(p))
        fw.apply(p)
        self.assertEqual(sum(not dry for _, dry in self.kernel.writes), 2)
        self.assertEqual(len(self.kernel.chains["4"]["INPUT"]), 1)
        self.kernel.chains["6"]["VFW_IN"].pop()
        self.assertIn("IPv6 VFW_IN", fw.diagnose(p)[0])
        fw.apply(p)
        self.assertFalse(fw.diagnose(p))
        fw.restore(json.loads(json.dumps(before)))
        self.assertEqual(fw.snapshot(), before)

    def test_docker_waiting_then_started_and_rollback(self):
        p = config("docker")
        before = fw.snapshot()
        fw.apply(p)
        self.assertIn("DOCKER-USER", self.kernel.chains["4"])
        self.assertEqual(self.kernel.chains["4"]["VFW_FWD"][-1], "-j DROP")
        v4 = self.kernel.chains["4"]
        v4["DOCKER-USER"].append("-j RETURN")
        v4["FORWARD"].insert(0, "-j DOCKER-USER")
        v4["DOCKER"] = ["-j RETURN"]
        self.assertTrue(fw.diagnose(p))
        fw.apply(p)
        self.assertEqual(v4["DOCKER"], ["-j RETURN"])
        self.assertEqual(self.kernel.chains["4"]["FORWARD"], ["-j DOCKER-USER"])
        self.assertFalse(fw.diagnose(p))
        fw.restore(before)
        self.assertEqual(self.kernel.chains["4"]["DOCKER-USER"], ["-j RETURN"])
        self.assertEqual(self.kernel.chains["4"]["FORWARD"], ["-j DOCKER-USER"])
        self.assertNotIn("DOCKER-USER", self.kernel.chains["6"])
        self.assertNotIn("DOCKER-USER", str(before))

    def test_ipv6_failure_rolls_back_ipv4(self):
        fw.apply(config())
        before = fw.snapshot()
        self.kernel.fail.add(("6", False))
        with self.assertRaisesRegex(RuntimeError, "已恢复双栈"):
            fw.apply(config("docker"))
        self.assertEqual(fw.snapshot(), before)
        self.assertNotIn("DOCKER-USER", self.kernel.chains["4"])

    def test_failure_verifying_one_family_restores_both(self):
        before = fw.snapshot()
        self.kernel.corrupt = True
        with self.assertRaisesRegex(RuntimeError, "验证失败"):
            fw.apply(config())
        self.assertEqual(fw.snapshot(), before)

    def test_test_failure_never_commits(self):
        self.kernel.fail.add(("6", True))
        with self.assertRaises(RuntimeError):
            fw.apply(config())
        self.assertTrue(all(test for _, test in self.kernel.writes))

    def test_emergency_attempts_each_stack(self):
        self.kernel.fail.add(("4", False))
        with self.assertRaisesRegex(RuntimeError, "IPv4"):
            fw.emergency()
        six = self.kernel.chains["6"]
        self.assertEqual(six["VFW_IN"][-1], "-j DROP")
        self.assertEqual(six["VFW_FWD"], ["-j DROP"])
        self.assertFalse(any("--dport" in line for line in six["VFW_IN"]))

    def test_foreign_filter_rejected(self):
        self.kernel.chains["4"]["INPUT"].append("-p tcp --dport 80 -j ACCEPT")
        self.assertTrue(fw.diagnose(config()))
        with self.assertRaisesRegex(RuntimeError, "非 VFW"):
            fw.apply(config())
        self.assertFalse(self.kernel.writes)

    def test_docker_native_and_unsupported_topology_rejected(self):
        with patch.object(fw, "_docker", return_value='{"FirewallBackend":"nftables"}'):
            with self.assertRaisesRegex(RuntimeError, "nftables"):
                fw._bridges()
        for driver, opts in (("macvlan", {}), ("bridge", {"com.docker.network.bridge.gateway_mode_ipv6": "routed"})):
            values = ["{}", "a"*64, json.dumps([{"Driver": driver, "Options": opts}])]
            with patch.object(fw, "_docker", side_effect=values):
                with self.assertRaisesRegex(RuntimeError, "不支持"):
                    fw._bridges()


if __name__ == "__main__":
    unittest.main()
