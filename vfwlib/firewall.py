"""VFW's iptables-nft backend. The caller holds the transaction lock.

Each family is one filter-table transaction. Never replay a whole table, even
on rollback: Docker owns its chains and can change them while SSH is pending.
"""
from __future__ import annotations

import datetime as dt
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
from dataclasses import dataclass, field


_BIN = {"4": "iptables", "6": "ip6tables"}
_IN, _OUT, _FWD, _NET = "VFW_IN", "VFW_OUT", "VFW_FWD", "VFW_NET"
_CHAINS = (_IN, _OUT, _FWD, _NET)
_DU = "DOCKER-USER"
_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
_SOCK = "/var/run/docker.sock"
_REPLY = "-m conntrack --ctstate ESTABLISHED --ctdir REPLY"
_ERROR = {"4": (3, 11, 12), "6": (1, 2, 3, 4)}


def _run(*args, data=None):
    # Never inherit a user's Docker context, XTABLES_LIBDIR or executable path.
    env = {"PATH": _PATH, "LC_ALL": "C", "TZ": "UTC", "HOME": "/root"}
    try:
        result = subprocess.run(args, input=data if data is not None else "",
                                capture_output=True, encoding="utf-8", errors="replace",
                                timeout=15, env=env, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"{args[0]} 执行失败: {exc}") from exc
    if result.returncode:
        raise RuntimeError(f"{args[0]} 返回 {result.returncode}: {result.stderr.strip()[:500]}")
    if "incompatible" in result.stderr.lower() and args[0].endswith("-save"):
        raise RuntimeError(f"{args[0]} 发现不兼容的规则表")
    return result.stdout


def _backend():
    for base in _BIN.values():
        for tool in (base, base + "-save", base + "-restore"):
            if "(nf_tables)" not in _run(tool, "--version"):
                raise RuntimeError(f"{tool} 不是 nf_tables 后端，请检查 alternatives")


@dataclass
class _Table:
    rules: dict = field(default_factory=dict)
    policies: dict = field(default_factory=dict)
    dnat: list = field(default_factory=list)


def _read(family):
    # An unused nft-backed family need not have a filter table yet.
    table = _Table()
    active = ""
    for line in _run(_BIN[family] + "-save").splitlines():
        if line.startswith("*"):
            active = line[1:]
        elif line == "COMMIT":
            active = ""
        elif active == "filter" and line.startswith(":"):
            name, policy, _ = line[1:].split(maxsplit=2)
            table.rules[name] = []
            table.policies[name] = policy
        elif active == "filter" and line.startswith("-A "):
            _, name, rule = line.split(maxsplit=2)
            table.rules.setdefault(name, []).append(rule)
        elif active == "nat" and line.startswith("-A DOCKER ") and "-j DNAT" in line:
            table.dnat.append(line[len("-A DOCKER "):])
    return table


def _port(value):
    if not str(value).isascii() or not str(value).isdigit() or not 1 <= int(value) <= 65535:
        raise RuntimeError("无效端口")
    return int(value)


def _iface(name):
    # A trailing '+' has wildcard semantics to xtables.
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", name):
        raise RuntimeError(f"不支持的接口名 {name!r}")
    return name


def _docker(*args):
    return _run("docker", "--host", "unix://" + _SOCK, *args)


def _bridges():
    """Resolve actual bridge names through the local daemon, never br-* globs."""
    path = Path("/etc/docker/daemon.json")
    if path.exists():
        config = json.loads(path.read_text(encoding="utf-8"))
        if config.get("firewall-backend", "iptables") != "iptables":
            raise RuntimeError("仅支持 Docker iptables 后端")
        if not config.get("iptables", True) or config.get("allow-direct-routing", False):
            raise RuntimeError("不支持关闭 Docker iptables 或启用直连路由")
    info = json.loads(_docker("info", "--format", "{{json .}}"))
    if (info.get("Swarm") or {}).get("LocalNodeState", "inactive") != "inactive":
        raise RuntimeError("不支持 Docker Swarm")
    if "nftables" in str(info.get("FirewallBackend", "")).lower():
        raise RuntimeError("不支持 Docker 原生 nftables 后端")
    ids = _docker("network", "ls", "-q", "--no-trunc").split()
    if not ids or any(not re.fullmatch("[0-9a-f]{64}", item) for item in ids):
        raise RuntimeError("无法核验 Docker 网络 ID")
    result = {}
    for network in json.loads(_docker("network", "inspect", *ids)):
        driver = network["Driver"]
        if driver in ("host", "null"):
            continue
        if driver != "bridge":
            raise RuntimeError(f"不支持 Docker 网络驱动 {driver}")
        options = network.get("Options") or {}
        for key, value in options.items():
            if key.startswith("com.docker.network.bridge.gateway_mode_") and value != "nat":
                raise RuntimeError(f"不支持 Docker 网关模式 {value}")
            if key == "com.docker.network.bridge.trusted_host_interfaces" and value:
                raise RuntimeError("不支持 Docker 直连容器接口")
        name = options.get("com.docker.network.bridge.name")
        if not name:
            name = "docker0" if network["Name"] == "bridge" else "br-" + network["Id"][:12]
        subnets = (network.get("IPAM") or {}).get("Config") or []
        result[_iface(name)] = [ip.ip_network(cfg["Subnet"]) for cfg in subnets if cfg.get("Subnet")]
    return result


def _resolvers():
    def addresses(path):
        try:
            lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
        except FileNotFoundError:
            return set()
        result = set()
        for line in lines:
            words = line.split()
            if len(words) > 1 and words[0] == "nameserver":
                result.add(ip.ip_address(words[1].split("%")[0]))
        return result

    hosts = addresses("/etc/resolv.conf")
    if any(a.is_loopback for a in hosts):
        hosts.update(addresses("/run/systemd/resolve/resolv.conf"))
    return sorted(str(a) for a in hosts if not a.is_loopback and not a.is_unspecified)


@dataclass
class _Network:
    local: set = field(default_factory=set)
    dhcp: set = field(default_factory=set)
    dns: list = field(default_factory=list)
    bridges: dict = field(default_factory=dict)
    ports: list = field(default_factory=list)
    docker: bool = False


def _mapping(rule, family, network):
    """Translate a real Docker DNAT entry to exact host and container endpoints."""
    args = shlex.split(rule)
    proto = args[args.index("-p") + 1]
    if proto not in ("tcp", "udp"):
        return []
    port = _port(args[args.index("--dport") + 1])
    host, dport = args[args.index("--to-destination") + 1].rsplit(":", 1)
    dest = ip.ip_address(host.strip("[]"))
    if str(dest.version) != family:
        raise RuntimeError("Docker DNAT 地址族不一致")
    address = ip.ip_network(args[args.index("-d") + 1]) if "-d" in args else None
    hosts = [addr for addr in network.local if str(addr.version) == family
             and (address is None or addr in address)]
    return [(name, str(addr), proto, port, str(dest), _port(dport))
            for name, nets in network.bridges.items() if any(dest in n for n in nets)
            for addr in hosts]


def _network(policy, tables):
    net = _Network()
    if policy["mode"] == "docker" and os.path.exists(_SOCK):
        # docker.socket can exist before docker.service, which is ordered
        # after this firewall at boot. Avoid blocking on socket activation.
        status = _run("systemctl", "show", "--property=ActiveState", "--value", "docker.service")
        if status.strip() == "active":
            net.bridges = _bridges()
            net.docker = True
            if _DU not in tables["4"].rules and net.bridges and "DOCKER" not in tables["4"].rules:
                raise RuntimeError("缺少 Docker IPv4 iptables 入口，请检查 Docker 后端")
    if policy["egress"] == "internet":
        net.dns = _resolvers()
    for link in json.loads(_run("ip", "-j", "address", "show")):
        name = link["ifname"]
        if name == "lo" or name in net.bridges:
            continue
        for addr in link.get("addr_info", []):
            if addr.get("family") not in ("inet", "inet6"):
                continue
            local = ip.ip_address(addr["local"])
            if not local.is_loopback and not local.is_unspecified:
                net.local.add(local)
            if addr.get("dynamic"):
                net.dhcp.add((str(local.version), _iface(name)))
        # Non-virtual NICs can still lack an address at network-pre.target.
        # Restrict their bootstrap exception to DHCP server -> client ports.
        if (not link.get("addr_info") and Path("/sys/class/net", _iface(name), "device").exists()
                or Path("/run/systemd/netif/leases", str(int(link["ifindex"]))).exists()):
            net.dhcp.update((family, _iface(name)) for family in _BIN)
    for family, table in tables.items():
        for rule in table.dnat if net.docker else ():
            net.ports.extend(_mapping(rule, family, net))
    net.ports = sorted(set(net.ports))
    return net


def environment(policy):
    """Read-only, live details for the installer's preview."""
    net = _network(policy, {f: _read(f) for f in _BIN})
    lines = [f"DHCPv{f} 客户端应答 {iface}" for f, iface in sorted(net.dhcp)]
    lines.extend(f"DNS 例外 {addr} TCP/UDP 53" for addr in net.dns)
    if policy["mode"] == "docker":
        lines.append("Docker 网桥 " + ", ".join(sorted(net.bridges)) if net.docker else "等待 Docker")
        for name, addr, proto, public, dest, port in net.ports:
            lines.append(f"{name} {proto} [{addr}]:{public} → [{dest}]:{port}")
    return lines


# Conservative destination filter. It cannot discover a VPC using globally
# routable addresses or tell whether a public DNS endpoint is a proxy.
_PRIVATE = {
    "4": ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
          "168.63.129.16/32", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
          "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
          "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"),
    "6": ("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"),
}


def _internet(family, net, verdict):
    rules = []
    for addr in net.dns:
        if str(ip.ip_address(addr).version) == family:
            for proto in ("tcp", "udp"):
                rules.append(f"-d {addr} -p {proto} -m {proto} --dport 53 -j {verdict}")
    rules.extend(f"-d {cidr} -j DROP" for cidr in _PRIVATE[family])
    # IPv6 only admits currently allocated global unicast space. This excludes
    # link-local, ULA, multicast, IPv4-mapped addresses and the NAT64 prefix.
    prefix = "-d 2000::/3 " if family == "6" else ""
    rules.extend((f"{prefix}-m addrtype --dst-type UNICAST -j {verdict}", "-j DROP"))
    return rules


def _icmp(family, kind):
    if family == "4":
        return f"-p icmp -m icmp --icmp-type {kind}"
    return f"-p ipv6-icmp -m icmp6 --icmpv6-type {kind}"


def _errors(family, verdict, prefix=""):
    return [f"{prefix}{_icmp(family, kind)} -m conntrack --ctstate RELATED -j {verdict}"
            for kind in _ERROR[family]]


def _controls(family, net, incoming):
    rules = []
    if family == "6":
        for kind in ((135, 136) if incoming else (133, 135, 136)):
            rules.append(f"{_icmp(family, kind)} -m hl --hl-eq 255 -j ACCEPT")
        if incoming:
            rules.append(f"-s fe80::/10 {_icmp(family, 134)} -m hl --hl-eq 255 -j ACCEPT")
            rules.append(f"-s fe80::/10 {_icmp(family, 130)} -m hl --hl-eq 1 -j ACCEPT")
        else:
            for kind in (131, 132, 143):
                rules.append(f"-d ff00::/8 {_icmp(family, kind)} -m hl --hl-eq 1 -j ACCEPT")
    server, client = (67, 68) if family == "4" else (547, 546)
    src, dst = (server, client) if incoming else (client, server)
    flag = "-i" if incoming else "-o"
    for version, name in sorted(net.dhcp):
        if family == version:
            rules.append(f"{flag} {_iface(name)} -p udp -m udp --sport {src} --dport {dst} -j ACCEPT")
    return rules


def _business(policy, family):
    now = dt.datetime.now(dt.timezone.utc)
    for rule in policy["rules"]:
        source = ip.ip_network(rule["source"])
        if not rule["enabled"] or str(source.version) != family:
            continue
        proto, port = rule["protocol"], _port(rule["port"])
        if proto not in ("tcp", "udp") or (proto == "tcp" and port == policy["ssh"]["port"]):
            raise RuntimeError("无效协议或 SSH 端口冲突")
        expiry = rule.get("expires_at")
        time_match = ""
        if expiry:
            end = dt.datetime.strptime(expiry, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
            if end <= now:
                continue
            if end.timestamp() > 2147483647:
                raise RuntimeError("临时授权超过 xt_time 时间上限")
            # xt_time includes the stop second and defaults to UTC.
            stop = end - dt.timedelta(seconds=1)
            time_match = f" -m time --datestop {stop:%Y-%m-%dT%H:%M:%S}"
        yield (f"-s {source} " if source.prefixlen else "", proto, port, time_match)


def _compile(policy, family, net):
    docker = policy["mode"] == "docker"
    limited = policy["egress"] == "internet"
    inbound = ["-i lo -j ACCEPT"] + _controls(family, net, True)
    inbound.extend(("-m conntrack --ctstate INVALID -j DROP", _REPLY + " -j ACCEPT"))
    inbound.extend(_errors(family, "ACCEPT"))
    if policy["allow_ping"]:
        echo = _icmp(family, 8 if family == "4" else 128)
        inbound.append(f"{echo} -m limit --limit 5/sec --limit-burst 10 -j ACCEPT")
    for item in policy["ssh"]["allow"]:
        source = ip.ip_network(item)
        if str(source.version) == family:
            if source.prefixlen != source.max_prefixlen:
                raise RuntimeError("SSH 来源必须是单个 IP")
            port = _port(policy["ssh"]["port"])
            inbound.append(f"-s {source} -p tcp -m tcp --dport {port} -j ACCEPT")
    business = list(_business(policy, family))
    for src, proto, port, ttl in business:
        inbound.append(f"{src}-p {proto} -m {proto} --dport {port}{ttl} -j ACCEPT")
    inbound.append("-j DROP")

    outgoing = ["-j ACCEPT"]
    if limited:
        outgoing = ["-o lo -j ACCEPT", _REPLY + " -j ACCEPT"]
        # A session established before conntrack loaded may be picked up in
        # either direction. Keep the original administrator's SSH replies
        # working even when the peer is on a private management network.
        for item in policy["ssh"]["allow"]:
            peer = ip.ip_network(item)
            if str(peer.version) == family:
                outgoing.append(f"-d {peer} -p tcp -m tcp --sport {_port(policy['ssh']['port'])}"
                                " --tcp-flags ACK ACK -j ACCEPT")
        outgoing.extend(_controls(family, net, False))
        outgoing.extend(_errors(family, "ACCEPT"))
        outgoing.extend(_internet(family, net, "ACCEPT"))

    forward = []
    chains = {_IN: inbound, _OUT: outgoing, _FWD: forward}
    if docker:
        forward.append("-m conntrack --ctstate INVALID -j DROP")
        bridges = sorted(_iface(iface) for iface in net.bridges)
        if limited and bridges:
            chains[_NET] = _internet(family, net, "RETURN")
        for name in bridges:
            # Never ACCEPT here. Docker must still enforce bridge isolation,
            # published ports and its own forwarding policy. A goto returns
            # straight to DOCKER-USER, skipping the final VFW_FWD drop.
            forward.append(f"-o {name} {_REPLY} -j RETURN")
            forward.extend(_errors(family, "RETURN", f"-o {name} "))
            if limited:
                forward.append(f"-i {name} {_REPLY} -j RETURN")
                forward.extend(_errors(family, "RETURN", f"-i {name} "))
                for target in bridges:
                    forward.append(f"-i {name} -o {target} -j RETURN")
                forward.append(f"-i {name} -g {_NET}")
            else:
                forward.append(f"-i {name} -j RETURN")
        for name, addr, proto, port, dest, dport in net.ports:
            if name not in bridges or str(ip.ip_address(addr).version) != family:
                continue
            for source, allowed_proto, allowed_port, ttl in business:
                if (proto, port) == (allowed_proto, allowed_port):
                    forward.append(
                        f"{source}-d {dest} -o {name} -p {proto} -m {proto} --dport {dport}"
                        f" -m conntrack --ctstate DNAT --ctorigdst {addr} --ctorigdstport {port}"
                        f" --ctdir ORIGINAL{ttl} -j RETURN")
    forward.append("-j DROP")
    return chains


# Mark every cross-table-owner jump. In particular an unmarked -j DOCKER-USER
# belongs to Docker and must survive VFW rollback or a switch to VM mode.
_HOOKS = {
    ("INPUT", "vfw", _IN), ("OUTPUT", "vfw", _OUT), ("FORWARD", "vfw", _FWD),
    ("FORWARD", "vfw", _DU), (_DU, "vfw", _FWD), (_DU, "vfw-created", _FWD),
}


def _hook(parent, line):
    if "vfw" not in line:
        return None
    words = shlex.split(line)
    if len(words) == 6 and words[:3] == ["-m", "comment", "--comment"] and words[4] == "-j":
        if (parent, words[3], words[5]) in _HOOKS:
            return words[3], words[5]
    return None


def _other(table, name):
    return [rule for rule in table.rules.get(name, []) if not _hook(name, rule)]


def _capture(table):
    hooks = []
    for name in ("INPUT", "OUTPUT", "FORWARD", _DU):
        for number, line in enumerate(table.rules.get(name, ()), 1):
            hook = _hook(name, line)
            if hook:
                hooks.append([name, number, *hook])
    return {"chains": {name: table.rules[name] for name in _CHAINS if name in table.rules},
            "hooks": hooks}


def _created(state):
    return any(tag == "vfw-created" for _, _, tag, _ in state["hooks"])


def _docker_forward(line, bridges):
    """Also allow Docker Engine's older, per-bridge FORWARD layout."""
    if re.fullmatch(r"-j DOCKER(?:-[A-Z0-9_-]+)?", line):
        return True
    return any(line in (
        f"-o {dev} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
        f"-o {dev} -j DOCKER", f"-i {dev} ! -o {dev} -j ACCEPT",
        f"-i {dev} -o {dev} -j ACCEPT", f"-i {dev} -o {dev} -j DROP",
    ) for dev in bridges)


def _inspect(table, docker, bridges):
    """Do not take ownership of arbitrary chains, rules or existing managers."""
    for name, policy in table.policies.items():
        if name in _CHAINS:
            continue
        if name in ("INPUT", "OUTPUT"):
            if policy != "ACCEPT" or _other(table, name):
                raise RuntimeError(f"{name} 含非 VFW 策略或规则")
        elif name == "FORWARD":
            if not docker and (policy != "ACCEPT" or _other(table, name)):
                raise RuntimeError("FORWARD 含其他规则，普通 VM 模式不能接管")
            for line in _other(table, name):
                if not _docker_forward(line, bridges):
                    raise RuntimeError(f"FORWARD 含未知规则 {line[:100]}")
        elif name == _DU:
            if not docker and not _created(_capture(table)):
                raise RuntimeError("检测到 Docker 用户链，请核对模式")
            if any(line != "-j RETURN" for line in _other(table, name)):
                raise RuntimeError("DOCKER-USER 含非 VFW 管理的规则")
        elif not docker or not re.fullmatch(r"DOCKER(?:-[A-Z0-9_-]+)?", name):
            raise RuntimeError(f"无法接管未知 filter 链 {name}")
    state = _capture(table)
    if state["chains"] and not state["hooks"]:
        raise RuntimeError("已存在未挂接的 VFW 链，无法确认归属")
    if table.dnat and not docker:
        raise RuntimeError("检测到 Docker 端口映射，普通 VM 模式不能接管")


def _desired(table, chains, docker):
    hooks = [["INPUT", 1, "vfw", _IN], ["OUTPUT", 1, "vfw", _OUT]]
    if docker:
        # If Docker has not yet started, provide a separate removable jump.
        # Once Docker has installed its own first jump we can retire ours.
        if _other(table, "FORWARD")[:1] != ["-j DOCKER-USER"]:
            hooks.append(["FORWARD", 1, "vfw", _DU])
        owned = _DU not in table.rules or _created(_capture(table))
        hooks.append([_DU, 1, "vfw-created" if owned else "vfw", _FWD])
    else:
        hooks.append(["FORWARD", 1, "vfw", _FWD])
    return {"chains": chains, "hooks": hooks}


def _jump(hook, insert):
    parent, index, tag, dest = hook
    if (parent, tag, dest) not in _HOOKS or type(index) is not int or index < 1:
        raise RuntimeError("无效的 VFW 跳转快照")
    cmd = f"-I {parent} {index}" if insert else f"-D {parent}"
    return f"{cmd} -m comment --comment {tag} -j {dest}"


def _batch(table, target):
    """Build a single --noflush filter commit, including removals by rule spec."""
    old = _capture(table)
    chains = target["chains"]
    if set(chains) - set(_CHAINS):
        raise RuntimeError("快照包含非 VFW 链")
    lines = ["*filter"]
    # Under --noflush only the user-defined chains declared here are reset.
    lines.extend(f":{name} - [0:0]" for name in chains)
    needs_du = any(parent == _DU for parent, *_ in target["hooks"])
    if needs_du and _DU not in table.rules:
        lines.append("-N DOCKER-USER")
    lines.extend(_jump(item, False) for item in old["hooks"])
    for name, rules in chains.items():
        for line in rules:
            if not line.startswith("-") or not line.isascii() or not line.isprintable():
                raise RuntimeError(f"快照含无效 {name} 规则")
            lines.append(f"-A {name} {line}")
    lines.extend(_jump(item, True) for item in target["hooks"])
    retire = [name for name in old["chains"] if name not in chains]
    lines.extend(f"-F {name}" for name in retire)
    lines.extend(f"-X {name}" for name in retire)
    if _created(old) and not needs_du and not _other(table, _DU):
        # A newly started daemon might now reference this once-private entry.
        if not any(_DU in line for line in _other(table, "FORWARD")):
            lines.append("-X DOCKER-USER")
    return "\n".join([*lines, "COMMIT", ""])


def _normal(line):
    """Account for save's implicit host masks, quotes and protocol aliases."""
    words = shlex.split(line)
    for i in range(1, len(words)):
        flag, val = words[i-1:i+1]
        if flag in ("-s", "-d", "--ctorigdst"):
            words[i] = str(ip.ip_network(val))
        elif flag in ("-p", "-m") and val in ("ipv6-icmp", "icmpv6", "icmp6"):
            words[i] = "icmp6"
        elif flag == "--limit" and val.endswith("/second"):
            words[i] = val[:-6] + "sec"
    return words


def _diff(actual, expected, *, ignore_expired=False):
    issues = []
    if actual["hooks"] != expected["hooks"]:
        issues.append("防火墙入口缺失、重复或顺序异常")
    for name in _CHAINS:
        have, want = actual["chains"].get(name), expected["chains"].get(name)
        if have is None or want is None:
            if have != want:
                issues.append(f"{name} 缺失或多余")
            continue
        if ignore_expired:
            now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
            have = [line for line in have if not (
                " -m time --datestop " in line and
                line.split(" --datestop ", 1)[1].split()[0] < now)]
        left, right = list(map(_normal, have)), list(map(_normal, want))
        if left != right:
            first = next((n for n, (a, b) in enumerate(zip(left, right), 1) if a != b),
                         min(len(left), len(right)) + 1)
            issues.append(f"{name} 第 {first} 条起不一致，内核 {len(left)} 条，预期 {len(right)} 条")
    return issues


def _write(family, batch, test):
    args = [_BIN[family] + "-restore", "--wait", "5", "--noflush"]
    if test:
        args.append("--test")
    _run(*args, data=batch)


def _verify(family, state):
    issues = _diff(_capture(_read(family)), state)
    if issues:
        raise RuntimeError(f"IPv{family} 验证失败，" + "，".join(issues))


def _prepare(policy):
    _backend()
    tables = {f: _read(f) for f in _BIN}
    docker = policy["mode"] == "docker"
    net = _network(policy, tables)
    for table in tables.values():
        _inspect(table, docker, net.bridges)
    targets = {f: _desired(t, _compile(policy, f, net), docker) for f, t in tables.items()}
    return tables, targets


def snapshot() -> dict:
    _backend()
    return {f: _capture(_read(f)) for f in _BIN}


def restore(saved: dict) -> None:
    """Attempt both families even if one is damaged. Never undo a successful rescue."""
    problems = []
    for family in _BIN:
        try:
            table = _read(family)
            state = saved[family]
            if _diff(_capture(table), state):
                batch = _batch(table, state)
                _write(family, batch, True)
                _write(family, batch, False)
                _verify(family, state)
        except Exception as exc:
            problems.append(f"IPv{family} 回滚失败 {exc}")
    if problems:
        raise RuntimeError("，".join(problems))


def _transaction(policy, test_only):
    tables, targets = _prepare(policy)
    old = {f: _capture(t) for f, t in tables.items()}
    batches = {f: _batch(t, targets[f]) for f, t in tables.items()}
    for family, batch in batches.items():
        _write(family, batch, True)
    if test_only:
        return
    try:
        for family, batch in batches.items():
            if _diff(old[family], targets[family]):
                _write(family, batch, False)
        for family in _BIN:
            _verify(family, targets[family])
    except BaseException as exc:
        try:
            restore(old)
        except Exception as rescue:
            raise RuntimeError(f"保护异常，{exc}，{rescue}") from exc
        raise RuntimeError(f"规则下发失败，已恢复双栈规则，{exc}") from exc


def preflight(policy: dict) -> None:
    try:
        _transaction(policy, True)
    except Exception as exc:
        raise RuntimeError(f"防火墙预检失败，{exc}") from exc


def apply(policy: dict) -> None:
    try:
        _transaction(policy, False)
    except Exception as exc:
        raise RuntimeError(f"无法应用防火墙，{exc}") from exc


def diagnose(policy: dict) -> list[str]:
    try:
        tables, targets = _prepare(policy)
        return [f"IPv{f} {error}" for f, table in tables.items()
                for error in _diff(_capture(table), targets[f], ignore_expired=True)]
    except Exception as exc:
        return [f"无法核验保护，{exc}"]


def preview(policy: dict) -> str:
    """Deterministic offline example. Runtime-only exceptions require live probes."""
    parts = ["# 离线示例。实际 DHCP、DNS、Docker 网桥及映射按本机探测结果生成。"]
    for f, base in _BIN.items():
        empty = _Table()
        target = _desired(empty, _compile(policy, f, _Network()), policy["mode"] == "docker")
        parts.extend((f"# {base}-restore --noflush", _batch(empty, target)))
    return "\n".join(parts)


def emergency() -> None:
    """Cold-start fallback: no SSH or published ports. Keep each successful stack."""
    policy = {"mode": "vm", "egress": "any", "allow_ping": False, "rules": [],
              "ssh": {"allow": []}}
    problems = []
    for family, base in _BIN.items():
        try:
            for tool in (base, base + "-save", base + "-restore"):
                if "(nf_tables)" not in _run(tool, "--version"):
                    raise RuntimeError(f"{tool} 后端异常")
            table = _read(family)
            try:
                net = _network(policy, {})
            except Exception:
                net = _Network()
            # Also bind DOCKER-USER to prevent a later Docker reordering from
            # bypassing the emergency drop on a Docker host.
            docker = _DU in table.rules or os.path.exists(_SOCK)
            target = _desired(table, _compile(policy, family, net), docker)
            batch = _batch(table, target)
            _write(family, batch, True)
            _write(family, batch, False)
            _verify(family, target)
        except Exception as exc:
            problems.append(f"IPv{family} 应急保护失败 {exc}")
    if problems:
        raise RuntimeError("，".join(problems))
