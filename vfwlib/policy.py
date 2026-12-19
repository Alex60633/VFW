"""Pure policy operations. All public mutations return a validated new policy."""

from datetime import datetime, timedelta, timezone
import ipaddress
import json
import re


_POLICY = {
    "schema_version", "mode", "default_input", "default_output", "egress",
    "allow_ping", "rollback_seconds", "ssh", "rules",
}
_RULE = {"id", "protocol", "port", "source", "comment", "enabled", "expires_at"}
_PUBLIC = {"v4": ("0.0.0.0/0",), "v6": ("::/0",), "both": ("0.0.0.0/0", "::/0")}
_OUTPUT = {"any": "ACCEPT", "internet": "DROP"}
_TTL = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
_LAST_EXPIRY = "2038-01-19T03:14:07Z"
_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def _unique(pairs):
    data = {}
    for key, value in pairs:
        if key in data:
            raise ValueError(f"JSON 字段重复 {key!r}")
        data[key] = value
    return data


def _constant(value):
    raise ValueError(f"JSON 不支持 {value}")


def loads(text: str) -> dict:
    """Decode a complete JSON policy. Reject duplicate keys at every depth."""
    if not isinstance(text, str):
        raise ValueError("需要 JSON 文本")
    try:
        obj = json.loads(text, object_pairs_hook=_unique, parse_constant=_constant)
    except RecursionError as exc:
        raise ValueError("JSON 嵌套过深") from exc
    return validate(obj)


def _fields(obj, required, path):
    if not isinstance(obj, dict):
        raise ValueError(f"{path} 应为对象")
    missing, extra = required - obj.keys(), obj.keys() - required
    if missing:
        raise ValueError(f"{path} 缺少字段 {', '.join(sorted(missing))}")
    if extra:
        raise ValueError(f"{path} 含未知字段 {', '.join(sorted(map(repr, extra)))}")


def _integer(value, path, low=1, high=65535):
    # bool is a subclass of int. Accepting true as port 1 is unsafe.
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{path} 应为 {low} 至 {high} 的整数")


def _network(value, path, *, ssh=False, public=False):
    if not isinstance(value, str) or "%" in value:
        raise ValueError(f"{path} 需要 IP 地址，不接受接口作用域")
    address, slash, prefix = value.partition("/")
    if slash and not re.fullmatch(r"0|[1-9][0-9]{0,2}", prefix):
        raise ValueError(f"{path} 需要十进制 CIDR 前缀长度")
    # Some older Python 3.9 releases tolerate ambiguous zero-padded IPv4 octets.
    if "." in address and any(x.startswith("0") and len(x) > 1
                              for x in address.rsplit(":", 1)[-1].split(".")):
        raise ValueError(f"{path} 不允许 IPv4 前导零")
    try:
        net = ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise ValueError(f"{path} 需要有效 IP 或边界对齐的 CIDR，收到 {value!r}") from exc
    if ssh and net.prefixlen != net.max_prefixlen:
        raise ValueError(f"{path} 仅允许单个 SSH 来源地址")
    if not net.prefixlen:
        if not public:
            raise ValueError(f"{path} 不允许 /0，公开端口请显式指定 --public")
        return str(net)
    ip = net.network_address
    if net.version == 6 and ip.ipv4_mapped is not None:
        raise ValueError(f"{path} 不接受 IPv4 映射地址，请直接使用 IPv4")
    if ssh and (ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast
                or (net.version == 4 and (ip.packed[0] == 0 or ip.packed[0] >= 240))
                or (net.version == 6 and int(ip) < 2**32)):
        raise ValueError(f"{path} 需要可路由的 SSH 单播来源地址")
    return str(net)


def _check_expiry(value, path):
    if value is None:
        return
    if not isinstance(value, str) or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value):
        raise ValueError(f"{path} 需要 UTC 时间 YYYY-MM-DDTHH:MM:SSZ 或 null")
    try:
        datetime.strptime(value, _TIME_FORMAT)
    except ValueError as exc:
        raise ValueError(f"{path} 无效日期或时间") from exc
    if value > _LAST_EXPIRY:
        raise ValueError(f"{path} 超过时间匹配模块支持的上限 {_LAST_EXPIRY}")


def _key(rule):
    return rule["protocol"], rule["port"], rule["source"]


def _rule(obj, ssh_port, path):
    _fields(obj, _RULE, path)
    rid = obj["id"]
    if not isinstance(rid, str) or not re.fullmatch(r"R([0-9]{3}|[1-9][0-9]{3,8})", rid) or rid == "R000":
        raise ValueError(f"{path}.id 应为 R001 形式的正数编号")
    if obj["protocol"] not in ("tcp", "udp"):
        raise ValueError(f"{path}.protocol 只支持 tcp 和 udp")
    _integer(obj["port"], f"{path}.port")
    if obj["protocol"] == "tcp" and obj["port"] == ssh_port:
        raise ValueError(f"{path} {rid} 占用 SSH 管理端口 {ssh_port}，请使用 vfw ssh 管理")
    if not isinstance(obj["comment"], str) or not obj["comment"].isprintable():
        raise ValueError(f"{path}.comment 需要可打印的单行文本")
    if type(obj["enabled"]) is not bool:
        raise ValueError(f"{path}.enabled 应为布尔值")
    _check_expiry(obj["expires_at"], f"{path}.expires_at")
    return {**obj, "source": _network(obj["source"], f"{path}.source", public=True)}


def validate(policy: dict) -> dict:
    """Validate schema v1, normalize addresses and detach all nested containers."""
    _fields(policy, _POLICY, "policy")
    _integer(policy["schema_version"], "schema_version", 1, 1)
    if policy["mode"] not in ("vm", "docker"):
        raise ValueError("mode 只支持 vm 或 docker")
    if policy["default_input"] != "DROP":
        raise ValueError("default_input 必须为 DROP")
    egress = policy["egress"]
    if not isinstance(egress, str) or egress not in _OUTPUT:
        raise ValueError("egress 只支持 any 或 internet")
    if policy["default_output"] != _OUTPUT[egress]:
        raise ValueError(f"egress={egress} 时 default_output 必须为 {_OUTPUT[egress]}")
    if type(policy["allow_ping"]) is not bool:
        raise ValueError("allow_ping 应为布尔值")
    _integer(policy["rollback_seconds"], "rollback_seconds", 30, 3600)
    ssh = policy["ssh"]
    _fields(ssh, {"port", "allow"}, "ssh")
    _integer(ssh["port"], "ssh.port")
    if not isinstance(ssh["allow"], list) or not ssh["allow"]:
        raise ValueError("ssh.allow 至少需要一个永久管理来源")
    sources = [_network(ip, f"ssh.allow[{n}]", ssh=True) for n, ip in enumerate(ssh["allow"])]
    if len(set(sources)) != len(sources):
        raise ValueError("ssh.allow 存在重复管理来源")
    if not isinstance(policy["rules"], list):
        raise ValueError("rules 应为数组")
    rules, ids, keys = [], set(), {}
    for n, obj in enumerate(policy["rules"]):
        rule = _rule(obj, ssh["port"], f"rules[{n}]")
        rid, key = rule["id"], _key(rule)
        if rid in ids:
            raise ValueError(f"rules[{n}].id 重复 {rid}")
        if key in keys:
            raise ValueError(f"{rid} 与 {keys[key]} 的协议、端口和来源重复")
        rules.append(rule)
        ids.add(rid)
        keys[key] = rid
    return {**policy, "ssh": {"port": ssh["port"], "allow": sources}, "rules": rules}


def initial(mode: str, ip: str, port: int, ping=False, egress="any", rollback=180) -> dict:
    return validate({
        "schema_version": 1, "mode": mode, "default_input": "DROP",
        "default_output": "ACCEPT" if egress == "any" else "DROP", "egress": egress,
        "allow_ping": ping, "rollback_seconds": rollback,
        "ssh": {"port": port, "allow": [ip]}, "rules": [],
    })


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def expired(rule) -> bool:
    """Timestamps are normalized UTC seconds, so lexicographic order is chronological."""
    return rule["expires_at"] is not None and rule["expires_at"] <= _now().strftime(_TIME_FORMAT)


def prune(p) -> dict:
    out = validate(p)
    out["rules"] = [r for r in out["rules"] if not expired(r)]
    return out


def _expiry(ttl):
    if ttl is None:
        return None
    if not isinstance(ttl, str) or not re.fullmatch(r"[1-9][0-9]*[smhdw]", ttl):
        raise ValueError("TTL 需要正整数和单位 s、m、h、d 或 w，例如 30m")
    try:
        expires = _now() + timedelta(seconds=int(ttl[:-1]) * _TTL[ttl[-1]])
    except OverflowError as exc:
        raise ValueError("TTL 超出可支持的时间范围") from exc
    result = expires.strftime(_TIME_FORMAT)
    _check_expiry(result, "expires_at")
    return result


def _append(out, candidates, *, importing=False):
    """Merge validated grants, assigning local IDs. Never silently renew a grant."""
    current = {_key(r): r for r in out["rules"]}
    next_id = max((int(r["id"][1:]) for r in out["rules"]), default=0) + 1
    messages, conflicts = [], []
    for rule in candidates:
        origin = rule["id"] if importing else "请求的授权"
        if expired(rule):
            if not importing:
                raise ValueError("授权时间过短，提交前已到期")
            messages.append(f"跳过 {origin}，已过期")
            continue
        prev = current.get(_key(rule))
        if prev and not expired(prev):
            if (prev["expires_at"], prev["enabled"]) != (rule["expires_at"], rule["enabled"]):
                conflicts.append(f"{origin} 与本机 {prev['id']} 期限或启用状态冲突")
            else:
                messages.append(f"跳过 {origin}，本机 {prev['id']} 已有相同授权")
            continue
        if prev:
            out["rules"].remove(prev)
        local = f"R{next_id:03d}"
        out["rules"].append({**rule, "id": local})
        messages.append(f"新增 {origin} → {local}")
        next_id += 1
    if conflicts:
        raise ValueError("\n".join(conflicts))
    return validate(out), "\n".join(messages)


def allow(p, protocol, port, source=None, public=None, ttl=None, comment="") -> dict:
    out = validate(p)
    if (source is None) == (public is None):
        raise ValueError("必须且只能指定 --from 或 --public 其中一项")
    if public is not None:
        if not isinstance(public, str) or public not in _PUBLIC:
            raise ValueError("--public 只支持 v4、v6 或 both")
        sources = _PUBLIC[public]
    else:
        sources = (_network(source, "--from"),)
    expires = _expiry(ttl)
    candidates = [
        _rule({"id": f"R{n:03d}", "protocol": protocol, "port": port,
               "source": cidr, "comment": comment, "enabled": True, "expires_at": expires},
              out["ssh"]["port"], "allow")
        for n, cidr in enumerate(sources, start=1)
    ]
    return _append(out, candidates)[0]


def delete(p, rule_id) -> dict:
    out = validate(p)
    for index, rule in enumerate(out["rules"]):
        if rule["id"] == rule_id:
            del out["rules"][index]
            return out
    raise ValueError(f"未找到业务规则 {rule_id!r}")


def ssh_change(p, action, ip) -> dict:
    out = validate(p)
    sources = out["ssh"]["allow"]
    cidr = _network(ip, "ssh.allow", ssh=True)
    if action == "add":
        if cidr not in sources:
            sources.append(cidr)
    elif action == "delete":
        if cidr not in sources:
            raise ValueError(f"未找到 SSH 来源 {cidr}")
        if len(sources) == 1:
            raise ValueError("不能删除最后一个永久 SSH 来源")
        sources.remove(cidr)
    else:
        raise ValueError("SSH 操作只支持 add 和 delete")
    return out


def merge_report(p, incoming):
    """Import only business rules. Validate against both source and target SSH ports."""
    return _append(validate(p), validate(incoming)["rules"], importing=True)


def merge(p, incoming) -> dict:
    return merge_report(p, incoming)[0]


def sensitive(old, new) -> bool:
    """The caller additionally forces a trial for full restore/import operations."""
    return old is None or any(old[k] != new[k] for k in ("ssh", "mode", "egress", "default_output"))


def _describe(rule):
    source = rule["source"]
    if source in _PUBLIC["both"]:
        source += "（全网公开）"
    status = "已禁用" if not rule["enabled"] else "已过期" if expired(rule) else "启用"
    return (f"{rule['id']} {source} → {rule['protocol']}/{rule['port']} "
            f"{status} {rule['expires_at'] or '永久'} {rule['comment']}").rstrip()


def diff(old, new) -> str:
    """Describe changes by stable rule ID, including grants overlapping a removal."""
    before, after = validate(old) if old is not None else {}, validate(new)
    lines = []
    for field in ("mode", "egress", "default_input", "default_output", "allow_ping", "rollback_seconds"):
        if before.get(field) != after[field]:
            lines.append(f"{field}  {before.get(field, '—')} → {after[field]}")
    if before.get("ssh") != after["ssh"]:
        for sign, policy in (("-", before), ("+", after)):
            if "ssh" in policy:
                ssh = policy["ssh"]
                lines.append(f"{sign} SSH {', '.join(ssh['allow'])} → tcp/{ssh['port']}")
    old_rules = {r["id"]: r for r in before.get("rules", [])}
    new_rules = {r["id"]: r for r in after["rules"]}
    active = {}
    for rid, rule in new_rules.items():
        if rule["enabled"] and not expired(rule):
            active.setdefault(_key(rule)[:2], {})[rid] = ipaddress.ip_network(rule["source"])
    for sign, rules, other in (("-", old_rules, new_rules), ("+", new_rules, old_rules)):
        for rid, rule in rules.items():
            if other.get(rid) == rule:
                continue
            lines.append(f"{sign} {_describe(rule)}")
            if not rule["enabled"] or expired(rule):
                continue
            net = ipaddress.ip_network(rule["source"])
            overlaps = [name for name, src in active.get(_key(rule)[:2], {}).items()
                        if name != rid and src.version == net.version and src.overlaps(net)]
            if overlaps:
                lines.append(f"  {rid} 范围内仍有重叠授权 {', '.join(overlaps)}")
    if not lines and before != after:
        lines.append("规则排序已改变")
    return "\n".join(lines) or "无变更"
