"""VFW user interface. Read-only queries never take ownership of existing rules."""
import argparse
from contextlib import nullcontext
from datetime import datetime, timezone
import ipaddress
import os
from pathlib import Path
import subprocess
import sys
import time

from . import __version__, engine, firewall, host, policy, session
from .store import Store, atomic, encode, read_data


def parser():
    app = argparse.ArgumentParser(prog="vfw", description="VFW · Debian / Ubuntu 双栈防火墙",
                                  allow_abbrev=False)
    app.add_argument("--version", action="version", version="VFW " + __version__)
    sub = app.add_subparsers(dest="cmd", required=True, metavar="命令")

    def cmd(name, desc, dry=False):
        p = sub.add_parser(name, help=desc, allow_abbrev=False)
        if dry:
            p.add_argument("--dry-run", action="store_true", help="仅预检")
        return p

    p = cmd("init", "初始化或升级，通常由 install.sh 调用", True)
    p.add_argument("--mode", choices=["auto", "vm", "docker"], default="auto")
    p.add_argument("--ssh-from")
    p.add_argument("--ssh-port", type=int)
    p.add_argument("--rollback", type=int, default=180)
    p.add_argument("--egress", choices=["any", "internet"], default="any")
    p.add_argument("--ping", action="store_true")
    cmd("status", "查看状态、管理来源及试运行期限")
    cmd("doctor", "比对实际双栈规则与期望策略")
    cmd("list", "显示管理入口和业务规则")
    p = cmd("allow", "放行业务端口", True)
    p.add_argument("protocol", choices=["tcp", "udp"])
    p.add_argument("port", type=int)
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--from", dest="source", metavar="IP/CIDR")
    src.add_argument("--public", choices=["v4", "v6", "both"])
    p.add_argument("--ttl", help="例如 30m、6h 或 2d")
    p.add_argument("--comment", default="")
    cmd("delete", "按编号撤销业务授权", True).add_argument("id")
    p = cmd("ssh", "管理 SSH 白名单，需从新连接确认", True)
    p.add_argument("action", choices=["add", "delete"])
    p.add_argument("ip")
    cmd("mode", "切换模式", True).add_argument("mode", choices=["vm", "docker"])
    cmd("confirm", "从新的 SSH 连接确认试运行")
    cmd("rollback", "撤销当前试运行")
    cmd("check", "校验手改配置并预览差异")
    cmd("reload", "应用手改配置", True)
    cmd("discard", "丢弃未加载的手动编辑").add_argument("--yes", action="store_true")
    cmd("backup", "手动备份已确认策略")
    cmd("backups", "查看历史备份")
    cmd("restore", "试运行历史备份", True).add_argument("id", type=int)
    cmd("export", "导出确认版本").add_argument("file", nargs="?")
    p = cmd("import", "合并业务规则，或使用 --full 试运行整份配置", True)
    p.add_argument("file")
    p.add_argument("--full", action="store_true")
    cmd("preview", "离线校验并显示示例规则").add_argument("file")
    for name in ("_boot", "_watch", "_refresh", "_rollback"):
        p = sub.add_parser(name, allow_abbrev=False)
        if name == "_rollback":
            p.add_argument("id")
    return app


def initialize(a, old):
    if old is not None:
        print("已有配置，升级时保留管理来源与所有策略。模式变更请用 vfw mode。")
        return old
    live = session.current()
    if live:
        if a.ssh_from and ipaddress.ip_address(a.ssh_from) != ipaddress.ip_address(live["ip"]):
            raise RuntimeError("--ssh-from 与当前会话来源不符")
        if a.ssh_port is not None and a.ssh_port != live["port"]:
            raise RuntimeError("--ssh-port 与当前会话端口不符")
        ip, port = live["ip"], live["port"]
        print(f"当前 SSH 来源 {ip}，本机端口 {port}，请核实是否经过跳板或共享出口。")
    elif a.ssh_from and a.ssh_port is not None:
        ip, port = a.ssh_from, a.ssh_port
    else:
        raise RuntimeError("无法关联 SSH，请在 SSH 中执行，或在控制台同时传 --ssh-from 与 --ssh-port")
    return policy.initial(host.choose_mode(a.mode), ip, port, ping=a.ping,
                          egress=a.egress, rollback=a.rollback)


def status(db, tx, old, command):
    p = tx["policy"] if tx else old
    if p is None:
        print("VFW 尚未确认任何策略")
        return 1
    if tx:
        print("试运行", tx["id"], f"剩余 {max(0,int(tx['deadline']-time.monotonic()))} 秒")
    print(f"VFW {__version__}   {p['mode']}   入站 DROP   主动出站 {p['egress']}   "
          f"Ping {'限速放行' if p['allow_ping'] else '关闭'}")
    print(f"SSH tcp/{p['ssh']['port']}   {', '.join(p['ssh']['allow'])}")
    if db.edited(old):
        print("policy.json 有未加载或异常的编辑，请运行 vfw check")
    if command == "list":
        print("编号     入口         来源                         状态    到期 UTC / 备注")
        for r in p["rules"]:
            state = "禁用" if not r["enabled"] else "过期" if policy.expired(r) else "启用"
            print(f"{r['id']:<8} {r['protocol']}/{r['port']:<7} {r['source']:<28} {state}  "
                  f"{r['expires_at'] or '永久'} {r['comment']}")
        if not p["rules"]:
            print("无业务白名单")
        return 0
    issues = firewall.diagnose(engine.effective(p))
    if p["mode"] == "docker" or command == "doctor":
        for line in firewall.environment(p):
            print(line)
    if not tx and host.run("systemctl", "is-enabled", "vfw.service", check=False) != "enabled":
        issues.append("未启用开机恢复")
    if command == "doctor":
        try:
            host.check_platform()
            if not session.listening(p["ssh"]["port"]):
                issues.append("SSH 管理端口当前未监听")
        except RuntimeError as exc:
            issues.append(str(exc))
    for issue in issues:
        print("异常:", issue)
    if not issues:
        print("iptables-nft   IPv4 / IPv6 规则核验通过")
    return int(bool(issues))


def dispatch(a, db):
    c = a.cmd
    dry = getattr(a, "dry_run", False)
    if c in ("_boot", "_refresh"):
        engine.reconcile(db, boot=c == "_boot")
        return 0
    tx = db.transaction()
    if c == "_rollback":
        if tx and tx["id"] == a.id:
            engine.rollback(db, tx)
        return 0
    if c in ("confirm", "rollback"):
        if not tx:
            raise ValueError("没有待确认的变更")
        (engine.confirm if c == "confirm" else engine.rollback)(db, tx)
        return 0
    if c == "backups":
        for f in db.backup_files():
            try:
                b = db.history(f.stem)
                p = b["policy"]
                print(f"#{b['id']} {b['created']} {b['reason']}  v{p['schema_version']} "
                      f"{p['mode']}  {len(p['rules'])} 条业务规则")
            except (ValueError, OSError, KeyError):
                print(f"#{f.stem} 备份异常")
        return 0
    if tx and c not in ("status", "list", "doctor"):
        raise ValueError("请先从新 SSH 连接执行 vfw confirm，或执行 vfw rollback")
    recovering = False
    try:
        old = db.current()
    except (ValueError, RuntimeError, OSError):
        if c != "restore" or session.current() is not None:
            raise
        recovering, old = True, None
    if c in ("status", "doctor", "list"):
        return status(db, tx, old, c)
    if c == "init":
        new = initialize(a, old)
    elif c == "restore":
        new = policy.prune(db.history(a.id)["policy"])
    elif not old:
        raise RuntimeError("请先安装并确认 VFW")
    elif c == "backup":
        print("已备份", db.backup(old, "manual"))
        return 0
    elif c == "export":
        name = a.file or datetime.now(timezone.utc).strftime("vfw-%Y%m%dT%H%M%SZ.json")
        path = Path(name).absolute()
        atomic(path, encode(old), exclusive=True)
        print("已导出", path)
        return 0
    elif c == "discard":
        if not db.edited(old):
            print("没有未加载的编辑")
            return 0
        try:
            print(policy.diff(old, policy.loads(read_data(db.config))))
        except (OSError, ValueError) as exc:
            print("编辑稿不可用:", exc)
        if not a.yes and input("丢弃编辑并恢复已确认副本？输入 yes 确认: ") != "yes":
            raise ValueError("已取消")
        atomic(db.config, encode(old))
        return 0
    elif c in ("check", "reload"):
        new = policy.loads(read_data(db.config))
    elif c == "import":
        incoming = policy.loads(read_data(a.file))
        if a.full:
            new = policy.prune(incoming)
        else:
            new, report = policy.merge_report(old, incoming)
            print(report)
    elif c == "mode":
        new = dict(old, mode=a.mode)
    elif c == "ssh":
        new = policy.ssh_change(old, a.action, a.ip)
    elif c == "allow":
        new = policy.allow(old, a.protocol, a.port, source=a.source, public=a.public,
                           ttl=a.ttl, comment=a.comment)
    elif c == "delete":
        new = policy.delete(old, a.id)
    else:
        raise ValueError("未知操作")
    if c in ("init", "check", "reload", "restore", "import", "mode"):
        host.check_platform()
    engine.change(db, old, new, c, dry=dry or c == "check", install=c == "init",
                  trial=c == "restore" or (c == "import" and a.full), recovering=recovering)
    return 0


def main(argv=None):
    a = parser().parse_args(argv)
    try:
        if a.cmd == "preview":
            print(firewall.preview(policy.loads(read_data(a.file))))
            return 0
        if not sys.platform.startswith("linux") or os.geteuid() != 0:
            raise RuntimeError("请在 Linux 主机上用 sudo 运行 vfw")
        os.umask(0o077)
        os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
        os.environ["LC_ALL"] = "C.UTF-8"
        for name in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "SYSTEMD_HOST",
                     "SYSTEMD_BUS_ADDRESS", "DBUS_SYSTEM_BUS_ADDRESS"):
            os.environ.pop(name, None)
        if a.cmd == "_watch":
            host.watch()
            return 0
        db = Store()
        readonly = getattr(a, "dry_run", False) or a.cmd in ("check", "doctor", "status", "list", "backups")
        with nullcontext() if readonly else db.lock():
            return dispatch(a, db)
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError, EOFError) as exc:
        print(f"VFW: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("已中断", file=sys.stderr)
        return 130
