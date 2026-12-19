"""Debian/Ubuntu prerequisites and systemd life cycle. Never change alternatives."""
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys

from .store import atomic

SERVICES = {
    "vfw.service": """[Unit]
Description=VFW host firewall
DefaultDependencies=no
Wants=network-pre.target
Before=network-pre.target docker.service shutdown.target
After=local-fs.target systemd-modules-load.service
RequiresMountsFor=/var/lib/vfw /etc/vfw /usr/local/sbin
Conflicts=shutdown.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/vfw _boot
RemainAfterExit=yes
[Install]
WantedBy=sysinit.target
""",
    "vfw-refresh.service": """[Unit]
Description=Recheck VFW rules, interfaces and temporary grants
After=vfw.service
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/vfw _refresh
""",
    "vfw-refresh.timer": """[Unit]
Description=Periodically check VFW
[Timer]
OnBootSec=45s
OnUnitInactiveSec=60s
AccuracySec=5s
Unit=vfw-refresh.service
[Install]
WantedBy=timers.target
""",
    "vfw-docker.service": """[Unit]
Description=Reconcile VFW after Docker network changes
After=docker.service vfw.service
PartOf=docker.service
ConditionPathExists=/var/run/docker.sock
[Service]
Type=simple
ExecStart=/usr/local/sbin/vfw _watch
Restart=on-failure
RestartSec=5
[Install]
WantedBy=docker.service
""",
}


def run(*args, check=True):
    r = subprocess.run(args, capture_output=True, text=True, timeout=30, check=False)
    if check and r.returncode:
        raise RuntimeError(f"{args[0]} {args[1]}: {r.stderr.strip() or r.stdout.strip() or r.returncode}")
    return r.stdout.strip()


def active(unit):
    return run("systemctl", "is-active", unit, check=False) == "active"


def check_platform():
    if not Path("/run/systemd/system").is_dir():
        raise RuntimeError("仅支持使用 systemd 的 Debian / Ubuntu VM")
    if Path("/.dockerenv").exists() or Path("/run/.containerenv").exists():
        raise RuntimeError("请在宿主机运行 VFW")
    services = ("firewalld", "nftables", "netfilter-persistent", "iptables", "ip6tables",
                "ferm", "firehol", "shorewall", "csf")
    conflicts = []
    ufw = Path("/etc/ufw/ufw.conf")
    if ufw.exists() and re.search(r"(?im)^\s*ENABLED\s*=\s*['\"]?(yes|1|true)\b",
                                  ufw.read_text(encoding="utf-8")):
        conflicts.append("ufw")
    for name in services:
        if active(name + ".service") or run("systemctl", "is-enabled", name + ".service",
                                          check=False) in ("enabled", "enabled-runtime"):
            conflicts.append(name)
    if conflicts:
        raise RuntimeError("已有防火墙服务，会争用规则，未接管: " + ", ".join(conflicts))
    for family in ("ip", "ip6"):
        path = Path("/proc/net") / (family + "_tables_names")
        if path.exists() and path.read_text().strip():
            data = run(family + "tables-legacy-save")
            if any(line.startswith("-A ") or (line.startswith(":") and " ACCEPT " not in line)
                   for line in data.splitlines()):
                raise RuntimeError("检测到 legacy 规则，请先核实原防火墙")
    obj = json.loads(run("nft", "-j", "list", "ruleset"))
    # iptables-nft and Docker use the ip/ip6 compat tables. Do not edit via nft.
    for item in obj["nftables"]:
        for kind in ("chain", "rule"):
            entry = item.get(kind)
            if not entry:
                continue
            table = entry["table"]
            if entry["family"] not in ("ip", "ip6") or table not in (
                    "filter", "nat", "raw", "mangle", "security"):
                if kind == "rule" or entry.get("policy") == "drop":
                    raise RuntimeError(f"检测到原生 nft 防火墙表 {table}，不混用后端")


def choose_mode(request):
    observed = (Path("/var/run/docker.sock").exists() or active("docker.service")
                or Path("/sys/class/net/docker0").exists())
    configured = shutil.which("dockerd") or Path("/etc/docker/daemon.json").exists()
    if request == "vm" and observed:
        raise RuntimeError("Docker 正在使用网络，需选择 --mode docker")
    if request == "auto":
        if observed:
            return "docker"
        if configured:
            raise RuntimeError("已安装 Docker 但运行状态不明确，请显式选择 --mode")
        return "vm"
    return request


def synced():
    if Path("/run/systemd/timesync/synchronized").exists():
        return True
    return run("timedatectl", "show", "-p", "NTPSynchronized", "--value", check=False) == "yes"


def stage(store):
    """Install only from the standalone, self-contained release archive."""
    src = Path(sys.argv[0]).resolve()
    if not src.is_file() or not src.read_bytes().startswith(b"#!/usr/bin/python3 -I"):
        raise RuntimeError("请使用构建生成的 install.sh 安装")
    store.bin.parent.mkdir(mode=0o755, exist_ok=True, parents=True)
    alias = store.bin.with_name("VFW")
    if (alias.exists() or alias.is_symlink()) and not (
            alias.is_symlink() and os.readlink(alias) == "vfw"):
        raise RuntimeError(f"已存在不同的命令 {alias}")
    dests = [(store.bin, src.read_bytes(), 0o755)] + [
        (store.units / name, text.encode(), 0o644) for name, text in SERVICES.items()]
    previous = {}
    for path, data, mode in dests:
        if path.is_symlink():
            raise RuntimeError(f"拒绝写入符号链接 {path}")
        old = path.read_bytes() if path.exists() else None
        if old is not None and old != data:
            if path == store.bin:
                if not old.startswith(b"#!/usr/bin/python3 -I\n") or not (store.state / "installed").exists():
                    raise RuntimeError(f"已存在不同的程序 {path}")
            elif b"/usr/local/sbin/vfw " not in old:
                raise RuntimeError(f"已存在不同的服务 {path}")
        previous[path] = old
    try:
        for path, data, mode in dests:
            atomic(path, data, mode)
        run("systemctl", "daemon-reload")
        atomic(store.state / "installed", b"vfw\n")
        if not alias.is_symlink():
            alias.symlink_to("vfw")
    except Exception:
        for path, old in previous.items():
            if old is None:
                path.unlink(missing_ok=True)
            else:
                atomic(path, old, 0o755 if path == store.bin else 0o644)
        run("systemctl", "daemon-reload", check=False)
        raise


def enable():
    run("systemctl", "enable", "vfw.service", "vfw-refresh.timer", "vfw-docker.service")
    run("systemctl", "start", "--no-block", "vfw-refresh.timer")


def activate(mode):
    run("systemctl", "start", "--no-block", "vfw.service")
    if mode == "docker" and active("docker.service"):
        run("systemctl", "restart", "--no-block", "vfw-docker.service")


def arm(txid, seconds):
    unit = "vfw-rollback-" + txid
    run("systemd-run", "--quiet", "--unit=" + unit, "--on-active=" + str(seconds) + "s",
        "--timer-property=AccuracySec=1s", "/usr/local/sbin/vfw", "_rollback", txid)
    if not active(unit + ".timer"):
        raise RuntimeError("无法验证独立回滚定时器，未下发规则")


def disarm(txid):
    run("systemctl", "stop", "--no-block", "vfw-rollback-" + txid + ".timer", check=False)


def watch():
    """Docker starts this watcher only once its service is running."""
    binary = "/usr/local/sbin/vfw"
    if not shutil.which("docker"):
        return
    # Only watch the local daemon. Reconcile through a separate process so the
    # file lock is shared with every other writer, including rollback timers.
    cmd = ["docker", "--host=unix:///var/run/docker.sock", "events",
           "--filter", "type=network", "--filter", "type=container",
           "--format", "{{.Action}}"]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) as proc:
        subprocess.run([binary, "_refresh"], check=False)
        for line in proc.stdout:
            if line.strip() in ("start", "die", "connect", "disconnect", "create", "destroy", "update"):
                subprocess.run([binary, "_refresh"], check=False)
    if proc.returncode:
        raise RuntimeError("Docker 事件订阅中断")
