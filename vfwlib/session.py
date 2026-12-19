"""Associate the VFW caller with its OpenSSH transport using Linux procfs."""

import ipaddress
import os
from pathlib import Path
import re
import sys
import time
from typing import NamedTuple, Optional


_PROC = Path("/proc")
_SSH_PROGRAMS = {"sshd", "sshd-session", "sshd-auth"}
_SOCKET = re.compile(r"socket:\[(\d+)\]")
_ESTABLISHED = "01"
_LISTEN = "0A"


class _TCP(NamedTuple):
    local: str
    port: int
    peer: str
    peer_port: int
    state: str
    inode: int


def _ip(value):
    addr = ipaddress.ip_address(value)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return str(addr)


def _endpoint(value):
    # procfs prints each 32-bit address word in native order, even for tcp6.
    address, port = value.split(":")
    if len(address) not in (8, 32) or len(port) != 4:
        raise ValueError("无效的 /proc/net/tcp 地址")
    packed = b"".join(int(address[n:n+8], 16).to_bytes(4, sys.byteorder)
                      for n in range(0, len(address), 8))
    return _ip(packed), int(port, 16)


def _tcp():
    for name in ("tcp", "tcp6"):
        try:
            table = (_PROC / "net" / name).open("rb")
        except FileNotFoundError:
            if name == "tcp6":  # IPv6 may be disabled at kernel boot.
                continue
            raise
        with table:
            if b"local_address" not in table.readline():
                raise ValueError("无法识别内核 TCP 表")
            for line in table:
                fields = line.decode("ascii").split()
                if len(fields) < 10:
                    raise ValueError("内核 TCP 记录不完整")
                if fields[3] not in (_ESTABLISHED, _LISTEN):
                    continue
                yield _TCP(*_endpoint(fields[1]), *_endpoint(fields[2]),
                           fields[3], int(fields[9]))


def _process_info(proc):
    # The parenthesised comm in /proc/PID/stat can contain spaces and ')'.
    fields = (proc / "stat").read_bytes().rsplit(b")", 1)[-1].split()
    if len(fields) < 20:
        raise ValueError("无法读取进程信息")
    return int(fields[1]), int(fields[19])  # ppid, starttime in clock ticks


def _is_openssh(proc):
    # Process titles and /proc/PID/comm are user-controlled. Inspect the exe.
    path = proc / "exe"
    binary = os.readlink(path).removesuffix(" (deleted)")
    if Path(binary).name not in _SSH_PROGRAMS:
        return False
    info = path.stat()
    if info.st_uid != 0 or info.st_mode & 0o022:
        raise RuntimeError("SSH 进程的可执行文件权限不可信")
    return True


def _process_sockets(proc):
    for fd in (proc / "fd").iterdir():
        try:
            match = _SOCKET.fullmatch(os.readlink(fd))
        except FileNotFoundError:
            continue  # An unrelated descriptor may have closed meanwhile.
        if match:
            yield int(match[1])


def _ssh_owners():
    """Map socket inodes held by the caller's sshd ancestors to start ticks."""
    pid = os.getppid()
    seen, owners = set(), {}
    found = False
    while pid > 1:
        if pid in seen or len(seen) >= 256:
            raise RuntimeError("无法验证进程父子关系")
        seen.add(pid)
        proc = _PROC / str(pid)
        parent, started = _process_info(proc)
        if _is_openssh(proc):
            found = True
            for inode in _process_sockets(proc):
                # Privilege separation may leave two references to one socket.
                owners[inode] = min(started, owners.get(inode, started))
            if (parent, started) != _process_info(proc):
                raise RuntimeError("SSH 进程信息已变化，请重新尝试")
        pid = parent
    if found and not owners:
        raise RuntimeError("无法取得当前 SSH 连接的套接字")
    return owners


def _matches_listener(conn, listeners):
    return ((conn.local, conn.port) in listeners or
            ("::", conn.port) in listeners or
            (":" not in conn.local and ("0.0.0.0", conn.port) in listeners))


def current() -> Optional[dict]:
    """Return one verified SSH transport, or None for a non-SSH caller."""
    hint = os.environ.get("SSH_CONNECTION")
    try:
        owners = _ssh_owners()
        if not owners:
            if hint is not None or "SSH_CLIENT" in os.environ or "SSH_TTY" in os.environ:
                raise RuntimeError("找不到当前 SSH 服务进程，请通过独立 SSH 窗口操作")
            return None
        listeners, sockets = set(), []
        for row in _tcp():
            if row.state == _LISTEN:
                listeners.add((row.local, row.port))
            elif row.inode in owners:
                sockets.append(row)
        # Exclude outgoing connections opened for SSH port forwarding. Never
        # pick one among ambiguous transports on the basis of an env var.
        candidates = [row for row in sockets if _matches_listener(row, listeners)]
        if len(candidates) != 1:
            raise RuntimeError("无法唯一识别 SSH 连接，请使用无端口转发的独立 SSH 窗口")
        row = candidates[0]
        if hint is not None:
            client, sport, server, dport = hint.split()
            if (_ip(client), int(sport), _ip(server), int(dport)) != (
                    row.peer, row.peer_port, row.local, row.port):
                raise RuntimeError("SSH_CONNECTION 与当前 SSH 连接不符")
        return {"ip": row.peer, "port": row.port, "inode": row.inode,
                "client_port": row.peer_port, "local_ip": row.local,
                "started": owners[row.inode]}
    except (OSError, ValueError, OverflowError) as exc:
        raise RuntimeError(f"无法核验 SSH 会话，未修改规则：{exc}") from exc


def listening(port: int) -> bool:
    """Check for a non-loopback listener. Actual SSH is tested at confirm."""
    try:
        return any(row.state == _LISTEN and row.port == port
                   and not ipaddress.ip_address(row.local).is_loopback
                   for row in _tcp())
    except (OSError, ValueError, OverflowError) as exc:
        raise RuntimeError(f"无法核验监听端口：{exc}") from exc


def _boot_id():
    return (_PROC / "sys/kernel/random/boot_id").read_text(encoding="ascii").strip()


def _ticks():
    return (time.clock_gettime_ns(time.CLOCK_BOOTTIME)
            * os.sysconf("SC_CLK_TCK") // 1_000_000_000)


def snapshot(port: Optional[int] = None) -> dict:
    """Record transports after application. Limit to the new SSH port if known."""
    try:
        before = sorted(row.inode for row in _tcp()
                        if row.state == _ESTABLISHED and row.inode
                        and (port is None or row.port == port))
        return {"inodes": before, "ticks": _ticks(), "boot_id": _boot_id()}
    except (OSError, ValueError, OverflowError) as exc:
        raise RuntimeError(f"无法记录试运行开始时的连接：{exc}") from exc


def confirm(snapshot: dict, policy: dict, old: Optional[dict] = None) -> dict:
    """Verify a fresh TCP connection through the candidate's management rule."""
    row = current()
    if not row:
        raise RuntimeError("请通过新的 SSH 连接确认，无法从本地控制台确认")
    try:
        if (snapshot["boot_id"] != _boot_id() or row["inode"] in snapshot["inodes"]
                or row["started"] <= snapshot["ticks"]):
            raise RuntimeError("请重新登录 SSH 后确认，使用 ssh -S none 禁用连接复用")
        ssh = policy["ssh"]
        peer = ipaddress.ip_address(row["ip"])
        allowed = {ipaddress.ip_network(addr) for addr in ssh["allow"]}
        if row["port"] != ssh["port"] or not any(peer in net for net in allowed):
            raise RuntimeError("当前连接未使用候选策略允许的 SSH 端口和来源")
        if old:
            added = allowed - {ipaddress.ip_network(addr) for addr in old["ssh"]["allow"]}
            if added and not any(peer in net for net in added):
                raise RuntimeError("请从新增加的管理 IP 建立 SSH 连接并确认")
        return row
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise RuntimeError(f"无法验证试运行记录或 SSH 访问范围：{exc}") from exc
