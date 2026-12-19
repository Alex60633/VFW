"""Root-only local state. The commit marker and its payload share one rename."""
import contextlib
import datetime as dt
import json
import os
from pathlib import Path
import stat
import tempfile

from . import policy


def encode(data):
    return (json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode()


def syncdir(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, data, mode=0o600, *, exclusive=False):
    """Replace a single file, never opening a user-supplied symlink for writing."""
    path = Path(path)
    if path.is_symlink():
        raise ValueError(f"拒绝写入符号链接 {path}")
    fd, name = tempfile.mkstemp(prefix=".vfw-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            if hasattr(os, 'fchmod'):
                os.fchmod(f.fileno(), mode)
            else:
                os.chmod(name, mode)
            os.fsync(f.fileno())
        if exclusive:
            os.link(name, path)
        else:
            os.replace(name, path)
        syncdir(path.parent)
    finally:
        Path(name).unlink(missing_ok=True)


def read_data(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 4_194_304:
        raise ValueError(f"配置文件无效或超过 4 MiB: {path}")
    return path.read_text(encoding="utf-8-sig")


class Store:
    def __init__(self, root=Path("/")):
        self.root = Path(root)
        self.etc = self.root / "etc/vfw"
        self.state = self.root / "var/lib/vfw"
        self.run = self.root / "run/vfw"
        self.backups = self.etc / "backups"
        self.config = self.etc / "policy.json"
        self.good = self.state / "last-good.json"
        self.pending = self.run / "pending.json"
        self.marker = self.state / "initialized"
        self.bin = self.root / "usr/local/sbin/vfw"
        self.units = self.root / "etc/systemd/system"

    def prepare(self):
        for d in (self.etc, self.state, self.run, self.backups):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            if d.is_symlink() or getattr(d.stat(), 'st_uid', 0) != 0:
                raise RuntimeError(f"不安全的状态目录 {d}")
            d.chmod(0o700)

    @contextlib.contextmanager
    def lock(self):
        import fcntl
        self.prepare()
        with (self.run / "lock").open("a") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            yield

    def confirmed(self):
        if not self.good.exists():
            if self.marker.exists():
                raise RuntimeError("缺少已确认快照，请从控制台恢复备份")
            return None
        obj = json.loads(read_data(self.good), object_pairs_hook=policy._unique)
        if not isinstance(obj, dict) or not isinstance(obj.get("id"), str) or "policy" not in obj:
            raise ValueError("确认快照结构损坏")
        return obj["id"], policy.validate(obj["policy"])

    def current(self):
        record = self.confirmed()
        return record[1] if record else None

    def edited(self, current):
        if current is None and not self.config.exists():
            return False
        try:
            return policy.loads(read_data(self.config)) != current
        except (OSError, ValueError):
            return True

    def fingerprint(self):
        import hashlib
        if not self.config.exists():
            return None
        return hashlib.sha256(self.config.read_bytes()).hexdigest()

    def backup_files(self):
        return sorted((f for f in self.backups.glob("*.json")
                       if f.stem.isdigit() and f.is_file() and not f.is_symlink()),
                      key=lambda p: int(p.stem))

    def backup(self, p, reason):
        number = max([int(f.stem) for f in self.backup_files()] or [0]) + 1
        path = self.backups / f"{number}.json"
        data = {"id": number, "created": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                "reason": reason, "policy": policy.validate(p)}
        atomic(path, encode(data), exclusive=True)
        return path

    def history(self, number):
        data = json.loads(read_data(self.backups / f"{int(number)}.json"), object_pairs_hook=policy._unique)
        if not isinstance(data, dict) or data.get("id") != int(number) or "policy" not in data:
            raise ValueError(f"备份 #{number} 格式错误")
        data["policy"] = policy.validate(data["policy"])
        return data

    def trim(self):
        auto = [f for f in self.backup_files() if self.history(f.stem)["reason"] != "manual"]
        for f in auto[:-30]:
            f.unlink()

    def commit(self, tx):
        if tx["file"] != self.fingerprint():
            raise RuntimeError("编辑稿被其他进程修改，已取消本次提交")
        previous = self.config.read_bytes() if self.config.exists() else None
        updated = encode(tx["policy"])
        try:
            atomic(self.config, updated)
            atomic(self.good, encode({"id": tx["id"], "policy": tx["policy"]}))
        except BaseException:
            if self.transaction() is not None and self.config.exists() and self.config.read_bytes() == updated:
                if previous is None:
                    self.config.unlink()
                elif previous != updated:
                    atomic(self.config, previous)
            raise

    def transaction(self):
        if not self.pending.exists():
            return None
        tx = json.loads(read_data(self.pending), object_pairs_hook=policy._unique)
        if self.good.exists():
            try:
                current = self.confirmed()
            except (RuntimeError, ValueError, OSError):
                current = None
            if current and current[0] == tx["id"]:
                return None
        return tx
