"""Serialised firewall transactions. The timer runs independently of the SSH shell."""
import os
import secrets
import sys
try:
    import syslog
except ImportError:
    syslog = None
import time

from . import firewall, host, policy, session
from .store import atomic, encode, read_data


def log(message):
    print(message, flush=True)
    if syslog is not None:
        syslog.openlog("vfw")
        syslog.syslog(syslog.LOG_NOTICE, f"uid={os.getenv('SUDO_UID', '0')} {message}")


def effective(p, strict=False):
    if not any(r["enabled"] and r["expires_at"] for r in p["rules"]):
        return p
    if host.synced():
        return policy.prune(p)
    if strict:
        raise RuntimeError("系统时钟尚未同步，无法确认临时规则期限")
    print("时钟未同步，暂停临时授权", file=sys.stderr)
    return dict(p, rules=[r for r in p["rules"] if not r["expires_at"]])


def precheck(p):
    host.choose_mode(p["mode"])
    if not session.listening(p["ssh"]["port"]):
        raise RuntimeError("候选 SSH 管理端口没有对外监听，未下发")
    if len(encode(p)) > 1_000_000:
        raise ValueError("候选配置超过 1 MB")
    firewall.preflight(effective(p, strict=True))


def _cleanup(db, tx):
    db.pending.unlink(missing_ok=True)
    try:
        host.disarm(tx["id"])
    except (RuntimeError, OSError) as exc:
        print(f"回滚定时器清理失败，编号已失效: {exc}", file=sys.stderr)


def rollback(db, tx):
    try:
        firewall.restore(tx["before"])
    except Exception as exc:
        log(f"严重错误，变更 {tx['id']} 恢复失败，保留回滚数据: {exc}")
        raise
    _cleanup(db, tx)
    log(f"已撤销变更 {tx['id']}，恢复变更前的防火墙")
    if tx["old"] is None:
        print("首次安装未确认，原有开放端口可能已恢复。")


def _finish(db, tx):
    try:
        if tx["old"] is None or not db.marker.exists():
            host.enable()
        db.commit(tx)
    except BaseException:
        # Even an fsync failure after rename must not revert a visible commit.
        if db.transaction() is not None:
            raise
        print("已切换确认版本，但同步落盘时出现错误，请核验存储", file=sys.stderr)
    try:
        if not db.marker.exists():
            atomic(db.marker, b"vfw\n")
        _cleanup(db, tx)
        if tx["trial"]:
            host.activate(tx["policy"]["mode"])
        db.trim()
    except Exception as exc:
        print(f"已提交，后续服务或备份维护异常，请检查 vfw doctor: {exc}", file=sys.stderr)
    log(f"已保存 {tx['id']} ({tx['action']}) → {db.config}")


def change(db, old, new, action, *, trial=False, dry=False, install=False, recovering=False):
    original = db.fingerprint()
    new = policy.validate(new)
    if action == "reload" and policy.loads(read_data(db.config)) != new:
        raise RuntimeError("编辑稿已变化，请重新检查")
    print(policy.diff(old, new))
    trial = trial or policy.sensitive(old, new)
    precheck(new)
    if install or trial:
        for line in firewall.environment(new):
            print(line)
    if dry:
        print("预检通过，未修改规则。" + (" 提交时需要新的 SSH 连接确认。" if trial else ""))
        return
    if db.transaction():
        raise RuntimeError("已有待确认变更，请先 confirm 或 rollback")
    if not recovering and action != "reload" and db.edited(old):
        raise RuntimeError("policy.json 有未加载的编辑，请先 vfw check，再 reload 或 discard")
    if install:
        if old:
            db.backup(old, "upgrade")
        host.stage(db)
    if old == new and not trial:
        if action in ("reload", "init"):
            reconcile(db, boot=False)
            if install:
                host.enable()
                host.activate(new["mode"])
        return
    if old is not None and not install:
        print("已备份", db.backup(old, action))
    ident = secrets.token_hex(8)
    seconds = new["rollback_seconds"] if trial else 180
    if original != db.fingerprint():
        raise RuntimeError("预检期间配置已变化，请重新检查")
    tx = {"id": ident, "policy": new, "old": old, "action": action, "file": original,
          "before": firewall.snapshot(), "trial": trial, "deadline": time.monotonic() + seconds}
    if len(encode(tx)) > 3_900_000:
        raise ValueError("回滚快照过大，未修改规则")
    # Arm even for short transactions, to cover an interrupted CLI process.
    host.arm(ident, seconds)
    try:
        atomic(db.pending, encode(tx))
        firewall.apply(effective(new, strict=True))
        if trial:
            tx["sessions"] = session.snapshot(new["ssh"]["port"])
            if len(encode(tx)) > 4_194_304:
                raise ValueError("会话快照过大，无法安全试运行")
            atomic(db.pending, encode(tx))
            left = int(tx["deadline"] - time.monotonic())
            if left < 1:
                raise RuntimeError("试运行时间不足，已停止")
            log(f"变更 {ident} 试运行中，约 {left} 秒后自动回滚。")
            print("保留原窗口，另开 SSH 连接（ssh -S none），在新连接执行 sudo vfw confirm。")
            if old is None:
                print("如未确认，首次安装将恢复原规则，原有端口可能重新开放。")
            return
        _finish(db, tx)
    except BaseException:
        if db.transaction() is not None:
            rollback(db, tx)
        raise


def confirm(db, tx):
    if time.monotonic() >= tx["deadline"]:
        rollback(db, tx)
        raise RuntimeError("已超过确认期限")
    if not tx["trial"] or "sessions" not in tx:
        raise RuntimeError("该变更尚未完成，不能确认")
    session.confirm(tx["sessions"], tx["policy"], tx["old"])
    issues = firewall.diagnose(effective(tx["policy"]))
    if issues:
        raise RuntimeError("规则与试运行策略不一致，拒绝确认: " + "，".join(issues))
    if time.monotonic() >= tx["deadline"]:
        rollback(db, tx)
        raise RuntimeError("已超过确认期限")
    try:
        _finish(db, tx)
    except BaseException:
        if db.transaction() is not None:
            rollback(db, tx)
        raise


def reconcile(db, boot=False):
    """Never implicitly load a hand-edited policy or interrupt a live trial."""
    if db.transaction():
        return
    try:
        current = db.current()
        if current is None:
            return
        live = effective(current)
        if boot or firewall.diagnose(live):
            firewall.apply(live)
            log("已恢复确认策略" if boot else "已更新运行时规则")
    except Exception:
        if boot and not (db.run / "boot-ok").exists():
            firewall.emergency()
            log("启动加载失败，已请求应急防护。请通过云控制台检查 vfw backups。")
        raise
    if boot:
        atomic(db.run / "boot-ok", b"ok\n")
