"""Refresh the caller's existing PTO proxy clients without replaying process commands."""
from __future__ import annotations

from collections import defaultdict
from pathlib import Path
import os
import re
import subprocess
import tempfile
from urllib.parse import urlsplit

KEYS = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
PROC = Path("/proc")
RUNTIME = Path(f"/run/user/{os.getuid()}")


def stale_keys(values, expected, user):
    """Only settings attributable to this account's authenticated local proxy."""
    stale = set()
    for key in KEYS:
        value = values.get(key)
        if not value or value == expected[key]:
            continue
        try:
            old, new = urlsplit(value), urlsplit(expected[key])
            if (old.hostname in ("127.0.0.1", "localhost", "::1") and old.username == user
                    and old.scheme in ("http", "socks5", "socks5h")
                    and (old.port in (20808, 20809, new.port)
                         or old.password == new.password)):
                stale.add(key)
        except ValueError:
            continue
    return stale


def process_settings(pid, expected, user):
    """Compare only proxy fields. Do not retain or display process environments."""
    path = PROC / str(pid)
    if path.stat().st_uid != os.getuid():
        return set(), set()
    values = {}
    for item in (path / "environ").read_bytes().split(b"\0"):
        key, _, value = item.partition(b"=")
        if key.decode(errors="replace") in KEYS:
            values[key.decode()] = os.fsdecode(value)
    return stale_keys(values, expected, user), {k for k in values if values[k] == expected[k]}


def app_unit(path):
    # A terminal scope or an SSH/web editor child is not independently restartable.
    for line in (path / "cgroup").read_text().splitlines():
        group = line.split(":", 2)[-1]
        if f"/user@{os.getuid()}.service/app.slice/" in group:
            unit = group.rsplit("/", 1)[-1]
            if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.@:-]*\.service", unit):
                return unit
    return None


def systemctl(*args):
    env = os.environ.copy()
    # SSH shells may not inherit a runtime directory from an existing user manager.
    if not env.get("XDG_RUNTIME_DIR") and (RUNTIME / "bus").is_socket():
        env["XDG_RUNTIME_DIR"] = str(RUNTIME)
    return subprocess.run(
        ["systemctl", "--user", "--no-ask-password", *args],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env=env, text=True, timeout=20, check=True).stdout.strip()


def main_pid(unit):
    return int(systemctl("show", "--property=MainPID", "--value", unit))


def restart(unit, pid, keys, expected, user):
    """Pass only stale proxy fields to this unit, never to the whole user manager."""
    runtime = RUNTIME
    if runtime.stat().st_uid != os.getuid() or runtime.stat().st_mode & 0o077:
        return False
    if main_pid(unit) != pid or app_unit(PROC / str(pid)) != unit:
        return False
    if process_settings(pid, expected, user)[0] != keys:
        return False
    dropins = runtime / "systemd/user" / (unit + ".d")
    existing = dropins.exists()
    dropins.mkdir(mode=0o700, parents=True, exist_ok=True)
    # EnvironmentFile avoids putting credentials in argv, unit properties or
    # the manager environment. Both temporary files are private to this UID.
    with tempfile.NamedTemporaryFile(mode="w", dir=runtime, prefix="pto-env-") as env:
        for key in sorted(keys):
            env.write(f"{key}={expected[key]}\n")
        env.flush()
        try:
            with tempfile.NamedTemporaryFile(mode="w", dir=dropins,
                                             prefix="zz-pto-", suffix=".conf") as conf:
                conf.write(f"[Service]\nEnvironmentFile=-{env.name}\n")
                conf.flush()
                systemctl("daemon-reload")
                if main_pid(unit) != pid:
                    return False
                systemctl("try-restart", unit)
                replacement = main_pid(unit)
                if replacement <= 0 or replacement == pid:
                    return False
                stale, fresh = process_settings(replacement, expected, user)
                return not stale and keys <= fresh
        finally:
            systemctl("daemon-reload")
            if not existing:
                try:
                    dropins.rmdir()
                except OSError:
                    pass


def affected(expected, user):
    # Never restart our own caller, terminal or an application hosting this call.
    ancestors = set()
    pid = os.getpid()
    while pid > 1 and pid not in ancestors:
        ancestors.add(pid)
        try:
            pid = int((PROC / str(pid) / "stat").read_text().rsplit(") ", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            break
    protected = set()
    for pid in ancestors:
        try:
            protected.add(app_unit(PROC / str(pid)))
        except OSError:
            pass
    pending = defaultdict(list)
    services = {}
    for path in PROC.iterdir():
        if not path.name.isdigit() or int(path.name) == os.getpid():
            continue
        pid = int(path.name)
        try:
            if path.stat().st_uid != os.getuid():
                continue
            stale, _ = process_settings(pid, expected, user)
            if not stale:
                continue
            name = re.sub(r"[^a-zA-Z0-9_.-]", "?", (path / "comm").read_text().strip())[:32]
            unit = app_unit(path)
            if unit and unit not in protected and pid not in ancestors and os.getuid() != 0:
                services.setdefault(unit, {})[pid] = (name, stale)
            else:
                pending[name].append(pid)
        except OSError:
            continue
    return services, pending


def refresh(expected, user):
    services, pending = affected(expected, user)
    for unit, clients in services.items():
        try:
            pid = main_pid(unit)
            if pid in clients and restart(unit, pid, clients[pid][1], expected, user):
                print(f"已重启并验证用户应用 {unit}")
                continue
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
        for pid, (name, _) in clients.items():
            pending[name].append(pid)
    report_pending(pending)
    return not pending


def report_pending(pending):
    if pending:
        print("以下进程仍可能使用旧代理。请保存工作后从已刷新的终端重开，编辑器可重载窗口。")
        for name, pids in sorted(pending.items()):
            print(f"  {name} (PID {', '.join(map(str, sorted(pids)))})")
