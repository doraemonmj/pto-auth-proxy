#!/usr/bin/env python3
"""Repair only the calling user's proxy and retry a failed local check once."""
from __future__ import annotations

import fcntl
import grp
import hashlib
import hmac
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import struct
import subprocess
import sys
import time

import proxy_apps
from status_proxy import authenticated_connect, group_member

HERE = Path(__file__).resolve().parent
ACCOUNT = pwd.getpwuid(os.getuid())
USER = ACCOUNT.pw_name
HOME = Path(ACCOUNT.pw_dir)
STATE = HOME / ".config/pto-auth-proxy"
CONFIG = Path(os.environ.get("XDG_CONFIG_HOME") or HOME / ".config") / "pto-auth-proxy"
GROUP = os.environ.get("PTO_AUTH_PROXY_GROUP", "proxyusers")
HOST = os.environ.get("PTO_AUTH_PROXY_LISTEN_HOST", "127.0.0.1")
HTTP = os.environ.get("PTO_AUTH_PROXY_HTTP_PORT", "20809")
SOCKS = os.environ.get("PTO_AUTH_PROXY_SOCKS_PORT", "20808")


class Blocked(Exception):
    """This problem must not trigger a restart or automatic enrollment."""


class Repairable(Exception):
    """A local user configuration or authd problem."""


class DaemonError(Repairable):
    pass


class NeedsLogin(Repairable):
    pass


def check_access():
    if HOST not in ("127.0.0.1", "::1") or any(
            not re.fullmatch(r"[0-9]{1,5}", p) or not 1 <= int(p) <= 65535
            for p in (HTTP, SOCKS)) or int(HTTP) == int(SOCKS):
        raise Blocked("代理入口配置无效，请检查本机监听地址和端口")
    if not re.fullmatch(r"[a-zA-Z0-9_.-]+", USER) or USER in (".", ".."):
        raise Blocked("不支持此用户名")
    if not group_member(USER, GROUP):
        raise Blocked("当前账号不在代理组，refresh 不会授予权限")
    if (STATE / "access.disabled").exists():
        raise Blocked("已注销，需要本人运行 pto-auth-proxy join")
    if (STATE / "authd.stopped").exists():
        raise Blocked("本人已停用认证服务，跳过自动刷新")


def socket_path():
    directory = Path(f"/run/pto-auth-proxy/{os.getuid()}")
    if directory.is_dir():
        meta = directory.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.getuid() or meta.st_mode & 0o022:
            raise Blocked("个人认证目录的属主或权限不正确")
        return directory / "authd.sock"
    return Path(f"/tmp/authproxy-{USER}.sock")


def request(path, payload):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(2)
        client.connect(str(path))
        peer = client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        if struct.unpack("iII", peer)[1] != os.getuid():
            raise Blocked("认证服务身份不匹配，已停止刷新")
        client.sendall((json.dumps(payload) + "\n").encode())
        with client.makefile("rb") as stream:
            response = json.loads(stream.readline(16384))
        if not isinstance(response, dict):
            raise DaemonError("个人认证服务响应异常")
        return response


def check_daemon():
    path = socket_path()
    try:
        meta = path.lstat()
        if meta.st_uid != os.getuid() or not stat.S_ISSOCK(meta.st_mode):
            raise Blocked("认证套接字身份异常，已停止刷新")
        if meta.st_gid != grp.getgrnam(GROUP).gr_gid or stat.S_IMODE(meta.st_mode) != 0o660:
            raise DaemonError("认证套接字组权限已过期")
        reply = request(path, {"op": "capabilities"})
    except (OSError, ValueError) as exc:
        raise DaemonError("个人认证服务不可达或套接字丢失") from exc
    capabilities = reply.get("capabilities")
    if not reply.get("ok") or not isinstance(capabilities, list) or "token-v1" not in capabilities:
        raise DaemonError("个人认证服务未就绪或不支持令牌")
    expected = [os.environ.get("PTO_AUTH_PROXY_OWNER", "pypto"), GROUP,
                os.environ.get("PTO_AUTH_PROXY_PAM_SERVICE", "sshd")]
    if reply.get("settings", expected) != expected:
        raise DaemonError("个人认证服务仍使用旧配置")
    return path


def restart_daemon():
    instance = USER.replace("-", r"\x2d")
    if instance.startswith("."):
        instance = r"\x2e" + instance[1:]
    unit = f"pto-auth-proxy-authd@{instance}.service"
    print("正在恢复本人的认证服务…", flush=True)
    try:
        subprocess.run(["systemctl", "--no-ask-password", "restart", unit],
                       stdin=subprocess.DEVNULL, timeout=15, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise Blocked("无法重启本人 authd，请检查服务模板和 --install-user-controls 授权") from exc
    deadline = time.monotonic() + 5
    while True:
        try:
            return check_daemon()
        except DaemonError:
            if time.monotonic() >= deadline:
                raise Blocked("重启后本人认证服务仍未就绪")
            time.sleep(0.2)


def current_token(path):
    secret = CONFIG / "secret-uri"
    try:
        meta = secret.lstat()
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid():
            raise Blocked("代理令牌文件属主或类型错误")
        token = secret.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError) as exc:
        raise NeedsLogin("没有可用的个人令牌") from exc
    # Never send an old Linux password through PAM during an automatic retry.
    if not re.fullmatch(r"pto_[A-Za-z0-9_-]{43}", token):
        raise NeedsLogin("旧密码配置需要换成个人令牌")
    try:
        reply = request(path, {"op": "authenticate", "user": USER,
                               "pass": token, "current_only": True})
    except (OSError, ValueError) as exc:
        raise DaemonError("个人认证服务无响应") from exc
    if not reply.get("ok"):
        raise NeedsLogin("个人令牌已失效")
    if reply.get("current_only") is not True:
        # Older token-v1 daemons also accept the previous token for ten minutes.
        # During a rolling update, verify the current record before publishing it.
        try:
            stored = (STATE / "token.sha256").read_text(encoding="ascii").strip()
            if stored.startswith("{"):
                stored = json.loads(stored)["current"]
            if not hmac.compare_digest(stored, hashlib.sha256(token.encode()).hexdigest()):
                raise NeedsLogin("个人令牌已轮换")
        except (OSError, KeyError, TypeError, ValueError) as exc:
            raise Blocked("无法确认旧版认证服务的当前令牌，请检查认证记录") from exc
    return token


def settings(token):
    host = f"[{HOST}]" if ":" in HOST else HOST
    http = f"http://{USER}:{token}@{host}:{HTTP}"
    socks = f"socks5h://{USER}:{token}@{host}:{SOCKS}"
    return {key: socks if key.lower() == "all_proxy" else http for key in proxy_apps.KEYS}


def local_check():
    check_access()
    token = current_token(check_daemon())
    env = settings(token)
    try:
        script = (CONFIG / "env.sh").read_text()
        rc_name = ".zshrc" if os.environ.get("SHELL", "").endswith("/zsh") else ".bashrc"
        rc = Path(os.environ.get("PTO_AUTH_PROXY_SHELL_RC") or HOME / rc_name)
        hook = ('    . "${XDG_CONFIG_HOME:-$HOME/.config}/pto-auth-proxy/env.sh"' in rc.read_text().splitlines()
                and "pto-auth-proxy()" in script and "_pto_reload_proxy()" in script)
        current = hook and all(f'@{url.rsplit("@", 1)[1]}"' in script for url in env.values())
        private = all(stat.S_IMODE(p.stat().st_mode) == mode for p, mode in (
            (CONFIG, 0o700), (CONFIG / "secret-uri", 0o600), (CONFIG / "env.sh", 0o600)))
    except (OSError, UnicodeError):
        current = private = False
    if not current or not private or proxy_apps.stale_keys(os.environ, env, USER):
        raise Repairable("个人代理配置、权限或当前终端环境已过期")
    return token


def sync_config():
    check_access()
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (STATE / "credentials.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        check_access()  # a simultaneous leave takes precedence
        try:
            token = current_token(check_daemon())
        except DaemonError:
            token = current_token(restart_daemon())
        env = settings(token)
        status = authenticated_connect(env["HTTPS_PROXY"])
        if status != "200":
            raise Blocked(f"共享代理 CONNECT 未通过（{status}），未重启应用")
        result = subprocess.run(["bash", str(HERE / "configure-shell.sh"), "--refresh", USER],
                                env=dict(os.environ, HOME=str(HOME)), stdout=subprocess.DEVNULL)
        if result.returncode:
            raise Blocked("更新个人 shell 配置失败")
        print("已刷新本人代理配置，保留现有令牌。", flush=True)
        check_access()
        proxy_apps.refresh(env, USER)
    if not os.environ.get("PTO_AUTH_PROXY_FROM_SHELL"):
        print('首次升级请执行 source "${XDG_CONFIG_HOME:-$HOME/.config}/pto-auth-proxy/env.sh"')
    return token


def refresh():
    try:
        return sync_config()
    except NeedsLogin:
        # Never prompt under the credentials lock, replay a password, or
        # silently resurrect a user who explicitly logged out.
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            raise
        check_access()
        print("需要本人核验当前 Linux 密码，旧密码不会自动重试。")
        if input("现在通过 pto-auth-proxy join 重新绑定？[y/N] ").lower() not in ("y", "yes"):
            raise
        check_access()
        result = subprocess.run(["bash", str(HERE / "join-proxy.sh")],
                                env=dict(os.environ, HOME=str(HOME),
                                         PTO_AUTH_PROXY_REBIND="1",
                                         PTO_AUTH_PROXY_SOURCE_DIR=str(HERE)))
        if result.returncode:
            raise Blocked("本人认证未完成，已停止重试")
        return sync_config()


def probe(token):
    return subprocess.run(["bash", str(HERE / "test_proxy.sh"), "--token"],
                          input=token + "\n", text=True).returncode


def run(command):
    if command == "refresh":
        refresh()
        return 0
    try:
        token = local_check()
    except Repairable as exc:
        print(f"自测失败：{exc}。自动刷新一次…", file=sys.stderr, flush=True)
    else:
        result = probe(token)
        if not result:
            services, pending = proxy_apps.affected(settings(token), USER)
            if services:
                print("检测到应用仍使用旧代理，自动刷新一次…", file=sys.stderr, flush=True)
                refresh()
            else:
                proxy_apps.report_pending(pending)
            return 0
        # Recheck local state after a failing probe, without turning network
        # errors, policy denials or a remote 403 into a client restart.
        try:
            if local_check() == token:
                print("自测失败，个人认证配置正常。请检查共享代理、网络或远端响应。", file=sys.stderr)
                return result
        except Repairable:
            pass
        print("自测时个人配置发生变化，自动刷新一次…", file=sys.stderr, flush=True)
    token = refresh()
    print("刷新完成，复测一次…", flush=True)
    return probe(token)


def main(command):
    try:
        return run(command)
    except NeedsLogin as exc:
        print(f"{exc}。请本人在终端执行 pto-auth-proxy join，随后重新刷新。", file=sys.stderr)
    except (Blocked, Repairable) as exc:
        print(str(exc), file=sys.stderr)
    except (OSError, KeyError, EOFError, subprocess.SubprocessError):
        print("无法读取或更新本人代理，请检查文件权限及服务状态。", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
