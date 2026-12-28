"""Offline refresh checks. No real credentials, service manager or upstream."""
import contextlib
import grp
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

import refresh_proxy as refresh

TOKEN = "pto_" + "A" * 43
ROOT = Path(__file__).resolve().parents[1]


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        req = json.loads(self.rfile.readline())
        self.server.calls.append(req["op"])
        if req["op"] == "capabilities":
            reply = {"ok": True, "capabilities": ["token-v1"]}
        else:
            reply = {"ok": req["pass"] == TOKEN and req.get("current_only") is True,
                     "current_only": True}
        self.wfile.write((json.dumps(reply) + "\n").encode())


class RefreshTest(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.home = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.sock = self.home / "authd.sock"
        self.cfg = self.home / ".config/pto-auth-proxy"
        self.cfg.mkdir(mode=0o700, parents=True)
        self.secret = self.cfg / "secret-uri"
        self.secret.write_text(TOKEN)
        self.secret.chmod(0o600)
        self.log = io.StringIO()
        stack.enter_context(contextlib.redirect_stdout(self.log))
        stack.enter_context(contextlib.redirect_stderr(self.log))
        self.addCleanup(self.assert_no_secret)
        stack.enter_context(mock.patch.dict(os.environ, {
            "HOME": str(self.home), "PATH": os.environ["PATH"], "SHELL": "/bin/bash",
            "PTO_AUTH_PROXY_HTTP_PORT": "21809", "PTO_AUTH_PROXY_SOCKS_PORT": "21808"
        }, clear=True))
        stack.enter_context(mock.patch.multiple(
            refresh, HOME=self.home, STATE=self.cfg, CONFIG=self.cfg, GROUP=grp.getgrgid(os.getgid()).gr_name,
            HTTP="21809", SOCKS="21808", HOST="127.0.0.1"))
        stack.enter_context(mock.patch.object(refresh, "socket_path", return_value=self.sock))
        self.member = stack.enter_context(mock.patch.object(refresh, "group_member", return_value=True))
        self.connect = stack.enter_context(mock.patch.object(refresh, "authenticated_connect", return_value="200"))
        self.affected = stack.enter_context(mock.patch.object(
            refresh.proxy_apps, "affected", return_value=({}, {})))
        self.apps = stack.enter_context(mock.patch.object(refresh.proxy_apps, "refresh"))
        self.restart = stack.enter_context(mock.patch.object(refresh, "restart_daemon",
                                                              side_effect=self.start_server))
        self.probe = stack.enter_context(mock.patch.object(refresh, "probe", return_value=0))

    def assert_no_secret(self):
        self.assertNotIn(TOKEN, self.log.getvalue())

    def start_server(self):
        server = socketserver.UnixStreamServer(str(self.sock), Handler)
        self.calls = server.calls = []
        self.sock.chmod(0o660)
        t = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        t.start()
        self.addCleanup(server.server_close)
        self.addCleanup(t.join)
        self.addCleanup(server.shutdown)
        return refresh.check_daemon()

    def test_missing_socket_refreshes_and_tests_once(self):
        inode = self.secret.stat().st_ino
        self.assertEqual(refresh.main("test"), 0, self.log.getvalue())
        self.restart.assert_called_once()
        self.probe.assert_called_once_with(TOKEN)
        self.apps.assert_called_once()
        self.assertIn("自动刷新", self.log.getvalue())
        self.assertEqual(self.secret.stat().st_ino, inode)
        self.assertEqual((self.cfg / "env.sh").stat().st_mode & 0o777, 0o600)
        self.assertNotIn(TOKEN, (self.cfg / "env.sh").read_text())
        self.assertNotIn(TOKEN, (self.home / ".bashrc").read_text())
        self.assertEqual(refresh.main("test"), 0)
        self.assertEqual(self.probe.call_count, 2)
        self.assertEqual(self.apps.call_count, 1)

    def test_wrong_socket_group_mode_repaired(self):
        self.start_server()
        self.sock.chmod(0o600)
        self.restart.side_effect = lambda: (self.sock.chmod(0o660), self.sock)[1]
        self.assertEqual(refresh.main("refresh"), 0, self.log.getvalue())
        self.restart.assert_called_once()

    def test_rolling_upgrade_does_not_publish_a_grace_period_token(self):
        record = self.cfg / "token.sha256"
        digest = hashlib.sha256(TOKEN.encode()).hexdigest()
        with mock.patch.object(refresh, "request", return_value={"ok": True}):
            record.write_text(json.dumps({"current": "f" * 64, "previous": digest}))
            with self.assertRaises(refresh.NeedsLogin):
                refresh.current_token(self.sock)
            for contents in (digest, json.dumps({"current": digest})):
                record.write_text(contents)
                self.assertEqual(refresh.current_token(self.sock), TOKEN)
            record.unlink()
            with self.assertRaises(refresh.Blocked):
                refresh.current_token(self.sock)

    def test_leave_while_waiting_for_consent_is_respected(self):
        self.start_server()
        self.secret.unlink()
        def logout(_):
            (self.cfg / "access.disabled").touch()
            return "y"
        with mock.patch.object(refresh.sys.stdin, "isatty", return_value=True), \
             mock.patch.object(refresh.sys.stdout, "isatty", return_value=True), \
             mock.patch("builtins.input", side_effect=logout), \
             mock.patch.object(refresh.subprocess, "run") as run:
            self.assertEqual(refresh.main("refresh"), 1)
            run.assert_not_called()

    def test_malformed_blocks_leave_startup_file_and_credentials_untouched(self):
        self.start_server()
        rc = self.home / ".bashrc"
        begin = "# >>> pto-auth-proxy managed environment >>>"
        end = "# <<< pto-auth-proxy managed environment <<<"
        for contents in (f"{end}\n{begin}\nuser settings\n",
                         f"{begin}\n# ---- 686 authenticated proxy ----\n"
                         f"{end}\n# ---------------------------------\n"):
            rc.write_text(contents)
            self.assertEqual(refresh.main("refresh"), 1)
            self.assertEqual(rc.read_text(), contents)
            self.assertFalse((self.cfg / "env.sh").exists())
            self.assertEqual(self.secret.read_text(), TOKEN)

    def test_stale_terminal_and_permissions_use_file_not_old_password(self):
        self.start_server()
        self.secret.chmod(0o644)
        os.environ["HTTPS_PROXY"] = f"http://{refresh.USER}:old-password@localhost:20809"
        self.assertEqual(refresh.main("test"), 0)
        self.assertEqual(self.secret.stat().st_mode & 0o777, 0o600)
        self.assertNotIn("old-password", self.log.getvalue())
        self.assertEqual(self.connect.call_args.args[0], refresh.settings(TOKEN)["HTTPS_PROXY"])
        self.restart.assert_not_called()

    def test_authentication_failure_is_not_replayed(self):
        self.start_server()
        for value in ["legacy-password", "pto_" + "B" * 43]:
            self.secret.write_text(value)
            with mock.patch.object(refresh.sys.stdin, "isatty", return_value=False):
                self.assertEqual(refresh.main("test"), 1)
            self.assertNotIn(value, self.log.getvalue())
            self.assertIn("pto-auth-proxy join", self.log.getvalue())
        self.connect.assert_not_called()
        self.apps.assert_not_called()
        self.probe.assert_not_called()
        self.restart.assert_not_called()
        self.assertNotIn("legacy-password", self.log.getvalue())

    def test_interactive_rebind_requires_consent_and_releases_lock(self):
        self.start_server()
        self.secret.unlink()
        real_run = subprocess.run

        def join(args, **kwargs):
            if args[1].endswith("join-proxy.sh"):
                with (self.cfg / "credentials.lock").open("a") as lock:
                    import fcntl
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    self.secret.write_text(TOKEN)
                return subprocess.CompletedProcess(args, 0)
            return real_run(args, **kwargs)

        with mock.patch.object(refresh.sys.stdin, "isatty", return_value=True), \
             mock.patch.object(refresh.sys.stdout, "isatty", return_value=True), \
             mock.patch("builtins.input", side_effect=["n", "y"]), \
             mock.patch.object(refresh.subprocess, "run", side_effect=join):
            self.assertEqual(refresh.main("refresh"), 1)
            self.assertFalse(self.secret.exists())
            self.assertEqual(refresh.main("refresh"), 0, self.log.getvalue())

    def test_not_member_leave_and_stop_prevent_repair(self):
        self.member.return_value = False
        self.assertEqual(refresh.main("refresh"), 1)
        self.member.return_value = True
        for name in ("access.disabled", "authd.stopped"):
            marker = self.cfg / name
            marker.touch()
            self.assertEqual(refresh.main("test"), 1)
            self.assertTrue(marker.is_file())
            marker.unlink()
        self.restart.assert_not_called()
        self.connect.assert_not_called()
        self.apps.assert_not_called()
        self.probe.assert_not_called()

    def test_peer_mismatch_prevents_sending_credentials(self):
        with mock.patch.object(socket, "socket") as ctor:
            client = ctor.return_value.__enter__.return_value
            client.getsockopt.return_value = struct.pack("iII", 1, os.getuid() + 1, 0)
            with self.assertRaises(refresh.Blocked):
                refresh.request(self.sock, {"pass": TOKEN})
            client.sendall.assert_not_called()

    def test_refuse_foreign_path_or_missing_group_delegation(self):
        self.sock.touch()
        self.assertEqual(refresh.main("refresh"), 1)
        self.restart.assert_not_called()
        self.apps.assert_not_called()

    def test_shared_failure_does_not_reconfigure_apps(self):
        self.start_server()
        for status in ["403", "407", "502", "down"]:
            self.connect.return_value = status
            self.assertEqual(refresh.main("refresh"), 1)
        self.assertFalse((self.cfg / "env.sh").exists())
        self.apps.assert_not_called()
        self.restart.assert_not_called()

    def test_network_failure_does_not_loop(self):
        self.start_server()
        self.assertEqual(refresh.main("refresh"), 0)
        self.apps.reset_mock()
        self.probe.return_value = 35
        self.affected.return_value = ({"editor.service": {}}, {"codex": [123]})
        self.assertEqual(refresh.main("test"), 35)
        self.apps.assert_not_called()
        self.probe.assert_called_once()
        self.restart.assert_not_called()

    def test_standalone_app_is_reported_without_repeated_reconfiguration(self):
        self.start_server()
        self.assertEqual(refresh.main("refresh"), 0)
        self.apps.reset_mock()
        self.affected.return_value = ({}, {"codex": [123]})
        for _ in range(2):
            self.assertEqual(refresh.main("test"), 0)
        self.assertIn("codex (PID 123)", self.log.getvalue())
        self.apps.assert_not_called()
        self.assertEqual(self.connect.call_count, 1)

    def test_race_during_probe_rechecks_and_returns_retry_status(self):
        with mock.patch.object(refresh, "local_check", side_effect=[
                TOKEN, refresh.DaemonError("missing")]), \
             mock.patch.object(refresh, "refresh", return_value=TOKEN) as fix:
            self.probe.side_effect = [1, 35]
            self.assertEqual(refresh.main("test"), 35)
            fix.assert_called_once()
            self.assertEqual(self.probe.call_count, 2)

    def test_other_open_terminal_loads_a_changed_generation_once(self):
        self.start_server()
        self.assertEqual(refresh.main("refresh"), 0)
        for prompt in ["PROMPT_COMMAND='echo original'", "PROMPT_COMMAND=('echo original')"]:
            cmd = prompt + """
              source "$HOME/.bashrc"
              source "$HOME/.bashrc"
              [[ "${PROMPT_COMMAND[*]}" == *original* ]]
              [[ "${PROMPT_COMMAND[*]}" == *_pto_reload_proxy* ]]
              [[ "${PROMPT_COMMAND[*]}" != *_pto_reload_proxy*_pto_reload_proxy* ]]
              before=$_pto_loaded_generation
              PTO_AUTH_PROXY_HTTP_PORT=22809 bash "$1/configure-shell.sh" --refresh "$2" >/dev/null
              _pto_reload_proxy
              [[ "$before" != "$_pto_loaded_generation" ]]
              [[ $HTTPS_PROXY == http://*@127.0.0.1:22809 ]]
              export HTTPS_PROXY=external
              unset ALL_PROXY
              PTO_AUTH_PROXY_HTTP_PORT=23809 bash "$1/configure-shell.sh" --refresh "$2" >/dev/null
              _pto_reload_proxy
              [[ "$HTTPS_PROXY" = external ]]
              [[ -z ${ALL_PROXY+x} ]]
              [[ $http_proxy == http://*@127.0.0.1:23809 ]]
            """
            result = subprocess.run(["bash", "--noprofile", "--norc", "-eic", cmd,
                                     "shell", str(ROOT), refresh.USER],
                                    stdin=subprocess.DEVNULL, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn(TOKEN, result.stdout + result.stderr)

    def test_stale_app_triggers_refresh_even_if_the_shell_is_current(self):
        with mock.patch.object(refresh, "local_check", return_value=TOKEN), \
             mock.patch.object(refresh, "refresh", return_value=TOKEN) as fix:
            self.affected.return_value = ({"editor.service": {}}, {})
            self.assertEqual(refresh.main("test"), 0)
            fix.assert_called_once()

    def test_stale_authd_settings_trigger_recovery(self):
        self.start_server()
        with mock.patch.object(refresh, "request", return_value={
                "ok": True, "capabilities": ["token-v1"],
                "settings": ["former", "old-group", "sshd"]}):
            with self.assertRaises(refresh.DaemonError):
                refresh.check_daemon()

    def test_shell_function_reloads_existing_terminal(self):
        self.start_server()
        self.assertEqual(refresh.main("refresh"), 0)
        command = self.home / "pto-auth-proxy"
        command.write_text("#!/bin/bash\nexit 0\n")
        command.chmod(0o700)
        check = subprocess.run(["bash", "--noprofile", "--norc", "-ec", """
          source "$HOME/.bashrc"
          export HTTPS_PROXY=old
          pto-auth-proxy test
          [[ $HTTPS_PROXY == old ]]
          pto-auth-proxy refresh
          [[ $HTTPS_PROXY == http://*@127.0.0.1:21809 ]]
          [[ $ALL_PROXY == socks5h://*@127.0.0.1:21808 ]]
          [[ $HTTP_PROXY == "$https_proxy" ]]
        """], env=dict(os.environ, PATH=f"{self.home}:{os.environ['PATH']}"))
        self.assertEqual(check.returncode, 0)


class DelegationTest(unittest.TestCase):
    def test_only_exact_escaped_self_restart_and_wait_until_ready(self):
        with mock.patch.object(refresh, "USER", "test-user"), \
             mock.patch.object(refresh.subprocess, "run") as run, \
             mock.patch.object(refresh, "check_daemon", side_effect=[
                 refresh.DaemonError("waiting"), "ready"]), mock.patch.object(refresh.time, "sleep"):
            self.assertEqual(refresh.restart_daemon(), "ready")
            self.assertEqual(run.call_args.args[0], [
                "systemctl", "--no-ask-password", "restart",
                r"pto-auth-proxy-authd@test\x2duser.service"])
            run.side_effect = subprocess.CalledProcessError(1, "systemctl")
            with self.assertRaisesRegex(refresh.Blocked, "install-user-controls"):
                refresh.restart_daemon()

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_policy_scope(self):
        source = (ROOT / "config/50-pto-auth-proxy-refresh.rules.in").read_text()
        test = r"""
          const assert = require('assert');
          const subject = { user: 'a-b', isInGroup: g => g === 'proxyusers' };
          const action = {id: "org.freedesktop.systemd1.manage-units", lookup: k => action[k],
            unit: "pto-auth-proxy-authd@a\\x2db.service", verb: 'restart'};
          assert.equal(rule(action, subject), true);
          for (const unit of ['pto-auth-proxy.service', 'pto-auth-proxy-authd@other.service'])
            assert.equal(rule({...action, lookup: k => k === 'unit' ? unit : 'restart'}, subject), false);
          for (const verb of ['start','stop','reload','enable']) {
            action.verb = verb;
            assert.equal(rule(action, subject), false);
          }
          action.verb='restart';
          assert.equal(rule(action, {...subject, isInGroup: () => false}), false);
        """
        preamble = "let rule; const polkit={Result:{YES:true,NOT_HANDLED:false},addRule:f=>rule=f};"
        subprocess.run(["node", "-e", preamble + source.replace("@PROXY_GROUP@", "proxyusers") + test],
                       check=True)


class CliTest(unittest.TestCase):
    def test_help_and_other_user_rejected_before_side_effects(self):
        cli = str(ROOT / "bin/pto-auth-proxy")
        info = subprocess.run([cli, "--help"], capture_output=True, text=True, check=True)
        self.assertIn("refresh", info.stdout)
        self.assertNotIn("run-app", info.stdout)
        for cmd in ["refresh", "test"]:
            p = subprocess.run([cli, cmd, "someone-else"], capture_output=True)
            self.assertEqual(p.returncode, 2)

    def test_probe_receives_token_only_over_stdin_and_distinguishes_eof(self):
        with tempfile.TemporaryDirectory() as folder:
            bin_dir = Path(folder)
            nc = bin_dir / "nc"
            nc.write_text("#!/bin/sh\nexit 0\n")
            nc.chmod(0o700)
            curl = bin_dir / "curl"
            curl.write_text(r"""#!/bin/bash
set -eu
[[ $* != *pto_* && $* == *'--config -'* ]]
IFS= read -r conf
[[ $conf == 'proxy-user = "'*':pto_'*'"' ]]
case "$*" in
    *www.baidu.com*)
        if [[ ${SIMULATE:-} == deny_eof ]]; then
            echo 'unexpected eof while reading 000' >&2; exit 35
        fi
        echo 'curl: (97) cannot complete SOCKS5 connection to www.baidu.com. (2)' >&2
        exit 97 ;;
    *api.github.com/repos*) echo '"full_name": "openai/codex"' ;;
    *raw.githubusercontent.com*) echo "Codex CLI" ;;
    *github.com/openai/codex*) echo "openai/codex" ;;
    *api.openai.com*)
        if [[ ${SIMULATE:-} == eof ]]; then
            echo 'unexpected eof while reading 000' >&2; exit 35
        fi
        echo 421 ;;
    *) echo 200 ;;
esac
""")
            curl.chmod(0o700)
            for issue in ["", "eof", "deny_eof"]:
                env = {"PATH": folder + ":" + os.environ["PATH"],
                       "PTO_AUTH_PROXY_GROUP": grp.getgrgid(os.getgid()).gr_name,
                       "SIMULATE": issue}
                p = subprocess.run(["bash", str(ROOT / "test_proxy.sh"), "--token"],
                                   env=env, input=TOKEN + "\n", capture_output=True, text=True)
                self.assertNotIn(TOKEN, p.stdout + p.stderr)
                self.assertEqual(p.returncode, int(bool(issue)), p.stdout + p.stderr)
                if issue:
                    self.assertIn("unexpected eof", p.stdout)
