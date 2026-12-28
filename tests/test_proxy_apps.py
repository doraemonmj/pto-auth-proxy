"""Use a synthetic proc tree and user service manager, never the developer's session."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import proxy_apps as apps


class ApplicationRefreshTest(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.proc = self.root / "proc"
        self.proc.mkdir()
        self.runtime = self.root / "runtime"
        self.runtime.mkdir(mode=0o700)
        self.output = io.StringIO()
        stack.enter_context(contextlib.redirect_stdout(self.output))
        stack.enter_context(mock.patch.multiple(apps, PROC=self.proc, RUNTIME=self.runtime))
        self.mgr = stack.enter_context(mock.patch.object(apps, "systemctl", side_effect=self.manager))
        self.commands = []
        self.units = {}
        self.apply = True
        self.user = "tester"
        self.target = {"HTTPS_PROXY": "http://tester:current@127.0.0.1:20809",
                       "http_proxy": "http://tester:current@127.0.0.1:20809",
                       "ALL_PROXY": "socks5h://tester:current@127.0.0.1:20808"}
        self.old = "http://tester:expired@127.0.0.1:20809"

    def process(self, pid, name, unit="", proxy=None):
        path = self.proc / str(pid)
        path.mkdir()
        (path / "comm").write_text(name)
        group = f"/user.slice/user-{os.getuid()}.slice/user@{os.getuid()}.service/app.slice/{unit}"
        (path / "cgroup").write_text("0::" + (group if unit else "/system.slice/sshd.service"))
        (path / "environ").write_bytes(
            f"HTTPS_PROXY={proxy or self.old}\0UNRELATED=private-value\0".encode())
        if unit:
            self.units[unit] = pid

    def manager(self, *args):
        self.commands.append(args)
        if args[0] == "show":
            return str(self.units[args[-1]])
        if args[0] == "daemon-reload":
            return ""
        self.assertEqual(args[0], "try-restart")
        unit = args[1]
        conf, = (self.runtime / f"systemd/user/{unit}.d").glob("*.conf")
        self.assertNotIn("current", conf.read_text())
        env = Path(conf.read_text().split("EnvironmentFile=-")[1].strip())
        self.assertEqual(env.stat().st_mode & 0o777, 0o600)
        self.assertEqual(env.read_text(), "HTTPS_PROXY=" + self.target["HTTPS_PROXY"] + "\n")
        old = self.units[unit]
        self.process(old + 1000, unit, unit, self.target["HTTPS_PROXY"] if self.apply else self.old)
        return ""

    def run_refresh(self):
        ok = apps.refresh(self.target, self.user)
        for value in ["current@", "expired@", "private-value"]:
            self.assertNotIn(value, self.output.getvalue())
            self.assertNotIn(value, repr(self.commands))
        self.assertFalse(any(self.runtime.rglob("*.conf")))
        self.assertFalse(any(self.runtime.glob("pto-env-*")))
        return ok

    def test_all_affected_services_restart_once_and_other_proxies_are_untouched(self):
        self.process(100, "codex", "codex.service")
        self.process(101, "other", "other.service")
        self.process(102, "fresh", "fresh.service", self.target["HTTPS_PROXY"])
        self.process(103, "elsewhere", "remote.service", "http://tester:secret@nonlocal:20809")
        self.process(104, "different", "different.service", "http://another:secret@localhost:20809")
        self.assertTrue(self.run_refresh())
        self.assertCountEqual([c[1] for c in self.commands if c[0] == "try-restart"],
                              ["codex.service", "other.service"])

    def test_never_restart_the_invoking_service_or_unmanaged_processes(self):
        pid = os.getpid()
        self.process(pid, "python", "terminal.service")
        self.process(100, "host", "terminal.service")
        self.process(101, "codex")
        self.process(102, "shell", "not-a-service.scope")
        self.assertFalse(self.run_refresh())
        self.mgr.assert_not_called()
        self.assertIn("codex", self.output.getvalue())

    def test_failed_restart_does_not_report_success_or_leave_credentials(self):
        self.process(123, "other", "other.service")
        self.apply = False
        self.assertFalse(self.run_refresh())
        self.assertNotIn("已重启并验证", self.output.getvalue())

    def test_service_exit_before_restart_is_respected(self):
        self.process(123, "other", "other.service")
        self.mgr.side_effect = ["123", "0"]
        self.assertFalse(self.run_refresh())
        self.assertFalse(any(c.args[0] == "try-restart" for c in self.mgr.call_args_list))

    def test_manager_failure_cleans_runtime(self):
        self.process(123, "other", "other.service")
        self.mgr.side_effect = ["123", "123", "", "123", subprocess.TimeoutExpired("systemctl", 1), ""]
        self.assertFalse(self.run_refresh())
        self.assertEqual(self.mgr.call_args.args, ("daemon-reload",))

    def test_fresh_direct_and_foreign_apps_are_skipped(self):
        self.process(122, "tool", "tool.service", self.target["HTTPS_PROXY"])
        self.process(123, "other", "other.service", "http://localhost:7777")
        self.assertTrue(self.run_refresh())
        self.process(124, "notmine", "private.service")
        with mock.patch.object(apps.os, "getuid", return_value=os.getuid() + 1):
            self.assertTrue(self.run_refresh())
        self.mgr.assert_not_called()

    def test_systemctl_targets_only_user_manager(self):
        with mock.patch.object(subprocess, "run", return_value=mock.Mock(stdout="42")) as run:
            self.assertEqual(self.mgr.call_count, 0)
            self.assertEqual(_REAL_SYSTEMCTL("show", "client.service"), "42")
            self.assertEqual(run.call_args.args[0][:3],
                             ["systemctl", "--user", "--no-ask-password"])


_REAL_SYSTEMCTL = apps.systemctl
