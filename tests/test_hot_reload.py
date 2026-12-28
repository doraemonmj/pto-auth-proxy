"""Loopback-only hot updates. No live daemon, PAM request or external network."""
import asyncio
import base64
import json
import os
from pathlib import Path
import pwd
import signal
import sys
import tempfile
import unittest
from unittest import mock

import hot_reload as live

ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"


async def echo_upstream(reader, writer):
    """Minimal upstream SOCKS relay with a local echo destination."""
    try:
        await reader.readexactly(3)
        writer.write(b"\x05\x00")
        request = await reader.readexactly(5)
        await reader.readexactly(request[4] + 2)
        writer.write(b"\x05\x00\x00\x01" + bytes(6))
        while data := await reader.read(1024):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()


class HotReloadTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.checkout = self.root / "checkout"
        self.app = self.root / "app"
        self.checkout.mkdir()
        self.app.mkdir()
        self.marker = self.app / live.MARKER
        self.hosts = self.root / "whitelist"
        self.hosts.write_text("echo.test\n")
        server = await self.listen(echo_upstream)
        self.patches = [
            mock.patch.dict(os.environ, {
                "PTO_AUTH_PROXY_UPSTREAM_HOST": HOST,
                "PTO_AUTH_PROXY_OWNER": pwd.getpwuid(os.getuid()).pw_name,
                "PTO_AUTH_PROXY_UPSTREAM_PORT": str(server.sockets[0].getsockname()[1]),
                "AUTHPROXY_DIR": str(self.root),
                "PTO_AUTH_PROXY_WHITELIST": str(self.hosts),
            }, clear=True),
            # Fixtures belong to the test user in /tmp. Test the real owner
            # and permission checks separately below.
            mock.patch.object(live, "_trusted"),
        ]
        for patch in self.patches:
            patch.start()
            self.addCleanup(patch.stop)
        self.logs = []
        self.stage("a")
        self.proxy = self.start("auth_proxy.py")
        self.proxy.current.load_whitelist()

    async def listen(self, callback):
        server = await asyncio.start_server(callback, HOST, 0)
        self.addAsyncCleanup(server.wait_closed)
        self.addCleanup(server.close)
        return server

    def stage(self, version, suffix="", publish=True):
        for name in live.FILES:
            source = (ROOT / name).read_text()
            if name == "auth_proxy.py":
                source += f"""
async def pam_check_async(user, password):
    return user == 'fixture-{version}' and password == 'demo'
""" + suffix
            elif name == "status_proxy.py":
                source += f"\ndef group_member(user, group): return user == 'fixture-{version}'\n"
            else:
                source = source.replace('["token-v1", "leave-v1"]',
                                        f'["token-v1", "leave-v1", "{version}"]')
            (self.checkout / name).write_text(source)
            (self.app / name).write_text(source)
        if publish:
            live.publish(self.app, self.checkout, version * 40)

    def start(self, name):
        path = self.app / name
        initial = live._load(path, path.read_bytes())
        if name == "auth_proxy.py":
            initial.group_member = lambda user, group: user == "fixture-a"
        initial.log = self.logs.append
        return live.Handlers(initial)

    async def tunnel(self, server, protocol, version):
        reader, writer = await asyncio.open_connection(HOST, server.sockets[0].getsockname()[1])
        self.addAsyncCleanup(writer.wait_closed)
        self.addCleanup(writer.close)
        user = f"fixture-{version}".encode()
        if protocol == "http":
            header = base64.b64encode(user + b":demo")
            writer.write(b"CONNECT echo.test:443 HTTP/1.1\r\nProxy-Authorization: Basic "
                         + header + b"\r\n\r\n")
            response = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 2)
            self.assertTrue(response.startswith(b"HTTP/1.1 200 "), response)
        else:
            writer.write(b"\x05\x01\x02\x01" + bytes([len(user)]) + user + b"\x04demo")
            self.assertEqual(await asyncio.wait_for(reader.readexactly(4), 2), b"\x05\x02\x01\x00")
            writer.write(b"\x05\x01\x00\x03\x09echo.test\x01\xbb")
            self.assertEqual((await asyncio.wait_for(reader.readexactly(10), 2))[:2], b"\x05\x00")
        return reader, writer

    async def test_http_and_socks_streams_survive_two_live_updates(self):
        # Exercise the actual daemon startup, poller and shutdown. Only the
        # port allocation and signal registration are redirected for isolation.
        module = self.proxy.initial
        self.marker.unlink()  # Initial installation, before the first live release.
        loop = asyncio.get_running_loop()
        start = asyncio.start_server
        servers, signals = {}, {}
        ready = asyncio.Event()
        switched = asyncio.Event()

        async def ephemeral(callback, host, port):
            key = "http" if port == module.HTTP_LISTEN_PORT else "socks"
            servers[key] = await start(callback, HOST, 0)
            if len(servers) == 2:
                ready.set()
            return servers[key]

        def log(message):
            self.logs.append(message)
            if "hot reload active" in message:
                switched.set()

        module.log = log
        with mock.patch.dict(sys.modules, {module.__name__: module}), \
             mock.patch.dict(os.environ, PTO_AUTH_PROXY_HOT_RELOAD="1"), \
             mock.patch.object(live, "INTERVAL", 0.02), \
             mock.patch.object(loop, "add_signal_handler", side_effect=signals.__setitem__), \
             mock.patch.object(asyncio, "start_server", side_effect=ephemeral) as bind:
            daemon = asyncio.create_task(module.main())
            try:
                await asyncio.wait_for(ready.wait(), 2)
                await self.exercise_updates(servers, switched)
                self.assertEqual(bind.call_count, 2)
                signals[signal.SIGHUP]()
                self.assertIn("SIGHUP: reloading whitelist", self.logs)
            finally:
                if signal.SIGTERM in signals:
                    signals[signal.SIGTERM]()
                await asyncio.wait_for(daemon, 2)

    async def exercise_updates(self, servers, switched):
        streams = []
        for version in "abc":
            if version != "a":
                switched.clear()
                self.stage(version)
                await asyncio.wait_for(switched.wait(), 3)
            for protocol, server in servers.items():
                streams.append(await self.tunnel(server, protocol, version))
            for reader, writer in streams:
                data = f"still connected at {version}".encode()
                writer.write(data)
                await writer.drain()
                self.assertEqual(await asyncio.wait_for(reader.readexactly(len(data)), 2), data)
        for reader, writer in streams:
            writer.write_eof()
            self.assertEqual(await asyncio.wait_for(reader.read(), 2), b"")

    async def test_authd_inflight_request_stays_on_old_version(self):
        auth = self.start("authd.py")
        accepted = asyncio.Event()

        def connect(reader, writer):
            accepted.set()
            return auth.client(reader, writer)

        sock = self.root / "fixture.sock"
        async with await asyncio.start_unix_server(connect, path=sock):
            old = await asyncio.open_unix_connection(sock)
            await asyncio.wait_for(accepted.wait(), 2)
            self.stage("b")
            await auth.check()
            self.assertEqual(auth.revision, "b" * 40)
            self.assertIs(auth.initial._pam_pool, auth.current._pam_pool)
            self.assertIs(auth.initial._cache, auth.current._cache)
            new = await asyncio.open_unix_connection(sock)
            for expected, (reader, writer) in (("a", old), ("b", new)):
                writer.write(b'{"op":"capabilities"}\n')
                reply = json.loads(await asyncio.wait_for(reader.readline(), 2))
                self.assertEqual(reply["capabilities"][-1], expected)
                writer.close()
                await writer.wait_closed()

    async def test_partial_install_or_changed_file_is_never_loaded(self):
        before = self.marker.read_bytes()
        self.stage("b", publish=False)
        await self.proxy.check()
        self.assertIs(self.proxy.initial, self.proxy.current)
        (self.app / "status_proxy.py").write_text("invalid")
        with self.assertRaises(ValueError):
            live.publish(self.app, self.checkout, "b" * 40)
        self.assertEqual(self.marker.read_bytes(), before)
        self.stage("c")
        (self.app / "authd.py").write_text("invalid")
        await self.proxy.check()
        self.assertIs(self.proxy.initial, self.proxy.current)

    async def test_incompatible_authd_also_blocks_proxy_activation(self):
        self.stage("b", publish=False)
        for folder in (self.app, self.checkout):
            path = folder / "authd.py"
            path.write_text(path.read_text().replace("HOT_RELOAD_API = 1", "HOT_RELOAD_API = 2"))
        live.publish(self.app, self.checkout, "b" * 40)
        with mock.patch.object(live, "_load") as load:
            await self.proxy.check()
            load.assert_not_called()
        self.assertIs(self.proxy.current, self.proxy.initial)

    async def test_invalid_updates_keep_last_good_version_and_recover(self):
        self.stage("b")
        await self.proxy.check()
        before = self.proxy.current
        self.assertIsNot(before, self.proxy.initial)
        for bad in ("syntax error!", "raise SystemExit(1)", "HOT_RELOAD_API = 99",
                    "HTTP_LISTEN_PORT += 1", "handle_http = None",
                    "async def handle(reader): pass"):
            self.stage("c", bad)
            await self.proxy.check()
            self.assertIs(self.proxy.current, before)
            self.assertEqual(self.proxy.revision, "b" * 40)
        self.marker.write_text("bad marker")
        await self.proxy.check()
        self.assertIs(self.proxy.current, before)
        self.stage("d")
        await self.proxy.check()
        self.assertEqual(self.proxy.revision, "d" * 40)
        self.assertIsNot(self.proxy.current, before)

    async def test_superseded_release_and_unchanged_marker(self):
        self.stage("b")
        original = live._candidate

        def supersede(*args):
            result = original(*args)
            self.stage("c")
            return result

        with mock.patch.object(live, "_candidate", side_effect=supersede):
            await self.proxy.check()
        self.assertIs(self.proxy.current, self.proxy.initial)
        await self.proxy.check()
        self.assertEqual(self.proxy.revision, "c" * 40)
        with mock.patch.object(live, "_candidate") as loader:
            await self.proxy.check()
            loader.assert_not_called()

    async def test_release_published_between_import_and_listener_start_is_observed(self):
        initial = self.proxy.initial
        self.stage("b")
        handlers = live.Handlers(initial)
        await handlers.check()
        self.assertEqual(handlers.revision, "b" * 40)

    async def test_whitelist_reload_during_validation_cannot_revert_policy(self):
        self.stage("b")
        original = live._candidate
        loop = asyncio.get_running_loop()

        def change_whitelist(*args):
            result = original(*args)
            self.hosts.write_text("changed.test\n")
            loop.call_soon_threadsafe(self.proxy.reload_whitelist)
            return result

        with mock.patch.object(live, "_candidate", side_effect=change_whitelist):
            await self.proxy.check()
        self.assertFalse(self.proxy.current.host_allowed("echo.test"))
        await self.proxy.check()
        self.assertEqual(self.proxy.revision, "b" * 40)
        self.assertTrue(self.proxy.current.host_allowed("changed.test"))
        self.assertFalse(self.proxy.current.host_allowed("echo.test"))


class InstallationTest(unittest.TestCase):
    def test_untrusted_release_files_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "data"
            path.touch()
            path.chmod(0o666)
            link = Path(tmp) / "link"
            link.symlink_to(path)
            for file in (path, link, Path(tmp)):
                with self.assertRaises(ValueError):
                    live._trusted(file)
            path.chmod(0o644)
            if os.getuid() != 0:
                with self.assertRaises(ValueError):
                    live._trusted(path)

    def test_installer_stages_loader_and_only_verified_apply_publishes(self):
        installer = (ROOT / "scripts/install.sh").read_text()
        self.assertIn('"$PREFIX/auth-proxy/hot_reload.py" 0644', installer)
        self.assertNotIn("hot-release", installer)
        adapter = (ROOT / "scripts/auto-update-adapter.sh").read_text()
        publish = adapter.index('/usr/bin/python3 -IB "$PREFIX/auth-proxy/hot_reload.py"')
        self.assertLess(adapter.index('--install-updater; then'), publish)
        self.assertLess(publish, adapter.index('restore_pending=0'))
        self.assertIn('PTO_AUTH_PROXY_HOT_RELOAD:-0', adapter)
        self.assertNotIn("systemctl restart", adapter)
