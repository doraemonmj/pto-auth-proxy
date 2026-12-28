import json
import socket
import stat
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import authd


class ProxyTokenTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.token_dir = Path(self.tempdir.name) / "pto-auth-proxy"
        self.token_file = self.token_dir / "token.sha256"
        self.disabled_file = self.token_dir / "access.disabled"
        self.dir_patch = mock.patch.object(authd, "_TOKEN_DIR", str(self.token_dir))
        self.file_patch = mock.patch.object(
            authd, "_TOKEN_HASH_FILE", str(self.token_file))
        self.disabled_patch = mock.patch.object(
            authd, "_DISABLED_FILE", str(self.disabled_file))
        self.dir_patch.start()
        self.file_patch.start()
        self.disabled_patch.start()

    def tearDown(self):
        self.disabled_patch.stop()
        self.file_patch.stop()
        self.dir_patch.stop()
        self.tempdir.cleanup()

    def test_issue_stores_only_digest_and_matches(self):
        with mock.patch.object(authd.secrets, "token_urlsafe",
                               return_value="known-random-token"):
            token = authd._issue_proxy_token()

        self.assertEqual(token, "pto_known-random-token")
        stored = self.token_file.read_text().strip()
        self.assertIn(authd._token_digest(token), stored)
        self.assertNotIn(token, self.token_file.read_text())
        self.assertEqual(stat.S_IMODE(self.token_file.stat().st_mode), 0o600)
        self.assertTrue(authd._token_matches(token))
        self.assertFalse(authd._token_matches("pto_wrong-token"))
        self.assertFalse(authd._token_matches("ordinary-linux-password"))

    def test_previous_token_has_rotation_grace(self):
        with mock.patch.object(authd.secrets, "token_urlsafe",
                               side_effect=["first", "second"]), \
             mock.patch.object(authd.time, "time", return_value=1000):
            first = authd._issue_proxy_token()
            second = authd._issue_proxy_token()
            self.assertTrue(authd._token_matches(first))
            self.assertTrue(authd._token_matches(second))

        with mock.patch.object(authd.time, "time", return_value=2000):
            self.assertFalse(authd._token_matches(first))
            self.assertTrue(authd._token_matches(second))

    async def request_token(self, candidate):
        reader = mock.Mock()
        reader.readline = mock.AsyncMock(return_value=json.dumps({
            "op": "issue-token", "user": authd._MY_NAME, "pass": "password",
            "current_token": candidate,
        }).encode())
        writer = mock.Mock()
        writer.drain = mock.AsyncMock()
        peer = writer.get_extra_info.return_value
        peer.family = socket.AF_UNIX
        peer.getsockopt.return_value = struct.pack("iII", 1, authd._UID, 0)
        with mock.patch.object(authd, "_pam_call_async",
                               new=mock.AsyncMock(return_value=(True, 0, "ok"))), \
             mock.patch.object(authd, "_cache_put"):
            await authd.handle(reader, writer)
        return json.loads(writer.write.call_args.args[0])

    async def test_refresh_does_not_republish_a_previous_token_or_call_pam(self):
        old = authd._issue_proxy_token()
        current = authd._issue_proxy_token()
        for candidate, expected in [(old, False), (current, True), ("legacy", False)]:
            reader = mock.Mock()
            reader.readline = mock.AsyncMock(return_value=json.dumps({
                "op": "authenticate", "user": authd._MY_NAME,
                "pass": candidate, "current_only": True,
            }).encode())
            writer = mock.Mock()
            writer.drain = mock.AsyncMock()
            peer = writer.get_extra_info.return_value
            peer.family = socket.AF_UNIX
            peer.getsockopt.return_value = struct.pack("iII", 1, authd._UID, 0)
            with mock.patch.object(authd, "_pam_call_async") as pam:
                await authd.handle(reader, writer)
                pam.assert_not_called()
            self.assertEqual(json.loads(writer.write.call_args.args[0])["ok"], expected)

    async def test_join_reuses_current_token_without_rewriting_digest(self):
        token = authd._issue_proxy_token()
        before = self.token_file.stat().st_ino
        reply = await self.request_token(token)
        self.assertTrue(reply["reused"])
        self.assertEqual(reply["token"], token)
        self.assertEqual(self.token_file.stat().st_ino, before)

    async def test_join_does_not_reuse_token_in_rotation_grace(self):
        previous = authd._issue_proxy_token()
        authd._issue_proxy_token()
        self.assertTrue(authd._token_matches(previous))
        reply = await self.request_token(previous)
        self.assertNotEqual(reply["token"], previous)
        self.assertTrue(authd._token_matches(reply["token"], allow_previous=False))

    def test_disable_revokes_tokens_and_enable_clears_marker(self):
        token = authd._issue_proxy_token()
        self.assertTrue(authd._token_matches(token))

        authd._disable_proxy_access()

        self.assertTrue(authd._access_disabled())
        self.assertFalse(self.token_file.exists())
        self.assertEqual(
            stat.S_IMODE(self.disabled_file.stat().st_mode), 0o600)
        authd._enable_proxy_access()
        self.assertFalse(authd._access_disabled())


class CredentialFallbackTest(unittest.IsolatedAsyncioTestCase):
    async def test_disabled_access_never_calls_token_or_pam(self):
        with mock.patch.object(authd, "_access_disabled", return_value=True), \
             mock.patch.object(authd, "_token_matches") as token_matches, \
             mock.patch.object(authd, "_pam_call_async") as pam_call:
            reply, via = await authd._authenticate("alice", "password")

        self.assertFalse(reply["ok"])
        self.assertEqual(reply["code"], -8)
        self.assertEqual(via, "disabled")
        token_matches.assert_not_called()
        pam_call.assert_not_called()

    async def test_matching_token_does_not_call_pam(self):
        token = "pto_" + "A" * authd._TOKEN_BODY_LENGTH
        with mock.patch.object(authd, "_access_disabled", return_value=False), \
             mock.patch.object(authd, "_token_matches", return_value=True), \
             mock.patch.object(authd, "_pam_call_async") as pam_call:
            reply, via = await authd._authenticate("alice", token)

        self.assertTrue(reply["ok"])
        self.assertEqual(via, "token")
        pam_call.assert_not_called()

    async def test_password_with_token_prefix_falls_back_to_pam(self):
        with mock.patch.object(authd, "_access_disabled", return_value=False), \
             mock.patch.object(authd, "_token_matches", return_value=False), \
             mock.patch.object(authd, "_cache_get", return_value=False), \
             mock.patch.object(authd, "_cache_put") as cache_put, \
             mock.patch.object(
                 authd, "_pam_call_async",
                 new=mock.AsyncMock(return_value=(True, 0, "success"))) as pam_call:
            reply, via = await authd._authenticate("alice", "pto_password")

        self.assertTrue(reply["ok"])
        self.assertEqual(via, "pam")
        pam_call.assert_awaited_once_with("alice", "pto_password")
        cache_put.assert_called_once_with("alice", "pto_password")

    async def test_stale_token_shape_does_not_fall_through_to_pam(self):
        token = "pto_" + "A" * authd._TOKEN_BODY_LENGTH
        with mock.patch.object(authd, "_access_disabled", return_value=False), \
             mock.patch.object(authd, "_token_matches", return_value=False), \
             mock.patch.object(authd, "_pam_call_async") as pam_call:
            reply, via = await authd._authenticate("alice", token)

        self.assertFalse(reply["ok"])
        self.assertEqual(reply["code"], -6)
        self.assertEqual(via, "token")
        pam_call.assert_not_called()


if __name__ == "__main__":
    unittest.main()
