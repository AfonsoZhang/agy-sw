import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from test_credential import Credential, token

from agy_sw import cli
from agy_sw.keyring_store import KeyringBackend, KeyringError, WriteStatus
from agy_sw.store import Store


class MemoryBackend(KeyringBackend):
    available = True

    def __init__(self, value):
        self.value = value

    def get(self):
        return self.value

    def set(self, raw):
        self.value = raw
        return WriteStatus.STORED

    def delete(self):
        self.value = None


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.live = root / "live"
        self.live.mkdir()
        self.home = root / "store"
        env = patch.dict(
            os.environ,
            {
                "AGY_SW_AGY_DIR": str(self.live),
                "AGY_SW_HOME": str(self.home),
                "AGY_SW_NO_KEYRING": "1",
                "AGY_SW_SKIP_PROC_CHECK": "1",
            },
        )
        env.start()
        self.addCleanup(env.stop)
        self.file = self.live / "antigravity-oauth-token"
        self.settings = self.live / "settings.json"

    def command(self, *args, code=0):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(out):
            result = cli.main(args)
        msg = out.getvalue()
        self.assertEqual(result, code, msg)
        for secret in ("secret-access", "secret-refresh", "header."):
            self.assertNotIn(secret, msg)
        return msg

    def test_refresh_backup_toggle_and_remove(self):
        self.file.write_bytes(token("one"))
        self.command("add", "one")
        self.file.write_bytes(token("two"))
        self.command("one")
        accounts = json.loads(self.command("list", "--json"))
        self.assertEqual(len(accounts), 2)
        self.file.write_bytes(token("one", access_token="refreshed"))
        self.command("-")
        self.assertEqual(self.file.read_bytes(), token("two"))
        self.command("toggle")
        self.assertEqual(self.file.read_bytes(), token("one", access_token="refreshed"))
        self.command("alias", "one", "work")
        self.command("remove", "work")
        self.assertEqual(self.file.read_bytes(), token("one", access_token="refreshed"))
        self.assertEqual(len(json.loads(self.command("ls", "--json"))), 1)

    def test_reserved_aliases(self):
        self.file.write_bytes(token())
        names = "ls list current doctor save add login s toggle use switch alias rm remove version help"
        for name in names.split():
            with self.subTest(alias=name):
                self.assertIn("reserved", self.command("save", name, code=1))
        self.assertEqual(json.loads(self.command("ls", "--json")), [])
        self.command("save", "work")
        self.assertIn("reserved", self.command("alias", "work", "ls", code=1))
        self.command("work")

    def test_previous_with_three(self):
        for alias in ("a", "b", "c"):
            self.file.write_bytes(token(alias))
            self.command("save", alias)
        self.command("use", "a")
        self.command("s")
        self.assertEqual(self.file.read_bytes(), token("c"))

    def test_settings_and_permissions(self):
        mode = self.live.stat().st_mode
        self.file.write_bytes(token("work", auth_method="gcp", project_id="example"))
        self.command("save", "work")
        self.file.write_bytes(token())
        self.command("save", "personal")
        self.settings.write_text('{"installation_id":"keep"}')
        self.command("work")
        self.assertEqual(
            json.loads(self.settings.read_bytes()),
            {
                "installation_id": "keep",
                "gcp": {"project": "example", "location": "global"},
            },
        )
        self.command("personal")
        self.assertEqual(
            json.loads(self.settings.read_bytes()), {"installation_id": "keep"}
        )
        before = self.settings.stat().st_mtime_ns
        self.command("personal")
        self.assertEqual(before, self.settings.stat().st_mtime_ns)
        self.assertEqual(self.live.stat().st_mode, mode)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.home.stat().st_mode), 0o700)
            for path in [*self.home.iterdir(), self.file, self.settings]:
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_keyring_preference_and_drift(self):
        self.file.write_bytes(token("disk"))
        backend = MemoryBackend(token("keyring"))
        with patch("agy_sw.store.select_backend", return_value=backend):
            result = json.loads(self.command("doctor", "--json"))
            self.assertTrue(result["identity_drift"])
            self.assertEqual(
                json.loads(self.command("current", "--json"))["id"],
                Credential.parse(backend.value).id,
            )
            backend.value = b"invalid"
            self.assertEqual(
                json.loads(self.command("current", "--json"))["id"],
                Credential.parse(token("disk")).id,
            )

    def test_keyring_write_failure_rolls_back_files(self):
        self.file.write_bytes(token("work", auth_method="gcp", project_id="project"))
        self.command("save", "work")
        old = token("home")
        self.file.write_bytes(old)
        self.settings.write_bytes(b'{"other":1}')
        backend = MemoryBackend(old)
        with (
            patch("agy_sw.store.select_backend", return_value=backend),
            patch.object(backend, "set", side_effect=KeyringError),
        ):
            self.command("work", code=1)
        self.assertEqual(self.file.read_bytes(), old)
        self.assertEqual(self.settings.read_bytes(), b'{"other":1}')
        self.assertEqual(len(json.loads(self.command("ls", "--json"))), 2)

    def test_corrupt_snapshot_and_registry_preserve_login(self):
        self.file.write_bytes(token("one"))
        self.command("save", "one")
        key = Credential.parse(token("one")).id
        (self.home / (key + ".json")).write_bytes(token("wrong"))
        old = token("two")
        self.file.write_bytes(old)
        self.command("one", code=1)
        self.assertEqual(self.file.read_bytes(), old)
        (self.home / "registry.json").write_bytes(b"bad")
        self.command("save", code=1)
        self.assertEqual(self.file.read_bytes(), old)

    def test_login_requires_terminal(self):
        with patch.object(sys, "stdin", io.StringIO()):
            self.assertIn("terminal", self.command("login", code=1))

    @unittest.skipUnless(os.name == "posix", "uses a POSIX pseudo-terminal")
    def test_login_and_cancel_with_shared_keyring(self):
        import pty

        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        old = token("old")
        self.file.write_bytes(old)
        backend = MemoryBackend(old)
        store = Store()
        store.backend = backend

        def launch(args, env, cwd, check):
            self.assertNotEqual(env["HOME"], str(self.live))
            self.assertEqual(Path(env["HOME"]), cwd)
            self.assertEqual(env["DBUS_SESSION_BUS_ADDRESS"], "")
            self.assertEqual(env["PATH"], os.environ["PATH"])
            self.assertIsNone(backend.value)
            backend.set(incoming)
            return subprocess.CompletedProcess(args, rc)

        with (
            os.fdopen(slave) as terminal,
            patch.object(sys, "stdin", terminal),
            patch.object(cli, "Store", return_value=store),
            patch.object(sys, "platform", "darwin"),
            patch.object(cli, "agy_binary", return_value="agy"),
            patch.object(cli.subprocess, "run", side_effect=launch),
        ):
            incoming = token("new")
            rc = 1
            self.command("login", code=1)
            self.assertEqual(backend.value, old)
            rc = 0
            for incoming in (None, b"invalid"):
                self.command("login", code=1)
                self.assertEqual(backend.value, old)
                self.assertEqual(self.file.read_bytes(), old)
            incoming = token("new")
            self.command("login", "new", "--no-switch")
            self.assertEqual(backend.value, old)
            self.assertEqual(self.file.read_bytes(), old)
            self.command("new")
            self.assertEqual(backend.value, token("new"))

    @unittest.skipUnless(
        sys.platform.startswith("linux"), "executable shell script and PTY"
    )
    def test_isolated_file_login(self):
        import pty

        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        script = self.home.parent / "fake-agy"
        script.write_text(
            '#!/bin/sh\nmkdir -p "$HOME/.gemini/antigravity-cli"\n'
            'cd "$HOME/.gemini/antigravity-cli" || exit 1\n'
            "echo '" + token().decode() + "' > antigravity-oauth-token\n"
            """echo '{"gcp":{"project":"p","location":"eu"}}' > settings.json\n"""
        )
        script.chmod(0o700)
        with (
            patch.dict(os.environ, {"AGY_SW_AGY_BIN": str(script)}),
            os.fdopen(slave) as terminal,
            patch.object(sys, "stdin", terminal),
        ):
            self.command("login", "gcp")
        self.assertEqual(
            json.loads(self.settings.read_bytes())["gcp"],
            {"project": "p", "location": "eu"},
        )
