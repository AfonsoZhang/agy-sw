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

    def test_ls_migrates_rotated_refresh_token_and_toggle_restores_it(self):
        other = token("other")
        self.file.write_bytes(other)
        self.command("save", "other")

        fields = {
            "id_token_email": "me@example.test",
            "refresh_token": "secret-refresh",
        }
        original = json.dumps(fields).encode()
        self.file.write_bytes(original)
        self.command("save", "me")
        fields["refresh_token"] = "secret-refresh-rotated"
        rotated = json.dumps(fields).encode()
        self.file.write_bytes(rotated)

        old_id = Credential.parse(original).id
        new_id = Credential.parse(rotated).id
        self.assertNotEqual(old_id, new_id)
        rows = [line.split() for line in self.command("ls").splitlines()]
        self.assertCountEqual(
            rows,
            [
                ["*", new_id, "me", "me@example.test"],
                [Credential.parse(other).id, "other", "other@example.test"],
            ],
        )
        self.assertFalse((self.home / (old_id + ".json")).exists())
        self.assertEqual((self.home / (new_id + ".json")).read_bytes(), rotated)

        self.command("s")
        self.assertEqual(self.file.read_bytes(), other)
        self.command("s")
        self.assertEqual(self.file.read_bytes(), rotated)

    def test_reserved_aliases(self):
        self.file.write_bytes(token())
        names = "ls list current doctor protect dedup update save add login s toggle use switch alias rm remove version help"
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

    def seed_legacy(self, entries, previous=None):
        self.home.mkdir(exist_ok=True)
        accounts = {}
        for cred, alias in entries:
            accounts[cred.id] = {
                "email": cred.email,
                "alias": alias,
                "project": cred.project,
            }
            (self.home / (cred.id + ".json")).write_bytes(cred.raw)
        data = {"accounts": accounts}
        if previous:
            data["previous"] = previous
        self.registry = self.home / "registry.json"
        self.registry.write_text(json.dumps(data))

    def test_save_merges_relogin_and_inherits_alias(self):
        first = Credential.parse(
            token("", email="USER@example.test", refresh_token="old")
        )
        previous = Credential.parse(token("", email=first.email, refresh_token="older"))
        self.seed_legacy([(first, "first"), (previous, "work")], previous.id)
        for sub, args in [("", ()), ("stable", ("work",))]:
            with self.subTest(sub=sub):
                new = Credential.parse(
                    token(sub, email=" user@example.test ", refresh_token="new")
                )
                self.file.write_bytes(new.raw)
                self.command("save", *args)
                data = json.loads(self.registry.read_bytes())
                self.assertNotIn("previous", data)
                self.assertEqual(
                    data["accounts"],
                    {
                        new.id: {
                            "email": new.email,
                            "alias": "work",
                            "method": "consumer",
                            "project": "",
                        }
                    },
                )
                self.assertEqual(
                    list(self.home.glob("acct_*.json")),
                    [self.home / (new.id + ".json")],
                )
                self.assertEqual((self.home / (new.id + ".json")).read_bytes(), new.raw)

    def test_save_inactive_merge_remaps_previous_and_rejects_unrelated_alias(self):
        old = Credential.parse(token(""))
        new = Credential.parse(token("stable", email=old.email))
        active = Credential.parse(token("other"))
        self.seed_legacy([(old, "work"), (new, "keep"), (active, "busy")], old.id)
        self.file.write_bytes(active.raw)
        self.assertIn("already in use", self.command("alias", new.id, "busy", code=1))
        self.assertIn(old.id, json.loads(self.registry.read_bytes())["accounts"])
        store = Store()
        with store.locked():
            store.save(new)
        data = json.loads(self.registry.read_bytes())
        self.assertEqual(data["previous"], new.id)
        self.assertEqual(data["accounts"][new.id]["alias"], "keep")
        self.command("s")
        self.assertEqual(self.file.read_bytes(), new.raw)

    def test_use_duplicate_after_live_id_changed(self):
        old = Credential.parse(token("", email="work@example.test"))
        new = Credential.parse(token("work"))
        self.seed_legacy([(old, "work")])
        self.file.write_bytes(new.raw)
        self.assertIn(new.id, self.command("use", old.id))
        self.assertEqual(self.file.read_bytes(), new.raw)
        self.assertNotIn(old.id, json.loads(self.registry.read_bytes())["accounts"])

    def test_dedup_priority_preview_and_apply(self):
        # Each pair isolates one level of the winner ordering.
        entries, expected = [], {}
        for name in ("active", "valid", "sub", "mtime", "tie"):
            email = name + "@example.test"
            kept = Credential.parse(
                token(
                    "" if name in ("active", "valid") else name,
                    email=email,
                    refresh_token=name,
                )
            )
            lost = Credential.parse(
                token("" if name == "sub" else name + "-two", email=email.upper())
            )
            if name == "tie" and kept.id < lost.id:
                kept, lost = lost, kept
            entries.extend([(kept, ""), (lost, name)])
            expected[name] = kept, lost
        self.seed_legacy(entries, expected["valid"][1].id)
        for name, (kept, lost) in expected.items():
            for cred, time in [
                (kept, 20 if name == "mtime" else 10),
                (lost, 10 if name == "tie" else 15),
            ]:
                os.utime(self.home / (cred.id + ".json"), (time, time))
        active = expected["active"][0]
        self.file.write_bytes(active.raw)
        (self.home / (active.id + ".json")).unlink()
        (self.home / (expected["valid"][1].id + ".json")).write_bytes(token("wrong-id"))

        def snapshots():
            return {
                p.name: (p.read_bytes(), p.stat().st_mtime_ns)
                for p in self.home.glob("*.json")
            }

        before = snapshots()
        preview = json.loads(self.command("dedup", "--dry-run", "--json"))
        self.assertIn("(dry-run)", self.command("dedup", "--dry-run"))
        self.assertEqual(before, snapshots())
        self.assertEqual(preview["removed_count"], len(expected))
        self.assertTrue(preview["dry_run"])
        groups = [
            {
                "email": name + "@example.test",
                "project": "",
                "method": "consumer",
                "kept": kept.id,
                "removed": [lost.id],
                "alias": name,
            }
            for name, (kept, lost) in sorted(expected.items())
        ]
        self.assertEqual(preview["groups"], groups)
        self.assertEqual(
            json.loads(self.command("dedup", "--json")), dict(preview, dry_run=False)
        )
        data = json.loads(self.registry.read_bytes())
        self.assertEqual(data["previous"], expected["valid"][0].id)
        for name, (kept, lost) in expected.items():
            self.assertEqual(data["accounts"][kept.id]["alias"], name)
            self.assertNotIn(lost.id, data["accounts"])
            self.assertFalse((self.home / (lost.id + ".json")).exists())
            self.assertEqual((self.home / (kept.id + ".json")).read_bytes(), kept.raw)
        self.assertEqual(self.command("dedup").strip(), "No duplicate accounts found.")

    def test_dedup_scopes_legacy_projects_and_clears_active_previous(self):
        email = "shared@example.test"

        def cred(sub, project="", method="consumer", address=email):
            return Credential.parse(
                token(sub, email=address, auth_method=method, project_id=project)
            )

        kept, lost = cred("a", "one", "gcp"), cred("b", "one", "gcp")
        others = [
            cred("other-project", "two", "gcp"),
            cred("consumer"),
            cred("other-method", "one"),
            cred("blank", address=" "),
            cred("empty", address=""),
        ]
        self.seed_legacy([(c, "") for c in [kept, lost, *others]], lost.id)
        data = json.loads(self.registry.read_bytes())
        data["accounts"][others[2].id]["method"] = "consumer"
        self.registry.write_text(json.dumps(data))
        self.file.write_bytes(kept.raw)
        self.assertIn(f"Kept {kept.id}, removed {lost.id}", self.command("dedup"))
        data = json.loads(self.registry.read_bytes())
        self.assertNotIn("previous", data)
        self.assertEqual(set(data["accounts"]), {c.id for c in [kept, *others]})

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
