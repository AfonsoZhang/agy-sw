"""Only synthetic accounts and fake OS slots. Never access a personal keyring."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from test_credential import Credential, token

from agy_sw import cli, store, vault
from agy_sw import keyring_store as ks


class MemorySlots:
    def __init__(self):
        self.data = {}
        self.writes = 0
        self.fail_at = self.corrupt_at = None
        self.fail_delete = False

    def open(self, backend, slot):
        if not backend.available:
            raise ks.KeyringError
        slots = self

        class Entry(ks.KeyringBackend):
            available = True

            def get(self):
                return slots.data.get(slot)

            def set(self, raw):
                slots.writes += 1
                if slots.writes == slots.fail_at:
                    raise ks.KeyringError("secret-refresh")
                slots.data[slot] = (
                    b"wrong!" if slots.writes == slots.corrupt_at else raw
                )
                return ks.WriteStatus.STORED

            def delete(self):
                if slots.fail_delete:
                    raise ks.KeyringError
                slots.data.pop(slot, None)

        return Entry()


class ProtectTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.home, self.live = root / "home", root / "live"
        self.live.mkdir()
        self.registry = self.home / "registry.json"
        self.journal = self.home / "snapshot-pending.json"
        self.file = self.live / "antigravity-oauth-token"
        self.backend = ks.KeyringBackend()
        self.backend.available = True
        self.os = MemorySlots()
        for mock in (
            patch.dict(
                os.environ,
                AGY_SW_HOME=str(self.home),
                AGY_SW_AGY_DIR=str(self.live),
                AGY_SW_NO_KEYRING="1",
                AGY_SW_SKIP_PROC_CHECK="1",
            ),
            patch.object(store, "select_backend", return_value=self.backend),
            patch.object(vault, "snapshot_backend", self.os.open),
        ):
            mock.start()
            self.addCleanup(mock.stop)

    def run_cli(self, *args, ok=True):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(out):
            status = cli.main(args)
        text = out.getvalue()
        self.assertEqual(status, 0 if ok else 1, text)
        for secret in ("secret-refresh", "secret-access", "header."):
            self.assertNotIn(secret, text)
        return json.loads(text) if ok and "--json" in args else text

    def save(self, name="one", **fields):
        raw = token(name, **fields)
        self.file.write_bytes(raw)
        self.run_cli("save", name)
        return self.home / (Credential.parse(raw).id + ".json")

    def no_plaintext(self):
        self.assertFalse(list(self.home.glob("acct_*.json")))
        for p in self.home.iterdir():
            data = p.read_bytes()
            for value in (
                b"secret-refresh",
                b"refresh_token",
                b"access_token",
                b"header.",
            ):
                self.assertNotIn(value, data)

    def test_dry_run_migrate_verify_and_switch(self):
        one = self.save()
        two = self.save("two")
        original = self.registry.read_bytes()
        with (
            patch.object(self.backend, "get", side_effect=AssertionError("live read")),
            patch.object(self.backend, "set", side_effect=AssertionError("live write")),
        ):
            preview = self.run_cli("protect", "--dry-run", "--json")
            self.assertEqual(preview["to_migrate"], 2)
            self.assertEqual(self.registry.read_bytes(), original)
            self.assertEqual(self.os.writes, 0)
            self.assertEqual(one.read_bytes(), token())
            self.assertEqual(two.read_bytes(), token("two"))
            result = self.run_cli("protect", "--json")
            self.assertEqual(result["migrated"], 2)
            self.assertEqual(self.run_cli("protect", "--json")["migrated"], 0)
        self.assertEqual(self.os.writes, 2)
        self.assertEqual(self.file.read_bytes(), token("two"))
        self.run_cli("one")
        self.assertEqual(self.file.read_bytes(), token())
        self.run_cli("alias", "two", "work")
        self.run_cli("s")
        self.assertEqual(self.file.read_bytes(), token("two"))
        self.run_cli("rm", "one")
        self.assertEqual(len(self.os.data), 1)
        self.assertEqual(self.os.writes, 2)
        self.no_plaintext()

    def test_empty_store_and_long_unicode_snapshot(self):
        self.run_cli("protect")
        raw = token("one", custom="测试" * 1300)
        self.file.write_bytes(raw)
        self.run_cli("save", "one")
        self.assertGreater(len(self.os.data), 2)
        self.assertTrue(
            all(0 < len(v) <= 2048 and v.isascii() for v in self.os.data.values())
        )
        self.file.unlink()
        self.run_cli("one")
        self.assertEqual(self.file.read_bytes(), raw)
        self.no_plaintext()

    def test_unavailable_never_downgrades(self):
        path = self.save()
        self.backend.available = False
        self.run_cli("protect", ok=False)
        self.assertEqual(path.read_bytes(), token())
        self.backend.available = True
        self.run_cli("protect")
        self.backend.available = False
        self.file.write_bytes(token("other"))
        for args in (("protect",), ("save",), ("one",), ("rm", "one")):
            self.run_cli(*args, ok=False)
        self.assertEqual(self.file.read_bytes(), token("other"))
        self.no_plaintext()

    def test_validate_entire_input_before_first_write(self):
        path = self.save()
        self.save("two")
        for bad in (b"broken", token("different"), token(extra="s" * 100000)):
            path.write_bytes(bad)
            self.run_cli("protect", ok=False)
            self.assertEqual(path.read_bytes(), bad)
        path.write_bytes(token())
        orphan = self.home / "acct_123456789abc.json"
        orphan.write_bytes(token("orphan"))
        self.run_cli("protect", ok=False)
        self.assertEqual(self.os.writes, 0)
        self.assertEqual(orphan.read_bytes(), token("orphan"))

    def test_failed_write_and_readback_leave_legacy_store_intact(self):
        one, two = self.save(), self.save("two")
        original = self.registry.read_bytes()
        self.os.fail_at = 2
        self.run_cli("protect", ok=False)
        self.os.corrupt_at = 4
        self.run_cli("protect", ok=False)
        self.assertEqual(self.os.writes, 4)
        self.assertEqual(self.os.data, {})
        self.assertEqual(one.read_bytes(), token())
        self.assertEqual(two.read_bytes(), token("two"))
        self.assertEqual(self.registry.read_bytes(), original)
        self.assertFalse(self.journal.exists())
        self.run_cli("protect")
        self.no_plaintext()

    def test_failed_registry_commit_rolls_back_both_formats(self):
        one = self.save()
        original = self.registry.read_bytes()
        with patch.object(store.Store, "persist", side_effect=OSError):
            self.run_cli("protect", ok=False)
        self.assertEqual(self.registry.read_bytes(), original)
        self.assertEqual(one.read_bytes(), token())
        self.assertFalse(self.os.data)
        self.run_cli("protect")
        before = self.registry.read_bytes(), dict(self.os.data)
        self.file.write_bytes(token(access_token="rotated"))
        with patch.object(store.Store, "persist", side_effect=OSError):
            self.run_cli("save", ok=False)
        self.assertEqual(before, (self.registry.read_bytes(), self.os.data))
        self.file.unlink()
        self.run_cli("one")
        self.assertEqual(self.file.read_bytes(), token())
        self.no_plaintext()

    def test_interruption_before_commit_recovers_staged_slots(self):
        one = self.save()
        previous = self.registry.read_bytes()
        with (
            patch.object(store.Store, "persist", side_effect=OSError),
            patch.object(store.Store, "_finish_snapshots", side_effect=OSError),
        ):
            self.run_cli("protect", ok=False)
        self.assertEqual(previous, self.registry.read_bytes())
        self.assertEqual(one.read_bytes(), token())
        staged = set(self.os.data)
        self.assertTrue(staged)
        self.run_cli("save", ok=False)
        self.run_cli("protect")
        self.assertFalse(staged.intersection(self.os.data))
        self.assertFalse(self.journal.exists())
        self.no_plaintext()

    def test_cleanup_retry_only_removes_verified_original(self):
        one = self.save()
        unlink = Path.unlink

        def fail_one(path, *args, **kwargs):
            if path == one:
                raise PermissionError
            return unlink(path, *args, **kwargs)

        with patch.object(Path, "unlink", fail_one):
            self.assertIn("cleanup pending", self.run_cli("protect", ok=False))
        self.assertTrue(
            self.run_cli("protect", "--dry-run", "--json")["cleanup_pending"]
        )
        self.assertEqual(one.read_bytes(), token())
        one.write_bytes(token("changed"))
        self.run_cli("protect", ok=False)
        self.assertEqual(one.read_bytes(), token("changed"))
        one.write_bytes(token())
        self.run_cli("protect")
        self.assertEqual(self.os.writes, 1)
        self.assertFalse(self.journal.exists())
        self.no_plaintext()

    def test_rotate_with_failed_cleanup_and_retry(self):
        self.save()
        self.run_cli("protect")
        old = set(self.os.data)
        self.os.fail_delete = True
        self.file.write_bytes(token(access_token="updated"))
        self.assertIn("cleanup pending", self.run_cli("save", ok=False))
        self.assertTrue(self.journal.exists())
        self.no_plaintext()
        self.os.fail_delete = False
        self.run_cli("protect")
        self.assertFalse(old.intersection(self.os.data))
        self.file.unlink()
        self.run_cli("one")
        self.assertEqual(self.file.read_bytes(), token(access_token="updated"))

    def test_missing_part_blocks_switch_without_overwriting_live_file(self):
        self.save(extra="x" * 5000)
        self.run_cli("protect")
        self.os.data.popitem()
        self.file.write_bytes(token("unchanged"))
        self.run_cli("one", ok=False)
        self.run_cli("protect", ok=False)
        self.assertEqual(self.file.read_bytes(), token("unchanged"))
        self.no_plaintext()

    def test_duplicate_merge_removes_superseded_slots(self):
        self.save()
        self.run_cli("protect")
        original = set(self.os.data)
        self.file.write_bytes(token("new", email="user@example.test"))
        self.run_cli("save")
        self.assertFalse(original.intersection(self.os.data))
        self.assertEqual(len(self.os.data), 1)
        self.assertEqual(self.run_cli("ls", "--json")[0]["alias"], "one")
        self.no_plaintext()

    def test_invalid_references_never_reach_os(self):
        self.save()
        self.run_cli("protect")
        data = json.loads(self.registry.read_bytes())
        entry = next(iter(data[vault.VAULT_KEY].values()))
        with patch.object(
            vault, "snapshot_backend", side_effect=AssertionError("unsafe slot")
        ):
            for ref in ("gemini:antigravity", "x'\n", "", None, "Z" * 32):
                entry["ref"] = ref
                self.registry.write_text(json.dumps(data))
                self.run_cli("protect", ok=False)
            data[vault.VAULT_KEY] = None
            self.registry.write_text(json.dumps(data))
            self.run_cli("protect", ok=False)

    def test_dedup_uses_legacy_mtime_and_retires_only_the_loser(self):
        first, second = self.save("old"), self.save("new")
        data = json.loads(self.registry.read_bytes())
        for path, stamp in [(first, 1700000000), (second, 1700000060)]:
            path.write_bytes(
                token(data["accounts"][path.stem]["alias"], email="same@example.test")
            )
            data["accounts"][path.stem]["email"] = "same@example.test"
            os.utime(path, (stamp, stamp))
        self.registry.write_text(json.dumps(data))
        self.file.unlink()
        self.run_cli("protect")
        before = dict(self.os.data)
        preview = self.run_cli("dedup", "--dry-run", "--json")
        self.assertEqual(preview["groups"][0]["kept"], second.stem)
        self.assertEqual(before, self.os.data)
        result = self.run_cli("dedup", "--json")
        self.assertEqual(result["removed_count"], 1)
        self.assertEqual(len(self.os.data), 1)
        self.assertEqual(self.run_cli("ls", "--json")[0]["id"], second.stem)
        self.no_plaintext()

    def test_doctor_and_removal_recovery(self):
        self.save()
        self.assertEqual(self.run_cli("doctor", "--json")["snapshot_storage"], "file")
        self.run_cli("protect")
        self.os.fail_delete = True
        self.run_cli("rm", "one", ok=False)
        status = self.run_cli("doctor", "--json")
        self.assertEqual(status["snapshot_storage"], "keyring")
        self.assertTrue(status["snapshot_cleanup_pending"])
        self.assertEqual(self.file.read_bytes(), token())
        self.os.fail_delete = False
        self.run_cli("protect")
        self.assertFalse(self.os.data)
        self.assertEqual(self.run_cli("ls", "--json"), [])
        self.no_plaintext()

    def test_part_count_identity_and_legacy_writes_fail_closed(self):
        one, two = self.save(), self.save("two")
        self.run_cli("protect")
        raw = self.registry.read_bytes()
        data = json.loads(raw)
        refs = data[vault.VAULT_KEY]
        refs[one.stem]["parts"] += 1
        self.registry.write_text(json.dumps(data))
        self.run_cli("protect", ok=False)
        refs[one.stem]["parts"] -= 1
        refs[one.stem], refs[two.stem] = refs[two.stem], refs[one.stem]
        self.registry.write_text(json.dumps(data))
        self.run_cli("protect", ok=False)
        self.registry.write_bytes(raw)
        one.write_bytes(token())
        self.run_cli("save", ok=False)
        self.run_cli("protect", ok=False)
        self.assertEqual(one.read_bytes(), token())

    def test_no_slot_overwrite_on_name_collision(self):
        path = self.save()
        unsafe = "b" * 32
        self.os.data[unsafe + "-00"] = b"existing"
        with patch.object(vault.secrets, "token_hex", return_value=unsafe):
            self.run_cli("protect", ok=False)
        self.assertEqual(self.os.data, {unsafe + "-00": b"existing"})
        self.assertEqual(path.read_bytes(), token())

    def test_protect_isolated_fallback_never_writes_if_slot_unavailable(self):
        path = self.save()
        with patch.object(vault, "snapshot_backend", return_value=ks.KeyringBackend()):
            self.run_cli("protect", "--dry-run", ok=False)
            self.run_cli("protect", ok=False)
        self.assertEqual(path.read_bytes(), token())
        self.assertFalse(self.os.data)

    def test_legacy_alias_cannot_accidentally_trigger_migration(self):
        one = self.save()
        data = json.loads(self.registry.read_bytes())
        data["accounts"][one.stem]["alias"] = "protect"
        self.registry.write_text(json.dumps(data))
        self.assertIn("existing alias", self.run_cli("protect", ok=False))
        self.assertEqual(one.read_bytes(), token())
        self.assertFalse(self.os.data)
        self.run_cli("alias", one.stem, "renamed")
        self.run_cli("protect")
        self.no_plaintext()
