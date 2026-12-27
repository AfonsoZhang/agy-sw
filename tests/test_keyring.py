import base64
import ctypes
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agy_sw import keyring_store as ks


class KeyringTests(unittest.TestCase):
    @patch.object(ks.subprocess, "run")
    def test_secret_service_wire(self, run):
        backend = ks.LinuxBackend()
        raw = b'{"refresh_token":"private"}'
        run.return_value = subprocess.CompletedProcess([], 0, stdout=raw)
        self.assertEqual(raw, backend.get())
        backend.set(raw)
        backend.delete()
        attrs = ["service", "gemini", "username", "antigravity"]
        for call, prefix in zip(
            run.call_args_list,
            [
                ["lookup"],
                ["store", "--label=Password for 'antigravity' on 'gemini'"],
                ["clear"],
            ],
        ):
            self.assertEqual(call.args[0], ["secret-tool", *prefix, *attrs])
            self.assertEqual(call.kwargs["timeout"], 3)
        self.assertEqual(run.call_args_list[1].kwargs["input"], raw)

    def test_selection(self):
        with (
            patch.object(sys, "platform", "linux"),
            patch.object(ks.shutil, "which", return_value="/bin/tool"),
        ):
            with patch.dict(
                os.environ, {"DBUS_SESSION_BUS_ADDRESS": "", "AGY_SW_NO_KEYRING": ""}
            ):
                self.assertFalse(ks.select_backend().available)
            with patch.dict(
                os.environ,
                {"DBUS_SESSION_BUS_ADDRESS": "session", "AGY_SW_NO_KEYRING": ""},
            ):
                self.assertIsInstance(ks.select_backend(), ks.LinuxBackend)
            with patch.dict(os.environ, {"AGY_SW_NO_KEYRING": "1"}):
                self.assertFalse(ks.select_backend().available)

    @patch.object(ks.subprocess, "run")
    def test_unavailable_dbus_falls_back_but_locked_keyring_reports_failure(self, run):
        backend = ks.LinuxBackend()
        run.return_value = subprocess.CompletedProcess(
            [], 1, b"", b"Could not connect: Connection refused"
        )
        self.assertIsNone(backend.get())
        self.assertEqual(backend.set(b"{}"), ks.WriteStatus.FILE_ONLY)
        run.return_value = subprocess.CompletedProcess([], 1, b"", b"keyring locked")
        with self.assertRaises(ks.KeyringError):
            backend.get()

    def test_mac_encodings(self):
        backend = ks.MacBackend()
        for value in (b"abc", b"go-keyring-base64:YWJj", b"go-keyring-encoded:616263"):
            with patch.object(backend, "run", return_value=value + b"\n"):
                self.assertEqual(backend.get(), b"abc")

    def test_mac_size_and_stdin(self):
        backend = ks.MacBackend()
        raw = b'{"value":' + b" " * 4000 + b'"secret"}'
        expected = b"go-keyring-base64:" + base64.b64encode(ks.compact(raw))
        with patch.object(backend, "run", side_effect=[b"", expected]) as run:
            self.assertEqual(backend.set(raw), ks.WriteStatus.STORED)
            self.assertEqual(
                run.call_args_list[0].args,
                (
                    ["-i"],
                    b"add-generic-password -U -s 'gemini' -a 'antigravity' -w '"
                    + expected
                    + b"'\n",
                ),
            )
        with patch.object(backend, "delete") as delete:
            self.assertEqual(backend.set(b"x" * 4000), ks.WriteStatus.OVERFLOW)
            delete.assert_called_once()

    def test_windows_wire_and_size(self):
        backend = ks.WindowsBackend.__new__(ks.WindowsBackend)
        backend.api = Mock()
        written = []

        def write(ptr, flags):
            entry = ctypes.cast(ptr, ctypes.POINTER(ks.WinCredential)).contents
            self.assertEqual(
                (entry.Type, entry.Persist, entry.TargetName, entry.UserName),
                (1, 2, "gemini:antigravity", "antigravity"),
            )
            written.append(
                ctypes.string_at(entry.CredentialBlob, entry.CredentialBlobSize)
            )
            return True

        backend.api.CredWriteW.side_effect = write
        raw = "é".encode() * 1280
        backend.set(raw)
        backend.set(b" " * 2560 + b"{}")
        self.assertEqual(written, [raw, b"{}"])
        self.assertEqual(backend.set(raw + b"x"), ks.WriteStatus.OVERFLOW)
        backend.api.CredDeleteW.assert_called_once_with("gemini:antigravity", 1, 0)


class SnapshotBackendTests(unittest.TestCase):
    name = "a" * 32 + "-01"
    service = "agy-sw.snapshot.v1"

    @patch.object(ks.subprocess, "run")
    def test_linux_secret_service_stays_separate_and_uses_stdin(self, run):
        live = ks.LinuxBackend("/private/secret-tool")
        slot = ks.snapshot_backend(live, self.name)
        run.return_value = subprocess.CompletedProcess([], 0, stdout=b"opaque")
        self.assertEqual(slot.set(b"opaque"), ks.WriteStatus.STORED)
        self.assertEqual(slot.get(), b"opaque")
        slot.delete()
        self.assertEqual(run.call_args_list[0].kwargs["input"], b"opaque")
        for call in run.call_args_list:
            command = call.args[0]
            self.assertEqual(
                command[-4:], ["service", self.service, "username", self.name]
            )
            self.assertNotIn("opaque", " ".join(command))
        self.assertEqual(live.attrs, ("service", "gemini", "username", "antigravity"))

    def test_mac_interactive_commands_are_isolated_and_bounded(self):
        live = ks.MacBackend()
        slot = ks.snapshot_backend(live, self.name)
        payload = b"v" * 2048
        result = b"go-keyring-base64:" + base64.b64encode(payload)
        with patch.object(slot, "run", side_effect=[b"", result, b""]) as run:
            self.assertEqual(slot.set(payload), ks.WriteStatus.STORED)
            slot.delete()
        call, lookup, delete = run.call_args_list
        self.assertEqual(call.args[0], ["-i"])
        self.assertLessEqual(len(call.args[1]), 4095)
        self.assertIn(self.service.encode(), call.args[1])
        self.assertIn(self.name.encode(), call.args[1])
        for command in (lookup, delete):
            self.assertIn(self.service, command.args[0])
            self.assertIn(self.name, command.args[0])
        self.assertEqual((live.service, live.account), ("gemini", "antigravity"))

    def test_windows_target_and_username_are_isolated(self):
        live = ks.WindowsBackend.__new__(ks.WindowsBackend)
        live.api = Mock()
        slot = ks.snapshot_backend(live, self.name)
        target = self.service + ":" + self.name

        def write(ptr, flags):
            entry = ctypes.cast(ptr, ctypes.POINTER(ks.WinCredential)).contents
            self.assertEqual((entry.TargetName, entry.UserName), (target, self.name))
            self.assertEqual(entry.CredentialBlobSize, 2048)
            return True

        live.api.CredWriteW.side_effect = write
        self.assertEqual(slot.set(b"z" * 2048), ks.WriteStatus.STORED)
        slot.delete()
        live.api.CredDeleteW.assert_called_once_with(target, 1, 0)
        self.assertEqual(live.target, "gemini:antigravity")

    def test_bad_or_unavailable_slot_is_rejected(self):
        for name in ("gemini:antigravity", "a" * 32 + "'\n", self.name + "\n"):
            with self.assertRaises(ks.KeyringError):
                ks.snapshot_backend(ks.MacBackend(), name)
        with self.assertRaises(ks.KeyringError):
            ks.snapshot_backend(ks.KeyringBackend(), self.name)
