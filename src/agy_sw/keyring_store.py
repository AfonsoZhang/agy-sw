"""Wire formats used by go-keyring. Backend errors never include credential data."""

import base64
import copy
import ctypes
import json
import os
import re
import shutil
import subprocess
import sys
from ctypes import wintypes
from enum import Enum


class KeyringError(Exception):
    pass


class WriteStatus(Enum):
    STORED = "stored"
    FILE_ONLY = "file-only"
    OVERFLOW = "overflow"


class KeyringBackend:
    name = "file-only"
    available = False

    def get(self):
        return None

    def set(self, raw):
        return WriteStatus.FILE_ONLY

    def can_restore(self, raw):
        return True

    def delete(self):
        pass


def compact(raw):
    try:
        return json.dumps(
            json.loads(raw), separators=(",", ":"), ensure_ascii=False
        ).encode()
    except (ValueError, UnicodeError):
        return raw


class CommandBackend(KeyringBackend):
    available = True
    silent_absence = False

    def run(self, args, raw=None, absent=()):
        try:
            result = subprocess.run(
                [self.program, *args],
                input=raw or b"",
                capture_output=True,
                check=False,
                timeout=self.timeout,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise KeyringError from None
        if result.returncode and self.offline_error(result.stderr or b""):
            self.available = False
            return None
        if result.returncode in absent and not (self.silent_absence and result.stderr):
            return None
        if result.returncode:
            raise KeyringError
        return result.stdout

    def offline_error(self, stderr):
        return False


class LinuxBackend(CommandBackend):
    name = "Secret Service"
    timeout = 3
    silent_absence = True
    attrs = ("service", "gemini", "username", "antigravity")
    label = "Password for 'antigravity' on 'gemini'"

    def __init__(self, program="secret-tool"):
        self.program = program

    def offline_error(self, stderr):
        # A session address may exist in WSL even without a Secret Service.
        return any(
            message in stderr.lower()
            for message in (
                b"org.freedesktop.dbus.error.serviceunknown",
                b"was not provided by any .service files",
                b"cannot autolaunch d-bus",
                b"could not connect: no such file or directory",
                b"could not connect: connection refused",
            )
        )

    def get(self):
        return self.run(["lookup", *self.attrs], absent=(1,))

    def set(self, raw):
        self.run(
            ["store", "--label=" + self.label, *self.attrs],
            raw,
        )
        return WriteStatus.STORED if self.available else WriteStatus.FILE_ONLY

    def delete(self):
        self.run(["clear", *self.attrs], absent=(1,))


class MacBackend(CommandBackend):
    name = "macOS Keychain"
    program = "/usr/bin/security"
    service = "gemini"
    account = "antigravity"
    timeout = 5

    def get(self):
        raw = self.run(
            ["find-generic-password", "-s", self.service, "-wa", self.account],
            absent=(44,),
        )
        if raw is None:
            return None
        raw = raw.rstrip()
        try:
            if raw.startswith(b"go-keyring-base64:"):
                return base64.b64decode(raw.split(b":", 1)[1], validate=True)
            if raw.startswith(b"go-keyring-encoded:"):
                return bytes.fromhex(raw.split(b":", 1)[1].decode("ascii"))
        except ValueError:
            raise KeyringError from None
        return raw

    def encoded_line(self, raw):
        return (
            f"add-generic-password -U -s '{self.service}' -a '{self.account}' ".encode(
                "ascii"
            )
            + b"-w 'go-keyring-base64:"
            + base64.b64encode(raw)
            + b"'\n"
        )

    def can_restore(self, raw):
        return (
            len(self.encoded_line(raw)) <= 4095
            or len(self.encoded_line(compact(raw))) <= 4095
        )

    def set(self, raw):
        line = self.encoded_line(raw)
        if len(line) > 4095:
            raw = compact(raw)
            line = self.encoded_line(raw)
        if len(line) > 4095:
            self.delete()
            return WriteStatus.OVERFLOW
        self.run(["-i"], line)
        # Interactive security can exit successfully after an individual command fails.
        if self.get() != raw:
            raise KeyringError
        return WriteStatus.STORED

    def delete(self):
        self.run(
            ["delete-generic-password", "-s", self.service, "-a", self.account],
            absent=(44,),
        )


MAX_WINCRED_BYTES = 2560
CRED_TYPE_GENERIC = 1
CRED_PERSIST_LOCAL_MACHINE = 2


class WinCredential(ctypes.Structure):
    _fields_ = [
        ("Flags", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TargetName", wintypes.LPWSTR),
        ("Comment", wintypes.LPWSTR),
        ("LastWritten", wintypes.FILETIME),
        ("CredentialBlobSize", wintypes.DWORD),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", wintypes.DWORD),
        ("AttributeCount", wintypes.DWORD),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", wintypes.LPWSTR),
        ("UserName", wintypes.LPWSTR),
    ]


class WindowsBackend(KeyringBackend):
    name = "Windows Credential Manager"
    available = True
    target = "gemini:antigravity"
    username = "antigravity"

    def __init__(self):
        api = ctypes.WinDLL("advapi32", use_last_error=True)
        ptr = ctypes.POINTER(WinCredential)
        dword = wintypes.DWORD
        api.CredReadW.argtypes = [wintypes.LPCWSTR, dword, dword, ctypes.POINTER(ptr)]
        api.CredWriteW.argtypes = [ptr, dword]
        api.CredDeleteW.argtypes = [wintypes.LPCWSTR, dword, dword]
        api.CredFree.argtypes = [ctypes.c_void_p]
        api.CredFree.restype = None
        self.api = api

    def get(self):
        entry = ctypes.POINTER(WinCredential)()
        if not self.api.CredReadW(
            self.target, CRED_TYPE_GENERIC, 0, ctypes.byref(entry)
        ):
            if ctypes.get_last_error() == 1168:
                return None
            raise KeyringError
        try:
            return ctypes.string_at(
                entry.contents.CredentialBlob, entry.contents.CredentialBlobSize
            )
        finally:
            self.api.CredFree(entry)

    def set(self, raw):
        if len(raw) > MAX_WINCRED_BYTES:
            raw = compact(raw)
        if len(raw) > MAX_WINCRED_BYTES:
            self.delete()
            return WriteStatus.OVERFLOW
        blob = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
        entry = WinCredential(
            Type=CRED_TYPE_GENERIC,
            TargetName=self.target,
            UserName=self.username,
            Persist=CRED_PERSIST_LOCAL_MACHINE,
            CredentialBlob=blob,
            CredentialBlobSize=len(raw),
        )
        if not self.api.CredWriteW(ctypes.byref(entry), 0):
            raise KeyringError
        return WriteStatus.STORED

    def delete(self):
        if (
            not self.api.CredDeleteW(self.target, CRED_TYPE_GENERIC, 0)
            and ctypes.get_last_error() != 1168
        ):
            raise KeyringError


def select_backend():
    if os.getenv("AGY_SW_NO_KEYRING") != "1":
        if sys.platform.startswith("linux") and os.getenv("DBUS_SESSION_BUS_ADDRESS"):
            program = shutil.which("secret-tool")
            if program:
                return LinuxBackend(program)
        if sys.platform == "darwin" and os.access(MacBackend.program, os.X_OK):
            return MacBackend()
        if sys.platform == "win32":
            try:
                return WindowsBackend()
            except OSError:
                pass
    return KeyringBackend()


def snapshot_backend(live, slot):
    """Use a separate namespace. Only generated ASCII slot IDs reach the OS."""
    if not live.available or not re.fullmatch(r"[a-f0-9]{32}-[0-9]{2}", slot):
        raise KeyringError
    backend = copy.copy(live)
    service = "agy-sw.snapshot.v1"
    if isinstance(backend, LinuxBackend):
        backend.attrs = ("service", service, "username", slot)
        backend.label = "agy-sw saved account"
    elif isinstance(backend, MacBackend):
        backend.service = service
        backend.account = slot
    elif isinstance(backend, WindowsBackend):
        backend.target = service + ":" + slot
        backend.username = slot
    else:
        raise KeyringError
    return backend
