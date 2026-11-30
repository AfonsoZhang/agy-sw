"""Private snapshots and the live credential shared with agy."""

import json
import os
import re
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .credential import Credential, Problem
from .keyring_store import KeyringError, select_backend

RESERVED_ALIASES = frozenset(
    [
        "ls",
        "list",
        "current",
        "doctor",
        "save",
        "add",
        "login",
        "s",
        "toggle",
        "use",
        "switch",
        "alias",
        "rm",
        "remove",
        "version",
        "help",
    ]
)


def read_bytes(path):
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def atomic_write(path, raw):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def encoded(data):
    return (json.dumps(data, indent=2) + "\n").encode()


def object_at(path):
    raw = read_bytes(path)
    if raw is None:
        return {}
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            return data
    except ValueError:
        pass
    raise Problem("Invalid local JSON file. Repair it before continuing.")


def restore_file(path, old):
    if old is None:
        path.unlink(missing_ok=True)
    else:
        atomic_write(path, old)


class Store:
    def __init__(self):
        config = os.getenv("APPDATA" if os.name == "nt" else "XDG_CONFIG_HOME")
        self.home = Path(
            os.getenv("AGY_SW_HOME")
            or (Path(config or Path.home() / ".config") / "agy-sw")
        )
        self.live = Path(
            os.getenv("AGY_SW_AGY_DIR") or Path.home() / ".gemini" / "antigravity-cli"
        )
        self.token = self.live / "antigravity-oauth-token"
        self.settings = self.live / "settings.json"
        self.registry = self.home / "registry.json"
        self.backend = select_backend()

    @contextmanager
    def locked(self):
        self.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "posix":
            self.home.chmod(0o700)
        with os.fdopen(
            os.open(self.home / ".lock", os.O_RDWR | os.O_CREAT, 0o600), "r+b"
        ) as lock:
            try:
                if os.name == "nt":
                    import msvcrt

                    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise Problem(
                    "Another agy-sw command is using this store. Retry shortly."
                ) from None
            self.data = object_at(self.registry)
            self.accounts = self.data.setdefault("accounts", {})
            if not isinstance(self.accounts, dict) or any(
                not re.fullmatch(r"acct_[0-9a-f]{12}", key)
                or not isinstance(row, dict)
                or not all(isinstance(row.get(k), str) for k in ("email", "alias"))
                for key, row in self.accounts.items()
            ):
                raise Problem("Invalid account registry.")
            yield

    def persist(self):
        atomic_write(self.registry, encoded(self.data))

    def snapshot(self, key):
        return self.home / (key + ".json")

    def save(self, cred, alias=None):
        if alias in RESERVED_ALIASES:
            raise Problem("That alias is reserved for a CLI command.")
        alias = (
            self.accounts.get(cred.id, {}).get("alias", "") if alias is None else alias
        )
        if alias:
            if not re.fullmatch(r"[\w][\w.@+-]{0,79}", alias) or alias.startswith(
                "acct_"
            ):
                raise Problem(
                    "Use a short alias made of letters, digits, dots, underscores, + or -."
                )
            if any(
                k != cred.id and row["alias"] == alias
                for k, row in self.accounts.items()
            ):
                raise Problem("Alias already in use.")
        row = {"email": cred.email, "alias": alias, "project": cred.project}
        path = self.snapshot(cred.id)
        if read_bytes(path) != cred.raw:
            atomic_write(path, cred.raw)
        if self.accounts.get(cred.id) != row:
            self.accounts[cred.id] = row
            self.persist()

    def current(self, backup=False):
        try:
            cred = Credential.parse(self.backend.get())
        except KeyringError:
            if backup:
                raise Problem(
                    "Cannot back up the current keyring entry. Check keyring access."
                ) from None
            cred = None
        cred = cred or Credential.parse(read_bytes(self.token))
        if cred and (backup or cred.id in self.accounts):
            self.save(cred)
        return cred

    def resolve(self, target):
        if target in self.accounts:
            return target
        matches = [
            k
            for k, row in self.accounts.items()
            if target in (row["alias"], row["email"]) and target
        ]
        if len(matches) != 1:
            raise Problem(
                "Unknown or ambiguous account. Use an account ID from 'agy-sw ls'."
            )
        return matches[0]

    def activate_account(self, key, imported=None, alias=None):
        old = self.current(backup=True)
        if imported is not None:
            self.save(imported, alias)
        cred = Credential.parse(read_bytes(self.snapshot(key)))
        if not cred or cred.id != key:
            raise Problem("Missing or invalid account snapshot.")
        settings = object_at(self.settings)
        new = dict(settings)
        if cred.method == "consumer":
            new.pop("gcp", None)
        elif cred.method == "gcp" and cred.project:
            new["gcp"] = {"project": cred.project, "location": cred.region or "global"}
        old_settings = read_bytes(self.settings)
        old_token = read_bytes(self.token)
        if new != settings:
            atomic_write(self.settings, encoded(new))
        try:
            atomic_write(self.token, cred.raw)
            try:
                status = self.backend.set(cred.raw)
            except KeyringError:
                restore_file(self.token, old_token)
                raise Problem(
                    "Keyring update failed. Check the keyring and run doctor."
                ) from None
        except BaseException:
            if new != settings:
                restore_file(self.settings, old_settings)
            raise
        if old and old.id != key:
            self.data["previous"] = old.id
            self.persist()
        return status

    def remove(self, key):
        del self.accounts[key]
        if self.data.get("previous") == key:
            self.data.pop("previous")
        self.persist()
        self.snapshot(key).unlink(missing_ok=True)
