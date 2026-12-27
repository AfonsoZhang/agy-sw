"""Private snapshots and the live credential shared with agy."""

import json
import os
import re
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from .credential import Credential, Problem, account_dedup_key
from .keyring_store import KeyringError, select_backend
from .vault import (
    VAULT_KEY,
    check_vault_access,
    erase_protected,
    plan_entry,
    read_protected,
    snapshot_parts,
    validate_refs,
    write_protected,
)

RESERVED_ALIASES = frozenset(
    [
        "ls",
        "list",
        "current",
        "doctor",
        "protect",
        "dedup",
        "update",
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


def atomic_write(path, raw, mode=0o600):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            if os.name == "posix" and mode != 0o600:
                os.fchmod(stream.fileno(), mode)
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


def registry_dedup_key(row):
    project = row.get("project", "")
    method = row.get("method", "gcp" if project else "consumer")
    return account_dedup_key(row["email"], method, project)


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
        self.journal = self.home / "snapshot-pending.json"
        self.backend = select_backend()

    @contextmanager
    def locked(self, *, recovering=False):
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
                or not all(
                    isinstance(row.get(k, ""), str) for k in ("method", "project")
                )
                for key, row in self.accounts.items()
            ):
                raise Problem("Invalid account registry.")
            if VAULT_KEY in self.data:
                refs = validate_refs(self.data[VAULT_KEY])
                if set(refs) != set(self.accounts):
                    raise Problem("Snapshot references and registry disagree.")
                if not recovering and any(self.home.glob("acct_*.json")):
                    raise Problem(
                        "Unexpected plaintext snapshot files. Run 'agy-sw protect'."
                    )
            if self.journal.exists() and not recovering:
                raise Problem("Snapshot cleanup pending. Retry 'agy-sw protect'.")
            yield

    def persist(self):
        atomic_write(self.registry, encoded(self.data))

    def snapshot(self, key):
        return self.home / (key + ".json")

    def read_snapshot(self, key):
        if VAULT_KEY not in self.data:
            return read_bytes(self.snapshot(key))
        entry = self.data[VAULT_KEY].get(key)
        if entry is None:
            return None
        return read_protected(self.backend, key, entry)

    def _finish_snapshots(self):
        """Resolve an interrupted write from the registry's atomic commit point."""
        plan = object_at(self.journal)
        if set(plan) != {"before", "after"}:
            raise Problem("Invalid snapshot journal.")
        before = plan["before"]
        if before is not None:
            validate_refs(before)
        after = validate_refs(plan["after"])
        disk = object_at(self.registry)
        active = disk.get(VAULT_KEY)
        if active == after:
            # Verify replacements again before deleting any older copies.
            for key, entry in after.items():
                if (before or {}).get(key) != entry:
                    raw = read_protected(self.backend, key, entry)
                    if before is None:
                        path = self.snapshot(key)
                        old = read_bytes(path)
                        if old is not None:
                            if path.is_symlink() or old != raw:
                                raise Problem(
                                    "Original snapshot changed during migration."
                                )
                            path.unlink()
            obsolete = before or {}
        elif active == before:
            obsolete = after
        else:
            raise Problem("Snapshot registry changed during recovery.")
        keep = {e["ref"] for e in (active or {}).values()}
        for entry in obsolete.values():
            if entry["ref"] not in keep:
                erase_protected(self.backend, entry)
        self.journal.unlink()

    def _commit_snapshots(self, updates):
        before = self.data.get(VAULT_KEY)
        after = {k: e for k, e in (before or {}).items() if k in self.accounts}
        for key, raw in updates.items():
            mtime = (
                self.snapshot(key).stat().st_mtime_ns
                if before is None
                else time.time_ns()
            )
            after[key] = plan_entry(self.backend, key, raw, mtime)
        validate_refs(after)
        if set(after) != set(self.accounts):
            raise Problem("Missing protected snapshot reference.")
        if before == after:
            self.persist()
            return
        # Record only random references. Even a hard stop can be retried without
        # guessing which generation won or deleting a still-live slot.
        atomic_write(self.journal, encoded({"before": before, "after": after}))
        try:
            for key, raw in updates.items():
                write_protected(self.backend, key, after[key], raw)
            if before is None and any(
                read_bytes(self.snapshot(key)) != raw for key, raw in updates.items()
            ):
                raise Problem("Original snapshot changed during migration.")
            self.data[VAULT_KEY] = after
            self.persist()
        finally:
            try:
                self._finish_snapshots()
            except (OSError, KeyringError, Problem):
                raise Problem(
                    "Snapshot cleanup pending. Check files and keyring access, "
                    "then retry 'agy-sw protect'."
                ) from None

    def protect(self, dry_run=False):
        if self.journal.exists():
            if dry_run:
                return {"dry_run": True, "cleanup_pending": True}
            self._finish_snapshots()
        protected = VAULT_KEY in self.data
        if not (protected or dry_run) and any(
            row["alias"] == "protect" for row in self.accounts.values()
        ):
            raise Problem(
                "An existing alias is named 'protect'. Rename it with "
                "'agy-sw alias ID NEW_NAME' before migrating."
            )
        expected = set() if protected else {self.snapshot(k) for k in self.accounts}
        found = set(self.home.glob("acct_*.json"))
        if found != expected or any(p.is_symlink() for p in found):
            raise Problem("Unexpected or missing snapshot files. Check the store.")
        if not self.backend.available:
            raise Problem("Protected snapshots require an available OS keyring.")
        if not self.accounts or (dry_run and not protected):
            check_vault_access(self.backend)
        updates = {}
        for key in self.accounts:
            raw = self.read_snapshot(key)
            if not protected:
                snapshot_parts(key, raw)
                updates[key] = raw
        if not dry_run and not protected:
            self._commit_snapshots(updates)
        return {
            "dry_run": dry_run,
            "accounts": len(self.accounts),
            "to_migrate" if dry_run else "migrated": len(updates),
            "storage": "keyring" if protected or not dry_run else "file",
        }

    def _merge_rows(self, kept, removed, active):
        for key in removed:
            del self.accounts[key]
        if self.data.get("previous") in removed:
            if kept == active:
                self.data.pop("previous")
            else:
                self.data["previous"] = kept

    def _persist_merge(self, removed, updates):
        if VAULT_KEY in self.data:
            return self._commit_snapshots(updates)
        for key, raw in updates.items():
            atomic_write(self.snapshot(key), raw)
        self.persist()
        for key in removed:
            self.snapshot(key).unlink(missing_ok=True)

    def _merged_alias(self, kept, removed):
        return self.accounts.get(kept, {}).get("alias", "") or next(
            (self.accounts[k]["alias"] for k in removed if self.accounts[k]["alias"]),
            "",
        )

    def save(self, cred, alias=None):
        if alias in RESERVED_ALIASES:
            raise Problem("That alias is reserved for a CLI command.")
        group = cred.dedup_key
        removed = [
            k
            for k, row in self.accounts.items()
            if group and k != cred.id and registry_dedup_key(row) == group
        ]
        previous = self.data.get("previous")
        if alias is None:
            alias = self._merged_alias(
                cred.id, sorted(removed, key=lambda k: k != previous)
            )
        if alias:
            if not re.fullmatch(r"[\w][\w.@+-]{0,79}", alias) or alias.startswith(
                "acct_"
            ):
                raise Problem(
                    "Use a short alias made of letters, digits, dots, underscores, + or -."
                )
            if any(
                row["alias"] == alias and k != cred.id and k not in removed
                for k, row in self.accounts.items()
            ):
                raise Problem("Alias already in use.")
        row = {
            "email": cred.email,
            "alias": alias,
            "project": cred.project,
            "method": cred.method,
        }
        current = self.read_current() if previous in removed else None
        updates = {}
        if self.read_snapshot(cred.id) != cred.raw:
            updates[cred.id] = cred.raw
        if removed or updates or self.accounts.get(cred.id) != row:
            self.accounts[cred.id] = row
            self._merge_rows(cred.id, removed, current.id if current else None)
            self._persist_merge(removed, updates)

    def _snapshot_rank(self, key, active):
        if VAULT_KEY in self.data:
            mtime = self.data[VAULT_KEY][key]["mtime_ns"]
            cred = Credential.parse(self.read_snapshot(key))
        else:
            path = self.snapshot(key)
            try:
                mtime = path.stat().st_mtime_ns
                cred = Credential.parse(path.read_bytes())
            except FileNotFoundError:
                mtime, cred = float("-inf"), None
        valid = cred is not None and cred.id == key
        return key == active, valid, valid and cred.has_sub, mtime, key

    def dedup(self, dry_run=False):
        current = self.read_current()
        active = current.id if current else None
        by_identity = {}
        for key, row in self.accounts.items():
            identity = registry_dedup_key(row)
            if identity:
                by_identity.setdefault(identity, []).append(key)

        groups = []
        removed_keys = []
        updates = {}
        for (email, method, project), keys in sorted(by_identity.items()):
            if len(keys) < 2:
                continue
            kept = max(keys, key=lambda k: self._snapshot_rank(k, active))
            removed = sorted(k for k in keys if k != kept)
            alias = self._merged_alias(kept, removed)
            groups.append(
                {
                    "email": email,
                    "method": method,
                    "project": project,
                    "kept": kept,
                    "removed": removed,
                    "alias": alias,
                }
            )
            removed_keys.extend(removed)
            if not dry_run:
                if kept == active and self.read_snapshot(kept) != current.raw:
                    updates[kept] = current.raw
                self.accounts[kept]["alias"] = alias
                self._merge_rows(kept, removed, active)
        if removed_keys and not dry_run:
            self._persist_merge(removed_keys, updates)
        return {
            "dry_run": dry_run,
            "groups": groups,
            "removed_count": len(removed_keys),
        }

    def read_current(self, backup=False):
        try:
            cred = Credential.parse(self.backend.get())
        except KeyringError:
            if backup:
                raise Problem(
                    "Cannot back up the current keyring entry. Check keyring access."
                ) from None
            cred = None
        return cred or Credential.parse(read_bytes(self.token))

    def current(self, backup=False):
        cred = self.read_current(backup)
        if cred is None:
            return None
        group = cred.dedup_key
        if (
            backup
            or cred.id in self.accounts
            or (
                group is not None
                and any(
                    registry_dedup_key(row) == group for row in self.accounts.values()
                )
            )
        ):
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
        was_saved = key in self.accounts
        old = self.current(backup=True)
        if imported is not None:
            self.save(imported, alias)
        elif was_saved and key not in self.accounts and old:
            # Backing up the live login just merged the selected duplicate into it.
            key = old.id
        cred = Credential.parse(self.read_snapshot(key))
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
        if old and old.id != key and old.id in self.accounts:
            self.data["previous"] = old.id
            self.persist()
        elif self.data.get("previous") == key:
            self.data.pop("previous")
            self.persist()
        return key, status

    def remove(self, key):
        if VAULT_KEY in self.data:
            self.read_snapshot(key)
        del self.accounts[key]
        if self.data.get("previous") == key:
            self.data.pop("previous")
        self._persist_merge([key], {})
