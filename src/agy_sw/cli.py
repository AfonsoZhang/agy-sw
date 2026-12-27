"""Command-line interface for local account snapshots."""

import argparse
import csv
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from . import __version__
from .credential import Credential, Problem
from .keyring_store import KeyringError, WriteStatus
from .store import Store, encoded, object_at, read_bytes
from .updater import update
from .vault import VAULT_KEY


def agy_binary():
    binary = shutil.which(os.getenv("AGY_SW_AGY_BIN") or "agy")
    return os.path.abspath(binary) if binary else None


def running():
    if os.getenv("AGY_SW_SKIP_PROC_CHECK") == "1":
        return None
    windows = os.name == "nt"
    args = (
        ["tasklist", "/FO", "CSV", "/NH", "/FI", "IMAGENAME eq agy.exe"]
        if windows
        else ["pgrep", "-x", "agy"]
    )
    try:
        proc = subprocess.run(args, capture_output=True, timeout=3, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if windows and proc.returncode == 0:
        return any(
            row and row[0].lower() == "agy.exe"
            for row in csv.reader(proc.stdout.decode(errors="replace").splitlines())
        )
    if not windows and proc.returncode in (0, 1):
        return proc.returncode == 0
    return None


def identity(cred):
    return (
        {"id": cred.id, "email": cred.email, "project": cred.project} if cred else None
    )


def doctor(store):
    error = False
    try:
        raw = store.backend.get()
    except KeyringError:
        raw, error = None, True
    file = read_bytes(store.token)
    a, b = Credential.parse(file), Credential.parse(raw)
    exists = store.home.is_dir()
    try:
        protected = VAULT_KEY in object_at(store.registry)
        storage = "keyring" if protected else "file"
    except (Problem, OSError):
        storage = "unknown"
    return {
        "snapshot_storage": storage,
        "snapshot_cleanup_pending": store.journal.exists(),
        "agy_binary": agy_binary(),
        "backend": store.backend.name,
        "keyring_available": store.backend.available and not error,
        "keyring_read_error": error,
        "file_present": file is not None,
        "file_valid": bool(a),
        "file_identity": identity(a),
        "keyring_present": raw is not None,
        "keyring_valid": bool(b),
        "keyring_identity": identity(b),
        "identity_drift": (a.id, a.email) != (b.id, b.email) if a and b else None,
        "store": str(store.home),
        "store_exists": exists,
        "store_mode": oct(stat.S_IMODE(store.home.stat().st_mode))
        if exists and os.name == "posix"
        else None,
        "agy_running": running(),
    }


def activate(store, key, imported=None, alias=None):
    if running():
        print(
            "Warning: agy is running. Restart it with agy -c after switching.",
            file=sys.stderr,
        )
    key, status = store.activate_account(key, imported, alias)
    print(f"Active account: {key} ({status.value})")


def login(store, alias, no_switch):
    if not sys.stdin.isatty():
        raise Problem("Login requires an interactive terminal.")
    binary = agy_binary()
    if not binary:
        raise Problem("Cannot find agy. Set AGY_SW_AGY_BIN to its executable.")
    store.current(backup=True)
    shared = sys.platform in ("darwin", "win32")
    if shared and not store.backend.available:
        raise Problem(
            "Isolated login on this platform requires access to the shared OS keyring."
        )
    before = store.backend.get() if shared else None
    if before is not None and not store.backend.can_restore(before):
        raise Problem(
            "The current keyring entry exceeds the restoration limit. Login requires a restorable entry."
        )
    with tempfile.TemporaryDirectory(prefix="agy-sw-") as tmp:
        root = Path(tmp)
        env = dict(
            os.environ,
            HOME=tmp,
            USERPROFILE=tmp,
            XDG_CONFIG_HOME=str(root / ".config"),
            XDG_CACHE_HOME=str(root / ".cache"),
            DBUS_SESSION_BUS_ADDRESS="",
            XDG_RUNTIME_DIR="",
            AGY_CLI_DISABLE_AUTO_UPDATE="1",
        )
        live = root / ".gemini" / "antigravity-cli"
        try:
            # HOME does not isolate a native Keychain/Credential Manager entry.
            # Hide the old login so agy can actually prompt for another account.
            if shared and before is not None:
                store.backend.delete()
            result = subprocess.run([binary], env=env, cwd=root, check=False)
            if result.returncode:
                raise Problem("Login cancelled or agy exited unsuccessfully.")
            cred = Credential.parse(read_bytes(live / "antigravity-oauth-token"))
            if shared:
                after = store.backend.get()
                if after is not None:
                    cred = Credential.parse(after) or cred
            if not cred:
                raise Problem(
                    "No valid isolated credential found. Complete sign-in before exiting agy."
                )
            gcp = object_at(live / "settings.json").get("gcp")
            if isinstance(gcp, dict) and gcp.get("project"):
                data = json.loads(cred.raw)
                data.update(
                    auth_method="gcp",
                    project_id=gcp["project"],
                    region=gcp.get("location") or "global",
                )
                cred = Credential.parse(encoded(data))
                if not cred:
                    raise Problem("Invalid isolated GCP settings.")
        finally:
            if shared:
                if before is None:
                    store.backend.delete()
                elif store.backend.set(before) != WriteStatus.STORED:
                    raise Problem(
                        "Could not restore the previous keyring credential. Check the saved snapshot."
                    )
        if no_switch:
            store.save(cred, alias)
            print("Saved", cred.id)
        else:
            activate(store, cred.id, cred, alias)


def parser():
    p = argparse.ArgumentParser(
        prog="agy-sw", description="Switch locally saved Antigravity accounts."
    )
    version = "agy-sw " + __version__
    p.add_argument("-V", "--version", action="version", version=version)
    cmds = p.add_subparsers(dest="command", metavar="COMMAND")
    for cmd, aliases, desc in [
        ("ls", ["list"], "List saved accounts (default)"),
        ("current", [], "Identify the active credential"),
        ("doctor", [], "Inspect local storage, keyring and agy processes"),
        ("protect", [], "Migrate or verify saved snapshots in the OS keyring"),
        ("dedup", [], "Merge saved accounts with the same email, method and project"),
        ("update", [], "Check GitHub Releases and update the standalone script"),
        ("save", ["add"], "Snapshot the active credential"),
        ("login", [], "Run interactive agy in an isolated home and import the login"),
        ("s", ["-", "toggle"], "Switch to the other or previous account"),
        ("use", ["switch"], "Activate a saved account by alias, ID or unique email"),
        ("alias", [], "Rename a saved account"),
        ("rm", ["remove"], "Remove a local snapshot"),
        ("version", [], "Show version"),
    ]:
        q = cmds.add_parser(cmd, aliases=aliases, help=desc, description=desc)
        q.set_defaults(command=cmd)
        if cmd in ("ls", "current", "doctor", "dedup", "protect", "update"):
            q.add_argument(
                "--json", action="store_true", help="Print machine-readable JSON"
            )
        if cmd in ("save", "login"):
            q.add_argument("alias", nargs="?")
        if cmd == "login":
            q.add_argument(
                "--no-switch",
                action="store_true",
                help="Keep the previous login active",
            )
        if cmd in ("use", "alias", "rm"):
            q.add_argument("target")
        if cmd == "alias":
            q.add_argument("new_alias")
        if cmd == "protect":
            q.add_argument(
                "--dry-run",
                action="store_true",
                help="Check snapshots without migrating",
            )
        if cmd == "dedup":
            q.add_argument("--dry-run", action="store_true", help="Preview merges")
        if cmd == "update":
            q.add_argument(
                "--check", action="store_true", help="Only check for a newer version"
            )
    return p, cmds.choices


def output(data, as_json):
    if as_json:
        print(json.dumps(data))
    elif data is None:
        print("No active credential.")
    elif isinstance(data, list):
        for row in data:
            print(
                "*" if row["active"] else " ",
                row["id"],
                row["alias"],
                row["email"],
                row["project"],
            )
        if not data:
            print("No saved accounts. Run 'agy-sw save' after signing in.")
    else:
        for key, value in data.items():
            print(f"{key}: {value}")


def show_update(result, as_json):
    if as_json:
        print(json.dumps(result))
    elif result["status"] == "up_to_date":
        print(f"Already up to date (agy-sw {result['current']}).")
    elif result["status"] == "updated":
        print(f"Updated agy-sw from {result['current']} to {result['latest']}.")
    else:
        print(
            f"agy-sw {result['latest']} available (installed {result['current']}). {result['release_url']}"
        )
        if result["status"] == "manual":
            print(
                "Run the command for your installation:", *result["commands"], sep="\n"
            )


def show_dedup(result, as_json):
    if as_json:
        print(json.dumps(result))
        return
    suffix = " (dry-run)" if result["dry_run"] else ""
    for group in result["groups"]:
        print(f"Kept {group['kept']}, removed {', '.join(group['removed'])}{suffix}")
    if not result["groups"]:
        print("No duplicate accounts found." + suffix)


def execute(args, store):
    cmd = args.command
    if cmd == "doctor":
        output(doctor(store), args.json)
        return
    with store.locked(recovering=cmd == "protect"):
        if cmd == "protect":
            return output(store.protect(args.dry_run), args.json)
        if cmd == "login":
            return login(store, args.alias, args.no_switch)
        if cmd == "dedup":
            return show_dedup(store.dedup(args.dry_run), args.json)
        if cmd == "use":
            return activate(store, store.resolve(args.target))
        current = store.read_current() if cmd == "save" else store.current()
        if cmd == "ls":
            output(
                [
                    {
                        "id": k,
                        "alias": row["alias"],
                        "email": row["email"],
                        "project": row.get("project", ""),
                        "active": bool(current and current.id == k),
                    }
                    for k, row in store.accounts.items()
                ],
                args.json,
            )
        elif cmd == "current":
            output(identity(current), args.json)
        elif cmd == "save":
            if not current:
                raise Problem("No valid live credential to save.")
            store.save(current, args.alias)
            print("Saved", current.id)
        elif cmd == "s":
            if not current:
                raise Problem("No active account. Select one with 'agy-sw use'.")
            store.save(current)
            others = set(store.accounts) - {current.id}
            key = next(iter(others)) if len(others) == 1 else store.data.get("previous")
            if key not in others:
                raise Problem("No previous account. Select one with 'agy-sw use'.")
            activate(store, key)
        else:
            key = store.resolve(args.target)
            if cmd == "rm":
                store.remove(key)
                print("Removed snapshot", key)
            elif cmd == "alias":
                cred = Credential.parse(store.read_snapshot(key))
                if not cred or cred.id != key:
                    raise Problem("Invalid account snapshot.")
                store.save(cred, args.new_alias)
                print("Renamed", key)


def main(argv=None):
    p, commands = parser()
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] == "--json":
        argv.insert(0, "ls")
    elif argv[0] not in commands and not argv[0].startswith("-"):
        argv.insert(0, "use")
    args = p.parse_args(argv)
    if args.command == "version":
        print("agy-sw", __version__)
        return 0
    try:
        if args.command == "update":
            show_update(update(args.check), args.json)
        else:
            execute(args, Store())
    except Problem as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except (OSError, KeyringError):
        print(
            "Cannot access local storage, keyring or agy. Check permissions and run doctor.",
            file=sys.stderr,
        )
        return 1
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
    return 0
