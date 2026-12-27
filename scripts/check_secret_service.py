"""Opt-in Linux round trip using a disposable home and a new D-Bus session."""

import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def isolated_session():
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="agy-test-") as tmp:
        home = Path(tmp)
        env = {
            "PATH": os.environ["PATH"],
            "HOME": tmp,
            "XDG_RUNTIME_DIR": str(home / "run"),
            "XDG_DATA_HOME": str(home / "data"),
            "XDG_CONFIG_HOME": str(home / "config"),
            "XDG_CACHE_HOME": str(home / "cache"),
            "GSETTINGS_BACKEND": "memory",
            "LC_ALL": "C.UTF-8",
            "AGY_SW_HOME": str(home / "snapshots"),
            "AGY_SW_AGY_DIR": str(home / "live"),
            "AGY_SW_SKIP_PROC_CHECK": "1",
        }
        for child in ("run", "data", "config", "cache", "live", "control"):
            (home / child).mkdir(mode=0o700)
        subprocess.run(
            [
                "dbus-run-session",
                "--",
                sys.executable,
                "-I",
                str(Path(__file__).resolve()),
                tmp,
            ],
            cwd=home,
            env=env,
            check=True,
            timeout=90,
        )


def service_owner():
    result = subprocess.run(
        [
            "gdbus",
            "call",
            "--session",
            "--dest",
            "org.freedesktop.DBus",
            "--object-path",
            "/org/freedesktop/DBus",
            "--method",
            "org.freedesktop.DBus.GetConnectionUnixProcessID",
            "org.freedesktop.secrets",
        ],
        check=False,
        capture_output=True,
        timeout=3,
    )
    return result.stdout if result.returncode == 0 else None


def private_backend(home):
    assert home == Path.home() == Path.cwd()
    assert home.parent == Path("/tmp") and home.name.startswith("agy-test-")
    assert os.environ["AGY_SW_HOME"] == str(home / "snapshots")
    assert os.environ["AGY_SW_AGY_DIR"] == str(home / "live")
    assert os.environ["DBUS_SESSION_BUS_ADDRESS"] and not service_owner()
    with subprocess.Popen(
        [
            "gnome-keyring-daemon",
            "--foreground",
            "--components=secrets",
            "--unlock",
            "--control-directory",
            str(home / "control"),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
    ) as daemon:
        try:
            daemon.stdin.write(secrets.token_hex(24).encode())
            daemon.stdin.close()
            for _ in range(50):
                owner = service_owner()
                if owner:
                    break
                time.sleep(0.1)
            assert (
                daemon.poll() is None
                and owner
                and f"uint32 {daemon.pid},".encode() in owner
            )
            exercise_bundle(home)
        finally:
            if daemon.poll() is None:
                daemon.terminate()
            try:
                daemon.wait(timeout=4)
            except subprocess.TimeoutExpired:
                daemon.kill()


def exercise_bundle(home):
    bundle = home / "agy-sw"
    subprocess.run(
        [
            sys.executable,
            "-I",
            str(ROOT / "scripts/build_standalone.py"),
            "--output",
            str(bundle),
        ],
        check=True,
    )

    def run(*args):
        out = subprocess.check_output(
            [sys.executable, "-I", str(bundle), *args], timeout=12
        )
        assert b"synthetic-" not in out
        return json.loads(out) if "--json" in args else out

    live = home / "live" / "antigravity-oauth-token"
    store = home / "snapshots"
    one = json.dumps(
        {"refresh_token": "synthetic-one", "text": "测试" * 1250}, ensure_ascii=False
    ).encode()
    two = json.dumps({"refresh_token": "synthetic-two"}).encode()
    live.write_bytes(one)
    run("save", "first")
    live.write_bytes(two)
    run("save", "second")
    assert run("protect", "--dry-run", "--json")["to_migrate"] == 2
    assert len(list(store.glob("acct_*.json"))) == 2
    assert run("protect", "--json")["migrated"] == 2
    assert not list(store.glob("acct_*.json"))
    assert run("protect", "--json")["migrated"] == 0
    status = run("doctor", "--json")
    assert status["snapshot_storage"] == "keyring" and status["keyring_available"]
    assert (
        status["backend"] == "Secret Service" and not status["snapshot_cleanup_pending"]
    )
    refs = json.loads((store / "registry.json").read_bytes())["keyring_snapshots_v1"]
    assert len(refs) == 2 and max(e["parts"] for e in refs.values()) > 2

    def verify_active(expected):
        assert live.read_bytes() == expected
        active = subprocess.check_output(
            ["secret-tool", "lookup", "service", "gemini", "username", "antigravity"],
            timeout=3,
        )
        assert active == expected
        assert run("doctor", "--json")["identity_drift"] is False
        items = subprocess.check_output(
            [
                "gdbus",
                "call",
                "--session",
                "--dest",
                "org.freedesktop.secrets",
                "--object-path",
                "/org/freedesktop/secrets",
                "--method",
                "org.freedesktop.Secret.Service.SearchItems",
                '{"service": "gemini", "username": "antigravity"}',
            ],
            timeout=3,
        )
        assert items.count(b"/org/freedesktop/secrets/collection/") == 1

    run("first")
    verify_active(one)
    run("s")
    verify_active(two)
    run("rm", "first")
    run("rm", "second")
    assert not run("ls", "--json")
    verify_active(two)
    for entry in refs.values():
        for i in range(entry["parts"]):
            result = subprocess.run(
                [
                    "secret-tool",
                    "lookup",
                    "service",
                    "agy-sw.snapshot.v1",
                    "username",
                    f"{entry['ref']}-{i:02d}",
                ],
                check=False,
                capture_output=True,
                timeout=3,
            )
            assert result.returncode == 1 and not result.stdout and not result.stderr
    assert all(b"synthetic-" not in p.read_bytes() for p in store.iterdir())
    print(
        "Private Secret Service round trip passed. One matching live entry, all snapshot parts retired."
    )


if __name__ == "__main__":
    if not __debug__ or not sys.platform.startswith("linux"):
        raise SystemExit("Run with assertions enabled on Linux.")
    if len(sys.argv) == 1:
        isolated_session()
    else:
        private_backend(Path(sys.argv[1]))
