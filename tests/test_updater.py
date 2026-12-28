import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agy_sw import __version__, cli, updater
from agy_sw.credential import Problem


class UpdateTests(unittest.TestCase):
    def setUp(self):
        self.requests = []
        self.script = b"#!/usr/bin/env python3\nprint('updated')\n"
        self.sums = hashlib.sha256(self.script).hexdigest().encode() + b"  agy-sw\n"
        self.redirect = None
        self.metadata = None
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                fixture.requests.append((self.path, self.headers.get("User-Agent")))
                if self.path == "/latest":
                    raw = fixture.metadata
                    if raw is None:
                        raw = json.dumps(fixture.release).encode()
                elif self.path == "/agy-sw":
                    if fixture.redirect:
                        self.send_response(302)
                        self.send_header("Location", fixture.redirect)
                        self.end_headers()
                        return
                    raw = fixture.script
                elif self.path == "/SHA256SUMS.txt":
                    raw = fixture.sums
                else:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        self.host = f"http://127.0.0.1:{server.server_port}"
        self.release = {
            "tag_name": "v0.10.0",
            "html_url": self.host + "/release",
            "assets": [
                {"name": name, "browser_download_url": self.host + "/" + name}
                for name in ("agy-sw", "SHA256SUMS.txt")
            ],
        }
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.target = Path(tmp.name) / "agy-sw"
        self.target.write_bytes(b"original")
        env = patch.dict(
            os.environ,
            {
                "AGY_SW_RELEASE_API_URL": self.host + "/latest",
                "AGY_SW_SELF_PATH": str(self.target),
                "no_proxy": "127.0.0.1,localhost",
            },
        )
        env.start()
        self.addCleanup(env.stop)

    def command(self, *args, code=0):
        stream = io.StringIO()
        with (
            redirect_stdout(stream),
            redirect_stderr(stream),
            patch.object(
                cli, "Store", side_effect=AssertionError("update accessed the store")
            ),
        ):
            self.assertEqual(cli.main(["update", *args]), code, stream.getvalue())
        return stream.getvalue()

    def test_current_or_older_release(self):
        for tag in (f"v{__version__}", "0.2.0"):
            self.release["tag_name"] = tag
            self.assertEqual(
                self.command().strip(), f"Already up to date (agy-sw {__version__})."
            )
        self.assertEqual(self.requests, [("/latest", f"agy-sw/{__version__}")] * 2)
        self.assertEqual(self.target.read_bytes(), b"original")

    def test_check_and_package_mode(self):
        self.release.pop("assets")
        result = json.loads(self.command("--check", "--json"))
        self.assertEqual(
            result,
            {
                "status": "available",
                "current": __version__,
                "latest": "0.10.0",
                "release_url": self.release["html_url"],
            },
        )
        result = json.loads(self.command("--json"))
        self.assertEqual(result["status"], "manual")
        self.assertEqual(
            result["commands"],
            [
                "uv tool upgrade agy-sw",
                "pipx upgrade agy-sw",
                "python -m pip install --upgrade git+https://github.com/AfonsoZhang/agy-sw.git",
            ],
        )
        self.assertEqual(result["release_url"], self.release["html_url"])
        self.assertEqual(self.requests, [("/latest", f"agy-sw/{__version__}")] * 2)
        self.assertEqual(self.target.read_bytes(), b"original")

    def test_standalone_atomic_update(self):
        for marker in (b"  ", b" *"):
            old_inode = self.target.stat().st_ino
            self.sums = (
                hashlib.sha256(self.script).hexdigest().encode() + marker + b"agy-sw\n"
            )
            with patch.object(updater, "__STANDALONE__", True):
                self.assertEqual(
                    json.loads(self.command("--json"))["status"], "updated"
                )
            self.assertEqual(self.target.read_bytes(), self.script)
            self.assertEqual(list(self.target.parent.iterdir()), [self.target])
            if os.name == "posix":
                self.assertNotEqual(self.target.stat().st_ino, old_inode)
                self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o755)

    def test_invalid_download_leaves_target_untouched(self):
        bad_script = b"invalid file\n"
        cases = [
            (self.script, b"0" * 64 + b"  agy-sw\n", "SHA256 mismatch"),
            (self.script, self.sums.replace(b"agy-sw", b"other"), "checksum"),
            (
                bad_script,
                hashlib.sha256(bad_script).hexdigest().encode() + b"  agy-sw",
                "Python script",
            ),
        ]
        with patch.object(updater, "__STANDALONE__", True):
            for self.script, self.sums, expected in cases:
                self.assertIn(expected, self.command(code=1))
                self.assertEqual(self.target.read_bytes(), b"original")
            self.release["assets"].pop()
            self.assertIn("Missing release asset: SHA256SUMS.txt", self.command(code=1))
            self.assertEqual(self.target.read_bytes(), b"original")

    def test_built_standalone_replaces_running_script(self):
        root = Path(__file__).resolve().parents[1]
        subprocess.run(
            [
                sys.executable,
                str(root / "scripts/build_standalone.py"),
                "--output",
                str(self.target),
            ],
            check=True,
        )
        env = dict(
            os.environ,
            AGY_SW_HOME=str(self.target.parent / "store"),
            AGY_SW_AGY_DIR=str(self.target.parent / "live"),
            AGY_SW_NO_KEYRING="1",
        )
        env.pop("AGY_SW_SELF_PATH")
        output = subprocess.check_output(
            [sys.executable, "-I", str(self.target), "update", "--json"],
            env=env,
            cwd=self.target.parent,
        )
        self.assertEqual(json.loads(output)["status"], "updated")
        self.assertEqual(self.target.read_bytes(), self.script)
        self.assertEqual(list(self.target.parent.iterdir()), [self.target])

    def test_transport_checks_include_redirects(self):
        with patch.object(updater, "__STANDALONE__", True):
            self.redirect = "http://example.invalid/download"
            self.assertIn("HTTPS", self.command(code=1))
            self.release["assets"][0]["browser_download_url"] = "file:///example"
            self.assertIn("HTTPS", self.command(code=1))
            self.assertEqual(self.target.read_bytes(), b"original")
        for api in ("http://example.invalid/latest", "file:///example"):
            with patch.dict(os.environ, {"AGY_SW_RELEASE_API_URL": api}):
                self.assertIn("HTTPS", self.command("--check", code=1))
        remote = updater.ReleaseRedirects(updater.RELEASE_API)
        with self.assertRaises(Problem):
            remote.validate(self.host)

    def test_bad_metadata_and_http_error(self):
        for self.metadata in (b"invalid-secret", b"[]", b'{"tag_name":"v1.2.3-rc1"}'):
            self.assertNotIn("invalid-secret", self.command(code=1))
        with patch.dict(os.environ, {"AGY_SW_RELEASE_API_URL": self.host + "/missing"}):
            self.assertIn("Could not read the release", self.command(code=1))
