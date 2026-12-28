import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from agy_sw import __version__


class StandaloneTests(unittest.TestCase):
    def test_reproducible_and_self_contained(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "agy-sw"
            build = [
                sys.executable,
                str(ROOT / "scripts" / "build_standalone.py"),
                "--output",
                str(path),
            ]
            subprocess.run(build, check=True)
            first = path.read_bytes()
            self.assertIn(b"\n__STANDALONE__ = True\n", first)
            subprocess.run(build, check=True)
            self.assertEqual(first, path.read_bytes())
            env = dict(
                os.environ,
                AGY_SW_HOME=str(Path(tmp) / "store"),
                AGY_SW_AGY_DIR=str(Path(tmp) / "live"),
                AGY_SW_NO_KEYRING="1",
            )
            for args, expected in [
                (["--version"], f"agy-sw {__version__}"),
                (["ls", "--json"], "[]"),
            ]:
                output = subprocess.check_output(
                    [sys.executable, "-I", str(path), *args], env=env, cwd=tmp
                )
                self.assertEqual(output.decode().strip(), expected)
            for cmd, flag in [
                ("update", "--check"),
                ("dedup", "--dry-run"),
                ("protect", "--dry-run"),
            ]:
                output = subprocess.check_output(
                    [sys.executable, "-I", str(path), cmd, "--help"], env=env, cwd=tmp
                )
                self.assertIn(flag, output.decode())
