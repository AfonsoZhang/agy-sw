"""Join the modules in dependency order, removing only package-local imports."""

import argparse
import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def build(path):
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    parts = [
        "#!/usr/bin/env python3\n",
        *(f"# {line}\n" for line in license_text.splitlines()),
    ]
    for name in (
        "__init__",
        "credential",
        "keyring_store",
        "vault",
        "store",
        "updater",
        "cli",
    ):
        module = ROOT / "src" / "agy_sw" / (name + ".py")
        source = module.read_text(encoding="utf-8")
        if name == "__init__":
            source = source.replace("__STANDALONE__ = False", "__STANDALONE__ = True")
        lines = source.splitlines(keepends=True)
        for node in ast.parse(source).body:
            if isinstance(node, ast.ImportFrom) and node.level:
                lines[node.lineno - 1 : node.end_lineno] = [""] * (
                    node.end_lineno - node.lineno + 1
                )
        parts.extend([f"\n# --- {name}.py ---\n", "".join(lines)])
    parts.append('\nif __name__ == "__main__":\n    raise SystemExit(main())\n')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes("".join(parts).encode("utf-8"))
    path.chmod(0o755)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "dist" / "agy-sw")
    build(parser.parse_args().output)
