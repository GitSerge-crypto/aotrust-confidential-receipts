import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_js_builder_matches_python_example():
    node = shutil.which("node") or ("/usr/bin/node" if Path("/usr/bin/node").exists() else None)
    if not node:
        pytest.skip("node is not installed")
    script = Path(__file__).resolve().parent / "builder_crosslang.mjs"
    proc = subprocess.run(
        [node, str(script)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "builder cross-language OK" in proc.stdout
