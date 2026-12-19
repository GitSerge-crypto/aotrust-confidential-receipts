import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_verify_inline_canon_matches_vectors():
    node = shutil.which("node") or ("/usr/bin/node" if Path("/usr/bin/node").exists() else None)
    if not node:
        pytest.skip("node is not installed")
    script = Path(__file__).resolve().parent / "verify_inline_sync.mjs"
    proc = subprocess.run(
        [node, str(script)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "verify inline sync OK" in proc.stdout
