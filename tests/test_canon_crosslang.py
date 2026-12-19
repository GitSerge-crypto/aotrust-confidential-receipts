import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from aot_cr import canon  # noqa: E402

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "canon_vectors.json"


def test_python_canon_matches_vectors():
    vectors = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert isinstance(vectors, list) and len(vectors) >= 8
    for item in vectors:
        assert canon(item["value"]) == item["canon"]


def test_js_canon_matches_vectors():
    node = shutil.which("node") or ("/usr/bin/node" if Path("/usr/bin/node").exists() else None)
    if not node:
        pytest.skip("node is not installed")
    script = Path(__file__).resolve().parent / "canon_crosslang.mjs"
    proc = subprocess.run(
        [node, str(script)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "canon cross-language OK" in proc.stdout
