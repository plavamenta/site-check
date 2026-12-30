"""The committed report fixtures must keep matching what the backend returns."""

import json
import subprocess
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
FIXTURES = BACKEND.parent / "frontend/tests/fixtures/reportResponses.json"


def shape(value, path=""):
    if isinstance(value, dict):
        return {
            p for key, item in value.items() for p in shape(item, f"{path}.{key}")
        } or {path}
    if isinstance(value, list):
        return {p for item in value for p in shape(item, f"{path}[]")} or {path}
    return {path}


def test_report_fixtures_match_backend_responses(tmp_path):
    output = tmp_path / "responses.json"
    subprocess.run(
        [sys.executable, "tests/report_fixtures.py", str(output)],
        cwd=BACKEND,
        check=True,
        timeout=240,
    )
    fresh, saved = json.loads(output.read_text()), json.loads(FIXTURES.read_text())
    assert fresh.keys() == saved.keys()
    hint = "Regenerate: python tests/report_fixtures.py ../frontend/tests/fixtures/reportResponses.json"
    for name in fresh:
        assert shape(fresh[name]) == shape(saved[name]), f"{name}. {hint}"
