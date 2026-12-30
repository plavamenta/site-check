import pytest

from tools import evaluate_yara as evaluation


def setup_dataset(tmp_path):
    root = tmp_path / "samples"
    root.mkdir()
    (root / "a.js").write_bytes(b"ordinary text")
    (root / "b.js").write_bytes(b"synthetic flagged text")
    (root / "copy.js").write_bytes(b"ordinary text")
    manifest = tmp_path / "manifest.csv"
    manifest.write_text(
        "path,label\na.js,benign\nb.js,malicious\ncopy.js,benign\nmissing.js,malicious\n"
    )
    return root, manifest


def test_metrics_dedup_and_incomplete(tmp_path, monkeypatch):
    root, manifest = setup_dataset(tmp_path)
    rule = {"namespace": "test", "rule": "mock", "classification": "heuristic"}
    monkeypatch.setattr(
        evaluation,
        "worker_ruleset",
        lambda: (None, {"rules": [rule], "ruleset_sha256": "test"}),
    )
    monkeypatch.setattr(
        evaluation,
        "scan_yara",
        lambda body: {
            "status": "ok",
            "ruleset_sha256": "test",
            "matches": [rule] if body.startswith(b"synthetic") else [],
        },
    )
    result = evaluation.evaluate(root, manifest)
    assert result["metrics_completed_only"]["tp"] == 1
    assert result["metrics_completed_only"]["tn"] == 1
    assert result["metrics_completed_only"]["f1"] == 1
    assert result["coverage"] == pytest.approx(2 / 3)
    assert result["duplicate_rows_by_label"] == {"benign": 1}
    assert result["excluded_by_reason"] == {"malicious:missing": 1}
    assert "synthetic flagged text" not in str(result)


@pytest.mark.parametrize(
    "row", ["../other.js,benign", "/etc/passwd,benign", "copy.js,malicious"]
)
def test_rejects_escape_and_conflicting_labels(tmp_path, monkeypatch, row):
    root, manifest = setup_dataset(tmp_path)
    manifest.write_text("path,label\na.js,benign\n" + row + "\n")
    monkeypatch.setattr(
        evaluation,
        "worker_ruleset",
        lambda: (None, {"rules": [], "ruleset_sha256": "test"}),
    )
    monkeypatch.setattr(
        evaluation,
        "scan_yara",
        lambda body: {"status": "ok", "ruleset_sha256": "test", "matches": []},
    )
    with pytest.raises(ValueError):
        evaluation.evaluate(root, manifest)


def test_empty_metrics():
    from collections import Counter

    assert evaluation.metrics(Counter())["precision"] is None
