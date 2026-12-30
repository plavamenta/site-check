"""Offline evaluation of the exact trusted local Site/Check YARA-X rule bundle.

Run from backend: python -m tools.evaluate_yara DATASET_DIR manifest.csv
Only read labeled local files. Never import/execute JavaScript, fetch samples,
send samples to providers or output raw matched bytes.
"""

import argparse
import csv
import hashlib
import json
from collections import Counter
from pathlib import Path

from services.threat_hunting.yara_detection import (
    MAX_SCRIPT_BYTES,
    scan_yara,
    worker_ruleset,
)

MAX_SAMPLES = 10000
LABELS = {"benign", "malicious"}


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def metrics(counts):
    tp, fp, tn, fn = (counts[k] for k in ("tp", "fp", "tn", "fn"))
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "false_positive_rate": ratio(fp, fp + tn),
        "false_negative_rate": ratio(fn, fn + tp),
    }


def evaluate(dataset, manifest):
    root = Path(dataset).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Dataset must be a local directory.")
    _, ruleset = worker_ruleset()
    catalog = {(r["namespace"], r["rule"]): r for r in ruleset["rules"]}
    samples = []
    seen = {}
    skipped = Counter()
    duplicates = Counter()
    counts = Counter()
    complete = Counter()
    per_rule = {key: Counter() for key in catalog}
    with Path(manifest).open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames != ["path", "label"]:
            raise ValueError("Manifest header must be path,label.")
        for index, row in enumerate(reader, 1):
            if index > MAX_SAMPLES:
                raise ValueError("Manifest exceeds sample limit.")
            label = row.get("label")
            if label not in LABELS or None in row or not row.get("path"):
                raise ValueError(f"Invalid manifest row {index + 1}.")
            path = Path(row["path"])
            if path.is_absolute():
                raise ValueError(f"Absolute path rejected at row {index + 1}.")
            file = (root / path).resolve()
            if not file.is_relative_to(root):
                raise ValueError(f"Path outside dataset rejected at row {index + 1}.")
            if not file.is_file():
                skipped[label + ":missing"] += 1
                continue
            try:
                with file.open("rb") as sample:
                    body = sample.read(MAX_SCRIPT_BYTES + 1)
            except OSError:
                skipped[label + ":unreadable"] += 1
                continue
            if len(body) > MAX_SCRIPT_BYTES:
                skipped[label + ":oversize"] += 1
                continue
            digest = hashlib.sha256(body).hexdigest()
            if digest in seen:
                if seen[digest] != label:
                    raise ValueError(
                        f"Conflicting labels for duplicate content at row {index + 1}."
                    )
                duplicates[label] += 1
                continue
            seen[digest] = label
            result = scan_yara(body)
            if (
                result["status"] != "ok"
                or result["ruleset_sha256"] != ruleset["ruleset_sha256"]
            ):
                skipped[label + ":scan_unavailable"] += 1
                samples.append(
                    {"sha256": digest, "label": label, "status": "unavailable"}
                )
                continue
            matches = {(r["namespace"], r["rule"]) for r in result["matches"]}
            if not matches.issubset(catalog):
                raise ValueError("Unexpected rule outside the evaluated bundle.")
            complete[label] += 1
            positive = label == "malicious"
            counts[
                ("tp" if matches else "fn") if positive else ("fp" if matches else "tn")
            ] += 1
            for rule in matches:
                per_rule[rule][label] += 1
            samples.append(
                {
                    "sha256": digest,
                    "label": label,
                    "status": "ok",
                    "matched_rules": [f"{a}:{b}" for a, b in sorted(matches)],
                }
            )
    return {
        "schema_version": 1,
        "decision": "Any local rule match is a review flag; not a confirmed malware verdict.",
        "ruleset": ruleset,
        "completed_by_label": dict(complete),
        "excluded_by_reason": dict(skipped),
        "duplicate_rows_by_label": dict(duplicates),
        "coverage": ratio(
            sum(complete.values()), sum(complete.values()) + sum(skipped.values())
        ),
        "metrics_completed_only": metrics(counts),
        "per_rule": [
            {
                "namespace": key[0],
                "rule": key[1],
                "classification": catalog[key]["classification"],
                "author": catalog[key].get("author"),
                "reference": catalog[key].get("reference"),
                "license": catalog[key].get("license"),
                "license_url": catalog[key].get("license_url"),
                "category": catalog[key].get("category"),
                **metrics(
                    Counter(
                        tp=hits["malicious"],
                        fp=hits["benign"],
                        fn=complete["malicious"] - hits["malicious"],
                        tn=complete["benign"] - hits["benign"],
                    )
                ),
            }
            for key, hits in sorted(per_rule.items())
        ],
        "samples": samples,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", type=Path)
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    try:
        report = evaluate(args.dataset, args.manifest)
    except (ValueError, OSError, RuntimeError) as exc:
        parser.exit(2, f"Evaluation failed: {exc}\n")
    # A failed engine initialization must also produce a clear nonzero exit.
    except Exception as exc:
        parser.exit(2, f"Evaluation failed: {type(exc).__name__}\n")
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
