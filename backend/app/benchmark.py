"""Static, file-level regression benchmark. Fixture text is never executed."""

import json
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from time import perf_counter

from app.engines.analyzers.bandit_adapter import BanditAdapter
from app.engines.analyzers.ruff_adapter import RuffAdapter
from app.engines.analyzers.semgrep_adapter import SemgrepAdapter
from app.intelligence.language_detector import detect_languages

REPORT = Path(__file__).resolve().parents[1] / "benchmark-results.json"
# Each family has two positive and two negative controls under a single rule policy.
FAMILIES = {
    "evaluation": (
        "B307",
        "S307",
        "eval-exec",
        [
            (True, "def parse(value): return eval(value)"),
            (True, "def convert(text):\n    return eval(text.strip())"),
            (False, "import ast\ndef parse(value): return ast.literal_eval(value)"),
            (False, 'description = "eval(value)"'),
        ],
    ),
    "tls": (
        "B501",
        "S501",
        "tls-verify-disabled",
        [
            (
                True,
                "import requests\ndef fetch(url): return requests.get(url, verify=False, timeout=5)",
            ),
            (
                True,
                "import requests as r\ndef send(url): return r.post(url, verify=False, timeout=5)",
            ),
            (
                False,
                "import requests\ndef fetch(url): return requests.get(url, verify=True, timeout=5)",
            ),
            (
                False,
                "import requests\ndef fetch(url): return requests.get(url, timeout=5)",
            ),
        ],
    ),
    "validation": (
        "B101",
        "S101",
        None,
        [
            (True, "def validate(x): assert x > 0"),
            (True, "def validate(x): assert x is not None, 'required'"),
            (False, "def validate(x):\n    if x is None: raise ValueError('required')"),
            (False, "def validate(x): return x is not None"),
        ],
    ),
    "shell": (
        "B605",
        "S605",
        "os-system",
        [
            (True, "import os\ndef run(value): return os.system(value)"),
            (True, "from os import system\ndef launch(value): return system(value)"),
            (False, "import os\ndef current(): return os.getcwd()"),
            (False, "def display(value): return str(value)"),
        ],
    ),
}


def metrics(labels, predictions):
    if labels.keys() != predictions.keys():
        raise ValueError("Missing or unexpected case IDs")
    tp = fp = tn = fn = 0
    for key, expected in labels.items():
        actual = predictions[key]
        if type(expected) is not bool or type(actual) is not bool:
            raise ValueError("Expected boolean labels")
        tp += expected and actual
        fp += not expected and actual
        tn += not expected and not actual
        fn += expected and not actual

    def ratio(a, b):
        return round(a / b, 6) if b else None

    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "fpr": ratio(fp, fp + tn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
    }


def evaluate(root, adapter, index):
    labels, rules = {}, {}
    for name, family in FAMILIES.items():
        if family[index] is None:
            continue
        for i, (label, code) in enumerate(family[-1]):
            path = f"{name}_{i}.py"
            (root / path).write_text(code + "\n", encoding="utf8")
            labels[path], rules[path] = label, family[index]
    start = perf_counter()
    result = adapter.run(root, detect_languages(root, list(labels)))
    row = {
        "tool": adapter.name,
        "status": result.status,
        "seconds": round(perf_counter() - start, 3),
        "version": (result.version or "").splitlines()[0][:64]
        if result.version
        else None,
    }
    if result.status != "completed":
        return row
    observed = {p: set() for p in labels}
    for finding in result.findings:
        if finding.file_path not in observed:
            return {**row, "status": "unmatched path"}
        observed[finding.file_path].add(finding.rule_id.split(".")[-1])
    predictions = {p: rules[p] in observed[p] for p in labels}
    row.update(metrics(labels, predictions))
    row["cases"] = [
        {"file": p, "rule": rules[p], "expected": labels[p], "detected": predictions[p]}
        for p in labels
    ]
    return row


def main():
    rows = []
    for index, adapter in enumerate((BanditAdapter(), RuffAdapter(), SemgrepAdapter())):
        with tempfile.TemporaryDirectory(prefix="cg-bench-") as tmp:
            row = evaluate(Path(tmp).resolve(), adapter, index)
        print({k: v for k, v in row.items() if k != "cases"})
        rows.append(row)
    data = {
        "suite": "python-policy-v1",
        "generated": datetime.now(UTC).isoformat(),
        "rows": rows,
    }
    temporary = REPORT.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, indent=2), encoding="utf8")
    temporary.replace(REPORT)
    if not any("cases" in r for r in rows):
        raise SystemExit("No benchmark completed. Check analyzer availability.")


def latest():
    try:
        data = json.loads(REPORT.read_text(encoding="utf8"))
        if data.get("suite") == "python-policy-v1" and isinstance(
            data.get("rows"), list
        ):
            return data
    except (OSError, ValueError, AttributeError):
        pass
    return None


if __name__ == "__main__":
    main()
