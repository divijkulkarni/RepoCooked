"""Run from backend with python local_bench.py."""

import json
import statistics
import tempfile
import time
from pathlib import Path

from app.engines.normalizer import NormalizedFinding
from app.intelligence.context_extractor import enrich_findings_with_context
from app.intelligence.origins import inspect_origins
from app.ml.clustering import cluster_similar_findings


def measure(label, fn):
    rows = []
    for _ in range(3):
        t, cpu = time.perf_counter(), time.process_time()
        count = fn()
        rows.append((time.perf_counter() - t, time.process_time() - cpu))
    print(
        json.dumps(
            {
                "stage": label,
                "result": count,
                "wall": statistics.median(x for x, y in rows),
                "cpu": statistics.median(y for x, y in rows),
            }
        ),
        flush=True,
    )


with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    items = [
        NormalizedFinding(
            f"rule{i % 40}",
            f"Review case{i % 40}",
            f"Review item{i % 40}",
            "a.py",
            i + 1,
            i + 1,
            "low",
            "medium",
            "test",
        )
        for i in range(3000)
    ]
    measure("3000 findings", lambda: len(cluster_similar_findings(items)))
    (root / "a.py").write_text(("value = 1234567890" + chr(10)) * 10000)

    def snippets():
        enrich_findings_with_context(items[:500], root, {})
        return sum(bool(x.code_snippet) for x in items[:500])

    measure("500 excerpts", snippets)
    files = [f"module{i}.py" for i in range(3000)]
    for rel in files:
        (root / rel).write_text("def calculate(x): return x+1" + chr(10))
    measure("3000 file origins", lambda: len(inspect_origins(root, files)[0]))


# Read the Python process directly. On Windows a venv launcher has its own working set.
import sys

if sys.platform == "win32":
    import ctypes as ct

    class Counters(ct.Structure):
        _fields_ = [
            ("size", ct.c_ulong),
            ("faults", ct.c_ulong),
            ("peak_working_set", ct.c_size_t),
            ("remaining", ct.c_size_t * 7),
        ]

    info = Counters()
    info.size = ct.sizeof(info)
    process = ct.windll.kernel32.GetCurrentProcess
    process.restype = ct.c_void_p
    if ct.windll.psapi.GetProcessMemoryInfo(
        ct.c_void_p(process()), ct.byref(info), info.size
    ):
        print("Peak Python working set in bytes", info.peak_working_set)
