"""Generate inert source fixtures in a disposable DB. python quantum_bench.py 6000"""

import json
import os
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def peak():
    if sys.platform == "win32":
        import ctypes as ct

        class Counters(ct.Structure):
            _fields_ = [
                ("size", ct.c_ulong),
                ("faults", ct.c_ulong),
                ("peak", ct.c_size_t),
                ("rest", ct.c_size_t * 7),
            ]

        data = Counters()
        data.size = ct.sizeof(data)
        if ct.windll.psapi.GetProcessMemoryInfo(
            ct.c_void_p(-1), ct.byref(data), data.size
        ):
            return data.peak
    else:
        import resource

        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (
            1 if sys.platform == "darwin" else 1024
        )


def main(n):
    if not 1 <= n <= 10000:
        raise ValueError("Use 1 to 10000 files")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp, "capacity")
        root.mkdir()
        for i in range(n):
            (root / f"module{i}.py").write_text(
                "hashlib.sha256(value)\n" if i % 100 == 0 else "value=42\n"
            )
        os.environ.update(
            APP_ENV="test",
            SAMPLES_DIR=tmp,
            ALLOW_LOCAL_SAMPLES="true",
            AI_PROVIDER="deterministic",
            DATABASE_URL="sqlite:///" + Path(tmp, "test.db").as_posix(),
            MAX_FILES=str(n),
            MAX_PARSED_FILES="1000",
        )
        sys.path.insert(0, str(Path(__file__).resolve().parent / "tests"))
        from asgi_client import TestClient, completed_scan

        from app.core.database import engine
        from app.main import app

        try:
            with TestClient(app) as c:

                def run(i):
                    sid = c.post(
                        "/api/scans",
                        json={"sample_name": "capacity", "profile": "quantum"},
                    ).json()["id"]
                    response = c.get("/api/quantum/" + sid)
                    if response.status_code == 404:
                        completed_scan(c, sid)
                        response = c.get("/api/quantum/" + sid)
                    result = response.raise_for_status().json()["summary"]
                    assert result["checked"] == n and result["total"] == (n + 99) // 100
                    return result["reused"]

                for mode in ["cold", "warm", "pair"]:
                    t = time.perf_counter()
                    cpu = time.process_time()
                    with ThreadPoolExecutor(2) as pool:
                        reused = list(pool.map(run, range(2 if mode == "pair" else 1)))
                    assert reused == ([0] if mode == "cold" else [n] * len(reused))
                    print(
                        json.dumps(
                            {
                                "files": n,
                                "mode": mode,
                                "reused": reused,
                                "wall": round(time.perf_counter() - t, 3),
                                "cpu": round(time.process_time() - cpu, 3),
                                "peak": peak(),
                            }
                        ),
                        flush=True,
                    )
        finally:
            engine.dispose()


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 1000)
