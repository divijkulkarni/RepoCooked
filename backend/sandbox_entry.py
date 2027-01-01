"""One tool per offline container. Nothing under /snapshot is imported."""

import json
import sys
from dataclasses import asdict
from pathlib import Path

sys.path.insert(0, "/app")
from app.engines.analyzers import get_all_adapters
from app.intelligence.language_detector import detect_languages

if __name__ == "__main__":
    root = Path("/snapshot")
    adapter = next(a for a in get_all_adapters() if a.name == sys.argv[1])
    if adapter.name in {"pip-audit", "npm-audit"}:
        raise SystemExit(2)
    files = [p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()]
    result = adapter.run(root, detect_languages(root, files), timeout=int(sys.argv[2]))
    print(json.dumps(asdict(result)))
