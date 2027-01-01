"""Host-side supervisor. Never give a worker access to Docker control."""

import argparse
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def supervise(compose, limit=None):
    completed = 0
    while limit is None or completed < limit:
        # Always start a new container, including after a clean one-shot exit.
        result = subprocess.run(
            compose + ["run", "--rm", "--no-deps", "-T", "worker"],
            check=False,
            cwd=ROOT,
        )
        if result.returncode:
            print("Worker failed. Retrying in 10 seconds.", flush=True)
            time.sleep(10)
        else:
            completed += 1
            print(f"Worker generation {completed} exited cleanly.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", default=".env.production")
    parser.add_argument("--override")
    parser.add_argument("--project")
    parser.add_argument("--no-build", action="store_true")
    parser.add_argument("--generations", type=int, help="Stop after N clean exits")
    args = parser.parse_args()
    compose = [
        "docker",
        "compose",
        "--env-file",
        args.env_file,
        "-f",
        "compose.production.yml",
    ]
    if args.project:
        compose.extend(["--project-name", args.project])
    if args.override:
        compose.extend(["-f", args.override])
    if not args.no_build:
        subprocess.run(compose + ["build", "worker"], cwd=ROOT, check=True)
    try:
        supervise(compose, args.generations)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
