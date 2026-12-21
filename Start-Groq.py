"""Run with python Start-Groq.py next to RepoCooked launch.py. No key is written to disk."""
import argparse
import getpass
import os
from pathlib import Path
import subprocess
import sys
import warnings

ROOT = Path(__file__).resolve().parent
API = ROOT / "backend"
BIN = ROOT / ".venv" / ("Scripts" if os.name == "nt" else "bin")
PY = BIN / ("python.exe" if os.name == "nt" else "python")
MODEL = "openai/gpt-oss-20b"


def main():
    from launch import prepare
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("Choose a port from 1024 to 65535")
    prepare(False)
    env=os.environ.copy()
    key=env.get("GROQ_API_KEY","").strip()
    if not key:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            key=getpass.getpass("Groq API key (hidden, session only): ").strip()
    if not key or not key.isascii() or not key.isprintable() or any(c.isspace() for c in key):
        raise SystemExit("A valid Groq key is required.")
    env.update(AI_PROVIDER="groq",GROQ_API_KEY=key,GROQ_MODEL=MODEL,
               PATH=str(BIN)+os.pathsep+env.get("PATH",""))
    print(f"Open http://127.0.0.1:{args.port}/home after startup. Ctrl+C to stop.",flush=True)
    try:
        return subprocess.call([str(PY),"-m","uvicorn","app.desktop:start_desktop","--factory",
            "--host","127.0.0.1","--port",str(args.port)],cwd=API,env=env)
    except KeyboardInterrupt:
        return 0

if __name__=="__main__":
    sys.exit(main())
