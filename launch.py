"""RepoCooked local launcher. Run from anywhere via python launch.py."""
import argparse
import hashlib
import importlib.metadata
import os
from pathlib import Path
import shutil
import subprocess
import sys
import venv
import webbrowser

ROOT = Path(__file__).resolve().parent
API = ROOT / "backend"
UI = ROOT / "frontend"
ENV = ROOT / ".venv"
BIN = ENV / ("Scripts" if os.name == "nt" else "bin")
PYTHON = BIN / ("python.exe" if os.name == "nt" else "python")
NPM = shutil.which("npm.cmd" if os.name == "nt" else "npm")


def run(cwd, *args, check=True):
    env = os.environ.copy()
    for key in ("GROQ_API_KEY", "GEMINI_API_KEY", "OPENAI_API_KEY", "GITHUB_TOKEN"):
        if "uvicorn" not in args:
            env.pop(key, None)
    env["PATH"] = str(BIN) + os.pathsep + env.get("PATH", "")
    print(">", *args, flush=True)
    return subprocess.run([str(a) for a in args], cwd=cwd, env=env, check=check)


def digest(paths):
    h = hashlib.sha256()
    for p in sorted(paths):
        if p.is_file():
            h.update(str(p.relative_to(ROOT)).encode())
            h.update(p.read_bytes())
    return h.hexdigest()


def prepare(force, with_semgrep=False):
    if sys.version_info < (3, 11):
        raise RuntimeError("Use Python 3.11 or newer. Python 3.12 is recommended.")
    if not NPM or not shutil.which("node"):
        raise RuntimeError("Install Node.js 22 with npm, then reopen the terminal.")
    if not PYTHON.is_file():
        print("Creating an isolated environment…",flush=True)
        venv.create(ENV, with_pip=True)
    req = API / "requirements.txt"
    tools = API / ("requirements-analyzers.txt" if with_semgrep else "requirements-local.txt")
    stamp = ENV / ".backend-ready"
    grammars = API / "requirements-grammars.txt"
    version = "pip-26.3.1:" + digest([req, tools, grammars])
    if force or not stamp.exists() or stamp.read_text()!=version:
        # Refresh only the project interpreter. Older Python installers can
        # seed pip versions with known package extraction vulnerabilities.
        run(API, PYTHON, "-m", "pip", "install", "--only-binary=:all:", "pip>=26.3.1")
        run(API,PYTHON,"-m","pip","install","-r",req,"-r",grammars)
        if os.name=="nt" or with_semgrep:
            outcome=run(API,PYTHON,"-m","pip","install","-r",tools,check=False)
            if outcome.returncode:
                print("Optional Windows tools failed to install. Use --rebuild to retry.")
            else:
                stamp.write_text(version)
        else:
            stamp.write_text(version)
    stamp = ENV / ".frontend-ready"
    version = os.environ.get("REPOCOOKED_SOURCE_REVISION", "") + ":" + digest([*UI.glob("*.json"), *UI.glob("*.ts"), *UI.glob("*.js"),UI/"index.html",
                      *UI.glob("src/**/*"),*UI.glob("public/**/*")])
    if force or not stamp.exists() or stamp.read_text()!=version or not (UI/"dist/index.html").is_file():
        run(UI,NPM,"ci","--ignore-scripts","--no-fund","--no-audit")
        run(UI,NPM,"run","build")
        stamp.write_text(version)


def doctor():
    print("Python",sys.version.split()[0],"·",sys.executable)
    print("Node",shutil.which("node"),"· npm",NPM)
    print("Isolated environment",PYTHON.is_file(),"· Built UI",(UI/"dist/index.html").is_file())
    print("Tool availability in this interpreter (no repositories accessed)")
    for tool in ["ruff","bandit","pip-audit","semgrep","gitleaks","npm"]:
        try:
            package=importlib.metadata.version(tool)
        except importlib.metadata.PackageNotFoundError:
            package="—"
        print(f"{tool:<12} package {package:<12} command {shutil.which(tool) or 'unavailable'}")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--doctor",action="store_true",help="Display local setup without installation")
    parser.add_argument("--review",action="store_true",help="Open offline JSON reader only")
    parser.add_argument("--rebuild",action="store_true",help="Refresh packages and build output")
    parser.add_argument("--benchmark", action="store_true", help="Measure local tools on labeled Python fixtures")
    parser.add_argument("--test",action="store_true",help="Prepare and test, then exit")
    parser.add_argument("--with-semgrep",action="store_true",help="Opt in to the additional Semgrep dependencies")
    parser.add_argument("--install-only",action="store_true",help="Install and build without starting the server")
    parser.add_argument("--port",type=int,default=8000)
    args=parser.parse_args()
    if args.review:
        webbrowser.open((UI/"public/review/index.html").as_uri())
        return
    if args.doctor:
        if PYTHON.is_file() and Path(sys.prefix).resolve()!=ENV.resolve():
            run(ROOT,PYTHON,__file__,"--doctor")
        else:
            doctor()
        return
    if not 1024 <= args.port <= 65535:
        parser.error("Specify a port between 1024 and 65535")
    prepare(args.rebuild, args.with_semgrep)
    if args.install_only:
        return
    if args.benchmark:
        run(API,PYTHON,"-m","app.benchmark")
        return
    if args.test:
        run(UI,NPM,"test")
        run(API,PYTHON,"-m","pytest","-q","-rs")
        return
    print(f"Open http://127.0.0.1:{args.port}/home when startup completes. Ctrl+C stops the server.",flush=True)
    run(API,PYTHON,"-m","uvicorn","app.desktop:start_desktop","--factory","--no-proxy-headers","--host","127.0.0.1","--port",args.port)


if __name__=="__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Stopped.")
    except (RuntimeError, subprocess.CalledProcessError, OSError) as exc:
        print("Setup stopped.",exc,"\nFor offline review, open frontend/public/review/index.html.",file=sys.stderr)
        raise SystemExit(1) from exc
