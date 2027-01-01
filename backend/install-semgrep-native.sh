#!/bin/sh
# Linux x86-64 only. Install the self-contained native CLI from the upstream
# wheel, not pysemgrep or its Python plugin/server dependencies.
set -eu
prefix=${1:?expected absolute destination}
case "$prefix" in /*) ;; *) exit 2 ;; esac
test "$(uname -sm)" = "Linux x86_64"
mkdir -p "$prefix/bin"
printf '%s\n' 'semgrep==1.190.0 --hash=sha256:6a93bd55b979c9bbb9297bc30d6df287e38ddb77fc4102ea03247075d751cadb' > "$prefix/native.txt"
tmp=$(mktemp -d)
trap 'rm -f "$tmp"/*.whl && rmdir "$tmp"' EXIT
python -m pip download -d "$tmp" --require-hashes --only-binary=:all: --no-deps -r "$prefix/native.txt"
python - "$prefix" "$tmp"/*.whl <<'PY'
from pathlib import Path
from zipfile import ZipFile
import sys
import shutil

dest = Path(sys.argv[1])
with ZipFile(sys.argv[2]) as wheel:
    for name in wheel.namelist():
        # The upstream wheel may use a .data/purelib prefix.
        if ".dist-info/" in name:
            wheel.extract(name, dest)
        elif "/semgrep/bin/" in "/" + name and not name.endswith("/"):
            relative = ("/" + name).split("/semgrep/bin/", 1)[1]
            if Path(relative).is_absolute() or ".." in Path(relative).parts:
                raise ValueError("Invalid native wheel path")
            target = dest / "semgrep/bin" / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            with wheel.open(name) as source, target.open("xb") as output:
                shutil.copyfileobj(source, output)
native = dest / "semgrep/bin/semgrep-core"
native.chmod(0o755)
(dest / "bin/osemgrep").symlink_to("../semgrep/bin/semgrep-core")
PY
cat > "$prefix/bin/semgrep" <<'SH'
#!/bin/sh
set -eu
bin=$(dirname "$(readlink -f "$0")")/osemgrep
case "${1-}" in
  scan) shift; exec "$bin" scan --experimental "$@" ;;
  --version) exec "$bin" --experimental --version ;;
  *) echo "Only native scan and --version are supported" >&2; exit 2 ;;
esac
SH
chmod 755 "$prefix/bin/semgrep"
"$prefix/bin/semgrep" --version
