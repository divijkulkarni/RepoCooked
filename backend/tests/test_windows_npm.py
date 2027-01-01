"""Check the launcher trust boundary without downloading tool binaries."""

import hashlib
import importlib.util
import io
import tarfile
from pathlib import Path

import pytest


@pytest.fixture
def launcher():
    spec = importlib.util.spec_from_file_location(
        "local_launch", Path(__file__).resolve().parents[2] / "launch.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_bootstrap_verifies_payload_before_unpacking(launcher, monkeypatch, tmp_path):
    monkeypatch.setattr(launcher, "urlopen", lambda *a, **kw: io.BytesIO(b"unexpected"))
    with pytest.raises(RuntimeError, match="integrity"):
        launcher.unpack_tool("npm", tmp_path)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "member", ["package/../escape", "package/C:/bad", "package/a\\b", "link"]
)
def test_bootstrap_rejects_unexpected_members(launcher, monkeypatch, tmp_path, member):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        entry = tarfile.TarInfo(member)
        if member == "link":
            entry.name = "package/link"
            entry.type = tarfile.SYMTYPE
            entry.linkname = "../outside"
        archive.addfile(entry)
    data = stream.getvalue()
    monkeypatch.setitem(
        launcher.PINNED_TOOLS, "npm", ("1", "sha256", hashlib.sha256(data).hexdigest())
    )
    monkeypatch.setattr(launcher, "urlopen", lambda *a, **kw: io.BytesIO(data))
    with pytest.raises(RuntimeError, match="member"):
        launcher.unpack_tool("npm", tmp_path / "tool")
    assert not list(tmp_path.iterdir())
