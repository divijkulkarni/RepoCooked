import struct
import zipfile

import pytest

from app.core.config import get_settings
from app.core.production import valid_origin
from app.core.security import SecurityValidationError
from app.engines.uploads import check_directory


@pytest.mark.parametrize(
    "url",
    [
        "http://example.test",
        "https://",
        "https://example.test/",
        "https://user@example.test",
        "https://example.test?next=a",
        "https://example.test#section",
        "https://example.test:99999",
        "https://example.test/callback",
        "https://bad host",
        "https://example.test:0",
    ],
)
def test_origin_rejects_non_origins(url):
    assert not valid_origin(url)


@pytest.mark.parametrize(
    "url", ["https://localhost:18444", "https://example.test", "https://[::1]:8443"]
)
def test_https_origin(url):
    assert valid_origin(url)


@pytest.mark.parametrize("github", [True, False])
def test_directory_records_match_trailer(tmp_path, github):
    path = tmp_path / "fixture.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("app/a.py", "a=1")
        archive.writestr("app/b.py", "b=2")
    assert check_directory(path, get_settings(), github=github) == 2
    data = bytearray(path.read_bytes())
    struct.pack_into("<HH", data, len(data) - 14, 1, 1)
    path.write_bytes(data)
    with pytest.raises(SecurityValidationError, match="entry count"):
        check_directory(path, get_settings(), github=github)


def test_application_license_metadata():
    from app.main import app

    assert app.openapi()["info"]["license"]["identifier"] == "AGPL-3.0-only"
