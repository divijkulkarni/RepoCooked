"""Load only the Compose secrets assigned to this service, then replace PID 1."""

import os
import sys
from pathlib import Path
from urllib.parse import quote


def main():
    secrets = Path("/run/secrets")
    for key in (
        "DATABASE_URL",
        "SESSION_SECRET",
        "GITHUB_CLIENT_SECRET",
        "GROQ_API_KEY",
    ):
        file = secrets / key.lower()
        if file.is_file():
            os.environ[key] = file.read_text().strip()
    password = (secrets / "redis_password").read_text().strip()
    if len(password) < 32:
        raise RuntimeError("Use at least 32 characters for the broker secret.")
    os.environ["REDIS_URL"] = f"redis://:{quote(password, safe='')}@redis:6379/0"
    os.execvp(sys.argv[1], sys.argv[1:])


if __name__ == "__main__":
    main()
