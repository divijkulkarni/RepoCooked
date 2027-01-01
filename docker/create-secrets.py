"""Provision files for a new Compose installation. Never overwrite an existing set."""
import getpass
import os
import secrets
from pathlib import Path


def main():
    root = Path(__file__).resolve().parents[1] / ".local" / "production-secrets"
    if root.exists():
        raise SystemExit("Secret directory exists. Refusing to replace it.")
    client = getpass.getpass("GitHub OAuth client secret: ").strip()
    if not client:
        raise SystemExit("Client secret required")
    groq = getpass.getpass("Optional Groq key (Enter to skip): ").strip()
    password = secrets.token_hex(32)
    values = {
        "db_password": secrets.token_hex(32),
        "app_password": password,
        "database_url": f"postgresql+psycopg://rc_app:{password}@db:5432/repocooked",
        "redis_password": secrets.token_hex(32),
        "github_client_secret": client,
        "session_secret": secrets.token_hex(48),
        "groq_api_key": groq,
    }
    root.mkdir(mode=0o700, parents=True)
    for name, value in values.items():
        path = root / name
        with path.open("x", encoding="utf8", newline="") as out:
            out.write(value)
        # Standalone Compose bind mounts retain the host file's permissions.
        # Parent directory restricts access on Unix. Restrict the host ACL on Windows.
        os.chmod(path, 0o444)
    print("Created a new secret set. Restrict the directory to the operator account.")


if __name__ == "__main__":
    main()
