"""Helper module with additional code-quality and security test cases."""

import os
import tempfile
import requests


def fetch_unverified(url: str):
    # Intentional disabled TLS verification (CWE-295)
    return requests.get(url, verify=False, timeout=5)


def run_legacy_cmd(arg: str):
    # Intentional os.system call (CWE-78)
    return os.system("echo " + arg)


def write_temp_report(content: str) -> str:
    # Predictable temp file path (CWE-377)
    path = "/tmp/cg_report.txt"
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)
    return path


def unused_helper_with_bad_var():
    x = 42  # unused local variable for Ruff F841
    return "ok"
