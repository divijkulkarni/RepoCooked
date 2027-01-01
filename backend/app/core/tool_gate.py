"""Trusted interpreter bootstrap. Never import from an analyzed working tree."""

import os
import subprocess
import sys


def main():
    if os.name == "nt":
        # Do not spawn the actual tool until the parent has attached the job.
        if sys.stdin.buffer.read(1) != b"1":
            return 125
        return subprocess.call(sys.argv[4:], stdin=subprocess.DEVNULL, shell=False)
    import resource

    for kind, requested in zip(
        (resource.RLIMIT_CPU, resource.RLIMIT_AS, resource.RLIMIT_FSIZE),
        map(int, sys.argv[1:4]),
        strict=True,
    ):
        hard = resource.getrlimit(kind)[1]
        limit = min(requested, hard) if hard != resource.RLIM_INFINITY else requested
        resource.setrlimit(kind, (limit, limit))
    os.execv(sys.argv[4], sys.argv[4:])


if __name__ == "__main__":
    sys.exit(main())
