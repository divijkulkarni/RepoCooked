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

    if sys.platform.startswith("linux") and os.path.basename(sys.argv[4]) == "semgrep":
        # Limit per-thread stack reservations so the engine can create its
        # helper threads within the unchanged process address-space budget.
        soft, hard = resource.getrlimit(resource.RLIMIT_STACK)
        stack = 2 << 20
        # Semgrep's core_runner raises the soft limit before exec. Bound
        # both in this child only, retaining stricter inherited limits.
        if hard != resource.RLIM_INFINITY:
            stack = min(stack, hard)
        current = stack if soft == resource.RLIM_INFINITY else min(stack, soft)
        resource.setrlimit(resource.RLIMIT_STACK, (current, stack))
    elif os.path.basename(sys.argv[4]) == "gitleaks":
        # Bound Go scheduler parallelism independently of host CPU count.
        os.environ["GOMAXPROCS"] = "1"
        # glibc can reserve a separate heap per cgo thread. Keep one arena
        # within the existing address-space ceiling for dynamic Linux builds.
        if sys.platform.startswith("linux"):
            os.environ["MALLOC_ARENA_MAX"] = "1"

    elif sys.platform.startswith("linux") and os.path.basename(sys.argv[4]) in {
        "npm",
        "npm-cli.js",
    }:
        # V8 otherwise reserves a large executable CodeRange even for npm
        # audit. Disable JIT compilation without increasing the memory limit.
        os.environ["NODE_OPTIONS"] = "--jitless --max-old-space-size=192"
        os.environ["MALLOC_ARENA_MAX"] = "1"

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
