"""Process-local FIFO slots. The durable scan lease owns cancellation."""

import os
import time
from collections import deque
from contextlib import contextmanager
from threading import Condition


class Slots:
    def __init__(self, capacity):
        self.capacity = capacity
        self.running = 0
        self.waiting = deque()
        self.condition = Condition()

    @contextmanager
    def claim(self, stop, deadline):
        ticket = object()
        acquired = False
        with self.condition:
            self.waiting.append(ticket)
            try:
                while not stop.is_set():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    if self.waiting[0] is ticket and self.running < self.capacity:
                        self.running += 1
                        acquired = True
                        break
                    self.condition.wait(min(remaining, 0.1))
            finally:
                self.waiting.remove(ticket)
                self.condition.notify_all()
        try:
            yield acquired
        finally:
            if acquired:
                with self.condition:
                    self.running -= 1
                    self.condition.notify_all()


# Keep the large scanner serialized even with multiple local job threads.
_lanes = {
    "heavy": Slots(1),
    "network": Slots(2),
    "light": Slots(min(2, os.cpu_count() or 1)),
}


def lane_for(name):
    if name == "semgrep":
        return "heavy"
    return "network" if name in {"npm-audit", "pip-audit", "osv"} else "light"


def scheduled(name, stop, deadline, submitted, execute, rejected):
    lane = lane_for(name)
    with _lanes[lane].claim(stop, deadline) as ready:
        started = time.monotonic()
        if ready and not stop.is_set() and started < deadline:
            result = execute()
            elapsed = time.monotonic() - started
        else:
            result = rejected(stop.is_set())
            elapsed = 0
        result.diagnostics = {
            **result.diagnostics,
            "lane": lane,
            "queue_wait_ms": round((started - submitted) * 1000, 2),
            "execution_ms": round(elapsed * 1000, 2),
        }
        return result


def free_memory_mb():
    """Use the Windows available physical counter, not total installed RAM."""
    if os.name != "nt":
        return None
    import ctypes

    values = (ctypes.c_uint64 * 8)()
    values[0] = ctypes.sizeof(values)
    if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(values)):
        return values[2] // (1024 * 1024)
    return None


def wait_for_memory(stop, deadline):
    until = min(deadline, time.monotonic() + 15)
    while (available := free_memory_mb()) is not None and available < 1024:
        delay = min(0.5, until - time.monotonic())
        if delay <= 0 or stop.wait(delay):
            break


def run_with_budget(adapter, invoke, stop, deadline, cap, local):
    from app.core.security import analyzer_deadline

    heavy = local and adapter.name == "semgrep"
    attempts = 0
    start = time.monotonic()
    while True:
        if heavy:
            wait_for_memory(stop, deadline)
        left = deadline - time.monotonic()
        if stop.is_set() or left < 1:
            if attempts:
                break
            raise TimeoutError("No analyzer budget left")
        budget = min(cap if not attempts else min(cap, 60), int(left))
        token = analyzer_deadline.set(time.monotonic() + budget)
        try:
            result = invoke(budget)
        finally:
            analyzer_deadline.reset(token)
        attempts += 1
        if not (
            heavy
            and result.status == "timeout"
            and attempts == 1
            and cap >= 30
            and deadline - time.monotonic() >= 35
            and not stop.wait(0.5)
        ):
            break
    if heavy:
        result.diagnostics = {
            **result.diagnostics,
            "attempts": attempts,
            "retried_timeout": attempts > 1,
        }
        result.duration_seconds = round(time.monotonic() - start, 3)
    return result
