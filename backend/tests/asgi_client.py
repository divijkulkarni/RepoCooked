"""Synchronous pytest facade over HTTPX ASGI transport with application lifespan."""

from contextlib import contextmanager
from functools import partial

import httpx
from anyio.from_thread import start_blocking_portal


class TestClient:
    __test__ = False

    def __init__(self, app, *, follow_redirects=True):
        self.follow_redirects = follow_redirects
        self.app = app

    @contextmanager
    def session(self):
        with start_blocking_portal() as portal:
            self.portal = portal
            lifespan = self.app.router.lifespan_context(self.app)
            transport = httpx.ASGITransport(app=self.app)
            client = httpx.AsyncClient(
                transport=transport,
                base_url="http://127.0.0.1",
                follow_redirects=self.follow_redirects,
            )
            with (
                portal.wrap_async_context_manager(lifespan),
                portal.wrap_async_context_manager(client),
            ):
                self.client = client
                yield self

    def __enter__(self):
        self._session = self.session()
        return self._session.__enter__()

    def __exit__(self, *args):
        return self._session.__exit__(*args)

    def get(self, url, **kwargs):
        return self.portal.call(partial(self.client.get, url, **kwargs))

    def post(self, url, **kwargs):
        return self.portal.call(partial(self.client.post, url, **kwargs))


def completed_scan(client, sid, timeout=300):
    """Recovery can acquire the queued job before the HTTP background task."""
    import time

    deadline = time.monotonic() + timeout
    while True:
        row = client.get("/api/scans/" + sid).raise_for_status().json()
        if row["status"] == "completed":
            return row
        if row["status"] not in {"queued", "running"}:
            raise AssertionError(f"Scan {sid} ended with {row['status']}")
        if time.monotonic() >= deadline:
            raise TimeoutError(f"Scan {sid} did not finish")
        time.sleep(0.1)
