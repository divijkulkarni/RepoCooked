"""Synchronous pytest facade over HTTPX ASGI transport with application lifespan."""
from contextlib import contextmanager
from functools import partial

import httpx
from anyio.from_thread import start_blocking_portal


class TestClient:
    __test__ = False

    def __init__(self, app):
        self.app = app

    @contextmanager
    def session(self):
        with start_blocking_portal() as portal:
            self.portal = portal
            lifespan = self.app.router.lifespan_context(self.app)
            transport = httpx.ASGITransport(app=self.app)
            client = httpx.AsyncClient(transport=transport, base_url="http://testserver", follow_redirects=True)
            with portal.wrap_async_context_manager(lifespan), portal.wrap_async_context_manager(client):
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
