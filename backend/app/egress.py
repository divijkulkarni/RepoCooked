"""Restricted HTTPS CONNECT relay for the internal scanner network."""

import asyncio
import ipaddress
import os
import socket

HOSTS = {
    "api.github.com",
    "codeload.github.com",
    "pypi.org",
    "files.pythonhosted.org",
    "registry.npmjs.org",
}
if os.getenv("RC_ADVISORY_RELAY") == "1":
    HOSTS = {"pypi.org", "files.pythonhosted.org", "registry.npmjs.org"}
slots = asyncio.Semaphore(24)


def target(line):
    method, addr, version = line.decode("ascii").strip().split()
    host, _, port = addr.partition(":")
    if (
        method != "CONNECT"
        or host not in HOSTS
        or port != "443"
        or version not in ("HTTP/1.0", "HTTP/1.1")
    ):
        raise ValueError("Denied")
    return host


async def pipe(reader, writer):
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()
    writer.write_eof()


async def handle(reader, writer):
    remote = None
    try:
        async with asyncio.timeout(15), slots:
            host = target(await reader.readline())
            while (line := await reader.readline()) not in (b"\r\n", b"\n"):
                if not line:
                    raise ValueError()
            addrs = await asyncio.get_running_loop().getaddrinfo(
                host, 443, family=socket.AF_INET, type=socket.SOCK_STREAM
            )
            ip = ipaddress.ip_address(addrs[0][4][0])
            if not ip.is_global or ip.is_multicast:
                raise ValueError()
            upstream, remote = await asyncio.open_connection(str(ip), 443)
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        async with asyncio.timeout(150), asyncio.TaskGroup() as group:
            group.create_task(pipe(reader, remote))
            group.create_task(pipe(upstream, writer))
    except (ValueError, OSError, IndexError, RuntimeError, ExceptionGroup):
        if remote is None:
            writer.write(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
    finally:
        if remote:
            remote.close()
        writer.close()


async def serve():
    server = await asyncio.start_server(handle, "0.0.0.0", 3128, limit=8192)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(serve())
