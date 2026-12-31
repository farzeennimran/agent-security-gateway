"""Runs the real services on this computer without Docker, using the scripted model.

Used by the tests and by `make dev`. Postgres and Redis come from TEST_DATABASE_URL and
TEST_REDIS_URL if set. Otherwise a private Postgres and an in-memory Redis are started.
"""

import asyncio
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import asyncpg
import httpx

ROOT = Path(__file__).resolve().parents[1]
SECRET = "local-secret-" + "x" * 32  # only ever used on this computer, with made-up data


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextmanager
def redis_server() -> Iterator[str]:
    if url := os.environ.get("TEST_REDIS_URL"):
        yield url
        return
    from fakeredis import TcpFakeServer

    port = free_port()
    server = TcpFakeServer(("127.0.0.1", port), server_type="redis")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"redis://127.0.0.1:{port}/0"
    finally:
        server.shutdown()


@contextmanager
def postgres_server() -> Iterator[str]:
    if url := os.environ.get("TEST_DATABASE_URL"):
        yield url
        return
    import pixeltable_pgserver

    # Unix socket paths have a short length limit, so use the system's temp folder.
    with tempfile.TemporaryDirectory(prefix="pg", dir="/tmp") as folder:
        server = pixeltable_pgserver.get_server(folder)
        try:
            yield server.get_uri()
        finally:
            server.cleanup()


def create_database(admin_dsn: str) -> Callable[..., str]:
    """A fresh database with the same schema and restricted logins as the Docker setup."""
    name = f"local_{uuid.uuid4().hex[:8]}"

    async def setup() -> None:
        admin = await asyncpg.connect(admin_dsn)
        for role in ("helpdesk_app", "gateway_app"):
            if not await admin.fetchval("SELECT 1 FROM pg_roles WHERE rolname = $1", role):
                await admin.execute(f"CREATE ROLE {role} LOGIN PASSWORD 'test'")
        await admin.execute(f"CREATE DATABASE {name}")
        await admin.close()
        db = await asyncpg.connect(admin_dsn, database=name)
        for file in ("02-helpdesk.sql", "03-gateway.sql"):
            await db.execute((ROOT / "db/init" / file).read_text())
        await db.close()

    asyncio.run(setup())
    url = httpx.URL(admin_dsn).copy_with(path=f"/{name}")
    return lambda user=None: str(url.copy_with(username=user, password="test") if user else url)


class Services:
    def __init__(self) -> None:
        self.running: list[tuple[subprocess.Popen, Path]] = []

    def start(self, args: list[str], cwd: Path, port: int, env: dict[str, str]) -> str:
        handle, name = tempfile.mkstemp(suffix=".log")
        log = Path(name)
        with os.fdopen(handle, "w") as output:
            process = subprocess.Popen(
                [sys.executable, *args], cwd=cwd, stdout=output, stderr=subprocess.STDOUT,
                env={**os.environ, "PORT": str(port), "NEMO_GUARDRAILS_NO_USAGE_STATS": "1", **env},
            )  # fmt: skip
        self.running.append((process, log))
        url = f"http://127.0.0.1:{port}"
        for _ in range(600):
            if process.poll() is not None:
                break
            try:
                if httpx.get(f"{url}/healthz", timeout=2).is_success:
                    return url
            except httpx.HTTPError:
                pass
            time.sleep(0.1)
        raise RuntimeError(f"{args} did not start:\n{log.read_text()[-3000:]}")

    def stop(self) -> None:
        for process, _ in self.running:
            process.terminate()
        for process, log in self.running:
            process.wait(10)
            log.unlink(missing_ok=True)


@contextmanager
def app_stack(
    database: Callable[..., str], redis_url: str, llm_url: str | None = None, agent_port: int | None = None, **env: str
) -> Iterator[SimpleNamespace]:
    """llm_url points the gateway at a running LiteLLM instead of the scripted model."""
    services = Services()
    folder = ROOT / "services"
    try:
        port = free_port()
        fake = services.start(["server.py"], folder / "fake_llm", port, {})
        port = free_port()
        mcp = services.start(
            ["server.py"], folder / "mcp_helpdesk", port,
            {"HELPDESK_DATABASE_URL": database("helpdesk_app"), "MCP_TOKEN": SECRET},
        )  # fmt: skip
        env = {
            "JWT_SECRET": SECRET, "LITELLM_MASTER_KEY": SECRET, "MCP_TOKEN": SECRET, "DEMO_LOGIN": "true",
            "GATEWAY_DATABASE_URL": database("gateway_app"), "REDIS_URL": redis_url, "LITELLM_URL": llm_url or fake,
            "MCP_URL": f"{mcp}/mcp", "CONFIG_DIR": str(ROOT / "config"), **env,
        }  # fmt: skip
        port = free_port()
        gateway = services.start(["-m", "uvicorn", "app.main:app", "--port", str(port)], folder / "gateway", port, env)
        port = agent_port or free_port()
        agent = services.start(
            ["-m", "uvicorn", "web:app", "--port", str(port)], folder / "agent", port, {"GATEWAY_URL": gateway}
        )
        yield SimpleNamespace(llm=fake, mcp=mcp, gateway=gateway, agent=agent, env=env)
    finally:
        services.stop()


if __name__ == "__main__":
    print("Starting. This takes about 10 seconds...", flush=True)
    with redis_server() as redis, postgres_server() as postgres:
        with app_stack(create_database(postgres), redis, os.environ.get("LITELLM_URL"), agent_port=8000) as stack:
            print(f"\nOpen {stack.agent} in your browser. Press Ctrl+C to stop.", flush=True)
            if not os.environ.get("LITELLM_URL"):
                print("Replies come from a scripted stand-in, not a real AI model.", flush=True)
            try:
                threading.Event().wait()
            except KeyboardInterrupt:
                print("\nStopping...")
