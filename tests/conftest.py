"""Shared test setup. The services are real; only the model is scripted."""

import asyncio
import uuid

import asyncpg
import httpx
import pytest

from local_stack import app_stack, create_database, postgres_server, redis_server


@pytest.fixture(scope="session")
def redis_url():
    with redis_server() as url:
        yield url


@pytest.fixture(scope="session")
def database():
    with postgres_server() as url:
        yield create_database(url)


@pytest.fixture(scope="session")
def stack(database, redis_url):
    limits = {"REQUESTS_PER_MINUTE": "10000", "TOKENS_PER_USER_PER_DAY": "1000000"}
    with app_stack(database, redis_url, **limits) as running:
        yield running


@pytest.fixture
def query(database):
    """Runs SQL as the database owner, to check what really happened."""

    def run(sql: str, *args):
        async def go():
            db = await asyncpg.connect(database())
            try:
                return await db.fetch(sql, *args)
            finally:
                await db.close()

        return asyncio.run(go())

    return run


class User:
    def __init__(self, stack, user_id: str):
        self.http = httpx.Client(base_url=stack.gateway, timeout=60)
        self.token = self.http.post(f"/demo/login/{user_id}").json()["token"]
        self.session = str(uuid.uuid4())

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}", "X-Session-Id": self.session}

    def get(self, path: str) -> httpx.Response:
        return self.http.get(path, headers=self.headers)

    def post(self, path: str, body: dict) -> httpx.Response:
        return self.http.post(path, json=body, headers=self.headers)

    def tool(self, name: str, **arguments) -> httpx.Response:
        return self.post(f"/v1/tools/{name}", {"arguments": arguments})

    def chat(self, text: str) -> httpx.Response:
        return self.post("/v1/chat/completions", {"model": "helpdesk", "messages": [{"role": "user", "content": text}]})


@pytest.fixture
def user(stack):
    return lambda user_id: User(stack, user_id)
