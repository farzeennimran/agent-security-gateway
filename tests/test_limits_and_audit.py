"""Budgets, loop limits, the kill switch and the audit log, against real services."""

import asyncio
import uuid

import asyncpg
import httpx
import pytest
from redis.asyncio import Redis

from app.state import BudgetExceeded, State

# --- Limits and the off switch ---


async def test_parallel_requests_cannot_overspend(redis_url):
    async with Redis.from_url(redis_url, decode_responses=True) as redis:
        state, who = State(redis, 60), uuid.uuid4().hex
        results = await asyncio.gather(
            *(state.reserve_tokens(who, "session", 100, 1000, 350) for _ in range(10)), return_exceptions=True
        )
        assert sum(isinstance(r, str) for r in results) == 3
        assert sum(isinstance(r, BudgetExceeded) for r in results) == 7
        day = next(r for r in results if isinstance(r, str))
        await state.settle_tokens(who, "session", day, 100, 20)
        assert await state.tokens_used_today(who) == 220


def test_endless_tool_loops_are_stopped(user):
    sam = user("E1002")
    codes = [sam.tool("search_policies", query="vpn").status_code for _ in range(31)]
    assert codes == [200] * 30 + [429]


def test_kill_switch(user):
    dana, sam = user("E1003"), user("E1002")
    assert sam.post("/v1/admin/kill-switch", {"on": True}).status_code == 403
    assert dana.post("/v1/admin/kill-switch", {"on": True}).status_code == 200
    try:
        assert sam.chat("hello").status_code == 503
        assert sam.tool("search_policies", query="vpn").status_code == 503
    finally:
        assert dana.post("/v1/admin/kill-switch", {"on": False}).status_code == 200
    assert sam.chat("hello").status_code == 200


# --- Audit log (keep last: the final test damages the log on purpose) ---


async def test_gateway_login_cannot_change_the_audit_log(stack):
    db = await asyncpg.connect(stack.env["GATEWAY_DATABASE_URL"])
    try:
        for sql in ("UPDATE gateway.audit_log SET ts = ''", "DELETE FROM gateway.audit_log",
                    "SELECT * FROM helpdesk.employees"):  # fmt: skip
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                await db.execute(sql)
    finally:
        await db.close()


def test_audit_log_survives_parallel_writes_and_reveals_tampering(user, query):
    dana = user("E1003")

    async def many() -> None:
        async with httpx.AsyncClient(base_url=dana.http.base_url, headers=dana.headers, timeout=60) as http:
            await asyncio.gather(
                *(http.post("/v1/tools/search_policies", json={"arguments": {"query": "vpn"}}) for _ in range(15))
            )

    asyncio.run(many())
    assert user("E1002").get("/v1/audit").status_code == 403
    before = dana.get("/v1/audit/verify").json()
    assert before["intact"] and before["rows"] > 30
    query("UPDATE gateway.audit_log SET event = jsonb_set(event, '{user}', '\"E9999\"') WHERE id = 3")
    assert dana.get("/v1/audit/verify").json() == {"intact": False, "first_bad_row": 3}
