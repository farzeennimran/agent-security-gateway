"""Human approval. An approval covers one exact call, by one approver, once, for a limited time."""

import hashlib
import json
import uuid
from typing import Any

import asyncpg


def arguments_hash(tool: str, arguments: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps([tool, arguments], sort_keys=True).encode()).hexdigest()


class Approvals:
    def __init__(self, pool: asyncpg.Pool, ttl_minutes: int):
        self.pool = pool
        self.ttl = ttl_minutes

    async def create(
        self, requester: str, role: str, approver: str, session: str, tool: str, arguments: dict[str, Any], reason: str
    ) -> str:
        approval_id = uuid.uuid4()
        await self.pool.execute(
            """
            INSERT INTO gateway.approvals (id, expires_at, requester, requester_role, approver, session_id,
                                           tool, arguments, arguments_sha256, reason)
            VALUES ($1, now() + make_interval(mins => $2), $3, $4, $5, $6, $7, $8, $9, $10)
            """,
            approval_id, self.ttl, requester, role, approver, session,
            tool, json.dumps(arguments), arguments_hash(tool, arguments), reason,
        )  # fmt: skip
        return str(approval_id)

    async def inbox(self, approver: str) -> list[dict[str, Any]]:
        rows = await self.pool.fetch(
            """
            SELECT id, created_at, expires_at, requester, tool, arguments, reason FROM gateway.approvals
            WHERE approver = $1 AND status = 'pending' AND expires_at > now() ORDER BY created_at
            """,
            approver,
        )
        return [{**dict(r), "id": str(r["id"]), "arguments": json.loads(r["arguments"])} for r in rows]

    async def decide(self, approval_id: uuid.UUID, approver: str, approve: bool) -> dict[str, Any] | None:
        """Claims the request in one step, so two clicks at once cannot run the action twice."""
        row = await self.pool.fetchrow(
            """
            UPDATE gateway.approvals SET status = $3, decided_at = now()
            WHERE id = $1 AND approver = $2 AND status = 'pending' AND expires_at > now() RETURNING *
            """,
            approval_id,
            approver,
            "approved" if approve else "rejected",
        )
        if row is None:
            return None
        record = {**dict(row), "arguments": json.loads(row["arguments"])}
        if arguments_hash(record["tool"], record["arguments"]) != record["arguments_sha256"]:
            await self.finish(approval_id, ok=False)
            return None
        return record

    async def finish(self, approval_id: uuid.UUID, ok: bool) -> None:
        await self.pool.execute(
            "UPDATE gateway.approvals SET status = $2 WHERE id = $1", approval_id, "executed" if ok else "failed"
        )
