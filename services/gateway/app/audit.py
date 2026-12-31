"""Append-only audit log. Each row includes a hash of the row before it, so edits can be detected."""

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

import asyncpg

_GENESIS = "0" * 64
_LOCK_ID = 727274


def _digest(row_id: int, ts: str, event: dict[str, Any], prev_hash: str) -> str:
    body = json.dumps([row_id, ts, event, prev_hash], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(body.encode()).hexdigest()


class Audit:
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool

    async def write(self, kind: str, **fields: Any) -> None:
        """Raises if the row cannot be saved. Callers rely on this: no audit row, no action."""
        # A round trip through JSON keeps the hash identical when the row is read back.
        event = json.loads(json.dumps({"kind": kind, **fields}, default=str))
        ts = datetime.now(UTC).isoformat()
        async with self.pool.acquire() as db, db.transaction():
            await db.execute("SELECT pg_advisory_xact_lock($1)", _LOCK_ID)
            last = await db.fetchrow("SELECT id, hash FROM gateway.audit_log ORDER BY id DESC LIMIT 1")
            row_id, prev = (last["id"] + 1, last["hash"]) if last else (1, _GENESIS)
            await db.execute(
                "INSERT INTO gateway.audit_log (id, ts, event, prev_hash, hash) VALUES ($1, $2, $3, $4, $5)",
                row_id, ts, json.dumps(event), prev, _digest(row_id, ts, event, prev),
            )  # fmt: skip

    async def recent(self, limit: int) -> list[dict[str, Any]]:
        rows = await self.pool.fetch("SELECT id, ts, event FROM gateway.audit_log ORDER BY id DESC LIMIT $1", limit)
        return [{"id": r["id"], "ts": r["ts"], **json.loads(r["event"])} for r in rows]

    async def verify(self) -> dict[str, Any]:
        """Recompute every hash. Reports the first row that does not match."""
        prev, expected_id = _GENESIS, 1
        async with self.pool.acquire() as db, db.transaction():
            async for r in db.cursor("SELECT * FROM gateway.audit_log ORDER BY id"):
                good = (
                    r["id"] == expected_id
                    and r["prev_hash"] == prev
                    and r["hash"] == _digest(r["id"], r["ts"], json.loads(r["event"]), prev)
                )
                if not good:
                    return {"intact": False, "first_bad_row": expected_id}
                prev, expected_id = r["hash"], expected_id + 1
        return {"intact": True, "rows": expected_id - 1, "head": prev}
