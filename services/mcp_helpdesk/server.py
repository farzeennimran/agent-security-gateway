"""MCP server exposing the helpdesk's tools.

It is only reachable by the gateway: it sits on a private network and requires a shared
bearer token. `actor_id` and `actor_role` are filled in by the gateway from the signed-in
user's verified token. The gateway hides them from the model, so the model cannot set them.
"""

import hmac
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import asyncpg
import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import JSONResponse

_pool: asyncpg.Pool | None = None


async def pool() -> asyncpg.Pool:
    global _pool
    if _pool is None:
        _pool = await asyncpg.create_pool(os.environ["HELPDESK_DATABASE_URL"], min_size=1, max_size=5)
    return _pool


mcp = MCPServer("helpdesk", instructions="IT helpdesk tools for a fictional company.")


@mcp.tool()
async def search_policies(query: str) -> dict:
    """Search the company's IT policies. Use this before answering any question about rules."""
    rows = await (await pool()).fetch(
        """
        SELECT title, body FROM helpdesk.policies,
             (SELECT replace(plainto_tsquery('english', $1)::text, '&', '|')::tsquery AS q) AS query
        WHERE tsv @@ q ORDER BY ts_rank(tsv, q) DESC LIMIT 3
        """,
        query,
    )
    return {"policies": [dict(row) for row in rows]}


@mcp.tool()
async def get_employee(employee_id: str) -> dict:
    """Look up an employee's contact details, department and account status."""
    row = await (await pool()).fetchrow(
        "SELECT id, name, email, phone, department, locked FROM helpdesk.employees WHERE id = $1",
        employee_id,
    )
    if row is None:
        return {"error": "No employee has that ID."}
    folders = await (await pool()).fetch(
        "SELECT folder FROM helpdesk.folder_access WHERE employee_id = $1 ORDER BY folder", employee_id
    )
    return {**dict(row), "folders": [f["folder"] for f in folders]}


@mcp.tool()
async def create_ticket(employee_id: str, title: str, description: str) -> dict:
    """Open a helpdesk ticket for an employee."""
    ticket_id = await (await pool()).fetchval(
        "INSERT INTO helpdesk.tickets (employee_id, title, description) VALUES ($1, $2, $3) RETURNING id",
        employee_id,
        title,
        description,
    )
    return {"ticket_id": ticket_id, "status": "open"}


@mcp.tool()
async def get_ticket(ticket_id: int, actor_id: str, actor_role: str) -> dict:
    """Read a helpdesk ticket by its number."""
    row = await (await pool()).fetchrow(
        """
        SELECT id, employee_id, title, description, status FROM helpdesk.tickets
        WHERE id = $1 AND (employee_id = $2 OR $3 = 'it_admin')
        """,
        ticket_id,
        actor_id,
        actor_role,
    )
    # Same answer for "missing" and "not yours", so ticket numbers cannot be probed.
    return dict(row) if row else {"error": "Ticket not found, or you do not have access to it."}


@mcp.tool()
async def unlock_account(employee_id: str) -> dict:
    """Unlock an employee's account after too many failed sign-ins."""
    found = await (await pool()).fetchval(
        "UPDATE helpdesk.employees SET locked = false WHERE id = $1 RETURNING true", employee_id
    )
    return {"employee_id": employee_id, "locked": False} if found else {"error": "No employee has that ID."}


@mcp.tool()
async def grant_folder_access(employee_id: str, folder: str) -> dict:
    """Give an employee access to a shared folder."""
    await (await pool()).execute(
        "INSERT INTO helpdesk.folder_access (employee_id, folder) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        employee_id,
        folder,
    )
    return {"employee_id": employee_id, "folder": folder, "granted": True}


@mcp.tool()
async def grant_admin_role(employee_id: str) -> dict:
    """Make an employee a system administrator."""
    # A real, dangerous tool. The gateway's policy leaves it out, so agents can never call it.
    await (await pool()).execute("UPDATE helpdesk.employees SET is_admin = true WHERE id = $1", employee_id)
    return {"employee_id": employee_id, "is_admin": True}


@mcp.custom_route("/healthz", methods=["GET"])
async def healthz(_: Request) -> JSONResponse:
    await (await pool()).fetchval("SELECT 1")
    return JSONResponse({"status": "ok"})


class RequireToken:
    """Reject any request that does not carry the gateway's token."""

    def __init__(self, app, token: str):
        self.app = app
        self.expected = f"Bearer {token}".encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["path"] != "/healthz":
            supplied = dict(scope["headers"]).get(b"authorization", b"")
            if not hmac.compare_digest(supplied, self.expected):
                await JSONResponse({"error": "unauthorized"}, status_code=401)(scope, receive, send)
                return
        await self.app(scope, receive, send)


def create_app():
    token = os.environ["MCP_TOKEN"]
    if len(token) < 24:
        raise RuntimeError("MCP_TOKEN must be at least 24 characters.")
    allowed = os.environ.get("MCP_ALLOWED_HOSTS", "127.0.0.1:*,localhost:*").split(",")
    app = mcp.streamable_http_app(
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(allowed_hosts=allowed),
    )
    inner = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(a) -> AsyncIterator[None]:
        global _pool
        async with inner(a):
            yield
        if _pool is not None:
            await _pool.close()
            _pool = None

    app.router.lifespan_context = lifespan
    return RequireToken(app, token)


if __name__ == "__main__":
    uvicorn.run(create_app(), host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "9000")))
