"""The helpdesk agent and its web page.

The agent holds no provider keys, database passwords or MCP token. It can only reach the
gateway, and it passes along the signed-in user's own token, so it never has more power than
the person using it.
"""

import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from gateway_client import GatewayBackend
from loop import Refused, run_turn, system_prompt

HERE = Path(__file__).parent
PROMPT = Path(os.environ.get("PROMPT_FILE") or HERE.parents[1] / "config/prompts/helpdesk.v1.md")
GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://127.0.0.1:8080")
MAX_CONVERSATIONS = 500


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.conversations = {}  # kept in memory: restarting the agent clears them
    async with httpx.AsyncClient(base_url=GATEWAY_URL, timeout=200) as http:
        app.state.http = http
        yield


app = FastAPI(title="Helpdesk Agent", lifespan=lifespan)
Authorization = Annotated[str, Header()]


class Chat(BaseModel):
    session_id: str = Field(min_length=8, max_length=128)
    message: str = Field(min_length=1, max_length=8000)


@app.post("/api/chat")
async def chat(body: Chat, request: Request, authorization: Authorization) -> dict[str, Any]:
    http: httpx.AsyncClient = request.app.state.http
    me = await http.get("/v1/me", headers={"Authorization": authorization})
    if me.is_error:
        raise HTTPException(401, "Please sign in again.")
    user = me.json()

    # The key includes the verified user ID, so nobody can open someone else's conversation.
    conversations: dict[tuple[str, str], list] = request.app.state.conversations
    key = (user["id"], body.session_id)
    if key not in conversations and len(conversations) >= MAX_CONVERSATIONS:
        conversations.pop(next(iter(conversations)))
    history = conversations.get(key) or [system_prompt(PROMPT, user)]

    # Work on a copy, so a refused message does not stay in the history and block every later one.
    messages = [*history, {"role": "user", "content": body.message}]
    try:
        answer, steps = await run_turn(GatewayBackend(http, authorization, body.session_id, PROMPT.stem), messages)
    except Refused as exc:
        return {"answer": str(exc), "steps": [], "refused": exc.error}
    conversations[key] = messages
    return {"answer": answer, "steps": steps}


async def forward(request: Request, method: str, path: str, **kwargs: Any) -> JSONResponse:
    headers = {"Authorization": request.headers.get("authorization", "")}
    r = await request.app.state.http.request(method, path, headers=headers, **kwargs)
    return JSONResponse(r.json(), r.status_code)


@app.post("/api/login/{user_id}")
async def login(user_id: str, request: Request) -> JSONResponse:
    if not user_id.isalnum():
        raise HTTPException(404, "Not found.")
    return await forward(request, "POST", f"/demo/login/{user_id}")


@app.get("/api/me")
async def me(request: Request) -> JSONResponse:
    return await forward(request, "GET", "/v1/me")


@app.get("/api/approvals")
async def approvals(request: Request) -> JSONResponse:
    return await forward(request, "GET", "/v1/approvals")


class Decision(BaseModel):
    approve: bool


@app.post("/api/approvals/{approval_id}")
async def decide(approval_id: str, body: Decision, request: Request) -> JSONResponse:
    if not approval_id.replace("-", "").isalnum():
        raise HTTPException(404, "Not found.")
    return await forward(request, "POST", f"/v1/approvals/{approval_id}", json=body.model_dump())


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/")
async def page() -> FileResponse:
    policy = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'"
    return FileResponse(
        HERE / "static/index.html", headers={"Content-Security-Policy": policy, "X-Content-Type-Options": "nosniff"}
    )


@app.get("/static/{name}")
async def static(name: str) -> FileResponse:
    if name not in ("app.js", "style.css"):
        raise HTTPException(404, "Not found.")
    return FileResponse(HERE / "static" / name)
