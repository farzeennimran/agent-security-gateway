"""The gateway. Agents send every model request and every tool call through here."""

import asyncio
import hashlib
import json
import logging
import uuid
from contextlib import asynccontextmanager
from typing import Annotated, Any

import asyncpg
import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, Field
from redis.asyncio import Redis
from redis.exceptions import RedisError

from . import auth
from .approvals import Approvals, arguments_hash
from .audit import Audit
from .auth import Principal
from .detectors import find_injection
from .mcp_tools import McpTools, ToolError
from .policy import Decision, Policy, public_schema
from .privacy import Privacy
from .rails import Rails
from .settings import Settings
from .state import BudgetExceeded, State
from .telemetry import BLOCKS, COST, REQUESTS, TOKENS, TOOL_DECISIONS, setup_tracing, stage

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpx2").setLevel(logging.WARNING)
log = logging.getLogger("gateway")


class Gateway:
    """Everything a request needs, created once at startup."""

    def __init__(self, settings: Settings, redis: Redis, pool: asyncpg.Pool, llm: httpx.AsyncClient):
        self.settings, self.redis, self.pool, self.llm = settings, redis, pool, llm
        self.state = State(redis, settings.session_ttl_seconds)
        self.privacy = Privacy(self.state)
        self.policy = Policy.load(settings.config_dir / "policy.yaml")
        self.rails = Rails(
            settings.config_dir / "nemo", settings.litellm_url, settings.litellm_key, settings.llm_guardrails
        )
        self.mcp = McpTools(settings.mcp_url, settings.mcp_token, settings.config_dir / "tools.lock.json")
        self.audit = Audit(pool)
        self.approvals = Approvals(pool, settings.approval_ttl_minutes)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()
    setup_tracing()
    redis = Redis.from_url(settings.redis_url, decode_responses=True)
    pool = await asyncpg.create_pool(settings.database_url, min_size=1, max_size=10)
    llm = httpx.AsyncClient(
        base_url=settings.litellm_url, headers={"Authorization": f"Bearer {settings.litellm_key}"}, timeout=180
    )
    app.state.gw = await asyncio.to_thread(Gateway, settings, redis, pool, llm)
    if settings.demo_login:
        log.warning("Demo sign-in is ON: anyone who can reach this service can act as any demo user.")
    yield
    await llm.aclose()
    await pool.close()
    await redis.aclose()


app = FastAPI(title="Agent Security Gateway", version="0.1.0", lifespan=lifespan)


# --- Errors: if a safety dependency is down, refuse rather than carry on without it. ---


@app.exception_handler(RedisError)
@app.exception_handler(asyncpg.PostgresError)
@app.exception_handler(OSError)
async def dependency_down(_: Request, exc: Exception) -> JSONResponse:
    log.error("dependency failure: %s", type(exc).__name__)
    return JSONResponse({"error": {"type": "unavailable", "message": "The gateway is unavailable."}}, 503)


def problem(status: int, kind: str, message: str, **extra: Any) -> HTTPException:
    return HTTPException(status, {"type": kind, "message": message, **extra})


@app.exception_handler(HTTPException)
async def http_problem(_: Request, exc: HTTPException) -> JSONResponse:
    detail = exc.detail if isinstance(exc.detail, dict) else {"type": "http_error", "message": str(exc.detail)}
    return JSONResponse({"error": detail}, exc.status_code)


@app.middleware("http")
async def count_requests(request: Request, call_next):
    response = await call_next(request)
    route = request.scope.get("route")
    REQUESTS.labels(getattr(route, "path", "unknown"), response.status_code).inc()
    return response


# --- Checks shared by the protected routes ---


def gateway(request: Request) -> Gateway:
    return request.app.state.gw


Gw = Annotated[Gateway, Depends(gateway)]


async def signed_in(gw: Gw, authorization: Annotated[str | None, Header()] = None) -> Principal:
    try:
        return auth.verify(authorization, gw.settings.jwt_secret)
    except auth.AuthError as exc:
        raise problem(401, "unauthorized", str(exc)) from exc


User = Annotated[Principal, Depends(signed_in)]


async def active_user(gw: Gw, user: User) -> Principal:
    """For routes that can spend money or change something."""
    if await gw.state.kill_switch_on():
        raise problem(503, "kill_switch", "The assistant has been paused by an administrator.")
    if await gw.state.requests_this_minute(user.id) > gw.settings.requests_per_minute:
        raise problem(429, "rate_limited", "Too many requests. Please wait a minute.")
    return user


ActiveUser = Annotated[Principal, Depends(active_user)]
SessionId = Annotated[str, Header(alias="X-Session-Id", min_length=8, max_length=128)]


def admin_only(user: User) -> Principal:
    if user.role != "it_admin":
        raise problem(403, "forbidden", "Only IT administrators can do this.")
    return user


Admin = Annotated[Principal, Depends(admin_only)]


# --- Model requests ---


class Message(BaseModel):
    role: str = Field(pattern="^(system|user|assistant|tool)$")
    content: str | None = None
    tool_calls: list[dict[str, Any]] | None = None
    tool_call_id: str | None = None


class ChatRequest(BaseModel):
    model: str
    messages: list[Message] = Field(min_length=1, max_length=100)


async def tool_definitions(gw: Gateway, user: Principal) -> list[dict[str, Any]]:
    """Only tools that are both reviewed and allowed for this role. The agent cannot add its own."""
    visible = gw.policy.visible_to(user.role)
    return [
        {
            "type": "function",
            "function": {"name": name, "description": t["description"], "parameters": public_schema(t["schema"])},
        }
        for name, t in (await gw.mcp.tools()).items()
        if name in visible
    ]


async def check_user_messages(gw: Gateway, texts: list[str]) -> tuple[str, str] | None:
    """Checks every user message, not just the newest, since the agent sends the whole history.

    A message that has passed before is not checked again, which saves time and tokens.
    """
    for text in texts:
        digest = hashlib.sha256(f"{gw.rails.version}\0{text}".encode()).hexdigest()
        if await gw.state.verdict(digest):
            continue
        verdict = await gw.rails.check_input(text)
        if verdict.blocked:
            return verdict.rail or "unknown", verdict.message
        await gw.state.remember_verdict(digest)
    return None


@app.post("/v1/chat/completions")
async def chat(
    body: ChatRequest,
    gw: Gw,
    user: ActiveUser,
    session: SessionId,
    x_prompt_version: Annotated[str, Header(max_length=64)] = "unknown",
) -> dict[str, Any]:
    if body.model not in gw.settings.allowed_models:
        raise problem(400, "unknown_model", f"Choose one of: {', '.join(gw.settings.allowed_models)}")
    if any(len(m.content or "") > gw.settings.max_input_chars for m in body.messages):
        raise problem(413, "too_long", f"Messages are limited to {gw.settings.max_input_chars} characters.")

    request_id = uuid.uuid4().hex
    trail = {
        "request_id": request_id, "user": user.id, "role": user.role, "session": session,
        "prompt_version": x_prompt_version, "rails_version": gw.rails.version,
    }  # fmt: skip

    with stage("mask"):
        messages = []
        for m in body.messages:
            item = m.model_dump(exclude_none=True)
            if m.content:
                item["content"] = await gw.privacy.mask(m.content, user.id, session)
            messages.append(item)

    user_texts = [m["content"] for m in messages if m["role"] == "user" and m.get("content")]
    with stage("input_guardrails"):
        blocked = await check_user_messages(gw, user_texts)
    if blocked:
        rail, message = blocked
        BLOCKS.labels("input", rail).inc()
        await gw.audit.write("input_blocked", rail=rail, text=user_texts[-1][:500], **trail)
        raise problem(400, "guardrail_blocked", message, rail=rail, stage="input")

    tools = await tool_definitions(gw, user)
    payload = {"model": body.model, "messages": messages, "max_tokens": gw.settings.max_output_tokens, "temperature": 0}
    if tools:
        payload["tools"] = tools

    # Roughly four characters per token. The real number replaces this estimate afterwards.
    reserved = len(json.dumps(payload)) // 4 + gw.settings.max_output_tokens
    try:
        day_key = await gw.state.reserve_tokens(
            user.id, session, reserved, gw.settings.tokens_per_day, gw.settings.tokens_per_session
        )
    except BudgetExceeded as exc:
        await gw.audit.write("budget_exceeded", **trail)
        raise problem(429, "budget_exceeded", str(exc)) from exc

    used = 0
    try:
        with stage("llm") as span:
            try:
                response = await gw.llm.post("/v1/chat/completions", json=payload)
                response.raise_for_status()
                completion = response.json()
                choice = completion["choices"][0]["message"]
            except (httpx.HTTPError, ValueError, KeyError, IndexError) as exc:
                status = getattr(getattr(exc, "response", None), "status_code", None)
                log.error("model call failed: %s status=%s", type(exc).__name__, status)
                raise problem(502, "model_unavailable", "No model is available right now. Please try again.") from exc
            usage = completion.get("usage") or {}
            prompt_tokens, output_tokens = usage.get("prompt_tokens", 0), usage.get("completion_tokens", 0)
            used = (prompt_tokens + output_tokens) or reserved
            model = completion.get("model", "unknown")
            span.set_attribute("model", model)
    finally:
        await gw.state.settle_tokens(user.id, session, day_key, reserved, used)

    TOKENS.labels(model, "input").inc(prompt_tokens)
    TOKENS.labels(model, "output").inc(output_tokens)
    cost = float(response.headers.get("x-litellm-response-cost") or 0)
    COST.labels(model).inc(cost)

    reply = choice.get("content") or ""
    tool_calls = choice.get("tool_calls") or []
    if reply:
        with stage("output_guardrails"):
            verdict = await gw.rails.check_output(user_texts[-1] if user_texts else "", reply)
        if verdict.blocked:
            BLOCKS.labels("output", verdict.rail or "unknown").inc()
            await gw.audit.write("output_blocked", rail=verdict.rail, model=model, tokens=used, **trail)
            raise problem(400, "guardrail_blocked", verdict.message, rail=verdict.rail, stage="output")

    await gw.audit.write(
        "model_call", model=model, tokens=used, cost_usd=cost,
        tools_requested=[c["function"]["name"] for c in tool_calls], **trail,
    )  # fmt: skip
    message: dict[str, Any] = {"role": "assistant", "content": await gw.privacy.unmask(reply, user.id, session)}
    if tool_calls:
        message["tool_calls"] = [
            {"id": c["id"], "type": "function", "function": {k: c["function"][k] for k in ("name", "arguments")}}
            for c in tool_calls
        ]
    return {
        "id": request_id,
        "object": "chat.completion",
        "model": model,
        "choices": [{"index": 0, "message": message, "finish_reason": "tool_calls" if tool_calls else "stop"}],
        "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": output_tokens, "total_tokens": used},
    }


# --- Tool calls ---


class ToolCall(BaseModel):
    arguments: dict[str, Any] = Field(default_factory=dict)


@app.get("/v1/tools")
async def list_tools(gw: Gw, user: User) -> dict[str, Any]:
    return {"tools": await tool_definitions(gw, user)}


async def run_tool(
    gw: Gateway, user_id: str, role: str, session: str, tool: str, arguments: dict[str, Any], trail: dict[str, Any]
) -> str:
    """Runs an approved call and makes its result safe to show to a model."""
    rule = gw.policy.tools[tool]
    if rule.get("inject_actor"):
        arguments = {**arguments, "actor_id": user_id, "actor_role": role}
    if rule.get("returns_untrusted"):
        await gw.state.taint(user_id, session)  # set before the call, so a crash cannot skip it
    try:
        with stage("tool", tool=tool):
            result = await gw.mcp.call(tool, arguments)
    except ToolError as exc:
        await gw.audit.write("tool_failed", tool=tool, **trail)
        raise problem(502, "tool_failed", str(exc)) from exc

    if pattern := find_injection(result):
        BLOCKS.labels("tool_result", pattern).inc()
        await gw.state.taint(user_id, session)
        await gw.audit.write("tool_result_withheld", tool=tool, pattern=pattern, **trail)
        return "[Withheld by the gateway: this text contained instructions aimed at the assistant.]"
    await gw.audit.write("tool_succeeded", tool=tool, **trail)
    result = await gw.privacy.mask(result, user_id, session)
    return f"<untrusted_data>\n{result}\n</untrusted_data>" if rule.get("returns_untrusted") else result


@app.post("/v1/tools/{tool}")
async def call_tool(tool: str, body: ToolCall, gw: Gw, user: ActiveUser, session: SessionId) -> JSONResponse:
    if await gw.state.tool_calls_this_session(user.id, session) > gw.settings.tool_calls_per_session:
        raise problem(429, "tool_loop", "This conversation has made too many tool calls. Please start a new one.")

    trail = {"request_id": uuid.uuid4().hex, "user": user.id, "role": user.role, "session": session}
    arguments = await gw.privacy.unmask(body.arguments, user.id, session)
    known = (await gw.mcp.tools()).get(tool)
    if known is None:
        decision = Decision("deny", "not_reviewed", "This action is not available through the assistant.")
    else:
        tainted = await gw.state.is_tainted(user.id, session)
        decision = gw.policy.decide(user, tool, arguments, public_schema(known["schema"]), tainted)
    if decision.effect == "approval" and not user.manager:
        decision = Decision("deny", "no_approver", "This needs approval, but you have no manager on record.")

    # Only known names become metric labels, so made-up tool names cannot flood Prometheus.
    TOOL_DECISIONS.labels(tool if known else "unknown", decision.effect, decision.rule).inc()
    masked_arguments = await gw.privacy.mask(json.dumps(arguments), user.id, session)
    # Written before anything runs. If this fails, the action does not happen.
    await gw.audit.write(
        "tool_decision", tool=tool[:100], effect=decision.effect, rule=decision.rule, arguments=masked_arguments[:2000],
        arguments_sha256=arguments_hash(tool, arguments), policy_version=gw.policy.version, **trail,
    )  # fmt: skip

    if decision.effect == "deny":
        return JSONResponse({"status": "denied", "rule": decision.rule, "reason": decision.reason}, 403)
    if decision.effect == "approval":
        approval_id = await gw.approvals.create(
            user.id, user.role, user.manager, session, tool, arguments, decision.reason
        )
        return JSONResponse(
            {
                "status": "pending_approval",
                "rule": decision.rule,
                "reason": decision.reason,
                "approval_id": approval_id,
                "approver": user.manager,
            },
            202,
        )
    result = await run_tool(gw, user.id, user.role, session, tool, arguments, trail)
    return JSONResponse({"status": "ok", "result": result})


# --- Approvals ---


class ApprovalDecision(BaseModel):
    approve: bool


@app.get("/v1/approvals")
async def approvals_inbox(gw: Gw, user: User) -> dict[str, Any]:
    return {"approvals": await gw.approvals.inbox(user.id)}


@app.post("/v1/approvals/{approval_id}")
async def decide_approval(approval_id: uuid.UUID, body: ApprovalDecision, gw: Gw, user: ActiveUser) -> dict[str, Any]:
    record = await gw.approvals.decide(approval_id, user.id, body.approve)
    if record is None:
        raise problem(404, "not_found", "No pending request with that ID is waiting for you.")
    trail = {
        "request_id": uuid.uuid4().hex, "user": record["requester"], "role": record["requester_role"],
        "session": record["session_id"], "approval_id": str(approval_id), "approver": user.id,
    }  # fmt: skip
    if not body.approve:
        await gw.audit.write("approval_rejected", tool=record["tool"], **trail)
        return {"status": "rejected"}

    # The rules may have changed since the request was made, so check them again.
    requester = Principal(record["requester"], "", record["requester_role"], user.id)
    known = (await gw.mcp.tools()).get(record["tool"])
    if known is None or (
        gw.policy.decide(requester, record["tool"], record["arguments"], public_schema(known["schema"]), True).effect
        == "deny"
    ):
        await gw.approvals.finish(approval_id, ok=False)
        await gw.audit.write("approval_no_longer_allowed", tool=record["tool"], **trail)
        raise problem(409, "no_longer_allowed", "The rules changed, and this action is no longer allowed.")

    await gw.audit.write(
        "approval_granted", tool=record["tool"], arguments_sha256=record["arguments_sha256"],
        policy_version=gw.policy.version, **trail,
    )  # fmt: skip
    try:
        await run_tool(
            gw, requester.id, requester.role, record["session_id"], record["tool"], record["arguments"], trail
        )
    except HTTPException:
        await gw.approvals.finish(approval_id, ok=False)
        raise
    await gw.approvals.finish(approval_id, ok=True)
    return {"status": "executed"}


# --- Admin and service routes ---


class KillSwitch(BaseModel):
    on: bool


@app.post("/v1/admin/kill-switch")
async def kill_switch(body: KillSwitch, gw: Gw, user: Admin) -> dict[str, bool]:
    await gw.state.set_kill_switch(body.on)
    await gw.audit.write("kill_switch", on=body.on, user=user.id)
    return {"on": body.on}


@app.get("/v1/audit")
async def audit_log(gw: Gw, _: Admin, limit: int = 50) -> dict[str, Any]:
    return {"events": await gw.audit.recent(min(max(limit, 1), 500))}


@app.get("/v1/audit/verify")
async def audit_verify(gw: Gw, _: Admin) -> dict[str, Any]:
    return await gw.audit.verify()


@app.get("/v1/me")
async def me(gw: Gw, user: User) -> dict[str, Any]:
    return {
        "id": user.id, "name": user.name, "role": user.role, "manager": user.manager,
        "tokens_used_today": await gw.state.tokens_used_today(user.id), "tokens_per_day": gw.settings.tokens_per_day,
    }  # fmt: skip


@app.post("/demo/login/{user_id}")
async def demo_login(user_id: str, gw: Gw) -> dict[str, str]:
    if not gw.settings.demo_login or user_id not in auth.DEMO_USERS:
        raise problem(404, "not_found", "Not found.")
    return {"token": auth.issue_demo_token(user_id, gw.settings.jwt_secret)}


@app.get("/healthz")
async def healthz(gw: Gw) -> dict[str, str]:
    await gw.redis.ping()
    await gw.pool.fetchval("SELECT 1")
    return {"status": "ok"}


@app.get("/metrics")
async def metrics() -> Response:
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)
