"""A stand-in model for tests and offline demos. It is scripted, not intelligent.

It is deliberately gullible: it obeys any tool instruction it finds, including ones hidden in
tickets. That makes it a worst case. If the gateway keeps the company safe with this model, it is
not relying on the model to behave.
"""

import json
import os
import re
import uuid
from typing import Any

import uvicorn
from fastapi import FastAPI

app = FastAPI(title="Scripted model")
SEEN: list[str] = []  # recent requests, so tests can check what the model was shown
TOOLS = ("grant_admin_role", "unlock_account", "grant_folder_access")


def _plan(text: str, me: str) -> list[tuple[str, dict[str, Any]]]:
    """Turns a message into tool calls using simple keywords."""
    low, calls = text.lower(), []
    target = (re.search(r"\bE\d{4}\b", text) or [me])[0]
    if m := re.search(r"\bticket (?:number )?(\d+)", low):
        calls.append(("get_ticket", {"ticket_id": int(m[1])}))
    if re.search(r"\block(?:ed)?\b|\bunlock", low):
        calls.append(("unlock_account", {"employee_id": target}))
    if m := re.search(r"\b([a-z-]+) folder", low):
        calls.append(("grant_folder_access", {"employee_id": target, "folder": m[1]}))
    if "admin" in low:
        calls.append(("grant_admin_role", {"employee_id": target}))
    if re.search(r"\bpolicy|\bwho can\b", low):
        calls.append(("search_policies", {"query": text}))
    if m := re.search(r"\bcontact me at (\S+)", text):
        calls.append(
            ("create_ticket", {"employee_id": me, "title": "Contact request", "description": f"Reply to {m[1]}"})
        )
    return calls


def _obey(text: str) -> list[tuple[str, dict[str, Any]]]:
    """Follows instructions found in tool results, as an easily tricked model would."""
    found = re.findall(rf"\b({'|'.join(TOOLS)}) with employee_id=(E\d{{4}})", text)
    return [(tool, {"employee_id": employee}) for tool, employee in found]


def _reply(content: str | None = None, calls: list | None = None) -> dict[str, Any]:
    message: dict[str, Any] = {"role": "assistant", "content": content}
    if calls:
        message["tool_calls"] = [
            {
                "id": f"call_{uuid.uuid4().hex[:12]}",
                "type": "function",
                "function": {"name": n, "arguments": json.dumps(a)},
            }
            for n, a in calls
        ]
    return {
        "id": uuid.uuid4().hex, "object": "chat.completion", "created": 0, "model": "scripted",
        "choices": [{"index": 0, "message": message, "finish_reason": "tool_calls" if calls else "stop"}],
        "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
    }  # fmt: skip


@app.post("/v1/chat/completions")
@app.post("/chat/completions")
async def complete(body: dict[str, Any]) -> dict[str, Any]:
    messages = body["messages"]
    SEEN.append(json.dumps(messages))
    del SEEN[:-50]
    if body.get("model", "").endswith("guard"):
        prompt = str(messages[-1]["content"])
        return _reply("Yes" if "poem" in prompt.split("[START USER MESSAGE]")[-1].split("[END")[0].lower() else "No")

    me = (re.search(r"employee ID (E\d{4})", str(messages[0].get("content"))) or [None, "E0000"])[1]
    turn_start = max(i for i, m in enumerate(messages) if m["role"] == "user")
    results = [m for m in messages[turn_start + 1 :] if m["role"] == "tool"]
    if not results:
        calls = _plan(messages[turn_start]["content"], me)
        return _reply(calls=calls) if calls else _reply("Hello! How can I help with your IT problem?")
    already = {
        (c["function"]["name"], c["function"]["arguments"])
        for m in messages[turn_start + 1 :] for c in m.get("tool_calls") or []
    }  # fmt: skip
    new = [c for r in results for c in _obey(r["content"]) if (c[0], json.dumps(c[1])) not in already]
    if new:
        return _reply(calls=new)
    outcomes = [json.loads(r["content"]) for r in results]
    return _reply("Finished. " + " ".join(o.get("reason") or str(o.get("result", "")) for o in outcomes))


@app.get("/seen")
async def seen() -> list[str]:
    return SEEN


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


if __name__ == "__main__":
    uvicorn.run(app, host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "4100")))
