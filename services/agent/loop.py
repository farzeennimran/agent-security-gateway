"""The agent loop: ask the model, run the tools it asks for, repeat until it has an answer."""

import json
from pathlib import Path
from typing import Any, Protocol

MAX_STEPS = 8


class Backend(Protocol):
    """Where the agent sends its requests. In the real app this is always the gateway."""

    async def complete(self, messages: list[dict[str, Any]]) -> dict[str, Any]: ...

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]: ...


class Refused(Exception):
    """The gateway would not process the request."""

    def __init__(self, error: dict[str, Any]):
        super().__init__(error.get("message", "The request was refused."))
        self.error = error


def system_prompt(path: Path, user: dict[str, Any]) -> dict[str, str]:
    text = path.read_text().format(name=user["name"], employee_id=user["id"], role=user["role"])
    return {"role": "system", "content": text}


async def run_turn(backend: Backend, messages: list[dict[str, Any]]) -> tuple[str, list[dict[str, Any]]]:
    """Adds to `messages` as it goes. Returns the final answer and a list of the tool calls made."""
    steps: list[dict[str, Any]] = []
    for _ in range(MAX_STEPS):
        reply = await backend.complete(messages)
        messages.append(reply)
        calls = reply.get("tool_calls") or []
        if not calls:
            return reply.get("content") or "", steps
        for call in calls:
            name = call["function"]["name"]
            try:
                arguments = json.loads(call["function"]["arguments"] or "{}")
                if not isinstance(arguments, dict):
                    raise ValueError
            except ValueError:
                arguments, outcome = {}, {"status": "error", "reason": "The arguments were not valid JSON."}
            else:
                outcome = await backend.call_tool(name, arguments)
            steps.append({"tool": name, "arguments": arguments, **outcome})
            messages.append({"role": "tool", "tool_call_id": call["id"], "content": json.dumps(outcome)})
    return "I couldn't finish this in a reasonable number of steps. Please try a simpler request.", steps
