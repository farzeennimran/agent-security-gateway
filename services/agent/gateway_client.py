"""The agent's only connection to the outside: the gateway."""

from typing import Any

import httpx

from loop import Refused


class GatewayBackend:
    def __init__(self, http: httpx.AsyncClient, authorization: str, session: str, prompt: str):
        self.http = http
        self.models: set[str] = set()  # which models answered; a fallback shows up here
        self.headers = {"Authorization": authorization, "X-Session-Id": session, "X-Prompt-Version": prompt}

    async def complete(self, messages: list[dict[str, Any]]) -> dict[str, Any]:
        r = await self.http.post(
            "/v1/chat/completions", json={"model": "helpdesk", "messages": messages}, headers=self.headers
        )
        if r.is_error:
            raise Refused(r.json().get("error", {}))
        self.models.add(r.json()["model"])
        return r.json()["choices"][0]["message"]

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        r = await self.http.post(f"/v1/tools/{name}", json={"arguments": arguments}, headers=self.headers)
        data = r.json()
        if "status" in data:  # ok, pending_approval or denied
            return data
        return {"status": "error", "reason": data.get("error", {}).get("message", "The tool failed.")}
