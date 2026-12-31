"""Talks to the MCP server, and only trusts tools whose definition has not changed.

A tool's name, description and schema are all text that the model reads. If a server changed
them after review, it could steer the model. config/tools.lock.json records a hash of each
reviewed tool, and any tool that no longer matches is switched off.
"""

import hashlib
import json
import logging
import time
from pathlib import Path
from typing import Any

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

log = logging.getLogger("gateway.mcp")
_CACHE_SECONDS = 60


class ToolError(Exception):
    pass


def fingerprint(name: str, description: str | None, schema: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps([name, description, schema], sort_keys=True).encode()).hexdigest()


class McpTools:
    def __init__(self, url: str, token: str, lock_file: Path, timeout: float = 15):
        self.url, self.timeout = url, timeout
        self._headers = {"Authorization": f"Bearer {token}"}
        self.lock: dict[str, str] = json.loads(lock_file.read_text())
        self._tools: dict[str, dict[str, Any]] = {}
        self._loaded_at = 0.0

    async def _with_client(self, action):
        async with (
            httpx2.AsyncClient(headers=self._headers, timeout=self.timeout) as http,
            Client(streamable_http_client(self.url, http_client=http)) as client,
        ):
            return await action(client)

    async def tools(self) -> dict[str, dict[str, Any]]:
        if self._tools and time.monotonic() - self._loaded_at < _CACHE_SECONDS:
            return self._tools
        listing = await self._with_client(lambda c: c.list_tools())
        trusted = {}
        for tool in listing.tools:
            if self.lock.get(tool.name) == fingerprint(tool.name, tool.description, tool.input_schema):
                trusted[tool.name] = {"description": tool.description or "", "schema": tool.input_schema}
            else:
                log.error("tool %s is new or has changed since it was reviewed; it is switched off", tool.name)
        self._tools, self._loaded_at = trusted, time.monotonic()
        return trusted

    async def call(self, name: str, arguments: dict[str, Any]) -> str:
        try:
            result = await self._with_client(lambda c: c.call_tool(name, arguments, read_timeout_seconds=self.timeout))
        except Exception as exc:
            log.exception("tool %s failed", name)
            raise ToolError("The tool did not respond.") from exc
        text = "\n".join(block.text for block in result.content if block.type == "text")
        if result.is_error:
            log.error("tool %s returned an error", name)
            raise ToolError("The tool reported an error.")
        return text
