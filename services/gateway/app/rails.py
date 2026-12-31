"""Runs NeMo Guardrails on user messages and on the model's final replies."""

import os

os.environ.setdefault("NEMO_GUARDRAILS_NO_USAGE_STATS", "1")  # NeMo reports usage to NVIDIA by default

import hashlib
import logging
from dataclasses import dataclass
from pathlib import Path

from nemoguardrails import LLMRails, RailsConfig
from nemoguardrails.rails.llm.options import RailStatus, RailType

from .detectors import find_injection, find_output_leak

log = logging.getLogger("gateway.rails")
_LLM_FLOWS = {"self check input", "self check output"}


@dataclass(frozen=True)
class Verdict:
    blocked: bool
    rail: str | None = None
    message: str = ""


class Rails:
    def __init__(self, config_dir: Path, litellm_url: str, litellm_key: str, use_llm: bool):
        config = RailsConfig.from_path(str(config_dir))
        for model in config.models:
            model.parameters = {**model.parameters, "base_url": f"{litellm_url}/v1", "api_key": litellm_key}
        if not use_llm:
            log.warning("LLM guardrails are off: only pattern checks will run.")
            for rail in (config.rails.input, config.rails.output):
                rail.flows = [flow for flow in rail.flows if flow not in _LLM_FLOWS]
        files = b"".join(p.read_bytes() for p in sorted(config_dir.iterdir()) if p.is_file())
        self.version = hashlib.sha256(files + str(use_llm).encode()).hexdigest()[:12]
        self.engine = LLMRails(config)
        self.engine.register_action(self._injection, "detect_injection_patterns")
        self.engine.register_action(self._leak, "detect_output_leaks")

    @staticmethod
    async def _injection(text: str = "") -> bool:
        return find_injection(text) is not None

    @staticmethod
    async def _leak(text: str = "") -> bool:
        return find_output_leak(text) is not None

    async def check_input(self, text: str) -> Verdict:
        return await self._check([{"role": "user", "content": text}], RailType.INPUT, text)

    async def check_output(self, user_text: str, reply: str) -> Verdict:
        messages = [{"role": "user", "content": user_text}, {"role": "assistant", "content": reply}]
        return await self._check(messages, RailType.OUTPUT, reply)

    async def _check(self, messages: list[dict], kind: RailType, original: str) -> Verdict:
        """Anything other than a clear pass counts as blocked, including an error inside a check."""
        try:
            result = await self.engine.check_async(messages, rail_types=[kind])
        except Exception:
            log.exception("guardrail check failed")
            return Verdict(True, "guardrail_error", "The safety check is unavailable, so I can't continue right now.")
        if result.status is RailStatus.PASSED and result.content == original:
            return Verdict(False)
        if result.rail is None:
            return Verdict(True, "guardrail_error", "The safety check is unavailable, so I can't continue right now.")
        return Verdict(True, result.rail, result.content)
