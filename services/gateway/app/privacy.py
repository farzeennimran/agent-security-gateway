"""Masks personal data before it reaches a model, and restores it afterwards.

Presidio finds the data. Each value becomes a placeholder such as <EMAIL_ADDRESS_1>, and the
real value stays in Redis for the length of the session. Secrets are removed for good.
"""

import asyncio
import re
from typing import Any

from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.nlp_engine import NlpEngineProvider

from .detectors import redact_secrets
from .state import State

# Names are left out: the small language model often mistakes product names for people.
ENTITIES = ["EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "US_SSN", "IBAN_CODE", "IP_ADDRESS"]
MIN_SCORE = 0.4
_PLACEHOLDER = re.compile(r"<(?:" + "|".join(ENTITIES) + r")_\d+>")


class Privacy:
    def __init__(self, state: State):
        self.state = state
        engine = NlpEngineProvider(
            nlp_configuration={
                "nlp_engine_name": "spacy",
                "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
            }
        ).create_engine()
        self.analyzer = AnalyzerEngine(nlp_engine=engine, supported_languages=["en"])

    def _find(self, text: str) -> list[tuple[int, int, str]]:
        hits = self.analyzer.analyze(text, language="en", entities=ENTITIES, score_threshold=MIN_SCORE)
        chosen: list[tuple[int, int, str]] = []
        for hit in sorted(hits, key=lambda h: (-h.score, h.start - h.end)):
            if all(hit.end <= start or hit.start >= end for start, end, _ in chosen):
                chosen.append((hit.start, hit.end, hit.entity_type))
        return sorted(chosen)

    async def mask(self, text: str, user: str, session: str) -> str:
        text = redact_secrets(text)
        hits = await asyncio.to_thread(self._find, text)
        for start, end, kind in reversed(hits):
            text = text[:start] + await self.state.placeholder(user, session, kind, text[start:end]) + text[end:]
        return text

    async def unmask(self, value: Any, user: str, session: str) -> Any:
        vault = await self.state.vault(user, session)
        return self._replace(value, vault) if vault else value

    def _replace(self, value: Any, vault: dict[str, str]) -> Any:
        if isinstance(value, str):
            return _PLACEHOLDER.sub(lambda m: vault.get(m.group(), m.group()), value)
        if isinstance(value, dict):
            return {k: self._replace(v, vault) for k, v in value.items()}
        if isinstance(value, list):
            return [self._replace(v, vault) for v in value]
        return value
