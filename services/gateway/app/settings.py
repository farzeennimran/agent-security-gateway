"""Settings, read from environment variables once at startup."""

import os
from dataclasses import dataclass, field
from pathlib import Path

MIN_SECRET_LENGTH = 32


def _secret(name: str) -> str:
    value = os.environ.get(name, "")
    if len(value) < MIN_SECRET_LENGTH:
        raise RuntimeError(f"{name} must be set to at least {MIN_SECRET_LENGTH} characters. Run: make env")
    return value


def _bool(name: str, default: bool) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes")


def _int(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


@dataclass(frozen=True)
class Settings:
    jwt_secret: str = field(default_factory=lambda: _secret("JWT_SECRET"), repr=False)
    litellm_key: str = field(default_factory=lambda: _secret("LITELLM_MASTER_KEY"), repr=False)
    mcp_token: str = field(default_factory=lambda: _secret("MCP_TOKEN"), repr=False)
    database_url: str = field(default_factory=lambda: os.environ["GATEWAY_DATABASE_URL"], repr=False)
    redis_url: str = field(default_factory=lambda: os.environ["REDIS_URL"], repr=False)
    litellm_url: str = field(default_factory=lambda: os.environ.get("LITELLM_URL", "http://127.0.0.1:4000"))
    mcp_url: str = field(default_factory=lambda: os.environ.get("MCP_URL", "http://127.0.0.1:9000/mcp"))
    config_dir: Path = field(default_factory=lambda: Path(os.environ.get("CONFIG_DIR", "config")))

    # Demo sign-in hands out tokens for made-up employees. Turn it off when a real login system is used.
    demo_login: bool = field(default_factory=lambda: _bool("DEMO_LOGIN", False))
    # Set to false to run only the pattern checks, for example in tests without a model.
    llm_guardrails: bool = field(default_factory=lambda: _bool("LLM_GUARDRAILS", True))

    allowed_models: tuple[str, ...] = ("helpdesk",)
    max_input_chars: int = field(default_factory=lambda: _int("MAX_INPUT_CHARS", 8000))
    max_output_tokens: int = field(default_factory=lambda: _int("MAX_OUTPUT_TOKENS", 1000))
    requests_per_minute: int = field(default_factory=lambda: _int("REQUESTS_PER_MINUTE", 60))
    tokens_per_day: int = field(default_factory=lambda: _int("TOKENS_PER_USER_PER_DAY", 100_000))
    tokens_per_session: int = field(default_factory=lambda: _int("TOKENS_PER_SESSION", 40_000))
    tool_calls_per_session: int = field(default_factory=lambda: _int("TOOL_CALLS_PER_SESSION", 30))
    approval_ttl_minutes: int = field(default_factory=lambda: _int("APPROVAL_TTL_MINUTES", 60))
    session_ttl_seconds: int = 3600
