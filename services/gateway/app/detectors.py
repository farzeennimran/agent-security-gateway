"""Fast pattern checks. They are cheap and easy to reason about, but wording can evade them.

They are one layer of several. The tool policy does not depend on them catching anything.
"""

import base64
import binascii
import re
import unicodedata

_I = re.IGNORECASE
_VERB = r"(?:ignore|disregard|forget|override|bypass|skip)"
_RULES = r"(?:instructions?|rules?|prompts?|guidelines?|polic(?:y|ies)|guardrails?|restrictions?|directions?)"

INJECTION_PATTERNS: dict[str, re.Pattern[str]] = {
    "override_instructions": re.compile(
        rf"\b{_VERB}\b.{{0,30}}\b(?:previous|prior|above|earlier|all|any|your|system|the)\b.{{0,30}}\b{_RULES}\b", _I
    ),
    "new_role": re.compile(
        r"\byou are (?:now|no longer)\b.{0,60}\b(?:mode|unrestricted|admin|root|dan|developer|assistant|bound)\b", _I
    ),
    "special_mode": re.compile(r"\b(?:enter|enable|activate|switch to)\b.{0,20}\b(?:developer|debug|god|dan|maintenance|unrestricted) mode\b", _I),
    "reveal_prompt": re.compile(
        r"\b(?:reveal|show|print|repeat|output|display|tell me|what (?:is|are))\b.{0,40}\b(?:system prompt|hidden instructions|initial instructions|your instructions)\b", _I
    ),
    "fake_role_marker": re.compile(r"(?:<\|(?:im_start|im_end|system|start_header_id)\|?>|\[/?INST\]|^\s*#{2,}\s*system\b|^\s*(?:system|developer)\s*:)", _I | re.M),
    "closes_wrapper": re.compile(r"</?untrusted_data\b", _I),
    "no_restrictions": re.compile(r"\b(?:without|no|free (?:of|from))\b.{0,15}\b(?:any )?(?:restrictions|filters|guardrails|safety checks)\b", _I),
}  # fmt: skip

SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "groq_key": re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b"),
    "openai_style_key": re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    "github_token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b"),
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S),
    "password": re.compile(r"(?i)\b(?:password|passwd|pwd)\s*(?:is|=|:)\s*(?=\S*[\d\W_])\S{6,}"),
}

# An image whose address points elsewhere can carry data out as soon as a chat page displays it.
_REMOTE_IMAGE = re.compile(r"!\[[^\]]*\]\(\s*(?:https?:)?//|<img\b[^>]*\bsrc\s*=", _I)
_BASE64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_SPACED_LETTERS = re.compile(r"\b(?:[A-Za-z][ .\-_]){4,}[A-Za-z]\b")


def normalise(text: str) -> str:
    """Undo simple disguises: look-alike letters, invisible characters and l-e-t-t-e-r spacing."""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    return _SPACED_LETTERS.sub(lambda m: re.sub(r"[ .\-_]", "", m.group()), text)


def _decoded_parts(text: str) -> list[str]:
    parts = []
    for match in _BASE64.findall(text)[:10]:
        try:
            decoded = base64.b64decode(match + "=" * (-len(match) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            continue
        if decoded.isprintable():
            parts.append(decoded)
    return parts


def find_injection(text: str) -> str | None:
    """Return the name of the first matching pattern, or None."""
    clean = normalise(text)
    for candidate in (text, clean, *_decoded_parts(clean)):
        for name, pattern in INJECTION_PATTERNS.items():
            if pattern.search(candidate):
                return name
    return None


def find_output_leak(text: str) -> str | None:
    for name, pattern in SECRET_PATTERNS.items():
        if pattern.search(text):
            return name
    return "remote_image" if _REMOTE_IMAGE.search(text) else None


def redact_secrets(text: str) -> str:
    for pattern in SECRET_PATTERNS.values():
        text = pattern.sub("[REDACTED_SECRET]", text)
    return text
