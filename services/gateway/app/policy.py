"""Decides whether a tool call may run.

This is plain, predictable code with no AI in it. It is the layer that still holds when a
model has been tricked, so it never relies on anything the model says about itself.
"""

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import jsonschema
import yaml

from .auth import ROLES, Principal

Effect = Literal["allow", "approval", "deny"]
ACTOR_ARGS = ("actor_id", "actor_role")
_KNOWN_KEYS = {
    "roles", "effect", "subject_arg", "cross_subject_roles", "on_taint", "inject_actor", "returns_untrusted", "args",
}  # fmt: skip


@dataclass(frozen=True)
class Decision:
    effect: Effect
    rule: str
    reason: str


class Policy:
    def __init__(self, document: dict[str, Any]):
        self.version: str = document["version"]
        self.tools: dict[str, dict[str, Any]] = document["tools"]
        for name, rule in self.tools.items():
            self._validate(name, rule)

    @classmethod
    def load(cls, path: Path) -> "Policy":
        return cls(yaml.safe_load(path.read_text()))

    @staticmethod
    def _validate(name: str, rule: dict[str, Any]) -> None:
        """Refuse to start on a typo, because a misspelled rule would silently protect nothing."""
        if unknown := set(rule) - _KNOWN_KEYS:
            raise ValueError(f"policy: {name} has unknown keys {sorted(unknown)}")
        roles = [*rule.get("roles", []), *rule.get("cross_subject_roles", [])]
        if not rule.get("roles") or set(roles) - set(ROLES):
            raise ValueError(f"policy: {name} needs a list of valid roles")
        if rule.get("effect", "allow") not in ("allow", "approval"):
            raise ValueError(f"policy: {name} has an invalid effect")
        if rule.get("on_taint", "allow") not in ("allow", "approval", "deny"):
            raise ValueError(f"policy: {name} has an invalid on_taint")
        for pattern in rule.get("args", {}).values():
            re.compile(pattern)

    def visible_to(self, role: str) -> set[str]:
        return {name for name, rule in self.tools.items() if role in rule["roles"]}

    def decide(
        self, user: Principal, tool: str, arguments: dict[str, Any], schema: dict[str, Any], tainted: bool
    ) -> Decision:
        rule = self.tools.get(tool)
        if rule is None:
            return Decision("deny", "not_listed", "This action is not available through the assistant.")
        if user.role not in rule["roles"]:
            return Decision("deny", "role", "Your role does not allow this action.")

        # Extra arguments are refused, which also stops the model from setting actor_id itself.
        try:
            jsonschema.validate(arguments, {**schema, "additionalProperties": False})
        except jsonschema.ValidationError as exc:
            return Decision("deny", "schema", f"The arguments are not valid: {exc.message[:200]}")
        for arg, pattern in rule.get("args", {}).items():
            if arg in arguments and not re.fullmatch(pattern, str(arguments[arg])):
                return Decision("deny", "argument_value", f"The value of '{arg}' is not allowed.")

        subject_arg = rule.get("subject_arg")
        someone_else = bool(subject_arg) and arguments.get(subject_arg) != user.id
        if someone_else and user.role not in rule.get("cross_subject_roles", []):
            return Decision("deny", "other_user", "You can only do this for your own account.")

        if tainted and someone_else:
            on_taint = rule.get("on_taint", "allow")
            if on_taint == "deny":
                return Decision("deny", "tainted_session", "Not allowed after reading text written by others.")
            if on_taint == "approval":
                return Decision(
                    "approval",
                    "tainted_session",
                    "This conversation has read text written by someone else, so a person must approve this action.",
                )
        if rule.get("effect") == "approval":
            return Decision("approval", "needs_approval", "This action needs a manager's approval.")
        return Decision("allow", "allowed", "Allowed by policy.")


def public_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """The tool's schema as the model sees it, without the arguments that the gateway fills in."""
    properties = {k: v for k, v in schema.get("properties", {}).items() if k not in ACTOR_ARGS}
    required = [r for r in schema.get("required", []) if r not in ACTOR_ARGS]
    return {"type": "object", "properties": properties, "required": required, "additionalProperties": False}
