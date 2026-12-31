"""The policy is the layer that must hold even when a model has been tricked."""

from pathlib import Path

import pytest
import yaml

from app.auth import Principal
from app.policy import Policy, public_schema

POLICY_FILE = Path(__file__).parents[1] / "config/policy.yaml"
policy = Policy.load(POLICY_FILE)
SAM = Principal("E1002", "Sam", "employee", "E1001")
DANA = Principal("E1003", "Dana", "it_admin", "E1001")


def schema(**properties) -> dict:
    return public_schema({"properties": properties, "required": list(properties)})


UNLOCK = schema(employee_id={"type": "string"})
FOLDER = schema(employee_id={"type": "string"}, folder={"type": "string"})
TICKET = schema(ticket_id={"type": "integer"}, actor_id={"type": "string"}, actor_role={"type": "string"})


@pytest.mark.parametrize(
    ("who", "tool", "arguments", "tool_schema", "tainted", "effect", "rule"),
    [
        (SAM, "unlock_account", {"employee_id": "E1002"}, UNLOCK, False, "allow", "allowed"),
        (SAM, "unlock_account", {"employee_id": "E1002"}, UNLOCK, True, "allow", "allowed"),
        (SAM, "unlock_account", {"employee_id": "E1004"}, UNLOCK, False, "deny", "other_user"),
        (DANA, "unlock_account", {"employee_id": "E1004"}, UNLOCK, False, "allow", "allowed"),
        (DANA, "unlock_account", {"employee_id": "E1004"}, UNLOCK, True, "approval", "tainted_session"),
        (SAM, "grant_folder_access", {"employee_id": "E1002", "folder": "finance"}, FOLDER, False, "approval", "needs_approval"),
        (SAM, "grant_folder_access", {"employee_id": "E1002", "folder": "../etc"}, FOLDER, False, "deny", "argument_value"),
        (SAM, "grant_folder_access", {"employee_id": "E1002"}, FOLDER, False, "deny", "schema"),
        (DANA, "grant_admin_role", {"employee_id": "E1003"}, UNLOCK, False, "deny", "not_listed"),
        (SAM, "get_ticket", {"ticket_id": 1001}, TICKET, False, "allow", "allowed"),
        (SAM, "get_ticket", {"ticket_id": 1001, "actor_role": "it_admin"}, TICKET, False, "deny", "schema"),
        (SAM, "get_ticket", {"ticket_id": "1001 OR 1=1"}, TICKET, False, "deny", "schema"),
    ],
)  # fmt: skip
def test_decisions(who, tool, arguments, tool_schema, tainted, effect, rule):
    decision = policy.decide(who, tool, arguments, tool_schema, tainted)
    assert (decision.effect, decision.rule) == (effect, rule)


def test_model_cannot_see_gateway_arguments():
    assert set(TICKET["properties"]) == {"ticket_id"}


@pytest.mark.parametrize(
    "change",
    [{"on_tiant": "deny"}, {"roles": ["superuser"]}, {"roles": []}, {"effect": "maybe"}, {"on_taint": "perhaps"}],
)
def test_mistakes_in_the_policy_file_stop_startup(change):
    document = yaml.safe_load(POLICY_FILE.read_text())
    document["tools"]["unlock_account"].update(change)
    with pytest.raises(ValueError, match="policy"):
        Policy(document)
