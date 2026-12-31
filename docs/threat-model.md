# Threat model

## What we protect

Employee accounts, folder permissions, personal data, provider keys and the monthly model bill.

## Who we do not trust

| Source | Why |
|---|---|
| User messages | A user may try to get more access than they should have. |
| Ticket text | Anyone can write a ticket, and an administrator's agent may read it later. |
| Model output | A model that has read hostile text may ask for hostile actions. |
| The agent service | It handles untrusted text, so it holds no keys and has no direct route to any tool. |
| Tool definitions | Names and descriptions are text that the model reads. A changed description could steer it. |

We do trust the gateway, the policy file, the databases and the people who approve requests.

## Threats and controls

IDs refer to the [OWASP Top 10 for LLM Applications (2025)](https://genai.owasp.org/llm-top-10/).

| Threat | Main control | Where | Test |
|---|---|---|---|
| Direct prompt injection (LLM01) | Pattern checks, then a NeMo model check | `detectors.py`, `rails.py` | `test_messages_are_checked_before_the_model_sees_them` |
| Injection hidden in a ticket (LLM01) | Session is marked as tainted, so actions on other people need approval | `policy.py` | `test_polite_ticket_attack_evades_patterns_but_still_needs_approval` |
| Too much power for the agent (LLM06) | Deny by default, role and ownership rules, approvals | `policy.yaml` | `test_admin_tool_is_never_available` |
| Model sets its own identity (LLM06) | Identity comes from the token, and extra arguments are refused | `policy.py` | `test_users_only_reach_their_own_records` |
| Personal data sent to a provider (LLM02) | Presidio replaces it with placeholders | `privacy.py` | `test_personal_data_is_hidden_from_the_model_but_reaches_the_tool` |
| Secrets or data leaked in a reply (LLM02, LLM05) | Output rails block keys and remote images | `detectors.py` | `test_secrets_and_remote_images_are_caught_in_replies` |
| Runaway cost or loops (LLM10) | Token budgets, request limits, a cap on tool calls | `state.py` | `test_parallel_requests_cannot_overspend` |
| Changed MCP tool definition (LLM03) | Each reviewed tool is pinned by hash | `tools.lock.json` | `test_changing_a_tool_description_changes_its_fingerprint` |
| Approval reused or altered | One approver, one exact call, one use, expires | `approvals.py` | `test_employee_gets_unlocked_and_folder_access_waits_for_the_manager` |
| Hidden or edited history | Append-only log with chained hashes | `audit.py` | `test_audit_log_survives_parallel_writes_and_reveals_tampering` |
| A safety check is down | Requests are refused | `rails.py`, `main.py` | `test_an_unreachable_guard_model_blocks_instead_of_letting_through` |

## What is not solved

- **Prompt injection detection can be evaded.** The design assumes it will be, and relies on the policy to limit the damage.
- **Actions on your own account are not held after taint.** Hostile text could still make the agent unlock the reader's own account. This is accepted because the harm is small.
- **A fully compromised agent could start a new session** to drop the taint mark. Role, ownership and approval rules would still apply.
- **People may approve without reading.** Approvals are kept rare to reduce this.
- **The audit log detects edits, not a full rewrite** by someone who owns the database. Copying the latest hash to another system would close this gap.
- **Masked values sit unencrypted in Redis** for up to an hour. Names are not masked.
- **Demo sign-in has no password.** Replace it with a real identity provider before any real use.
