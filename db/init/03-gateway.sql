-- Data owned by the gateway: approvals and the audit log.
CREATE SCHEMA gateway;

CREATE TABLE gateway.approvals (
    id            uuid PRIMARY KEY,
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    requester     text NOT NULL,
    requester_role text NOT NULL,
    approver      text NOT NULL,
    session_id    text NOT NULL,
    tool          text NOT NULL,
    arguments     jsonb NOT NULL,
    arguments_sha256 text NOT NULL,
    reason        text NOT NULL,
    status        text NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'rejected', 'executed', 'failed')),
    decided_at    timestamptz,
    CHECK (requester <> approver)
);
CREATE INDEX approvals_inbox_idx ON gateway.approvals (approver, status);

CREATE TABLE gateway.audit_log (
    id         bigint PRIMARY KEY,
    ts         text  NOT NULL,
    event      jsonb NOT NULL,
    prev_hash  text  NOT NULL,
    hash       text  NOT NULL
);

GRANT USAGE ON SCHEMA gateway TO gateway_app;
GRANT SELECT, INSERT ON gateway.approvals TO gateway_app;
GRANT UPDATE (status, decided_at) ON gateway.approvals TO gateway_app;
-- The gateway can add audit rows and read them, but never change or delete them.
GRANT SELECT, INSERT ON gateway.audit_log TO gateway_app;
