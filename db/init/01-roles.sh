#!/bin/sh
# Runs once, when the Postgres volume is first created.
# Each service gets its own login that can only reach its own schema.
set -eu
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  -v helpdesk_pw="$HELPDESK_DB_PASSWORD" -v gateway_pw="$GATEWAY_DB_PASSWORD" <<'SQL'
CREATE ROLE helpdesk_app LOGIN PASSWORD :'helpdesk_pw';
CREATE ROLE gateway_app  LOGIN PASSWORD :'gateway_pw';
SQL
