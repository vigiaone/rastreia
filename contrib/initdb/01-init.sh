#!/bin/sh
# Runs once, as the Postgres superuser, on an empty data dir (docker-entrypoint-initdb.d).
# rastreia owns its database and runs its own migrations at start (panel and worker).
set -e
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" \
  -v pass="$RASTREIA_DB_PASSWORD" <<'SQL'
CREATE ROLE rastreia LOGIN PASSWORD :'pass';
CREATE DATABASE rastreia OWNER rastreia;
SQL
