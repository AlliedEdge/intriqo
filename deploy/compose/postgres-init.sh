#!/bin/sh
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\getenv owner_password INTRIQO_DB_OWNER_PASSWORD
\getenv api_password INTRIQO_DB_API_PASSWORD
SELECT 'CREATE ROLE intriqo_runtime NOLOGIN'
    WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'intriqo_runtime') \gexec
SELECT format('CREATE ROLE intriqo_owner LOGIN PASSWORD %L', :'owner_password')
    WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'intriqo_owner') \gexec
SELECT format('CREATE ROLE intriqo_api LOGIN PASSWORD %L IN ROLE intriqo_runtime', :'api_password')
    WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'intriqo_api') \gexec
REVOKE CONNECT, TEMP ON DATABASE intriqo FROM PUBLIC;
GRANT CONNECT ON DATABASE intriqo TO intriqo_owner, intriqo_api;
ALTER DATABASE intriqo OWNER TO intriqo_owner;
ALTER SCHEMA public OWNER TO intriqo_owner;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
SQL
