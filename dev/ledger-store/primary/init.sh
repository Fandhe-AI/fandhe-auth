#!/usr/bin/env bash
# L の初期化（TASK-27）。公式 image の /docker-entrypoint-initdb.d から 1 度だけ呼ばれる。
# TLS・pg_hba.conf・主体・試験用の表・同期の指定を作る。ロール・表の名前は仮称。
set -euo pipefail

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -subj "/CN=localhost" -days 30 \
  -keyout "${PGDATA}/server.key" -out "${PGDATA}/server.crt" >/dev/null 2>&1
chmod 600 "${PGDATA}/server.key"
echo "ssl = on" >> "${PGDATA}/postgresql.conf"

# local の trust はコンテナ内の unix socket だけ（管理の読み返し用）。
cat > "${PGDATA}/pg_hba.conf" <<'HBA'
local all all trust
hostssl replication replicator all scram-sha-256
hostssl all all all scram-sha-256
hostnossl replication all all reject
hostnossl all all all reject
HBA

# パスワードは標準入力で渡す（SQL・引数・ログに平文を載せない）。
mkrole() { # <secret> <createuser の引数...>
  local pw
  pw="$(< "/run/secrets/$1")"
  shift
  printf '%s\n%s\n' "${pw}" "${pw}" | createuser -U postgres -P "$@" >/dev/null
}
createuser -U postgres --no-login store_owner
mkrole ledger_password ledger_appender
mkrole audit_password audit_appender
mkrole replicator_password --replication replicator

# 表は権限の確かめ用の形で、契約の列の案ではない（通し番号の列は置かない）。
psql -U postgres -d postgres -v ON_ERROR_STOP=1 -q <<'SQL'
CREATE SCHEMA store AUTHORIZATION store_owner;
CREATE TABLE store.ledger_records (
  event_id text PRIMARY KEY,
  payload text NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE store.audit_records (LIKE store.ledger_records INCLUDING ALL);
ALTER TABLE store.ledger_records OWNER TO store_owner;
ALTER TABLE store.audit_records OWNER TO store_owner;
GRANT USAGE ON SCHEMA store TO ledger_appender, audit_appender;
GRANT SELECT, INSERT ON store.ledger_records TO ledger_appender;
GRANT SELECT, INSERT ON store.audit_records TO audit_appender;
-- 起動の引数に置くと初期化中の一時サーバーの commit が待つので、最後にここで書く。
ALTER SYSTEM SET synchronous_standby_names = 'ANY 1 (s1, s2)';
SQL
