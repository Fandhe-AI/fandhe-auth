#!/usr/bin/env bash
# S1・S2 の起動（TASK-27）。初回だけ pg_basebackup で作り、以後は同じ PGDATA で再開する。
# STANDBY_NAME は同期の指定と合わせる application_name。
set -euo pipefail

: "${PGDATA:?}" "${STANDBY_NAME:?}"
# primary_conninfo にはパスワードでなく passfile の参照だけを残す。
umask 077
passfile=/tmp/replication.pgpass
printf 'primary:5432:*:replicator:%s\n' "$(< /run/secrets/replicator_password)" > "${passfile}"

if [ ! -s "${PGDATA}/PG_VERSION" ]; then
  pg_basebackup -D "${PGDATA}" -R -X stream \
    -d "host=primary port=5432 user=replicator sslmode=require application_name=${STANDBY_NAME} passfile=${passfile}"
fi
chmod 700 "${PGDATA}"
exec postgres -c max_connections=300
