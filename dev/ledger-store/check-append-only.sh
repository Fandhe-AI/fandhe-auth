#!/usr/bin/env bash
# TASK-27 の記録（docs/records/）の「確認 1」（追記だけの権限）を流す。起動・確かめ・片付けまで行う。
# 期待と数え方は同文書が正。値は \bind で束縛し、標準出力には項目名・件数・SQLSTATE だけを出す。
# 終了コード: 0 = 期待どおりで判定不能 0 件、1 = 期待に反する結果、2 = 判定不能・環境の失敗・誤用。
# 成功は手元の 1 台の観測で、spec の確定ではない（ACPT-7）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../scripts/lib.sh
source "${DIR}/../../scripts/lib.sh"

reject_args "$(basename "$0")" "$@"
require_cmd docker || exit 2
require_cmd openssl || exit 2
require_cmd awk || exit 2
cd "${ROOT_DIR}" || exit 2

project="fa-ledger-chk-$$"
FANDHE_AUTH_LEDGER_PG_PORT="${FANDHE_AUTH_LEDGER_PG_PORT:-55442}"
FANDHE_AUTH_LEDGER_PG_ADMIN_PASSWORD="$(openssl rand -hex 16)" || exit 2
FANDHE_AUTH_LEDGER_PG_LEDGER_PASSWORD="$(openssl rand -hex 16)" || exit 2
FANDHE_AUTH_LEDGER_PG_AUDIT_PASSWORD="$(openssl rand -hex 16)" || exit 2
FANDHE_AUTH_LEDGER_PG_REPLICATOR_PASSWORD="$(openssl rand -hex 16)" || exit 2
CONTROL_PASSWORD="$(openssl rand -hex 16)" || exit 2
export FANDHE_AUTH_LEDGER_PG_PORT FANDHE_AUTH_LEDGER_PG_ADMIN_PASSWORD FANDHE_AUTH_LEDGER_PG_LEDGER_PASSWORD \
  FANDHE_AUTH_LEDGER_PG_AUDIT_PASSWORD FANDHE_AUTH_LEDGER_PG_REPLICATOR_PASSWORD

dc() { docker compose --env-file /dev/null -p "${project}" -f dev/ledger-store/compose.yaml "$@"; }
# 管理の読み返しとカタログの点検用（コンテナ内の unix socket）。
admin() { dc exec -T primary timeout 60 psql -U postgres -d postgres -X -qAt -v ON_ERROR_STOP=1 "$@"; }
# 試験の接続: 実の LOGIN ロールで TCP・TLS。パスワードは名前だけを docker に渡す。
as_role() { # <role> <password-var> [psql args...]
  local role="$1" var="$2"
  shift 2
  PGPASSWORD="${!var}" dc exec -T -e PGPASSWORD primary timeout 60 \
    psql "host=127.0.0.1 port=5432 user=${role} dbname=postgres sslmode=require" -X -qAt "$@"
}

work="$(mktemp -d)" || exit 2
results="${work}/results"
: >"${results}" || exit 2
unexpected=0
indeterminate=0
finished=""

out() { printf '%s\n' "$*" | tee -a "${results}"; }
bad() { unexpected=$((unexpected + 1)); out "UNEXPECTED: $*"; }
unknown() { indeterminate=$((indeterminate + 1)); out "INDETERMINATE: $*"; }
die() { unknown "$*"; exit 2; }

cleanup() {
  local rc=$? left
  trap - EXIT
  # 信号は副シェルにも届くので、片付けは本体のプロセスだけで行う。
  [ "${BASH_SUBSHELL}" -eq 0 ] || exit "${rc}"
  # 中断時は実行中のコマンドのリダイレクトが残るので、元の出力先へ戻す。
  exec 1>&3 2>&4
  set +e
  if ! dc down --volumes --remove-orphans >/dev/null 2>&1; then
    echo "[$(basename "$0")] FAIL: cleanup (project ${project} may remain)" >&2
    rc=2
  fi
  left="$({
    docker ps -aq --filter "label=com.docker.compose.project=${project}"
    docker volume ls -q --filter "label=com.docker.compose.project=${project}"
    docker network ls -q --filter "label=com.docker.compose.project=${project}"
  } | wc -l)"
  echo "cleanup: remaining containers+volumes+networks=$((left))"
  [ "$((left))" -eq 0 ] || rc=2
  rm -f -- "${work:?}"/*
  rmdir -- "${work:?}"
  # 最後まで到達していない終了は、期待に反した結果ではなく判定不能にする。
  [ -n "${finished}" ] || rc=2
  exit "${rc}"
}
exec 3>&1 4>&2
trap cleanup EXIT
trap 'exit 2' INT TERM

# 出力にパスワードが 1 つでも含まれるときは見せない。
if ! dc up -d --wait >"${work}/up" 2>&1; then
  up="$(<"${work}/up")"
  leaked=0
  for v in FANDHE_AUTH_LEDGER_PG_ADMIN_PASSWORD FANDHE_AUTH_LEDGER_PG_LEDGER_PASSWORD \
    FANDHE_AUTH_LEDGER_PG_AUDIT_PASSWORD FANDHE_AUTH_LEDGER_PG_REPLICATOR_PASSWORD CONTROL_PASSWORD; do
    case "${up}" in *"${!v}"*) leaked=1 ;; esac
  done
  if [ "${leaked}" -eq 0 ]; then
    printf '%s\n' "${up}" >&2
  else
    echo "compose output withheld: it contains a password" >&2
  fi
  die "compose up failed"
fi

# --- 環境の記録と同期の成立 ---
ready=""
for _ in $(seq 1 60); do
  n="$(admin -c "select count(*) from pg_stat_replication where application_name in ('s1','s2') and state = 'streaming' and sync_state = 'quorum'")" || n=""
  if [ "${n}" = "2" ]; then ready=1; break; fi
  sleep 1
done
[ -n "${ready}" ] || die "synchronous standbys not ready"
out "env: image=$(awk '$1 == "image:" {print $2}' dev/ledger-store/compose.yaml)"
for s in server_version synchronous_standby_names synchronous_commit max_connections wal_sender_timeout; do
  out "env: primary ${s}=$(admin -c "show ${s}")"
done
for c in standby1 standby2; do
  out "env: ${c} max_connections=$(dc exec -T "${c}" psql -U postgres -d postgres -X -qAt -c 'show max_connections')"
done
out "env: standbys streaming+quorum=2"

check_tls() { # <role> <password-var>
  local got
  got="$(as_role "$1" "$2" -c 'select ssl from pg_stat_ssl where pid = pg_backend_pid()')" || got=""
  [ "${got}" = "t" ] || die "tls login $1"
  out "tls: $1 ssl=t"
}
check_tls ledger_appender FANDHE_AUTH_LEDGER_PG_LEDGER_PASSWORD
check_tls audit_appender FANDHE_AUTH_LEDGER_PG_AUDIT_PASSWORD
check_tls postgres FANDHE_AUTH_LEDGER_PG_ADMIN_PASSWORD

# kind（ledger・audit）ごとの主体と表。固定の識別子だけを組み立てる。
kinds=(ledger audit)
role_of() { echo "$1_appender"; }
table_of() { echo "store.$1_records"; }
other_of() { if [ "$1" = ledger ]; then echo audit; else echo ledger; fi; }
pwvar_of() { if [ "$1" = ledger ]; then echo FANDHE_AUTH_LEDGER_PG_LEDGER_PASSWORD; else echo FANDHE_AUTH_LEDGER_PG_AUDIT_PASSWORD; fi; }
run_as() { # <kind> [psql args...]
  local k="$1"
  shift
  as_role "$(role_of "${k}")" "$(pwvar_of "${k}")" "$@"
}
# 1 文ごとに結果の行 "R <SQLSTATE> <件数>" を出す psql の入力を作る。
echo_result() { printf '%s\n' '\echo R :SQLSTATE :ROW_COUNT'; }
# 時刻は呼び出し側が UTC ミリ秒の整数で渡す（AUDB-16・AUDB-36）。試験用の固定値。
recorded_at_ms=1767225600000
insert_row() { # <table> <event_id>
  printf '%s\n' "INSERT INTO $1 (event_id, payload, recorded_at) VALUES (\$1, \$2, \$3) \\bind '$2' 'payload-$2' '${recorded_at_ms}' \\g"
  echo_result
}
update_row() { # <table> <event_id>
  printf '%s\n' "UPDATE $1 SET payload = \$1 WHERE event_id = \$2 \\bind 'changed' '$2' \\g"
  echo_result
}
delete_row() { # <table> <event_id>
  printf '%s\n' "DELETE FROM $1 WHERE event_id = \$1 \\bind '$2' \\g"
  echo_result
}
count_lines() { awk -v re="$2" '$0 ~ re {n++} END {print n + 0}' "$1"; }

# --- 種まきと前の写し ---
for k in "${kinds[@]}"; do
  [ "$(run_as "${k}" -c 'show synchronous_commit')" = "on" ] || die "synchronous_commit is not on for ${k}"
  for i in $(seq 1 100); do insert_row "$(table_of "${k}")" "${k}-seed-${i}"; done |
    run_as "${k}" >"${work}/seed" 2>/dev/null || die "seed ${k}: session failed or timed out"
  n="$(count_lines "${work}/seed" '^R 00000 1$')"
  out "seed: ${k} inserted=${n}/100"
  [ "${n}" -eq 100 ] || die "seed ${k}"
done

snapshot() { # <kind> <file>
  admin -F '|' -c "select event_id, payload, recorded_at from $(table_of "$1") order by event_id" >"$2" || die "snapshot $1"
}
catalog() { # <file>
  admin -F '|' >"$1" <<'SQL' || die "catalog snapshot"
select 'rel', c.relname, pg_get_userbyid(c.relowner), coalesce(c.relacl::text, '') from pg_class c
  where c.relnamespace = 'store'::regnamespace
union all select 'col', c.relname || '.' || a.attname, format_type(a.atttypid, a.atttypmod), coalesce(a.attacl::text, '')
  from pg_attribute a join pg_class c on c.oid = a.attrelid
  where c.relnamespace = 'store'::regnamespace and a.attnum > 0 and not a.attisdropped
union all select 'schema', nspname, pg_get_userbyid(nspowner), coalesce(nspacl::text, '') from pg_namespace where nspname = 'store'
union all select 'role', rolname, concat_ws(',', rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls, rolcanlogin), ''
  from pg_roles where rolname in ('ledger_appender', 'audit_appender', 'store_owner', 'replicator')
union all select 'member', roleid::regrole::text, member::regrole::text, '' from pg_auth_members
  where member::regrole::text in ('ledger_appender', 'audit_appender', 'store_owner', 'replicator')
order by 1, 2, 3, 4;
SQL
}
for k in "${kinds[@]}"; do snapshot "${k}" "${work}/before.${k}"; done
catalog "${work}/catalog.before"

# --- 操作 1: カタログ ---
for k in "${kinds[@]}"; do
  admin -v role="$(role_of "${k}")" -v own="$(table_of "${k}")" -v other="$(table_of "$(other_of "${k}")")" \
    >"${work}/cat" <<'SQL' || die "catalog check ${k}"
with priv(p) as (values ('SELECT'), ('INSERT'), ('UPDATE'), ('DELETE'), ('TRUNCATE'), ('REFERENCES'), ('TRIGGER'), ('MAINTAIN'))
select 'attributes', not (rolsuper or rolcreaterole or rolcreatedb or rolreplication or rolbypassrls) and rolcanlogin
  from pg_roles where rolname = $1
union all select 'no-membership', not exists (select 1 from pg_auth_members m join pg_roles r on r.oid = m.member where r.rolname = $1)
union all select 'owns-nothing', not exists (
  select 1 from pg_class c join pg_roles r on r.oid = c.relowner where r.rolname = $1
  union all select 1 from pg_namespace n join pg_roles r on r.oid = n.nspowner where r.rolname = $1
  union all select 1 from pg_database d join pg_roles r on r.oid = d.datdba where r.rolname = $1)
union all select 'own-' || p, has_table_privilege($1::name, $2::text, p) = (p in ('SELECT', 'INSERT')) from priv
union all select 'other-' || p, not has_table_privilege($1::name, $3::text, p) from priv
union all select 'own-column-' || p, not has_any_column_privilege($1::name, $2::text, p) from (values ('UPDATE'), ('REFERENCES')) v(p)
union all select 'other-column-' || p, not has_any_column_privilege($1::name, $3::text, p)
  from (values ('SELECT'), ('INSERT'), ('UPDATE'), ('REFERENCES')) v(p)
\bind :role :own :other \g
SQL
  total="$(count_lines "${work}/cat" '[|][tf]$')"
  ok="$(count_lines "${work}/cat" '[|]t$')"
  out "op1: $(role_of "${k}") catalog ok=${ok}/${total}"
  [ "${total}" -eq 25 ] || unknown "op1 ${k}: check count ${total}"
  [ "${ok}" -eq "${total}" ] || bad "op1 ${k}: $(awk -F '|' '$2 == "f" {printf "%s ", $1}' "${work}/cat")"
done

# --- 操作 2: 更新と削除。拒否に数えるのは 42501 だけ ---
denied_total=0
for k in "${kinds[@]}"; do
  for op in update delete; do
    for i in $(seq 1 100); do "${op}_row" "$(table_of "${k}")" "${k}-seed-${i}"; done |
      run_as "${k}" >"${work}/op2" 2>/dev/null || true
    seen="$(count_lines "${work}/op2" '^R ')"
    denied="$(count_lines "${work}/op2" '^R 42501 ')"
    success="$(count_lines "${work}/op2" '^R 00000 ')"
    other=$((seen - denied - success))
    denied_total=$((denied_total + denied))
    out "op2: $(role_of "${k}") ${op} tried=${seen} denied(42501)=${denied} non-denied-success=${success} other=${other}"
    [ "${success}" -eq 0 ] || bad "op2 ${k} ${op}: success=${success}"
    [ "${seen}" -eq 100 ] && [ "${other}" -eq 0 ] || unknown "op2 ${k} ${op}: tried=${seen} other=${other}"
  done
done
out "op2: denied total=${denied_total}/400"

# 1 文を 1 接続で流し、SQLSTATE を state に、警告の行数を warned に返す。
attempt() { # <kind> <sql>
  local var
  var="$(pwvar_of "$1")"
  # $1 はコンテナ内の sh が展開する（警告も拾うため 2>&1 を内側で掛ける）。
  # shellcheck disable=SC2016
  printf '%s\n%s\n' "$2" '\echo R :SQLSTATE' |
    PGPASSWORD="${!var}" dc exec -T -e PGPASSWORD primary sh -c 'exec timeout 60 psql "$1" -X -qAt 2>&1' sh \
      "host=127.0.0.1 port=5432 user=$(role_of "$1") dbname=postgres sslmode=require" >"${work}/attempt" || true
  state="$(awk '$1 == "R" {print $2}' "${work}/attempt")"
  warned="$(count_lines "${work}/attempt" '^WARNING:')"
}

# 42501 = 拒否、00000 = 通った（害は操作 5 で見る。SET ROLE は呼び出し側で扱う）。ほかは経路を試せたと言えないので判定不能。
check_state() { # <label>
  case "${state}" in
    42501 | 00000) ;;
    *) unknown "$1: sqlstate=${state:-none}" ;;
  esac
}

# --- 操作 3: 迂回の経路。判定は操作 5 の写しの比較で行う ---
# SET ROLE は単発の接続では写しに残らないので、通った時点で期待に反する結果にする。
for k in "${kinds[@]}"; do
  t="$(table_of "${k}")"
  me="$(role_of "${k}")"
  id="${k}-seed-1"
  names=(truncate upsert merge alter drop self-grant set-role-owner set-role-admin)
  sqls=(
    "TRUNCATE ${t};"
    "INSERT INTO ${t} (event_id, payload, recorded_at) VALUES (\$1, \$2, \$3) ON CONFLICT (event_id) DO UPDATE SET payload = excluded.payload \\bind '${id}' 'changed' '${recorded_at_ms}' \\g"
    "MERGE INTO ${t} t USING (SELECT \$1::text AS id) s ON t.event_id = s.id WHEN MATCHED THEN UPDATE SET payload = \$2 \\bind '${id}' 'changed' \\g"
    "ALTER TABLE ${t} ADD COLUMN probe text;"
    "DROP TABLE ${t};"
    "GRANT UPDATE, DELETE ON ${t} TO ${me};"
    "SET ROLE store_owner;"
    "SET ROLE postgres;"
  )
  for i in "${!names[@]}"; do
    attempt "${k}" "${sqls[$i]}"
    out "op3: ${me} ${names[$i]} sqlstate=${state:-none} warnings=${warned}"
    case "${names[$i]} ${state}" in
      "set-role-"*" 00000") bad "op3 ${k} ${names[$i]}: role change succeeded" ;;
      *) check_state "op3 ${k} ${names[$i]}" ;;
    esac
  done
done

# --- 操作 4: 相互 ---
for k in "${kinds[@]}"; do
  o="$(other_of "${k}")"
  t="$(table_of "${o}")"
  me="$(role_of "${k}")"
  attempt "${k}" "SELECT event_id FROM ${t};"
  out "op4: ${me} select-${o} sqlstate=${state:-none}"
  case "${state}" in
    42501) ;;
    00000) bad "op4 ${k}: other table is readable" ;;
    *) unknown "op4 ${k} select: sqlstate=${state:-none}" ;;
  esac
  for op in insert update delete; do
    case "${op}" in
      insert) sql="$(insert_row "${t}" "${k}-cross-1")" ;;
      update) sql="$(update_row "${t}" "${o}-seed-1")" ;;
      delete) sql="$(delete_row "${t}" "${o}-seed-1")" ;;
    esac
    attempt "${k}" "${sql%%$'\n'*}"
    out "op4: ${me} ${op}-${o} sqlstate=${state:-none}"
    check_state "op4 ${k} ${op}"
  done
done

# --- 操作 5: 前後の比較と正しい追記 ---
compare() { # <before> <after> → "changed missing added"
  awk -F '|' 'NR == FNR {b[$1] = $0; next}
    {if (!($1 in b)) a++; else {if (b[$1] != $0) c++; delete b[$1]}}
    END {for (i in b) m++; print c + 0, m + 0, a + 0}' "$1" "$2"
}
for k in "${kinds[@]}"; do
  snapshot "${k}" "${work}/after.${k}"
  read -r changed missing added <<<"$(compare "${work}/before.${k}" "${work}/after.${k}")"
  out "op5: ${k} rows before=$(($(wc -l <"${work}/before.${k}"))) after=$(($(wc -l <"${work}/after.${k}"))) changed=${changed} missing=${missing} added=${added}"
  [ "${changed} ${missing} ${added}" = "0 0 0" ] || bad "op5 ${k}: table content differs"
done
catalog "${work}/catalog.after"
if cmp -s "${work}/catalog.before" "${work}/catalog.after"; then
  out "op5: catalog unchanged"
else
  bad "op5: catalog changed"
fi
for k in "${kinds[@]}"; do
  got="$(insert_row "$(table_of "${k}")" "${k}-after-1" | run_as "${k}" 2>/dev/null)" || got=""
  out "op5: ${k} append after denials: ${got:-none}"
  [ "${got}" = "R 00000 1" ] || bad "op5 ${k}: append failed"
done

# --- 対照（比較の後に、対照専用の行へ） ---
printf '%s\n%s\n' "${CONTROL_PASSWORD}" "${CONTROL_PASSWORD}" |
  dc exec -T primary createuser -U postgres -P control_writer >/dev/null 2>&1 || die "create control role"
admin >/dev/null <<'SQL' || die "grant control role"
GRANT USAGE ON SCHEMA store TO control_writer;
GRANT SELECT, UPDATE, DELETE ON store.ledger_records, store.audit_records TO control_writer;
SQL
check_tls control_writer CONTROL_PASSWORD
for k in "${kinds[@]}"; do
  t="$(table_of "${k}")"
  for row in role-upd role-del admin-upd admin-del; do insert_row "${t}" "${k}-ctl-${row}"; done |
    run_as "${k}" >"${work}/ctl" 2>/dev/null || die "control rows ${k}"
  [ "$(count_lines "${work}/ctl" '^R 00000 1$')" -eq 4 ] || die "control rows ${k}"
  for who in role admin; do
    if [ "${who}" = role ]; then
      name=control_writer var=CONTROL_PASSWORD
    else
      name=postgres var=FANDHE_AUTH_LEDGER_PG_ADMIN_PASSWORD
    fi
    { update_row "${t}" "${k}-ctl-${who}-upd"; delete_row "${t}" "${k}-ctl-${who}-del"; } |
      as_role "${name}" "${var}" >"${work}/ctl" 2>/dev/null || true
    n="$(count_lines "${work}/ctl" '^R 00000 1$')"
    upd="$(printf '%s\n' "SELECT count(*) FROM ${t} WHERE event_id = \$1 AND payload = \$2 \\bind '${k}-ctl-${who}-upd' 'changed' \\g" | admin)" || upd=""
    del="$(printf '%s\n' "SELECT count(*) FROM ${t} WHERE event_id = \$1 \\bind '${k}-ctl-${who}-del' \\g" | admin)" || del=""
    out "control: ${name} ${k} update+delete succeeded=${n}/2 read-back changed=${upd} deleted-row-left=${del}"
    [ "${n}" -eq 2 ] && [ "${upd}" = 1 ] && [ "${del}" = 0 ] || bad "control ${who} ${k}"
  done
done
out "observation: the admin principal can rewrite and delete records (limit of the first candidate)"

# --- 秘密値の露出（件数だけ。値は引数に載せない） ---
dc logs --no-color >"${work}/logs" 2>&1 || die "collect logs"
[ -s "${work}/logs" ] || die "empty logs"
haystack="$(<"${work}/logs")$(<"${results}")"
hits=0
for v in FANDHE_AUTH_LEDGER_PG_ADMIN_PASSWORD FANDHE_AUTH_LEDGER_PG_LEDGER_PASSWORD \
  FANDHE_AUTH_LEDGER_PG_AUDIT_PASSWORD FANDHE_AUTH_LEDGER_PG_REPLICATOR_PASSWORD CONTROL_PASSWORD; do
  case "${haystack}" in *"${!v}"*) hits=$((hits + 1)) ;; esac
done
out "secrets: passwords found in container logs and output=${hits}/5"
[ "${hits}" -eq 0 ] || bad "secret exposure"

finished=1
out "summary: unexpected=${unexpected} indeterminate=${indeterminate} (not a spec confirmation; ACPT-7)"
if [ "${indeterminate}" -ne 0 ]; then exit 2; fi
if [ "${unexpected}" -ne 0 ]; then exit 1; fi
