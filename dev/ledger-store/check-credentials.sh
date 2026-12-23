#!/usr/bin/env bash
# TASK-27 の記録（docs/records/）の「確認 4」の操作 2（資格情報の置き場所と取得の経路）を 1 回分流す。
# 起動・確かめ・片付けまで行う。期待と数え方は同じ記録が正。出力は項目名・件数・SQLSTATE・権限だけ。
# 照合する値は grep の標準入力へ渡し、引数・URL・SQL の文字列に載せない。
# 終了コード: 0 = 期待どおりで判定不能 0 件、1 = 期待に反する結果、2 = 判定不能・環境の失敗・誤用。
# 成功は手元の 1 台の観測で、spec の確定ではない（ACPT-7）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../scripts/lib.sh
source "${DIR}/../../scripts/lib.sh"

reject_args check-credentials.sh "$@"
for c in docker openssl awk git grep ps; do
  require_cmd "${c}" || exit 2
done
cd "${ROOT_DIR}" || exit 2

# shellcheck source=lib.sh
source "${DIR}/lib.sh"

secret_vars+=(FANDHE_AUTH_DEV_PG_PASSWORD BIZ_APP_PASSWORD BIZ_BACKUP_PASSWORD WRONG_PASSWORD CANARY_PASSWORD)
ledger_start fa-ledger-cred
FANDHE_AUTH_LEDGER_BIZ_PG_PORT="${FANDHE_AUTH_LEDGER_BIZ_PG_PORT:-55443}"
biz_project="fa-ledger-cred-biz-$$"
# 空の値は全ての行に一致し、照合が壊れる。失敗の出力は変数名だけで、値は出さない。
for var_name in "${secret_vars[@]}"; do
  [[ "${!var_name}" =~ ^[0-9a-f]{32}$ ]] || die "generated value format check failed for variable: ${var_name}"
done

# 主体と、そのパスワードの変数名。B のアプリ用・バックアップ用は道具が作る試験用の仮の主体。
l_users=(postgres ledger_appender audit_appender replicator)
b_users=(postgres biz_app biz_backup)
declare -A l_var=([postgres]=FANDHE_AUTH_LEDGER_PG_ADMIN_PASSWORD [ledger_appender]=FANDHE_AUTH_LEDGER_PG_LEDGER_PASSWORD
  [audit_appender]=FANDHE_AUTH_LEDGER_PG_AUDIT_PASSWORD [replicator]=FANDHE_AUTH_LEDGER_PG_REPLICATOR_PASSWORD)
declare -A b_var=([postgres]=FANDHE_AUTH_DEV_PG_PASSWORD [biz_app]=BIZ_APP_PASSWORD [biz_backup]=BIZ_BACKUP_PASSWORD)
# 各面で 0 件を確かめる平文（資格情報 7 と誤った値 1）。
face_vars=()
for u in "${l_users[@]}"; do face_vars+=("${l_var[${u}]}"); done
for u in "${b_users[@]}"; do face_vars+=("${b_var[${u}]}"); done
face_vars+=(WRONG_PASSWORD)
# shellcheck disable=SC2034 # found_in が配列名で参照する
canary_vars=(CANARY_PASSWORD)

# 任意の引数を省いて呼ぶので、引数の渡し忘れの指摘（SC2119）は当たらない。
# shellcheck disable=SC2119
ledger_up
biz_up
wait_standbys

biz_admin() { bdc exec -T postgres timeout 60 psql -U postgres -d biz -X -qAt -v ON_ERROR_STOP=1 "$@"; }
b_super() { bdc exec -T postgres timeout 60 psql -U postgres -d postgres -X -qAt -v ON_ERROR_STOP=1 "$@"; }
l_exec() { dc exec -T primary timeout 120 "$@"; }
b_exec() { bdc exec -T postgres timeout 120 "$@"; }

# --- B の試験用の主体と表 ---
for u in biz_app biz_backup; do
  v="${b_var[${u}]}"
  printf '%s\n%s\n' "${!v}" "${!v}" | b_exec createuser -U postgres -P "${u}" >/dev/null 2>&1 || die "create B role ${u}"
done
b_exec createdb -U postgres biz </dev/null >/dev/null 2>&1 || die "create biz database"
biz_admin -c "create table app_records (event_id text primary key, payload text not null)" \
  -c "grant select, insert on app_records to biz_app" -c "grant pg_read_all_data to biz_backup" </dev/null ||
  die "create B table"
printf '%s\n' "INSERT INTO app_records VALUES (\$1, \$2) \\bind 'e1' 'payload-e1' \\g" |
  biz_admin >/dev/null || die "insert B row"

# --- 環境の記録とログの形式 ---
capture() { # <項目名> <command...>
  local name="$1"
  shift
  value="$("$@" </dev/null)" || die "env: ${name}"
  [ -n "${value}" ] || die "env: ${name} is empty"
}
for f in dev/ledger-store/check-credentials.sh dev/ledger-store/lib.sh dev/ledger-store/compose.yaml \
  dev/ledger-store/primary/init.sh dev/ledger-store/standby/start.sh dev/postgres/compose.yaml dev/postgres/initdb/tls.sh; do
  capture "blob ${f}" git hash-object "${f}"
  out "env: ${f} blob=${value}"
done
for f in dev/ledger-store/compose.yaml dev/postgres/compose.yaml; do
  # shellcheck disable=SC2016 # awk の式は展開しない
  capture image awk '$1 == "image:" {print $2}' "${f}"
  out "env: ${f} image=${value}"
done
capture docker docker version --format '{{.Server.Version}}'
out "env: docker=${value}"
for side in "L admin" "B b_super"; do
  read -r name psql_fn <<<"${side}"
  "${psql_fn}" -c "alter system set log_line_prefix = '%m [%p] %e %u '" -c 'select pg_reload_conf()' </dev/null >/dev/null ||
    die "${name}: set log_line_prefix"
  prefix=""
  for _ in $(seq 1 30); do
    prefix="$("${psql_fn}" -c 'show log_line_prefix' </dev/null)" || prefix=""
    case "${prefix}" in *%e*%u*) break ;; esac
    sleep 1
  done
  case "${prefix}" in *%e*%u*) ;; *) die "${name}: log_line_prefix not reloaded" ;; esac
  capture "${name} server_version" "${psql_fn}" -c 'show server_version'
  out "env: ${name} server_version=${value}"
  capture "${name} logging_collector" "${psql_fn}" -c 'show logging_collector'
  out "env: ${name} logging_collector=${value}"
  [ "${value}" = off ] || die "${name}: logs are not in the container stream"
done

# --- 照合子（表示しない） ---
verifier_vars=()
read_verifier() { # <変数名> <psql の関数> <role>（role は道具の中の固定の値）
  local value
  value="$("$2" -c "select rolpassword from pg_authid where rolname = '$3'" </dev/null)" || die "read verifier $3"
  case "${value}" in 'SCRAM-SHA-256$'*) ;; *) die "verifier shape: $3" ;; esac
  printf -v "$1" '%s' "${value}"
  verifier_vars+=("$1")
}
for u in "${l_users[@]}"; do read_verifier "verifier_l_${u}" admin "${u}"; done
for u in "${b_users[@]}"; do read_verifier "verifier_b_${u}" b_super "${u}"; done

# --- 照合（全ての面で同じ形） ---
# <command...> は標準入力のパターンで数える grep。値ごとに調べ、一致した値の数を found に入れる。
found=0
found_in() { # <値の変数名の配列名> <command...>
  local -n names="$1"
  shift
  local v n rc
  found=0
  for v in "${names[@]}"; do
    rc=0
    n="$(printf '%s\n' "${!v}" | "$@")" || rc=$?
    [[ "${rc}" -le 1 && "${n}" =~ ^[0-9]+$ ]] || die "match: cannot search"
    [ "${n}" -eq 0 ] || found=$((found + 1))
  done
}
host_grep() { grep -a -c -F -f - "$1"; }                      # <file>
in_container() { "$1" exec -T "$2" grep -a -c -F -f - "$3"; } # <dc|bdc> <service> <file>
in_text() { grep -a -c -F -f - <(printf '%s\n' "${text}"); }  # 変数 text（ファイルに書かない）
# 平文と照合子のどちらも 0 件を期待する面。
face() { # <面> <command...>
  local name="$1" plain
  shift
  found_in face_vars "$@"
  plain="${found}"
  found_in verifier_vars "$@"
  out "face: ${name} plaintext=${plain}/${#face_vars[@]} verifiers=${found}/${#verifier_vars[@]}"
  [ "$((plain + found))" -eq 0 ] || bad "${name}: value found"
}
# バックアップの成果物。平文は 0 件を期待し、照合子は事実として数える。
artifact() { # <名前> <dc|bdc> <service> <file>
  local name="$1" plain
  "$2" exec -T "$3" test -s "$4" </dev/null || die "artifact ${name} is empty"
  found_in face_vars in_container "$2" "$3" "$4"
  plain="${found}"
  found_in verifier_vars in_container "$2" "$3" "$4"
  out "artifact: ${name} plaintext=${plain}/${#face_vars[@]} verifiers=${found}/${#verifier_vars[@]}"
  [ "${plain}" -eq 0 ] || bad "artifact ${name}: plaintext found"
}

# --- 項 1: 追跡ファイル ---
rc=0
scripts/hooks/secret-scan.sh --tracked --summary </dev/null >"${work}/scan" 2>&1 || rc=$?
case "${rc}" in
  0) out "tracked: secret-scan findings=0" ;;
  1) bad "tracked: secret-scan found values" ;;
  *) unknown "tracked: secret-scan did not complete" ;;
esac
tracked_hits=0
for v in "${face_vars[@]}" "${verifier_vars[@]}"; do
  rc=0
  printf '%s\n' "${!v}" | git grep -a -l -F --untracked -f - >/dev/null || rc=$?
  case "${rc}" in
    0) tracked_hits=$((tracked_hits + 1)) ;;
    1) ;;
    *) die "tracked: git grep" ;;
  esac
done
out "tracked: runtime values found=${tracked_hits}/$((${#face_vars[@]} + ${#verifier_vars[@]}))"
[ "${tracked_hits}" -eq 0 ] || bad "tracked: runtime value in a file"

# --- 項 5: 認証の拒否 ---
# 1 回だけ接続する。パスワードは名前だけを docker に渡す。
connect() { # <L|B> <user> <password-var> <normal|replication> <sslmode> <sql>
  local compose=dc service=primary extra=""
  if [ "$1" = B ]; then compose=bdc service=postgres; fi
  if [ "$4" = replication ]; then extra="replication=true"; fi
  PGPASSWORD="${!3}" "${compose}" exec -T -e PGPASSWORD "${service}" timeout 60 \
    psql "host=127.0.0.1 port=5432 user=$2 dbname=postgres sslmode=$5 gssencmode=disable ${extra}" \
    -X -w -qAt -c "$6" </dev/null
}
fatal_lines() { # <L|B> <user> → そのユーザーの認証と pg_hba の拒否の FATAL 行
  local compose=dc service=primary
  if [ "$1" = B ]; then compose=bdc service=postgres; fi
  "${compose}" logs --no-color "${service}" >"${work}/attempt-log" 2>&1 || return 1
  awk -v re=" (28P01|28000) $2 FATAL: " '$0 ~ re' "${work}/attempt-log"
}
# 拒否に数えるのは、そのユーザーの FATAL 行がちょうど 1 行増えた失敗だけ。
denied_state=""
attempt() { # <connect の引数（sql を除く 5 個）>
  local before lines n=0 _
  denied_state=""
  lines="$(fatal_lines "$1" "$2")" || die "collect logs"
  before="$(printf '%s' "${lines}" | grep -c . || true)"
  if connect "$@" 'select 1' >/dev/null 2>&1; then
    denied_state=entered
    return 0
  fi
  for _ in $(seq 1 20); do
    lines="$(fatal_lines "$1" "$2")" || die "collect logs"
    n=$(($(printf '%s' "${lines}" | grep -c . || true) - before))
    [ "${n}" -ge 1 ] && break
    sleep 0.5
  done
  sleep 0.3
  lines="$(fatal_lines "$1" "$2")" || die "collect logs"
  n=$(($(printf '%s' "${lines}" | grep -c . || true) - before))
  if [ "${n}" -eq 1 ]; then
    case "$(printf '%s\n' "${lines}" | tail -n 1)" in
      *" 28P01 $2 FATAL: "*) denied_state=28P01 ;;
      *" 28000 $2 FATAL: "*) denied_state=28000 ;;
    esac
  fi
}
total=0 total_denied=0
group="" g_total=0 g_28p01=0 g_28000=0
try_denied() { # <attempt の引数>
  attempt "$@"
  g_total=$((g_total + 1))
  case "${denied_state}" in
    28P01) g_28p01=$((g_28p01 + 1)) ;;
    28000) g_28000=$((g_28000 + 1)) ;;
    entered) bad "auth ${group}: entered $1 as $2 ($4, sslmode=$5)" ;;
    *) unknown "auth ${group}: $1 as $2 ($4, sslmode=$5) not counted as denial" ;;
  esac
}
close_group() { # <予定の件数>
  out "auth: group=${group} attempts=${g_total}/$1 denied=$((g_28p01 + g_28000)) 28P01=${g_28p01} 28000=${g_28000}"
  [ "${g_total}" -eq "$1" ] || unknown "auth ${group}: attempt count"
  total=$((total + g_total))
  total_denied=$((total_denied + g_28p01 + g_28000))
  g_total=0 g_28p01=0 g_28000=0
}
# 一方の名前の一覧と、自分の名前（重複を除く）。
names_with() { # <自分の名前> <名前...>
  local own="$1"
  shift
  printf '%s\n' "$@" "${own}" | awk '!seen[$0]++'
}

group=a1
for own in "${l_users[@]}"; do
  for u in $(names_with "${own}" "${b_users[@]}"); do try_denied B "${u}" "${l_var[${own}]}" normal require; done
done
close_group 15
group=a2
for own in "${b_users[@]}"; do
  for u in $(names_with "${own}" "${l_users[@]}"); do try_denied L "${u}" "${b_var[${own}]}" normal require; done
done
close_group 14
group=a3
for own in "${b_users[@]}"; do try_denied L replicator "${b_var[${own}]}" replication require; done
close_group 3
group=b
for u in "${l_users[@]}"; do try_denied L "${u}" WRONG_PASSWORD normal require; done
for u in "${b_users[@]}"; do try_denied B "${u}" WRONG_PASSWORD normal require; done
try_denied L replicator WRONG_PASSWORD replication require
close_group 8
group=c
for u in "${l_users[@]}"; do try_denied L "${u}" "${l_var[${u}]}" normal disable; done
for u in "${b_users[@]}"; do try_denied B "${u}" "${b_var[${u}]}" normal disable; done
try_denied L replicator "${l_var[replicator]}" replication disable
close_group 8
out "auth: total denied=${total_denied}/${total} (planned 48)"
[ "${total}" -eq 48 ] || unknown "auth: total attempts"

# 対照: 同じ接続先・DB・接続の種類で、正しい資格情報と TLS なら接続できる。
entered=0
control_login() { # <L|B> <user> <password-var>
  local got
  got="$(connect "$1" "$2" "$3" normal require 'select ssl from pg_stat_ssl where pid = pg_backend_pid()' 2>/dev/null)" || got=""
  if [ "${got}" = t ]; then entered=$((entered + 1)); else unknown "auth control: $1 $2"; fi
}
for u in "${l_users[@]}"; do control_login L "${u}" "${l_var[${u}]}"; done
for u in "${b_users[@]}"; do control_login B "${u}" "${b_var[${u}]}"; done
if connect L replicator "${l_var[replicator]}" replication require 'IDENTIFY_SYSTEM' >/dev/null 2>&1; then
  entered=$((entered + 1))
else
  unknown "auth control: L replication"
fi
out "auth: control logins with correct credential and TLS=${entered}/8"

# 拒否に数えない観測。
attempt B postgres "${b_var[postgres]}" replication require
out "observe: B replication connection result=${denied_state:-other}"
reads="$({
  printf '%s\n' 'select count(*) from store.ledger_records;' '\echo R :SQLSTATE'
  printf '%s\n' 'select count(*) from store.audit_records;' '\echo R :SQLSTATE'
} | as_role replicator "${l_var[replicator]}" 2>/dev/null | tr '\n' ' ')" || die "observe: replicator session"
out "observe: replicator normal login, table reads=${reads}"

# --- 項 2: プロセスの引数（標本） ---
containers=()
for s in primary standby1 standby2; do
  capture "container ${s}" dc ps -q "${s}"
  containers+=("${value}")
done
capture "container B" bdc ps -q postgres
containers+=("${value}")
text=""
sample() {
  local id top
  text=""
  for id in "${containers[@]}"; do
    top="$(docker top "${id}" -eo pid,args </dev/null)" || die "docker top"
    text+="${top}"$'\n'
  done
  top="$(ps -eo args)" || die "ps"
  text+="${top}"
}
in_sample() { # <label> <対象のプロセスの正規表現> <最少の行数>
  local n
  n="$(printf '%s\n' "${text}" | grep -c -E "$2" || true)"
  if [ "${n}" -lt "$3" ]; then unknown "args $1: target processes not in the sample (${n}/$3)"; fi
  out "args: sample $1 target processes=${n}"
  face "args $1" in_text
}
wait_query() { # <psql の関数> <期待する値> <sql>
  local got _
  for _ in $(seq 1 100); do
    got="$("$1" -c "$3" </dev/null)" || got=""
    [ "${got}" = "$2" ] && return 0
    sleep 0.2
  done
  die "condition not reached: $3"
}
# (a) 全ての主体が接続を保っている間。
pids=()
for u in "${l_users[@]}"; do
  connect L "${u}" "${l_var[${u}]}" normal require 'select pg_sleep(12)' >/dev/null 2>&1 &
  pids+=("$!")
done
for u in "${b_users[@]}"; do
  connect B "${u}" "${b_var[${u}]}" normal require 'select pg_sleep(12)' >/dev/null 2>&1 &
  pids+=("$!")
done
sleeping="select count(distinct usename) from pg_stat_activity where query = 'select pg_sleep(12)' and state = 'active'"
wait_query admin 4 "${sleeping}"
wait_query b_super 3 "${sleeping}"
sample
for p in "${pids[@]}"; do wait "${p}" || die "args a: session failed"; done
in_sample holding '^ *[0-9]+ +([^ ]*/)?psql .*pg_sleep' 7

# (b) pg_basebackup の実行中。passfile はコンテナ内で作る。
# 置換はコンテナの中で展開する。
# shellcheck disable=SC2016
l_exec bash -c 'umask 077; printf "127.0.0.1:5432:*:replicator:%s\n" "$(< /run/secrets/replicator_password)" >/tmp/bb.pgpass' </dev/null ||
  die "write passfile"
base_conn="host=127.0.0.1 port=5432 user=replicator sslmode=require gssencmode=disable"
l_exec pg_basebackup -d "${base_conn} passfile=/tmp/bb.pgpass" -w -D /tmp/bb -Fp -R -X stream \
  --checkpoint=fast --max-rate=4M </dev/null >/dev/null 2>&1 &
child=$!
wait_query admin 1 "select count(*) from pg_stat_progress_basebackup"
sample
wait "${child}" || die "pg_basebackup"
child=""
in_sample basebackup '^ *[0-9]+ +([^ ]*/)?pg_basebackup ' 1

# (c) pg_dump の実行中。表のロックで待たせる。
biz_admin -c 'begin' -c 'lock table app_records in access exclusive mode' -c 'select pg_sleep(40)' </dev/null >/dev/null 2>&1 &
holder=$!
wait_query b_super 1 "select count(*) from pg_locks where mode = 'AccessExclusiveLock' and granted and database = (select oid from pg_database where datname = 'biz')"
PGPASSWORD="${BIZ_BACKUP_PASSWORD}" bdc exec -T -e PGPASSWORD postgres timeout 60 \
  pg_dump "host=127.0.0.1 port=5432 user=biz_backup dbname=biz sslmode=require gssencmode=disable" -w -Fc -f /tmp/biz.dump \
  </dev/null >/dev/null 2>&1 &
child=$!
wait_query b_super 1 "select count(*) from pg_stat_activity where usename = 'biz_backup' and wait_event_type = 'Lock'"
sample
b_super -c "select pg_terminate_backend(pid) from pg_stat_activity where query = 'select pg_sleep(40)' and pid <> pg_backend_pid()" </dev/null >/dev/null ||
  die "release lock"
wait "${holder}" || true
wait "${child}" || die "pg_dump"
child=""
in_sample pg_dump '^ *[0-9]+ +([^ ]*/)?pg_dump ' 1

# 対照: argv[0] に置いた値を同じ標本の取り方が見つける。
# shellcheck disable=SC2016 # 置換はコンテナの中で展開する
printf '%s\n' "${CANARY_PASSWORD}" | dc exec -T primary bash -c 'read -r x; exec -a "$x" sleep 8' >/dev/null 2>&1 &
child=$!
canary_hits=0
for _ in $(seq 1 20); do
  sample
  found_in canary_vars in_text
  canary_hits="${found}"
  [ "${canary_hits}" -eq 1 ] && break
  sleep 0.3
done
wait "${child}" || die "args control process"
child=""
text=""
out "control: args canary found=${canary_hits}/1"
[ "${canary_hits}" -eq 1 ] || unknown "control: args canary not found"

# --- 項 3: 複製の接続設定 ---
for s in standby1 standby2; do
  conf=/var/lib/postgresql/data/postgresql.auto.conf
  face "${s} auto.conf" in_container dc "${s}" "${conf}"
  # exec の失敗を「一致なし」の 0 にしない。
  rc=0
  with_passfile="$(dc exec -T "${s}" grep -c "^primary_conninfo = .*passfile=" "${conf}" </dev/null)" || rc=$?
  [[ "${rc}" -le 1 && "${with_passfile}" =~ ^[0-9]+$ ]] || die "${s}: read auto.conf"
  rc=0
  with_password="$(dc exec -T "${s}" grep -c "^primary_conninfo = .*[ ']password=" "${conf}" </dev/null)" || rc=$?
  [[ "${rc}" -le 1 && "${with_password}" =~ ^[0-9]+$ ]] || die "${s}: read auto.conf"
  out "replication: ${s} primary_conninfo passfile=${with_passfile} password=${with_password}"
  [ "${with_passfile} ${with_password}" = "1 0" ] || bad "${s}: primary_conninfo"
  capture "${s} passfile" dc exec -T "${s}" stat -c '%a %U:%G' /tmp/replication.pgpass
  out "replication: ${s} passfile mode owner=${value}"
done

# --- 項 4: バックアップの成果物 ---
b_exec pg_restore -f /tmp/biz.sql /tmp/biz.dump </dev/null >/dev/null 2>&1 || die "pg_restore"
artifact "B pg_dump-Fc-expanded" bdc postgres /tmp/biz.sql
for side in "B b_exec bdc postgres" "L l_exec dc primary"; do
  read -r name run compose service <<<"${side}"
  "${run}" pg_dumpall -U postgres -f /tmp/all.sql </dev/null >/dev/null 2>&1 || die "${name}: pg_dumpall"
  artifact "${name} pg_dumpall" "${compose}" "${service}" /tmp/all.sql
  "${run}" pg_dumpall -U postgres --no-role-passwords -f /tmp/all-nopw.sql </dev/null >/dev/null 2>&1 ||
    die "${name}: pg_dumpall no role passwords"
  artifact "${name} pg_dumpall-no-role-passwords" "${compose}" "${service}" /tmp/all-nopw.sql
done
l_exec tar -C /tmp -cf /tmp/bb.tar bb </dev/null || die "tar base backup"
artifact "L pg_basebackup-tar" dc primary /tmp/bb.tar
l_exec tar -tf /tmp/bb.tar </dev/null >"${work}/tar-list" || die "list tar"
out "artifact: L pg_basebackup TLS private key files=$(count_lines "${work}/tar-list" '/server[.]key$')"

# 対照: PGPASSWORD を渡した pg_basebackup -R の書き出し（事実。合否に入れない）。
PGPASSWORD="${!l_var[replicator]}" dc exec -T -e PGPASSWORD primary timeout 120 \
  pg_basebackup -d "${base_conn}" -w -D /tmp/bb-env -Fp -R -X stream --checkpoint=fast </dev/null >/dev/null 2>&1 ||
  die "pg_basebackup with PGPASSWORD"
found_in face_vars in_container dc primary /tmp/bb-env/postgresql.auto.conf
out "observe: pg_basebackup -R with PGPASSWORD, plaintext in auto.conf=${found}/${#face_vars[@]}"

# 対照: DB の行に入れた値を、pg_dump -Fc から展開した経路で見つける。
b_exec createdb -U postgres canary </dev/null >/dev/null 2>&1 || die "create canary database"
{
  printf '%s\n' 'create table t (v text);'
  printf '%s\n' "INSERT INTO t VALUES (\$1) \\bind '${CANARY_PASSWORD}' \\g"
} | b_exec psql -U postgres -d canary -X -qAt -v ON_ERROR_STOP=1 >/dev/null || die "insert canary"
b_exec pg_dump -U postgres -Fc -d canary -f /tmp/canary.dump </dev/null >/dev/null 2>&1 || die "pg_dump canary"
b_exec pg_restore -f /tmp/canary.sql /tmp/canary.dump </dev/null >/dev/null 2>&1 || die "pg_restore canary"
found_in canary_vars in_container bdc postgres /tmp/canary.sql
out "control: dump canary found=${found}/1"
[ "${found}" -eq 1 ] || unknown "control: dump canary not found"

# --- 事実だけを記録する面（合否に入れない） ---
for s in primary standby1; do
  # shellcheck disable=SC2016
  perms="$(dc exec -T "${s}" sh -c 'stat -c "%a:%U:%G %n" /run/secrets/*' </dev/null | tr '\n' ' ')" || die "${s}: stat secrets"
  out "fact: ${s} /run/secrets ${perms}"
done
inspect_fact() { # <label> <container-id...>
  local name="$1"
  shift
  text="$(docker inspect "$@" </dev/null)" || die "inspect"
  found_in face_vars in_text
  text=""
  out "fact: docker inspect ${name} plaintext values=${found}/${#face_vars[@]}"
}
inspect_fact L "${containers[0]}" "${containers[1]}" "${containers[2]}"
inspect_fact B "${containers[3]}"

# --- 項 2: ログ・結果のファイル・中間の文字のファイル ---
for s in primary standby1 standby2; do
  dc logs --no-color "${s}" >"${work}/log-${s}" 2>&1 || die "collect ${s} log"
done
bdc logs --no-color >"${work}/log-b" 2>&1 || die "collect B log"
for f in "${work}"/*; do
  name="${f##*/}"
  case "${name}" in
    log-*)
      [ "$(count_lines "${f}" 'database system is ')" -ge 1 ] || die "${name}: no PostgreSQL log lines"
      ;;
  esac
  face "file ${name}" host_grep "${f}"
done

# 対照: 値を置いた使い捨てのファイルを、同じ照合が全ての値について見つける。
for v in "${face_vars[@]}" "${verifier_vars[@]}"; do printf '%s\n' "${!v}"; done >"${work}/planted"
found_in face_vars host_grep "${work}/planted"
planted="${found}"
found_in verifier_vars host_grep "${work}/planted"
out "control: planted file plaintext=${planted}/${#face_vars[@]} verifiers=${found}/${#verifier_vars[@]}"
[ "${planted} ${found}" = "${#face_vars[@]} ${#verifier_vars[@]}" ] || unknown "control: planted file"
tracked_hits=0
for v in "${face_vars[@]}" "${verifier_vars[@]}"; do
  if printf '%s\n' "${!v}" | git -C "${work}" grep --no-index -a -l -F -f - -- planted >/dev/null; then
    tracked_hits=$((tracked_hits + 1))
  fi
done
out "control: git grep --no-index planted found=${tracked_hits}/$((${#face_vars[@]} + ${#verifier_vars[@]}))"
[ "${tracked_hits}" -eq "$((${#face_vars[@]} + ${#verifier_vars[@]}))" ] || unknown "control: git grep"
rm -f -- "${work}/planted"

bdc logs --no-color >"${work}/log-b" 2>&1 || die "collect B log"
ledger_check_secrets "${work}/log-b"

finished=1
ledger_finish
