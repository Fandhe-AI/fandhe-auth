#!/usr/bin/env bash
# TASK-27 の記録（docs/records/）の「確認 3」（業務の DB の復元の影響を受けない）を 1 回分流す。起動・確かめ・片付けまで行う。
# 期待は同文書が正。出力は項目名・件数・SQLSTATE・要約値だけで、接続先・識別子の値・パスワードは出さない。
# 終了コード: 0 = 期待どおりで判定不能 0 件、1 = 期待に反する結果、2 = 判定不能・環境の失敗・誤用。
# 成功は手元の 1 台の観測で、spec の確定ではない（ACPT-7）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../scripts/lib.sh
source "${DIR}/../../scripts/lib.sh"

usage() {
  echo "usage: check-db-restore.sh <data-only|recreate>" >&2
  exit 2
}
[ "$#" -eq 1 ] || usage
form="$1"
case "${form}" in
  data-only | recreate) ;;
  *) usage ;;
esac
require_cmd docker || exit 2
require_cmd openssl || exit 2
require_cmd awk || exit 2
cd "${ROOT_DIR}" || exit 2

# shellcheck source=lib.sh
source "${DIR}/lib.sh"

secret_vars+=(FANDHE_AUTH_DEV_PG_PASSWORD)
ledger_start fa-ledger-restore
FANDHE_AUTH_LEDGER_BIZ_PG_PORT="${FANDHE_AUTH_LEDGER_BIZ_PG_PORT:-55443}"
biz_project="fa-ledger-restore-biz-$$"
# 任意の引数を省いて呼ぶので、引数の渡し忘れの指摘（SC2119）は当たらない。
# shellcheck disable=SC2119
ledger_up
biz_up
wait_standbys

# B の中の専用の DB。recreate で DB ごと消すので postgres は使わない。表の名前は仮称で、L の表と重ねない。
biz_tables=(app_records app_activity_log)
ledger_tables=(store.ledger_records store.audit_records)
biz_admin() { bdc exec -T postgres timeout 60 psql -U postgres -d biz -X -qAt -v ON_ERROR_STOP=1 "$@"; }
biz_exec() { bdc exec -T postgres timeout 60 "$@"; }

# --- 環境の記録 ---
# 環境の値は変数に受ける。取得の失敗と空の値は判定不能で止める。
capture() { # <項目名> <command...>
  local name="$1"
  shift
  value="$("$@")" || die "env: ${name}"
  [ -n "${value}" ] || die "env: ${name} is empty"
}
out "run: form=${form}"
for f in dev/ledger-store/check-db-restore.sh dev/ledger-store/lib.sh dev/ledger-store/compose.yaml dev/postgres/compose.yaml; do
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
for s in server_version synchronous_standby_names synchronous_commit; do
  capture "L ${s}" admin -c "show ${s}"
  out "env: L ${s}=${value}"
done
capture "B server_version" bdc exec -T postgres psql -U postgres -d postgres -X -qAt -c 'show server_version'
out "env: B server_version=${value}"
for role_var in "ledger_appender FANDHE_AUTH_LEDGER_PG_LEDGER_PASSWORD" "audit_appender FANDHE_AUTH_LEDGER_PG_AUDIT_PASSWORD"; do
  read -r role var <<<"${role_var}"
  got="$(as_role "${role}" "${var}" -c 'show synchronous_commit' -c 'select ssl from pg_stat_ssl where pid = pg_backend_pid()' 2>/dev/null | tr '\n' ' ')" || got=""
  [ "${got}" = "on t " ] || die "${role}: synchronous_commit and tls"
  out "env: ${role} synchronous_commit=on ssl=t"
done

# --- 前提: バックアップの単位が別であること ---
capture "L container" dc ps -q primary
l_id="${value}"
capture "B container" bdc ps -q postgres
b_id="${value}"
differ() { # <項目名> <L の値> <B の値>
  [ -n "$2" ] && [ -n "$3" ] || die "unit: $1 is empty"
  if [ "$2" != "$3" ]; then
    out "unit: $1 differ=yes"
  else
    unknown "unit: $1 is the same"
  fi
}
# inspect は必要な欄だけを取る（環境変数を含む出力を作らない）。
# 置換の中で die すると理由の行が変数に取り込まれるので、止めるのは呼び出し側の代入で行う。
inspect() { docker inspect -f "$2" "$1"; } # <id> <format>
differ container "${l_id}" "${b_id}"
# docker inspect の書式の $ は展開しない。
# shellcheck disable=SC2016
port_format='{{range $p, $b := .NetworkSettings.Ports}}{{range $b}}{{.HostPort}}{{end}}{{end}}'
# shellcheck disable=SC2016
network_format='{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}'
# shellcheck disable=SC2016
tmpfs_format='{{range $p, $o := .HostConfig.Tmpfs}}{{$p}} {{end}}'
# 引数の中の置換では inspect の失敗が値に化けるので、代入で止める。
l_port="$(inspect "${l_id}" "${port_format}")" || die "inspect"
b_port="$(inspect "${b_id}" "${port_format}")" || die "inspect"
differ published-port "${l_port}" "${b_port}"
l_network="$(inspect "${l_id}" "${network_format}")" || die "inspect"
b_network="$(inspect "${b_id}" "${network_format}")" || die "inspect"
differ network "${l_network}" "${b_network}"
volume_format='{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}} {{end}}{{end}}'
l_volume="$(inspect "${l_id}" '{{range .Mounts}}{{if and (eq .Type "volume") (eq .Destination "/var/lib/postgresql/data")}}{{.Name}}{{end}}{{end}}')" || die "inspect"
b_volumes="$(inspect "${b_id}" "${volume_format}")" || die "inspect"
b_tmpfs="$(inspect "${b_id}" "${tmpfs_format}")" || die "inspect"
if [ "${l_volume}" = "${project}_primary_data" ] && [ -z "${b_volumes}" ] && [ "${b_tmpfs}" = "/var/lib/postgresql/data " ]; then
  out "unit: data location L=named-volume-of-own-project B=tmpfs-no-volume"
else
  unknown "unit: data location is not as expected"
fi
sysid_sql='select system_identifier from pg_control_system()'
capture "L system identifier" admin -c "${sysid_sql}"
l_sysid="${value}"
capture "B system identifier" bdc exec -T postgres psql -U postgres -d postgres -X -qAt -c "${sysid_sql}"
differ system-identifier "${l_sysid}" "${value}"
capture "L start time" admin -c 'select pg_postmaster_start_time()'
l_started="${value}"

# --- 前提: B の資格情報で L に入れない ---
# 拒否に数えるのは L のサーバーのログの 28P01 だけ。
admin -c "alter system set log_line_prefix = '%m [%p] %e '" -c 'select pg_reload_conf()' >/dev/null ||
  die "set log_line_prefix"
prefix=""
for _ in $(seq 1 30); do
  prefix="$(admin -c 'show log_line_prefix')" || prefix=""
  case "${prefix}" in *%e*) break ;; esac
  sleep 1
done
case "${prefix}" in *%e*) ;; *) die "log_line_prefix not reloaded" ;; esac
auth_failures() {
  dc logs --no-color primary >"${work}/l-log" 2>&1 || return 1
  count_lines "${work}/l-log" ' 28P01 FATAL:'
}
before_failures="$(auth_failures)" || die "collect L logs"
entered=""
as_role postgres FANDHE_AUTH_DEV_PG_PASSWORD -c 'select 1' >/dev/null 2>&1 && entered=1
delta=0
for _ in $(seq 1 10); do
  now_failures="$(auth_failures)" || die "collect L logs"
  delta=$((now_failures - before_failures))
  [ "${delta}" -ge 1 ] && break
  sleep 1
done
if [ -n "${entered}" ]; then
  bad "auth: B credential entered L"
elif [ "${delta}" -eq 1 ]; then
  out "auth: B credential on L denied, server log 28P01 delta=1"
else
  unknown "auth: B credential on L failed, server log 28P01 delta=${delta}"
fi
got="$(as_role postgres FANDHE_AUTH_LEDGER_PG_ADMIN_PASSWORD -c 'select ssl from pg_stat_ssl where pid = pg_backend_pid()' 2>/dev/null)" || got=""
[ "${got}" = "t" ] || die "auth control: L credential cannot enter L"
out "auth: control L credential entered L ssl=t"

# --- 操作 1: 100 人分の記録 ---
biz_exec createdb -U postgres biz >/dev/null 2>&1 || die "create biz database"
for t in "${biz_tables[@]}"; do
  biz_admin -c "create table ${t} (event_id text primary key, payload text not null, recorded_at bigint not null)" ||
    die "create ${t}"
done
# 番号は道具が event_id に付ける 0 埋めの連番（ORST-3 の採番ではない）。
ids() { # <接頭辞> <from> <to>
  local i
  for ((i = $2; i <= $3; i++)); do printf '%s-%06d\n' "$1" "${i}"; done
}
apply() { # <期待する件数> <label> <psql を流すコマンド...> （入力は標準入力）
  local want="$1" label="$2" n
  shift 2
  "$@" >"${work}/apply" 2>/dev/null || die "${label}: session failed or timed out"
  n="$(count_lines "${work}/apply" '^R 00000 1$')"
  out "write: ${label}=${n}/${want}"
  [ "${n}" -eq "${want}" ] || die "${label}"
}
add_records() { # <from> <to>
  local id t
  for t in "${biz_tables[@]}"; do
    for id in $(ids user "$1" "$2"); do insert_row "${t}" "${id}"; done |
      apply $(($2 - $1 + 1)) "B ${t} insert" biz_admin
  done
  for id in $(ids ledger "$1" "$2"); do insert_row store.ledger_records "${id}"; done |
    apply $(($2 - $1 + 1)) "L ledger insert" as_role ledger_appender FANDHE_AUTH_LEDGER_PG_LEDGER_PASSWORD
  for id in $(ids audit "$1" "$2"); do insert_row store.audit_records "${id}"; done |
    apply $(($2 - $1 + 1)) "L audit insert" as_role audit_appender FANDHE_AUTH_LEDGER_PG_AUDIT_PASSWORD
}
add_records 1 100

snapshot_biz() { # <label>
  local t
  for t in "${biz_tables[@]}"; do
    biz_admin -F '|' -c "select event_id, payload, recorded_at from ${t} order by event_id" >"${work}/$1.${t}" ||
      die "snapshot B ${t}"
  done
}
snapshot_ledger() { # <label>
  local t
  for t in "${ledger_tables[@]}"; do
    admin -F '|' -c "select event_id, payload, recorded_at from ${t} order by event_id" >"${work}/$1.${t}" ||
      die "snapshot L ${t}"
    # 復元の後が空なのは全消失なので、止めずに比較で数える。
    [ "$1" != held ] || [ -s "${work}/$1.${t}" ] || die "snapshot L ${t} is empty"
  done
}
rows() { echo $(($(wc -l <"$1"))); }
last_number() { # <写し> （空の写しは 0）
  local last
  last="$(awk -F '|' 'END {print $1}' "$1")"
  last="${last##*-}"
  echo $((10#${last:-0}))
}
digest() { openssl dgst -sha256 <"$1" | awk '{print $NF}'; }

# --- 操作 2: B だけをバックアップする ---
snapshot_biz backup
biz_exec pg_dump -U postgres -Fc -d biz -f /tmp/biz.dump >/dev/null 2>&1 || die "pg_dump"
biz_exec pg_restore -l /tmp/biz.dump >"${work}/toc" 2>/dev/null || die "pg_restore -l"
data_entries="$(count_lines "${work}/toc" ' TABLE DATA ')"
own_entries="$(count_lines "${work}/toc" ' TABLE DATA public (app_records|app_activity_log) ')"
ledger_entries="$(count_lines "${work}/toc" 'ledger_records|audit_records')"
out "backup: table data entries=${data_entries} of B tables=${own_entries} L table names=${ledger_entries}"
[ "${data_entries} ${own_entries} ${ledger_entries}" = "2 2 0" ] || die "backup contents"

# --- 操作 3: 操作を足し、L の値を控える ---
add_records 101 200
for id in $(ids user 1 100); do update_row app_records "${id}"; done |
  apply 100 "B app_records update" biz_admin
snapshot_biz before-restore
snapshot_ledger held

# --- 操作 4: B だけを復元する ---
restore_business() {
  local left t
  case "${form}" in
    data-only)
      biz_admin -c "truncate $(IFS=,; echo "${biz_tables[*]}")" || die "truncate B tables"
      for t in "${biz_tables[@]}"; do
        left="$(biz_admin -c "select count(*) from ${t}")" || die "count ${t}"
        out "restore: B ${t} rows after truncate=${left}"
        [ "${left}" = 0 ] || die "truncate ${t}"
      done
      biz_exec pg_restore -U postgres -d biz --data-only --exit-on-error /tmp/biz.dump >/dev/null 2>&1 ||
        die "pg_restore data only"
      ;;
    recreate)
      biz_exec dropdb -U postgres biz >/dev/null 2>&1 || die "drop biz database"
      biz_exec createdb -U postgres biz >/dev/null 2>&1 || die "create biz database"
      left="$(biz_admin -c "select count(*) from pg_class where relnamespace = 'public'::regnamespace")" || die "count relations"
      out "restore: B relations after recreate=${left}"
      [ "${left}" = 0 ] || die "recreate"
      biz_exec pg_restore -U postgres -d biz --exit-on-error /tmp/biz.dump >/dev/null 2>&1 || die "pg_restore all"
      ;;
  esac
  out "restore: B form=${form} done"
}
restore_business

# --- 操作 5: L の同じ項目を読み、比べる ---
snapshot_ledger after
for t in "${ledger_tables[@]}"; do
  h="${work}/held.${t}" a="${work}/after.${t}"
  read -r changed missing added <<<"$(compare "${h}" "${a}")"
  out "L: ${t} last-number held=$(last_number "${h}") after=$(last_number "${a}") rows held=$(rows "${h}") after=$(rows "${a}")"
  out "L: ${t} changed=${changed} missing=${missing} added=${added}"
  out "L: ${t} sha256 held=$(digest "${h}")"
  out "L: ${t} sha256 after=$(digest "${a}")"
  [ "$(last_number "${a}")" -ge "$(last_number "${h}")" ] || bad "L ${t}: last number decreased"
  [ "$(rows "${a}")" -ge "$(rows "${h}")" ] || bad "L ${t}: rows decreased"
  [ "${changed} ${missing}" = "0 0" ] || bad "L ${t}: existing records changed or missing"
  [ "${added}" -eq 0 ] || unknown "L ${t}: records appeared without a write"
done
capture "L system identifier" admin -c "${sysid_sql}"
[ "${value}" = "${l_sysid}" ] || unknown "L: system identifier changed"
capture "L start time" admin -c 'select pg_postmaster_start_time()'
[ "${value}" = "${l_started}" ] || unknown "L: restarted during the run"
out "L: system identifier and start time checked"

# --- 対照: B はバックアップの時点へ戻り、同じ比較が B の中の消失を検出する ---
snapshot_biz after
for t in "${biz_tables[@]}"; do
  read -r changed missing added <<<"$(compare "${work}/backup.${t}" "${work}/after.${t}")"
  out "control: B ${t} rows backup=$(rows "${work}/backup.${t}") before-restore=$(rows "${work}/before-restore.${t}") after=$(rows "${work}/after.${t}")"
  out "control: B ${t} vs backup changed=${changed} missing=${missing} added=${added}"
  [ "${changed} ${missing} ${added}" = "0 0 0" ] || unknown "control ${t}: not back to the backup"
  read -r changed missing added <<<"$(compare "${work}/before-restore.${t}" "${work}/after.${t}")"
  out "control: B ${t} vs before-restore changed=${changed} missing=${missing} added=${added}"
  want_changed=0
  if [ "${t}" = app_records ]; then want_changed=100; fi
  [ "${changed} ${missing} ${added}" = "${want_changed} 100 0" ] || unknown "control ${t}: no evidence of the rollback"
done

bdc logs --no-color >"${work}/b-logs" 2>&1 || die "collect B logs"
[ -s "${work}/b-logs" ] || die "empty B logs"
ledger_check_secrets "${work}/b-logs" "${work}/toc"

finished=1
ledger_finish
