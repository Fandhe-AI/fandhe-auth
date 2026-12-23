#!/usr/bin/env bash
# TASK-27 の記録（docs/records/）の「確認 2」（複製の 1 つの停止）を 1 回分流す。起動・確かめ・片付けまで行う。
# 期待と数え方は同文書が正。出力は件数・時間・SQLSTATE だけで、接続先とパスワードは出さない。
# 終了コード: 0 = 期待どおりで判定不能 0 件、1 = 期待に反する結果、2 = 判定不能・環境の失敗・誤用。
# 成功は手元の 1 台の観測で、spec の確定ではない（ACPT-7）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../scripts/lib.sh
source "${DIR}/../../scripts/lib.sh"

usage() {
  echo "usage: check-standby-stop.sh <T1|T2> <s1|s2> <stop|kill|disconnect>   (T1 has s1 only)" >&2
  exit 2
}
[ "$#" -eq 3 ] || usage
config="$1" target="$2" how="$3"
case "${config} ${target}" in
  "T1 s1" | "T2 s1" | "T2 s2") ;;
  *) usage ;;
esac
case "${how}" in
  stop | kill | disconnect) ;;
  *) usage ;;
esac
require_cmd docker || exit 2
require_cmd openssl || exit 2
require_cmd python3 || exit 2
require_cmd awk || exit 2
cd "${ROOT_DIR}" || exit 2
load=dev/ledger-store/standby_stop_load.py
# psycopg が使えないときはコンテナを起動しない。
python3 -B "${load}" --check || exit 2

# shellcheck source=lib.sh
source "${DIR}/lib.sh"
ledger_start fa-ledger-stop
standby_services=(standby1 standby2)
if [ "${config}" = T1 ]; then standby_services=(standby1); fi
ledger_up primary "${standby_services[@]}"

if [ "${config}" = T1 ]; then
  admin -c "alter system set synchronous_standby_names = 's1'" -c 'select pg_reload_conf()' >/dev/null ||
    die "set synchronous_standby_names"
  want="s1:streaming:sync"
else
  want="s1:streaming:quorum,s2:streaming:quorum"
fi
got=""
for _ in $(seq 1 60); do
  got="$(admin -c "select string_agg(application_name || ':' || state || ':' || sync_state, ',' order by application_name) from pg_stat_replication")" || got=""
  [ "${got}" = "${want}" ] && break
  sleep 1
done
[ "${got}" = "${want}" ] || die "standbys not ready: ${got:-none}"

out "run: config=${config} target=${target} how=${how} tool-commit=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
for f in check-standby-stop.sh standby_stop_load.py lib.sh; do
  out "env: ${f} blob=$(git hash-object "dev/ledger-store/${f}" 2>/dev/null || echo unknown)"
done
# 環境の値は変数に受ける。取得の失敗と空の値は判定不能で止める。
capture() { # <項目名> <command...>
  local name="$1"
  shift
  value="$("$@")" || die "env: ${name}"
  [ -n "${value}" ] || die "env: ${name} is empty"
}
# shellcheck disable=SC2016 # awk の式は展開しない
capture image awk '$1 == "image:" {print $2}' dev/ledger-store/compose.yaml
out "env: image=${value}"
capture docker docker version --format '{{.Server.Version}}'
docker_version="${value}"
capture cpus nproc
cpus="${value}"
capture loadavg cut -d' ' -f1-3 /proc/loadavg
out "env: docker=${docker_version} cpus=${cpus} loadavg=${value}"
for s in server_version synchronous_standby_names synchronous_commit max_connections wal_sender_timeout; do
  capture "primary ${s}" admin -c "show ${s}"
  out "env: primary ${s}=${value}"
done
for c in "${standby_services[@]}"; do
  for s in max_connections wal_receiver_timeout; do
    capture "${c} ${s}" dc exec -T "${c}" psql -U postgres -d postgres -X -qAt -c "show ${s}"
    out "env: ${c} ${s}=${value}"
  done
done
out "env: sync_state ${got}"

args=(--config "${config}" --target "${target}" --how "${how}" --port "${FANDHE_AUTH_LEDGER_PG_PORT}" --log "${work}/load")
for c in "${standby_services[@]}"; do
  id="$(dc ps -q "${c}")" || die "container id ${c}"
  args+=(--standby "s${c#standby}=${c}=${id}")
done
: >"${work}/load"
# 中断時に片付けの前で止められるよう、子プロセスにして待つ。
python3 -B "${load}" "${args[@]}" 2>"${work}/load.err" &
child=$!
rc=0
wait "${child}" || rc=$?
child=""
out "load: exit=${rc} stderr-lines=$(($(wc -l <"${work}/load.err")))"
case "${rc}" in
  0) ;;
  1) bad "load: result differs from expectation" ;;
  *) unknown "load: could not judge (exit ${rc})" ;;
esac
capture loadavg-after cut -d' ' -f1-3 /proc/loadavg
out "env: loadavg-after=${value}"

ledger_check_secrets "${work}/load" "${work}/load.err"

finished=1
ledger_finish
