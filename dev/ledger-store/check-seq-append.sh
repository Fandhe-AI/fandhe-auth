#!/usr/bin/env bash
# 通し番号の採番の試験の枠（TASK-27・ORST-3）を 1 回分流す。起動・表の作成・負荷・片付けまで行う。
# 枠の決まりは docs/records/task-27-seq-append.md が正。出力は件数・時間・SQLSTATE だけで、接続先とパスワードは出さない。
# 終了コード: 0 = 期待どおりで判定不能 0 件、1 = 期待に反する結果、2 = 判定不能・環境の失敗・誤用。
# 成功は手元の 1 台の観測で、spec の確定ではない（ACPT-7）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../scripts/lib.sh
source "${DIR}/../../scripts/lib.sh"

usage() {
  echo "usage: check-seq-append.sh <none|kill|kill-open|control>" >&2
  exit 2
}
[ "$#" -eq 1 ] || usage
mode="$1"
case "${mode}" in
  none | kill | kill-open | control) ;;
  *) usage ;;
esac
require_cmd docker || exit 2
require_cmd openssl || exit 2
require_cmd python3 || exit 2
require_cmd awk || exit 2
cd "${ROOT_DIR}" || exit 2
load=dev/ledger-store/seq_append_load.py
# psycopg が使えないとき、集計の部品が自己試験を通らないときはコンテナを起動しない。
python3 -B "${load}" --check || exit 2
python3 -B "${load}" --self-test || exit 2

# shellcheck source=lib.sh
source "${DIR}/lib.sh"
ledger_start fa-ledger-seq
ledger_up primary standby1 standby2
wait_standbys

# 試験用の表。名前は仮称で、契約の列の案ではない。番号の列に一意の制約を置かない（重複を数えるため）。
# ledger_appender の last_seq の UPDATE は試験の条件で、権限の持たせ方の推奨ではない。
admin >/dev/null <<'SQL' || die "create test tables"
CREATE TABLE store.seq_counter (ledger_id text PRIMARY KEY, last_seq bigint NOT NULL);
INSERT INTO store.seq_counter VALUES ('ledger', 0);
CREATE TABLE store.seq_records (
  event_id text PRIMARY KEY,
  seq bigint NOT NULL,
  payload text NOT NULL,
  recorded_at bigint NOT NULL
);
CREATE TABLE store.ctl_records (LIKE store.seq_records INCLUDING ALL);
ALTER TABLE store.seq_counter OWNER TO store_owner;
ALTER TABLE store.seq_records OWNER TO store_owner;
ALTER TABLE store.ctl_records OWNER TO store_owner;
GRANT SELECT, UPDATE (last_seq) ON store.seq_counter TO ledger_appender;
GRANT SELECT, INSERT ON store.seq_records, store.ctl_records TO ledger_appender;
SQL

out "run: mode=${mode} tool-commit=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
for f in check-seq-append.sh seq_append_load.py lib.sh compose.yaml primary/init.sh; do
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
for s in server_version synchronous_standby_names synchronous_commit max_connections; do
  capture "primary ${s}" admin -c "show ${s}"
  out "env: primary ${s}=${value}"
done

# 子プロセスの作成前に道具が止まっても秘密値の検査が読めるように、読む対象を先に空で作る。
for f in load load.err A.log A.err B.log B.err; do : >"${work}/${f}"; done
# 中断時に片付けの前で止められるよう、子プロセスにして待つ。
python3 -B "${load}" --mode "${mode}" --port "${FANDHE_AUTH_LEDGER_PG_PORT}" \
  --work "${work}" --report "${work}/load" 2>"${work}/load.err" &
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

ledger_check_secrets "${work}/load" "${work}/load.err" \
  "${work}/A.log" "${work}/A.err" "${work}/B.log" "${work}/B.err"

finished=1
ledger_finish
