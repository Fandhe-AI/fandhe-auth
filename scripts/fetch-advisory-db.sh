#!/usr/bin/env bash
# advisory DB の取得を 1 回に固定する入口（TASK-679 1/4・DPOL-33）。監査の実行の前に呼ぶ。
# 道具（cargo-deny・cargo-audit）には取得させず、git で RustSec の DB を 1 回だけ取得し、もう 1 つの道具の DB はそのローカルの写しから埋める。
# これで 2 つの道具が同じ commit の DB を読み、リモートへの取得は 1 回になる。再試行とループは置かない。
# 理由（実測。cargo-deny 0.19.8・cargo-audit 0.22.2）: 通信を塞いだ古い DB への `cargo-deny fetch` は終了コード 0 で HEAD が古いまま残り、
# 失敗が見えない。cargo-audit に古い DB を更新させると、上流で消えたファイルが未追跡で残り、取得なしの検査（変更 0 件）が止まる。
# 置き場: cargo-audit は $HOME/.cargo/advisory-db、cargo-deny は $HOME/.cargo/advisory-dbs/<cargo-deny が決める名前>。
#
# 自動で消さない: 変更のある DB・fast-forward できない DB は 2 で止める（~/.cargo は共有のキャッシュ。掃除を入れるかは人が決める）。
# 取得先は定数 1 つ。引数・環境変数で変えられない。利用者・システムの git 設定とフックは使わない。
# 限界: HOME の差し替え・偽の git リポジトリ・既存 DB のローカルの git 設定の細工は防げない（check-audit-config.sh と同じ種類）。
#   取得の後に別のプロセスが DB を更新することも防げない（実行の前後の不変の確認は 4/4）。DB のロックは取らない。
# 出力の時刻は取得の段だけが知る値で、DPOL-33 の記録の様式ではない（様式は 3/4 で決める）。絶対パスと git の生の出力は出さない（SECR-23）。
# 終了コード: 0 成功 / 1 設定の検査の違反（check-audit-config.sh） / 2 取得の失敗・検査不能（fail-closed）。
set -euo pipefail
unset CDPATH
for required_cmd in git grep date dirname basename mkdir python3 cargo-deny; do
  if ! command -v "${required_cmd}" > /dev/null 2>&1; then
    echo "error: required command not found on PATH: ${required_cmd}" >&2
    exit 2
  fi
done
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

if [ "$#" -ne 0 ]; then
  echo "usage: $(basename "$0")" >&2
  exit 2
fi

# cargo-deny の DB のディレクトリ名は cargo-deny が URL から決めるため、測った版と完全に一致しなければ検査不能。
VERIFIED_CARGO_DENY_VERSION="0.19.8"
DENY_DB_DIRNAME="advisory-db-3157b0e258782691"
ADVISORY_URL="https://github.com/RustSec/advisory-db.git"
DENY_ORIGIN_URL="https://github.com/RustSec/advisory-db"
ADVISORY_BRANCH="main"

# 利用者・システムの git 設定（insteadOf・proxy 等）とフックを使わない。環境変数のプロキシは効く。
run_git() {
  GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 \
    git -c core.hooksPath=/dev/null -c core.fsmonitor= --no-optional-locks "$@"
}

# 1: 設定の検査（CARGO_HOME が既定・cargo-audit の版・audit.toml が無いこと）。
check_rc=0
"${DIR}/check-audit-config.sh" fetch || check_rc=$?
if [ "${check_rc}" -ne 0 ]; then
  echo "fetch-advisory-db: result: config check failed (exit ${check_rc})" >&2
  exit "${check_rc}"
fi

# 2: cargo-deny の版
deny_version=""
if ! deny_version="$(cargo-deny --version 2> /dev/null)"; then
  echo "error: cannot read the cargo-deny version" >&2
  exit 2
fi
if [ "${deny_version}" != "cargo-deny ${VERIFIED_CARGO_DENY_VERSION}" ]; then
  echo "error: cargo-deny version differs from the measured one (${VERIFIED_CARGO_DENY_VERSION}); measure the db directory name again" >&2
  exit 2
fi

# 3: deny.toml が DB の置き場・取得先を変えていないこと（TOML を構造として読む。引用符付き・ドット付きのキーも見る）。
#    壊れたシンボリックリンクは -L で存在として扱い、読めなければ検査不能（2）。
if [ -e "${ROOT_DIR}/deny.toml" ] || [ -L "${ROOT_DIR}/deny.toml" ]; then
  python3 -I -c 'import tomllib' > /dev/null 2>&1 || {
    echo "error: python3 with tomllib (3.11+) is required to inspect deny.toml" >&2
    exit 2
  }
  deny_rc=0
  python3 -I -c '
import sys, tomllib
try:
    with open(sys.argv[1], "rb") as f:
        d = tomllib.load(f)
except Exception:
    sys.exit(2)
adv = d.get("advisories", {})
if not isinstance(adv, dict):
    sys.exit(2)
sys.exit(3 if ("db-path" in adv or "db-urls" in adv) else 0)
' "${ROOT_DIR}/deny.toml" > /dev/null 2>&1 || deny_rc=$?
  if [ "${deny_rc}" -eq 3 ]; then
    echo "error: deny.toml sets db-path or db-urls; the fetch entry refuses to run" >&2
    exit 2
  elif [ "${deny_rc}" -ne 0 ]; then
    echo "error: cannot read or parse deny.toml" >&2
    exit 2
  fi
fi

audit_db="${HOME}/.cargo/advisory-db"
deny_db="${HOME}/.cargo/advisory-dbs/${DENY_DB_DIRNAME}"

# db_clean <パス>: git の作業ツリーの最上位で、変更（未追跡・無視を含む）が 0 件であること。
db_clean() {
  local db="$1" phys top status
  phys="$(cd "${db}" 2> /dev/null && pwd -P)" || return 1
  top="$(run_git -C "${db}" rev-parse --show-toplevel 2> /dev/null)" || return 1
  [ "${top}" = "${phys}" ] || return 1
  status="$(run_git -c status.showUntrackedFiles=all -C "${db}" status --porcelain --ignored 2> /dev/null)" || return 1
  [ -z "${status}" ]
}

# db_head <パス>: HEAD の commit（40 桁の 16 進）を出す。
db_head() {
  local head
  head="$(run_git -C "$1" rev-parse HEAD 2> /dev/null)" || return 1
  case "${head}" in
    *[!0-9a-f]* | '') return 1 ;;
  esac
  [ "${#head}" -eq 40 ] || return 1
  printf '%s' "${head}"
}

# 4: 更新の前の DB の状態。通信の前に止める。
for existing in "${audit_db}" "${deny_db}"; do
  if [ -e "${existing}" ] || [ -L "${existing}" ]; then
    if ! db_clean "${existing}"; then
      echo "error: an existing advisory DB is not a clean git work tree; it is not removed automatically" >&2
      exit 2
    fi
  fi
done
# 既存の DB は main ブランチ上であること（detached HEAD 等だと merge --ff-only で main が進まず片側だけ進む）。
for existing in "${audit_db}" "${deny_db}"; do
  if [ -e "${existing}" ] || [ -L "${existing}" ]; then
    cur_ref="$(run_git -C "${existing}" symbolic-ref -q HEAD 2> /dev/null)" || cur_ref=""
    if [ "${cur_ref}" != "refs/heads/${ADVISORY_BRANCH}" ]; then
      echo "error: an existing advisory DB is not on the ${ADVISORY_BRANCH} branch; it is not repaired automatically" >&2
      exit 2
    fi
  fi
done

# sync_db <取得元> <パス>: 既にあれば fetch + fast-forward、無ければ clone。clone したときは変数 cloned を 1 にする（呼び出し元が origin を直す）。
cloned=0
sync_db() {
  local src="$1" db="$2"
  cloned=0
  if [ -e "${db}" ] || [ -L "${db}" ]; then
    run_git -C "${db}" fetch --no-tags -q "${src}" "${ADVISORY_BRANCH}" > /dev/null 2>&1 || return 1
    run_git -C "${db}" merge --ff-only -q FETCH_HEAD > /dev/null 2>&1 || return 1
  else
    mkdir -p "$(dirname "${db}")" || return 1
    run_git clone -q --branch "${ADVISORY_BRANCH}" "${src}" "${db}" > /dev/null 2>&1 || return 1
    cloned=1
  fi
}

# 5: リモートからの取得（1 回）
fetched_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
if ! sync_db "${ADVISORY_URL}" "${audit_db}"; then
  echo "error: fetching the advisory DB failed or cannot fast-forward (not retried)" >&2
  exit 2
fi

# 6: もう 1 つの道具の DB は、1 つ目の写しからローカルで埋める（リモートへは行かない）
if ! sync_db "${audit_db}" "${deny_db}"; then
  echo "error: filling the second advisory DB from the local copy failed" >&2
  exit 2
fi
if [ "${cloned}" -eq 1 ]; then
  if ! run_git -C "${deny_db}" remote set-url origin "${DENY_ORIGIN_URL}" > /dev/null 2>&1; then
    echo "error: cannot set the origin of the second advisory DB" >&2
    exit 2
  fi
fi

# 7: 事後条件。2 つの HEAD が一致し、変更が無く、取得なしの段の検査が通る。
head_a="" head_d=""
head_a="$(db_head "${audit_db}")" || {
  echo "error: cannot read the advisory DB commit" >&2
  exit 2
}
head_d="$(db_head "${deny_db}")" || {
  echo "error: cannot read the second advisory DB commit" >&2
  exit 2
}
if [ "${head_a}" != "${head_d}" ]; then
  echo "error: the two advisory DBs are at different commits" >&2
  exit 2
fi
if ! db_clean "${audit_db}" || ! db_clean "${deny_db}"; then
  echo "error: an advisory DB has changes after the update" >&2
  exit 2
fi
post_rc=0
"${DIR}/check-audit-config.sh" no-fetch > /dev/null || post_rc=$?
if [ "${post_rc}" -ne 0 ]; then
  echo "error: the no-fetch stage check fails after the update" >&2
  exit 2
fi

echo "fetch-advisory-db: stage: fetch"
echo "fetch-advisory-db: remote fetches: 1"
echo "fetch-advisory-db: commit: ${head_a}"
echo "fetch-advisory-db: fetched at (UTC): ${fetched_at}"
echo "fetch-advisory-db: result: ok"
