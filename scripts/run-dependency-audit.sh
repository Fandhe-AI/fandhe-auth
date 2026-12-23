#!/usr/bin/env bash
# 取得なしの依存の監査の実行の入口（TASK-679 2/4・DPOL-33）。前に `make audit-fetch`（fetch-advisory-db.sh）で DB を 1 回取得しておく。
# cargo-deny の 4 検査と cargo-audit を、ルートと crates/trial-deps/fuzz の 2 つの lockfile で固定の argv で流す。取得はしない。
# cargo-deny は `--locked --disable-fetch`。cargo-audit 0.22.2 には `--locked` が無く、`--no-fetch --file Cargo.lock` と cwd の固定・
#   lockfile が通常のファイルであることの事前確認で代える（「cargo-audit に --locked が付く」は成り立たない）。
# 実行の前後で 2 つの DB（clean・main 上・実行の前の HEAD のまま）と各 Cargo.lock（通常のファイル・内容の sha256）が同じかを確かめる（4/4）。
#   記録の様式は 3/4。ここの出力は記録の様式ではない。引数・argv を変える環境変数は取らない（DPOL-30〜32）。
# 限界: 前後の比較のため、途中で変わって戻った変化・1 回の実行の最中の変化（TOCTOU）は見えない。同じ内容での書き直しは不変と扱う。
#   HOME の差し替え・偽の git リポジトリ・DB の git 設定の細工は防げない。DB のロックは取らない。変化は直さず戻さない。
# deny.toml の例外の期限（check-deny-expiry.sh）・設定の値（check-deny-settings.sh）・例外の前提（check-license-exceptions.sh。cargo・jq が要る）も
#   流し、違反は findings（1）、検査不能は 2 に畳む。
# crates.io の index が読めず yanked を確かめられない実行は、道具の終了コードが 0 でも 2 にする。
# 出力は版・件数・advisory ID・3 つの検査の固定の語だけ。道具の生の出力と絶対パスは出さない（SECR-23）。
# 終了コード: 0 全て合格 / 1 検出あり / 2 事前の条件の失敗・検査不能・実行の前後で DB か Cargo.lock が変わった（fail-closed。1 より優先）。
set -euo pipefail
unset CDPATH
for required_cmd in git python3 date cargo-deny cargo-audit mktemp rm rmdir dirname basename; do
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

# fetch-advisory-db.sh・check-audit-config.sh と同じ値（part 25 で一致を試験する）。
VERIFIED_CARGO_DENY_VERSION="0.19.8"
VERIFIED_CARGO_AUDIT_VERSION="0.22.2"
DENY_DB_DIRNAME="advisory-db-3157b0e258782691"
RUN_DIRS=(. crates/trial-deps/fuzz)
ADVISORY_BRANCH="main"

run_git() {
  GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 \
    git -c core.hooksPath=/dev/null -c core.fsmonitor= --no-optional-locks "$@"
}

# 事前の条件 1: 取得なしの段の設定の検査
check_rc=0
"${DIR}/check-audit-config.sh" no-fetch > /dev/null || check_rc=$?
if [ "${check_rc}" -ne 0 ]; then
  echo "audit-run: result: config check failed (exit ${check_rc})" >&2
  exit "${check_rc}"
fi

# 2: cargo-deny の版
deny_version=""
if ! deny_version="$(cargo-deny --version 2> /dev/null)" || [ "${deny_version}" != "cargo-deny ${VERIFIED_CARGO_DENY_VERSION}" ]; then
  echo "error: cargo-deny version differs from the measured one (${VERIFIED_CARGO_DENY_VERSION})" >&2
  exit 2
fi

# 2b: cargo-audit の版（fetch-advisory-db.sh・check-audit-config.sh と同じ測った版）
audit_version=""
if ! audit_version="$(cargo-audit audit --version 2> /dev/null)" || [ "${audit_version}" != "cargo-audit-audit ${VERIFIED_CARGO_AUDIT_VERSION}" ]; then
  echo "error: cargo-audit version differs from the measured one (${VERIFIED_CARGO_AUDIT_VERSION})" >&2
  exit 2
fi

# 3: deny.toml が DB の置き場・取得先を変えていないこと
if [ ! -f "${ROOT_DIR}/deny.toml" ] || [ -L "${ROOT_DIR}/deny.toml" ]; then
  echo "error: deny.toml is missing or not a regular file" >&2
  exit 2
fi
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
if [ "${deny_rc}" -ne 0 ]; then
  echo "error: deny.toml cannot be read or sets db-path or db-urls" >&2
  exit 2
fi

# 3b: 例外の期限の確認（検査を外す口は無い）。道具の実行は止めず、結果を worst に畳み込む。
expiry_rc=0
"${DIR}/check-deny-expiry.sh" > /dev/null 2>&1 || expiry_rc=$?
settings_rc=0
"${DIR}/check-deny-settings.sh" > /dev/null 2>&1 || settings_rc=$?

# 4: 2 つの DB が clean・main ブランチ上・同じ commit
audit_db="${HOME}/.cargo/advisory-db"
deny_db="${HOME}/.cargo/advisory-dbs/${DENY_DB_DIRNAME}"
db_clean() {
  local db="$1" phys top status
  phys="$(cd "${db}" 2> /dev/null && pwd -P)" || return 1
  top="$(run_git -C "${db}" rev-parse --show-toplevel 2> /dev/null)" || return 1
  [ "${top}" = "${phys}" ] || return 1
  status="$(run_git -c status.showUntrackedFiles=all -C "${db}" status --porcelain --ignored 2> /dev/null)" || return 1
  [ -z "${status}" ]
}
db_head() {
  local head
  head="$(run_git -C "$1" rev-parse HEAD 2> /dev/null)" || return 1
  case "${head}" in
    *[!0-9a-f]* | '') return 1 ;;
  esac
  [ "${#head}" -eq 40 ] || return 1
  printf '%s' "${head}"
}
for db in "${audit_db}" "${deny_db}"; do
  if [ ! -d "${db}" ] || ! db_clean "${db}"; then
    echo "error: an advisory DB is missing or not a clean git work tree; run make audit-fetch" >&2
    exit 2
  fi
  cur_ref="$(run_git -C "${db}" symbolic-ref -q HEAD 2> /dev/null)" || cur_ref=""
  if [ "${cur_ref}" != "refs/heads/${ADVISORY_BRANCH}" ]; then
    echo "error: an advisory DB is not on the ${ADVISORY_BRANCH} branch" >&2
    exit 2
  fi
done
head_a="$(db_head "${audit_db}")" || {
  echo "error: cannot read the advisory DB commit" >&2
  exit 2
}
head_d="$(db_head "${deny_db}")" || {
  echo "error: cannot read the second advisory DB commit" >&2
  exit 2
}
if [ "${head_a}" != "${head_d}" ]; then
  echo "error: the two advisory DBs are at different commits; run make audit-fetch" >&2
  exit 2
fi

# 5: lockfile と manifest が通常のファイル（cargo-audit に lockfile を生成させない）
for rd in "${RUN_DIRS[@]}"; do
  for f in Cargo.toml Cargo.lock; do
    if [ ! -f "${ROOT_DIR}/${rd}/${f}" ] || [ -L "${ROOT_DIR}/${rd}/${f}" ]; then
      echo "error: ${rd}/${f} is missing or not a regular file" >&2
      exit 2
    fi
  done
done

# 6: 実行の前の控え。Cargo.lock の sha256 を変数に持つ（一時ファイルを足さない）。
lock_sha() {
  local sum
  sum="$(python3 -I -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$1" 2> /dev/null)" || return 1
  case "${sum}" in
    *[!0-9a-f]* | '') return 1 ;;
  esac
  [ "${#sum}" -eq 64 ] || return 1
  printf '%s' "${sum}"
}
lock_before=()
for rd in "${RUN_DIRS[@]}"; do
  sum="$(lock_sha "${ROOT_DIR}/${rd}/Cargo.lock")" || {
    echo "error: cannot read ${rd}/Cargo.lock" >&2
    exit 2
  }
  lock_before+=("${sum}")
done

# 6b: 例外の前提の確認。cargo metadata を流すので、Cargo.lock の控えの後に置く（前後の不変の照合に含める）。
basis_rc=0
"${DIR}/check-license-exceptions.sh" > /dev/null 2>&1 || basis_rc=$?

tmp_dir="$(mktemp -d)"
# shellcheck disable=SC2329 # trap から呼ばれる
cleanup() {
  rm -f "${tmp_dir}/out" "${tmp_dir}/err" "${tmp_dir}/line"
  rmdir "${tmp_dir}" 2> /dev/null || true
}
trap cleanup EXIT

# summarize <deny|audit> <終了コード>: out・err を読み、1 行の要約を stdout へ、判定（0/1/2）を終了コードで返す。
summarize() {
  python3 -I -c '
import json, re, sys
kind, rc = sys.argv[1], int(sys.argv[2])
out_p, err_p = sys.argv[3], sys.argv[4]
ids = set()
index_failures = 0
def clean(s):
    return s if isinstance(s, str) and re.fullmatch(r"[A-Za-z0-9-]{1,40}", s) else None
try:
    if kind == "deny":
        errors = warnings = 0
        seen_summary = False
        sum_errors = 0
        with open(err_p, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                o = json.loads(line)
                if o.get("type") == "summary":
                    seen_summary = True
                    # DPOL-34: 集計（fields の各検査の errors）の構造を検証し、診断の件数と照合する
                    for v in o["fields"].values():
                        sum_errors += int(v["errors"])
                elif o.get("type") == "diagnostic":
                    fl = o.get("fields", {})
                    sev = fl.get("severity")
                    # index を読めないと yanked を確かめられない（severity によらず数える）
                    if fl.get("code") in ("index-failure", "index-cache-load-failure"):
                        index_failures += 1
                    if sev == "error":
                        errors += 1
                    elif sev == "warning":
                        warnings += 1
                    i = clean((fl.get("advisory") or {}).get("id"))
                    if i and sev == "error":
                        ids.add(i)
        if not seen_summary:
            raise ValueError("no summary")
        if sum_errors != errors:
            raise ValueError("summary and diagnostics disagree")
        n, w = errors, warnings
        label = "errors"
    else:
        with open(out_p, encoding="utf-8") as f:
            o = json.load(f)
        v = o["vulnerabilities"]
        n = int(v["count"])
        for item in v.get("list", []):
            i = clean(item["advisory"]["id"])
            if i:
                ids.add(i)
        # warnings は kind ごとの配列（実物）。{"count", "list"} の形でも読む。読めない形は検査不能
        w = 0
        for x in o.get("warnings", {}).values():
            if isinstance(x, list):
                w += len(x)
            elif isinstance(x, dict) and isinstance(x.get("list"), list):
                w += len(x["list"])
            else:
                raise ValueError("unreadable warnings")
        label = "vulnerabilities"
        # cargo-audit は index の失敗を終了コードにも JSON にも出さず、stderr にだけ書く
        with open(err_p, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = re.sub(r"\x1b\[[0-9;]*m", "", line).strip()
                if line.startswith("error:") or "crates.io index" in line:
                    index_failures += 1
except Exception:
    print("exit %d, unreadable output" % rc)
    sys.exit(2)
if index_failures:
    print("exit %d, index unavailable %d, %s %d, warnings %d, advisories: %s" % (rc, index_failures, label, n, w, ",".join(sorted(ids)) or "none"))
    sys.exit(2)
print("exit %d, %s %d, warnings %d, advisories: %s" % (rc, label, n, w, ",".join(sorted(ids)) or "none"))
if rc == 0 and n == 0:
    sys.exit(0)
if rc != 0 and n > 0:
    sys.exit(1)
sys.exit(2)
' "$1" "$2" "${tmp_dir}/out" "${tmp_dir}/err"
}

# in_dir <dir> <コマンド...>: cwd を固定して実行する。
# shellcheck disable=SC2329 # run_one 経由で呼ばれる
in_dir() {
  local d="$1"
  shift
  (cd "${d}" && "$@")
}

# run_one <ラベル> <deny|audit> <コマンド...>: 実行して要約を出す。判定を result_rc へ。
worst=0
run_one() {
  local label="$1" kind="$2" rc=0 sum_rc=0 line
  shift 2
  : > "${tmp_dir}/out"
  : > "${tmp_dir}/err"
  "$@" > "${tmp_dir}/out" 2> "${tmp_dir}/err" || rc=$?
  line="$(summarize "${kind}" "${rc}")" || sum_rc=$?
  echo "audit-run: ${label}: ${line}"
  # DPOL-34: 0・1 以外（2・想定外の終了コード）は検査不能（fail-closed）
  if [ "${sum_rc}" -eq 1 ] && [ "${worst}" -ne 2 ]; then
    worst=1
  elif [ "${sum_rc}" -ne 0 ] && [ "${sum_rc}" -ne 1 ]; then
    worst=2
  fi
}

echo "audit-run: stage: no-fetch"
echo "audit-run: db commit: ${head_a}"
case "${expiry_rc}" in
  0) echo "audit-run: exception expiry: ok" ;;
  1)
    echo "audit-run: exception expiry: findings (exit 1)"
    [ "${worst}" -eq 2 ] || worst=1
    ;;
  *)
    echo "audit-run: exception expiry: error (exit ${expiry_rc})"
    worst=2
    ;;
esac
# fold <判定>: 0・1 以外は検査不能として worst に畳む（2 が 1 より優先）。
fold() {
  case "$1" in
    0) ;;
    1) [ "${worst}" -eq 2 ] || worst=1 ;;
    *) worst=2 ;;
  esac
}
case "${settings_rc}" in
  0) echo "audit-run: deny settings: ok" ;;
  1) echo "audit-run: deny settings: findings (exit 1)" ;;
  *) echo "audit-run: deny settings: error (exit ${settings_rc})" ;;
esac
fold "${settings_rc}"
case "${basis_rc}" in
  0) echo "audit-run: exception basis: ok" ;;
  1) echo "audit-run: exception basis: findings (exit 1)" ;;
  *) echo "audit-run: exception basis: error (exit ${basis_rc})" ;;
esac
fold "${basis_rc}"
for rd in "${RUN_DIRS[@]}"; do
  if [ "${rd}" = "." ]; then label="<root>"; else label="<root>/${rd}"; fi
  for chk in advisories bans licenses sources; do
    run_one "${label} cargo-deny ${chk}" deny \
      in_dir "${ROOT_DIR}/${rd}" \
      cargo-deny --locked --format json check --config "${ROOT_DIR}/deny.toml" --disable-fetch "${chk}"
  done
  # cargo-audit の直前に、同じ cwd・同じ環境で設定の検査（検査を外す口は無い）
  guard_rc=0
  (cd "${ROOT_DIR}/${rd}" && "${DIR}/check-audit-config.sh" no-fetch > /dev/null) || guard_rc=$?
  if [ "${guard_rc}" -ne 0 ]; then
    echo "audit-run: ${label} cargo-audit: skipped, config check exit ${guard_rc}"
    if [ "${guard_rc}" -eq 1 ] && [ "${worst}" -ne 2 ]; then
      worst=1
    elif [ "${guard_rc}" -ne 1 ]; then
      worst=2
    fi
    continue
  fi
  run_one "${label} cargo-audit" audit \
    in_dir "${ROOT_DIR}/${rd}" \
    cargo-audit audit --no-fetch --file Cargo.lock --json
done

# 実行の後の照合。変化は固定の語だけで出す（パス・ハッシュ値は出さない。SECR-23）。変化・読めない形は 2。
inv_changed=()
inv_unreadable=0
for db in "${audit_db}" "${deny_db}"; do
  if [ "${db}" = "${audit_db}" ]; then dbl="advisory db (cargo-audit)"; else dbl="advisory db (cargo-deny)"; fi
  if [ ! -d "${db}" ] || ! db_clean "${db}"; then
    inv_changed+=("${dbl}")
    continue
  fi
  cur_ref="$(run_git -C "${db}" symbolic-ref -q HEAD 2> /dev/null)" || cur_ref=""
  cur_head="$(db_head "${db}")" || { inv_unreadable=1; continue; }
  if [ "${cur_ref}" != "refs/heads/${ADVISORY_BRANCH}" ] || [ "${cur_head}" != "${head_a}" ]; then
    inv_changed+=("${dbl}")
  fi
done
i=0
for rd in "${RUN_DIRS[@]}"; do
  if [ "${rd}" = "." ]; then label="<root>"; else label="<root>/${rd}"; fi
  lf="${ROOT_DIR}/${rd}/Cargo.lock"
  if [ ! -f "${lf}" ] || [ -L "${lf}" ]; then
    inv_changed+=("${label}/Cargo.lock")
  elif cur_sum="$(lock_sha "${lf}")"; then
    [ "${cur_sum}" = "${lock_before[${i}]}" ] || inv_changed+=("${label}/Cargo.lock")
  else
    inv_unreadable=1
  fi
  i=$((i + 1))
done
# changed と unreadable は併発しうるので独立に出し、どちらも無いときだけ unchanged
if [ "${#inv_changed[@]}" -gt 0 ]; then
  for item in "${inv_changed[@]}"; do
    echo "audit-run: invariant: changed (${item})"
  done
  worst=2
fi
if [ "${inv_unreadable}" -ne 0 ]; then
  echo "audit-run: invariant: unreadable"
  worst=2
fi
if [ "${#inv_changed[@]}" -eq 0 ] && [ "${inv_unreadable}" -eq 0 ]; then
  echo "audit-run: invariant: unchanged"
fi

case "${worst}" in
  0) echo "audit-run: result: ok" ;;
  1) echo "audit-run: result: findings" ;;
  *) echo "audit-run: result: error" ;;
esac
exit "${worst}"
