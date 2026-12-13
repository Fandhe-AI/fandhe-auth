#!/usr/bin/env bash
# 基準の rev との公開 API の差分を検査し、破壊的変更で失敗する（TASK-717 (2/8)・LIB-8）。
# 主は cargo-semver-checks（--release-type minor 固定。合否を決める）、参考は cargo-public-api（消えた行の数を出すだけ。合否にしない）。
# 基準は環境変数 API_BASELINE_REV で明示する。既定値は置かない（比較の相手は未決。docs/records/task-717-versioning.md の 7 章）。
# 対象は本体の 4 crate。基準の木に無い crate は「基準なし」として比較から外し、数を出す。実際に比べた数が足りなければ 2。
# major を許す・対象を減らす引数や環境変数は作らない（DPOL-30〜32 の向き）。
# 実行のたびに自己試験（workspace 外の見本 crate での陰性・陽性対照）を先に流し、検出器が常に 0 を返す状態を防ぐ。
# 道具の版は出すだけで止めない（版は人が確定する）。基準の木・target は mktemp の下だけに置き、作業ツリーを変えない。
# 出力は crate 名・道具名・件数・lint 名・判定だけ（生の出力・絶対パスは出さない）。
# 終了コード: 0 合格 / 1 破壊的変更または自己試験の異常 / 2 検査不能（fail-closed）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"
cd "${ROOT_DIR}"
export LC_ALL=C

reject_args "check-api-diff.sh" "$@"

TARGET_PKGS=(
  fandhe-auth-core
  fandhe-auth-secret
  fandhe-auth-db-tests
  fandhe-auth-client
)

TMP=""
ACTIVE_REPO=""
ACTIVE_WT=""
cleanup() {
  if [ -n "${ACTIVE_WT}" ] && [ -n "${ACTIVE_REPO}" ]; then
    git -C "${ACTIVE_REPO}" worktree remove --force "${ACTIVE_WT}" >/dev/null 2>&1 || true
    git -C "${ACTIVE_REPO}" worktree prune >/dev/null 2>&1 || true
  fi
  if [ -n "${TMP}" ]; then
    rm -rf "${TMP}"
  fi
}
trap cleanup EXIT

die2() {
  echo "error: $*" >&2
  exit 2
}

require_cmd git || exit 2
require_cmd cargo || exit 2
require_cmd cargo-semver-checks || exit 2
require_cmd cargo-public-api || exit 2
require_cmd comm || exit 2
require_cmd sort || exit 2

REV_IN="${API_BASELINE_REV:-}"
if [ -z "${REV_IN}" ]; then
  echo "usage: API_BASELINE_REV=<rev> scripts/check-api-diff.sh (基準の rev を明示する。既定値は無い)" >&2
  exit 2
fi
case "${REV_IN}" in
  -*) die2 "API_BASELINE_REV must not start with '-'" ;;
esac
BASE_SHA="$(git rev-parse --verify --end-of-options "${REV_IN}^{commit}" 2>/dev/null)" || die2 "API_BASELINE_REV does not resolve to a commit"

TMP="$(mktemp -d)"
export CARGO_TARGET_DIR="${TMP}/target"
# 版は変数で受け、失敗は 2 にする。先頭行は head を使わず取り出す（SIGPIPE で中断させない）。
# 結果は VER_LINE へ置く（コマンド置換の中で die2 しても親が止まらないため）。
VER_LINE=""
ver_line() {
  local v
  v="$("$@" --version 2>/dev/null)" || die2 "cannot run: $1 $2"
  v="${v%%$'\n'*}"
  VER_LINE="$(printf '%s' "${v}" | tr -cd "[:alnum:]. -")"
}
ver_line cargo semver-checks
log "${VER_LINE}"
ver_line cargo public-api
log "${VER_LINE}"

# api_check <repo> <sha> <pkg>...: repo の作業ツリーを sha の木と比べる。結果はグローバルへ置く。
#   R_SEMVER / R_PUBAPI: 0 合格・1 破壊的変更・2 道具の誤り。 R_COMPARED: semver-checks が比べた数。
#   R_SKIPPED: 基準なしで外した数。 R_RULES: 当たった lint 名（空白区切り）。 R_REMOVED: public-api の消えた行の数。
R_SEMVER=0 R_PUBAPI=0 R_COMPARED=0 R_SKIPPED=0 R_RULES="" R_REMOVED=0
api_check() {
  local repo="$1" sha="$2" pkg d out rc n
  shift 2
  R_SEMVER=0 R_PUBAPI=0 R_COMPARED=0 R_SKIPPED=0 R_RULES="" R_REMOVED=0
  local work
  work="$(mktemp -d "${TMP}/w.XXXXXX")"
  ACTIVE_REPO="${repo}"
  ACTIVE_WT="${work}/base"
  git -C "${repo}" worktree add --detach "${ACTIVE_WT}" "${sha}" >/dev/null 2>&1 || { R_SEMVER=2; R_PUBAPI=2; return 0; }
  for pkg in "$@"; do
    d="crates/${pkg#fandhe-auth-}"
    if ! git -C "${repo}" cat-file -e "${sha}:${d}/Cargo.toml" 2>/dev/null; then
      R_SKIPPED=$((R_SKIPPED + 1))
      continue
    fi
    # 主: cargo-semver-checks
    out="${work}/semver.txt"
    rc=0
    (cd "${repo}" && cargo semver-checks -p "${pkg}" --baseline-rev "${sha}" --release-type minor) >"${out}" 2>&1 || rc=$?
    n="$(grep -c '^ *Checking ' "${out}" || true)"
    R_COMPARED=$((R_COMPARED + n))
    if [ "${rc}" -ne 0 ]; then
      if grep -q 'semver requires new' "${out}"; then
        [ "${R_SEMVER}" -eq 2 ] || R_SEMVER=1
        R_RULES="${R_RULES} $(sed -n 's/^--- failure \([a-z_0-9]*\):.*/\1/p' "${out}" | sort -u | tr '\n' ' ')"
      else
        R_SEMVER=2
      fi
    elif [ "${n}" -ne 1 ]; then
      R_SEMVER=2
    fi
    # 参考: cargo-public-api（基準にあって今に無い行の数）。文字列の差は互換変更も拾うので合否にせず、件数だけ出す（LIB-8）。
    # 互換の評価は主（semver-checks）が持つ。道具が動かない・出力が空のときだけ 2（fail-closed）。
    if (cd "${ACTIVE_WT}" && cargo public-api -sss -p "${pkg}") 2>/dev/null | sort >"${work}/base.txt" \
      && (cd "${repo}" && cargo public-api -sss -p "${pkg}") 2>/dev/null | sort >"${work}/cur.txt" \
      && [ -s "${work}/base.txt" ] && [ -s "${work}/cur.txt" ]; then
      n="$(comm -23 "${work}/base.txt" "${work}/cur.txt" | wc -l | tr -d ' ')"
      R_REMOVED=$((R_REMOVED + n))
    else
      R_PUBAPI=2
    fi
  done
  git -C "${repo}" worktree remove --force "${ACTIVE_WT}" >/dev/null 2>&1 || true
  git -C "${repo}" worktree prune >/dev/null 2>&1 || true
  ACTIVE_WT=""
  ACTIVE_REPO=""
  rm -rf "${work}"
}

verdict() {
  if [ "${R_SEMVER}" -eq 2 ] || [ "${R_PUBAPI}" -eq 2 ]; then
    echo 2
  elif [ "${R_SEMVER}" -eq 1 ] || [ "${R_PUBAPI}" -eq 1 ]; then
    echo 1
  else
    echo 0
  fi
}

# 自己試験の見本（version 1.0.0 の workspace 外の crate）。ケースごとに src/lib.rs を作り直す。
fixture_src() {
  local keep="a: u32" gone="pub fn gone() {}" tmeth="" evar="A, B" nvar="A" extra=""
  case "$1" in
    base) ;;
    A1) extra="pub fn added() {}" ;;
    A2) tmeth="fn d(&self) {}" ;;
    A3) nvar="A, B" ;;
    B1) tmeth="fn req(&self);" ;;
    B2) keep="a: u64" ;;
    B3) gone="" ;;
    B4) evar="A, B, C" ;;
    *) die2 "unknown fixture case" ;;
  esac
  printf 'pub fn keep(%s) -> u32 { 0 }\n%s\npub trait T { fn m(&self); %s }\npub enum E { %s }\n#[non_exhaustive]\npub enum N { %s }\npub struct S;\n%s\n' \
    "${keep}" "${gone}" "${tmeth}" "${evar}" "${nvar}" "${extra}"
}

# B2（引数の型の変更）は主が検知しない既知の限界で、合否にしない。参考の public-api が消えた行を 1 件以上数えることだけを確かめる（期待の合否は 0）。
SELF_CASES="A1:0 A2:0 A3:0 B1:1 B2:0 B3:1 B4:1"
INFO_REMOVED_CASES=" B2 "
self_test() {
  local fx="${TMP}/fixture" c exp got
  mkdir -p "${fx}/crates/fixture/src"
  printf '[workspace]\nmembers = ["crates/fixture"]\nresolver = "2"\n' >"${fx}/Cargo.toml"
  printf '[package]\nname = "fandhe-auth-fixture"\nversion = "1.0.0"\nedition = "2021"\n' >"${fx}/crates/fixture/Cargo.toml"
  fixture_src base >"${fx}/crates/fixture/src/lib.rs"
  git -C "${fx}" init -q
  git -C "${fx}" add -A
  git -C "${fx}" -c user.name=fixture -c user.email=fixture@example.invalid -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -q -m base
  local sha
  sha="$(git -C "${fx}" rev-parse HEAD)"
  for c in ${SELF_CASES}; do
    exp="${c#*:}"
    c="${c%%:*}"
    fixture_src "${c}" >"${fx}/crates/fixture/src/lib.rs"
    api_check "${fx}" "${sha}" fandhe-auth-fixture
    got="$(verdict)"
    log "self-test ${c}: semver=${R_SEMVER} public-api=${R_PUBAPI} verdict=${got} expected=${exp}"
    if [ "${got}" = "2" ]; then
      die2 "self-test ${c}: a tool failed (semver=${R_SEMVER} public-api=${R_PUBAPI})"
    fi
    if [ "${R_COMPARED}" -ne 1 ]; then
      die2 "self-test ${c}: cargo-semver-checks did not compare the fixture"
    fi
    case "${INFO_REMOVED_CASES}" in
      *" ${c} "*)
        if [ "${R_REMOVED}" -lt 1 ]; then
          echo "error: self-test ${c}: public-api counted no removed line (detector abnormal)" >&2
          exit 1
        fi
        ;;
    esac
    if [ "${got}" != "${exp}" ]; then
      echo "error: self-test ${c} mismatch (detector abnormal)" >&2
      exit 1
    fi
  done
  rm -rf "${fx}"
}

self_test
log "self-test passed"

api_check "${ROOT_DIR}" "${BASE_SHA}" "${TARGET_PKGS[@]}"
EXPECT=$(( ${#TARGET_PKGS[@]} - R_SKIPPED ))
log "targets=${#TARGET_PKGS[@]} no-baseline=${R_SKIPPED} compared=${R_COMPARED} public-api-removed-lines(info)=${R_REMOVED}"
V="$(verdict)"
if [ "${R_COMPARED}" -lt "${EXPECT}" ] || [ "${EXPECT}" -lt 1 ]; then
  die2 "compared ${R_COMPARED} crate(s), expected ${EXPECT}"
fi
if [ "${V}" = "2" ]; then
  die2 "a tool failed (semver=${R_SEMVER} public-api=${R_PUBAPI})"
fi
if [ "${V}" = "1" ]; then
  log "breaking change detected: semver=${R_SEMVER} public-api=${R_PUBAPI} rules:${R_RULES:- none}"
  exit 1
fi
log "no breaking change against the baseline"
