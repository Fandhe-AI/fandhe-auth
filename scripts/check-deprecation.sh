#!/usr/bin/env bash
# 破壊的変更時の deprecated と移行期間の規則（LIB-9）の検査（TASK-717 (4/8)・D-2026-12-17-2）。判定の中身は deprecation-lib.sh。
# make api-diff が見ない「削除の前に #[deprecated] の版があったか」を見る。基準は API_BASELINE_REV（既定値なし。公開版の代わりの base。D-2026-12-17-2）。
# 規則 DP0〜DP3 は書き手の提案で、確定は人（ACPT-7）。削除は cargo-semver-checks（--release-type minor）の *_missing の項目で、基準の木のソースの #[deprecated] を、ファイル全体を写して読む（確実に言えない形は検査不能）。
# 公開の事実・移行期間の長さ（Q-2026-10-30-19 未決）・変更記録は見ない（人の確認は docs/records/task-717-versioning.md）。発見的な走査で、人のレビュー（TASK-83）の代わりにならず、LIB-9 を確定にしない。
# 対象は本体の 4 crate。基準の木に無い crate は外し、数を出す。比べた数が足りなければ 2。外す・緩める引数や環境変数は作らない（DPOL-30〜32 の向き）。make check・CI には結線しない（未決）。
# 実行のたびに自己試験（workspace 外の見本 crate での陰性・陽性対照）を先に流す。作業ツリーは変えず、一時物は mktemp の下だけに置く。
# 出力は crate 名・規則 ID・lint 名・項目の経路・件数だけ（生の出力・絶対パスは出さない）。
# 終了コード: 0 違反も検査不能も無い / 1 違反（自己試験の異常を含む）/ 2 検査不能（fail-closed）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
command -v git >/dev/null 2>&1 || { echo "error: required command not found on PATH: git (run \`make doctor\` for details)" >&2; exit 2; }
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"
# shellcheck source=./lintcfg-lib.sh
source "${DIR}/lintcfg-lib.sh"
# shellcheck source=./deprecation-lib.sh
source "${DIR}/deprecation-lib.sh"
cd "${ROOT_DIR}"
export LC_ALL=C

reject_args "check-deprecation.sh" "$@"

TARGET_PKGS=(fandhe-auth-core fandhe-auth-secret fandhe-auth-db-tests fandhe-auth-client)

TMP=""
trap '[ -z "${TMP}" ] || rm -rf "${TMP}"' EXIT

die2() {
  echo "error: $*" >&2
  exit 2
}

require_cmd git || exit 2
require_cmd cargo || exit 2
require_cmd cargo-semver-checks || exit 2
require_cmd awk || exit 2
require_cmd python3 || exit 2
python3 -I -c 'import tomllib' >/dev/null 2>&1 || die2 "python3 with tomllib (3.11+) is required to inspect lint-level configuration"
require_cmd sort || exit 2

REV_IN="${API_BASELINE_REV:-}"
if [ -z "${REV_IN}" ]; then
  echo "usage: API_BASELINE_REV=<rev> scripts/check-deprecation.sh (基準の rev を明示する。既定値は無い)" >&2
  exit 2
fi
case "${REV_IN}" in
  -*) die2 "API_BASELINE_REV must not start with '-'" ;;
esac
BASE_SHA="$(git rev-parse --verify --end-of-options "${REV_IN}^{commit}" 2>/dev/null)" || die2 "API_BASELINE_REV does not resolve to a commit"

TMP="$(d0="$(mktemp -d)" && cd "${d0}" && pwd -P)" || die2 "cannot create a temporary directory"
export CARGO_TARGET_DIR="${TMP}/target"
v="$(cargo semver-checks --version 2>/dev/null)" || die2 "cannot run: cargo semver-checks"
log "$(printf '%s' "${v%%$'\n'*}" | tr -cd "[:alnum:]. -")"

# scan_crate <repo> <sha> <pkg>: 結果はグローバルへ置く。
#   S_VIOL 違反の数（DP0〜DP3）。 S_UNK 検査不能の数。 S_REMOVED 削除された項目の数。 S_COMPARED 比べた数（0 か 1）。 S_SKIPPED 基準なしで外した数。
S_VIOL=0 S_UNK=0 S_REMOVED=0 S_COMPARED=0 S_SKIPPED=0
scan_crate() {
  local repo="$1" sha="$2" pkg="$3" d out rc n vers checks lint item loc path line rel work rec f st sub rest
  S_VIOL=0 S_UNK=0 S_REMOVED=0 S_COMPARED=0 S_SKIPPED=0
  d="crates/${pkg#fandhe-auth-}"
  if ! git -C "${repo}" cat-file -e "${sha}:${d}/Cargo.toml" 2>/dev/null; then
    S_SKIPPED=1
    return 0
  fi
  # 削除の lint を metadata で無効化できる（検出 0 のまま合格する）ので、設定があれば検査不能にする（LIB-9）。
  # TOML を構造として読む（引用キーの Unicode エスケープを文字列検索では見落とすため）。読めない・不正は検査不能。
  for f in "${repo}/Cargo.toml" "${repo}/${d}/Cargo.toml"; do
    n=0
    n="$(lintcfg_count_stdin <"${f}" 2>/dev/null)" || n=x
    if [ "${n}" != 0 ]; then
      S_UNK=$((S_UNK + 1)); log "${pkg}: cargo-semver-checks metadata in Cargo.toml could disable removal lints or cannot be read as TOML (cannot inspect)"
      return 0
    fi
  done
  work="$(mktemp -d "${TMP}/w.XXXXXX")"
  # DP0: 今の木。
  local files=()
  while IFS= read -r f; do files+=("${f}"); done < <(cd "${repo}" && find "${d}/src" -type f -name '*.rs' 2>/dev/null | sort)
  if [ "${#files[@]}" -gt 0 ]; then
    while IFS="$(printf '\t')" read -r st loc; do
      [ -n "${st}" ] || continue
      if [ "${st}" = "V" ]; then
        S_VIOL=$((S_VIOL + 1)); log "${pkg}: DP0 #[deprecated] needs since = \"X.Y.Z\" and a non-empty note: ${loc}"
      else
        S_UNK=$((S_UNK + 1)); log "${pkg}: cfg_attr deprecated or unreadable source (unclosed comment or string) cannot be inspected: ${loc}"
      fi
    done < <(cd "${repo}" && dep_scan_static "${files[@]}")
  fi
  # 削除: cargo-semver-checks（版によらず --release-type minor）。基準の clone の場所を毎回作り直す。
  rm -rf "${CARGO_TARGET_DIR}/semver-checks"
  out="${work}/semver.txt"
  rc=0
  (cd "${repo}" && cargo semver-checks -p "${pkg}" --baseline-rev "${sha}" --release-type minor) >"${out}" 2>&1 || rc=$?
  n="$(grep -c '^ *Checking ' "${out}" || true)"
  vers="$(sed -n 's/^ *Checking [^ ]* v\([^ ]*\) -> v\([^ ]*\) (.*/\1 \2/p' "${out}")"
  checks="$(sed -n 's/^ *Checked \[[^]]*\] *\([0-9][0-9]*\) checks:.*/\1/p' "${out}")"
  if [ "${n}" -ne 1 ] || [ -z "${vers}" ] || [ -z "${checks}" ] || [ "${checks}" -lt 1 ]; then
    S_UNK=$((S_UNK + 1)); log "${pkg}: cargo-semver-checks did not run a readable comparison (cannot inspect)"
    rm -rf "${work}"; return 0
  fi
  if [ "${rc}" -ne 0 ] && ! grep -q 'semver requires new' "${out}"; then
    S_UNK=$((S_UNK + 1)); log "${pkg}: cargo-semver-checks failed (cannot inspect)"
    rm -rf "${work}"; return 0
  fi
  S_COMPARED=1
  rec="${work}/rec.txt"
  : >"${rec}"
  # *_missing の lint の項目を「lint<TAB>項目<TAB>状態」に直す。状態は基準の木の git show で取ったソースから読む（道具の clone の場所は使わない）。
  awk '
    /^--- failure / { lint = $3; sub(/:$/, "", lint); inl = 0; next }
    /^Failed in:/ { inl = (lint ~ /_missing$/); next }
    /^$/ { inl = 0; next }
    inl && /^  / { l = substr($0, 3); i = index(l, ", previously in file "); if (i) print lint "\t" substr(l, 1, i - 1) "\t" substr(l, i + 21); else print lint "\t" l "\t" }
  ' "${out}" >"${work}/items.txt"
  while IFS="$(printf '\t')" read -r lint item loc; do
    S_REMOVED=$((S_REMOVED + 1))
    st="unreadable"
    path="${loc%:*}"; line="${loc##*:}"
    sub="${CARGO_TARGET_DIR}/semver-checks/"
    case "${path}" in
      "${sub}"*)
        # 基準の clone の下の階層（版により 1〜2 段）は決め打ちせず、最初の /crates/ から後ろを相対パスにする。
        rest="${path#"${sub}"}"
        rel=""
        case "${rest}" in */crates/*) rel="crates/${rest#*/crates/}" ;; esac
        case "${rel}" in
          *..* | /* | "") rel="" ;;
          "${d}"/src/*.rs) ;;
          *) rel="" ;;
        esac
        if [ -n "${rel}" ] && [[ "${line}" =~ ^[0-9]+$ ]]; then
          f="${work}/src/${rel}"
          mkdir -p "${f%/*}"
          if [ -f "${f}" ] || git -C "${repo}" show "${sha}:${rel}" >"${f}" 2>/dev/null; then
            st="$(dep_attr_at "${f}" "${line}")"
          fi
        fi
        ;;
    esac
    printf '%s\t%s\t%s\n' "${lint}" "${item}" "${st}" >>"${rec}"
  done <"${work}/items.txt"
  log "${pkg}: v${vers% *} -> v${vers#* } checks=${checks} removed-items=${S_REMOVED}"
  local kind code1 text
  while IFS="$(printf '\t')" read -r kind code1 text; do
    [ -n "${kind}" ] || continue
    if [ "${kind}" = "V" ]; then
      S_VIOL=$((S_VIOL + 1)); log "${pkg}: ${code1} ${text}"
    else
      S_UNK=$((S_UNK + 1)); log "${pkg}: cannot inspect: ${code1}"
    fi
  done < <(dep_judge "${vers% *}" "${vers#* }" "${rec}")
  rm -rf "${work}"
}

# 自己試験の見本。fixture_write <ケース> <repo>: 基準の版・基準のソース・今の版・今のソースを決め、基準をコミットして今を置く。
FIX_DEP1='#[deprecated(since = "1.0.0", note = "use keep")]'
fixture_write() {
  local c="$1" fx="$2" v0="1.0.0" v1="2.0.0" b="" n="pub fn keep() {}"
  case "${c}" in
    P1) b="${FIX_DEP1}"$'\npub fn gone() {}\npub fn keep() {}' ;;
    P2) v0="0.1.0"; v1="0.2.0"; b="#[deprecated(since = \"0.1.0\", note = \"use keep\")]"$'\npub fn gone() {}\npub fn keep() {}' ;;
    P3) b=$'pub enum E {\n    A,\n    #[deprecated(since = "1.0.0", note = "n")]\n    B,\n}\npub trait T {\n    fn m(&self);\n    #[deprecated(since = "1.0.0", note = "n")]\n    fn old(&self) {}\n}\n/// doc\n#[deprecated(\n    since = "1.0.0",\n    note = "x"\n)]\n#[must_use]\npub fn gone() -> u32 { 0 }\npub fn keep() {}'
      n=$'pub enum E {\n    A,\n}\npub trait T {\n    fn m(&self);\n}\npub fn keep() {}' ;;
    N1) b=$'pub fn gone() {}\npub fn keep() {}' ;;
    N2) v1="1.1.0"; b="${FIX_DEP1}"$'\npub fn gone() {}\npub fn keep() {}' ;;
    N3) b=$'pub enum E {\n    A,\n    B,\n}\npub fn keep() {}'; n=$'pub enum E {\n    A,\n}\npub fn keep() {}' ;;
    N4) v1="1.0.0"; b=$'#[deprecated]\npub fn old() {}\npub fn keep() {}'; n="${b}" ;;
    N5) b=$'#[deprecated(since = "2.0.0", note = "n")]\npub fn gone() {}\npub fn keep() {}' ;;
    N6) b="${FIX_DEP1}"$'\npub fn kept() {}\n/// doc\npub fn gone() {}\npub fn keep() {}'; n="${FIX_DEP1}"$'\npub fn kept() {}\npub fn keep() {}' ;;
    V1) v1="0.9.0"; b="${FIX_DEP1}"$'\npub fn gone() {}\npub fn keep() {}' ;;
    *) die2 "unknown fixture case" ;;
  esac
  rm -rf "${fx}"
  mkdir -p "${fx}/crates/fixture/src"
  printf '[workspace]\nmembers = ["crates/fixture"]\nresolver = "2"\n' >"${fx}/Cargo.toml"
  printf '[package]\nname = "fandhe-auth-fixture"\nversion = "%s"\nedition = "2021"\n' "${v0}" >"${fx}/crates/fixture/Cargo.toml"
  printf '%s\n' "${b}" >"${fx}/crates/fixture/src/lib.rs"
  git -C "${fx}" init -q
  git -C "${fx}" add -A
  git -C "${fx}" -c user.name=fixture -c user.email=fixture@example.invalid -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -q -m base
  FIX_SHA="$(git -C "${fx}" rev-parse HEAD)"
  printf '[package]\nname = "fandhe-auth-fixture"\nversion = "%s"\nedition = "2021"\n' "${v1}" >"${fx}/crates/fixture/Cargo.toml"
  printf '%s\n' "${n}" >"${fx}/crates/fixture/src/lib.rs"
}
# result_code: scan_crate の後のグローバルから 0・1・2 を決める（違反が先、次に検査不能）。
result_code() {
  if [ "${S_VIOL}" -gt 0 ]; then echo 1; elif [ "${S_UNK}" -gt 0 ]; then echo 2; else echo 0; fi
}
# ケース:期待。P* は 0（削除が 1 件以上と数えられること）、N* は 1（違反の例）、V1 は 2（版を下げた）。
SELF_CASES="P1:0 P2:0 P3:0 N1:1 N2:1 N3:1 N4:1 N5:1 N6:1 V1:2"
self_test() {
  local fx="${TMP}/fixture" c exp got
  for c in ${SELF_CASES}; do
    exp="${c#*:}"; c="${c%%:*}"
    fixture_write "${c}" "${fx}"
    # 見本の log は静かにする（本走査の出力と混ぜない）。
    scan_crate "${fx}" "${FIX_SHA}" fandhe-auth-fixture >"${TMP}/st.log" 2>&1
    got="$(result_code)"
    log "self-test ${c}: violations=${S_VIOL} cannot-inspect=${S_UNK} removed=${S_REMOVED} result=${got} expected=${exp}"
    if [ "${S_COMPARED}" -ne 1 ]; then
      die2 "self-test ${c}: cargo-semver-checks did not compare the fixture"
    fi
    case "${c}" in
      N4) ;;
      *) if [ "${S_REMOVED}" -lt 1 ]; then echo "error: self-test ${c}: no removed item was counted (detector abnormal)" >&2; exit 1; fi ;;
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

TOTAL_VIOL=0 TOTAL_UNK=0 COMPARED=0 SKIPPED=0
for pkg in "${TARGET_PKGS[@]}"; do
  scan_crate "${ROOT_DIR}" "${BASE_SHA}" "${pkg}"
  TOTAL_VIOL=$((TOTAL_VIOL + S_VIOL)); TOTAL_UNK=$((TOTAL_UNK + S_UNK))
  COMPARED=$((COMPARED + S_COMPARED)); SKIPPED=$((SKIPPED + S_SKIPPED))
done
EXPECT=$(( ${#TARGET_PKGS[@]} - SKIPPED ))
log "targets=${#TARGET_PKGS[@]} no-baseline=${SKIPPED} compared=${COMPARED} violations=${TOTAL_VIOL} cannot-inspect=${TOTAL_UNK}"
if [ "${TOTAL_VIOL}" -gt 0 ]; then
  log "LIB-9 rule violation(s) found (DP0-DP3, the writer's proposal; a human decides)"
  exit 1
fi
if [ "${TOTAL_UNK}" -gt 0 ] || [ "${COMPARED}" -lt "${EXPECT}" ] || [ "${EXPECT}" -lt 1 ]; then
  die2 "cannot inspect (compared ${COMPARED} of ${EXPECT} crate(s), cannot-inspect=${TOTAL_UNK})"
fi
log "no DP0-DP3 violation against the baseline (publication of the deprecated version, the migration period and the change log are not checked)"
