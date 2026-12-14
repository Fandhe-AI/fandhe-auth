#!/usr/bin/env bash
# 本体の 4 crate の公開 API を責務表の区分へ分類し、LIB-3 の走査をする（LIB-1・LIB-3・D-2026-11-21-7・D-2026-11-21-12・TASK-717 追記・#6330）。
# 一覧は cargo-public-api の `-sss`（既定の feature。LIB-8 の check-api-diff.sh と同じ呼び方）。判定の中身は lib-api-lib.sh、対応表は lib-api-classes.txt。
# 分類（区分の無い公開項目）と LIB-3（型の経路の根が std・core・alloc・本体の 4 crate の外）は別の検査で、どちらも 0 件でなければ通らない。
# 対象を減らす・別の一覧や対応表を渡す引数や環境変数は作らない（DPOL-30〜32 の向き）。分類の確定・対応表の承認は人が行う（ACPT-7）。
# 実行のたびに自己試験（workspace 外の見本 crate での陽性・陰性対照）を先に流し、検出器が常に 0 を返す状態を防ぐ。
# 出力は crate 名・経路・種類・件数・区分名だけ（道具の生の出力・絶対パスは出さない）。
# 終了コード: 0 区分の無い項目も LIB-3 の違反も 0 件 / 1 どちらかが 1 件以上（自己試験の異常を含む）/ 2 検査不能（道具・nightly の欠け・一覧が空・対応表の誤り・未知の行）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# lib.sh は git rev-parse を使うので、その前に git の有無を確かめる（無ければ 2）。
command -v git >/dev/null 2>&1 || { echo "error: required command not found on PATH: git (run \`make doctor\` for details)" >&2; exit 2; }
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"
# shellcheck source=./lib-api-lib.sh
source "${DIR}/lib-api-lib.sh"
cd "${ROOT_DIR}"
export LC_ALL=C

reject_args "check-lib-api.sh" "$@"

CLASSES="${DIR}/lib-api-classes.txt"
TMP=""
trap '[ -z "${TMP}" ] || rm -rf "${TMP}"' EXIT

die2() {
  echo "error: $*" >&2
  exit 2
}

require_cmd cargo || exit 2
require_cmd cargo-public-api || exit 2
require_cmd sort || exit 2
require_cmd awk || exit 2
[ -f "${CLASSES}" ] || die2 "class table not found"

TMP="$(mktemp -d)"
export CARGO_TARGET_DIR="${TMP}/target"
v="$(cargo public-api --version 2>/dev/null)" || die2 "cannot run: cargo public-api"
log "$(printf '%s' "${v%%$'\n'*}" | tr -cd "[:alnum:]. -")"

# list_for <crate dir> <package>: 一覧を sort して標準出力へ。道具の出力（標準エラー）は捨てる。
list_for() {
  local out
  out="$(cd "$1" && cargo public-api -sss -p "$2" 2>/dev/null)" || return 1
  printf '%s\n' "${out}" | sort
}

# 自己試験の見本: workspace 外の crate（名前は本体の core。対応表は見本用の別の表）。型を出す外部 crate の見本は path 依存の sqlx（ネットワーク不要）。
fixture_src() {
  local extra="" mod=""
  case "$1" in
    base) ;;
    unclassified) mod="pub mod beta { pub fn b() -> u32 { 0 } }" ;;
    lib3) extra="pub fn g(_: sqlx::P) {}" ;;
    *) die2 "unknown fixture case" ;;
  esac
  printf 'pub mod alpha {\n    pub struct Thing { pub a: u32 }\n    pub enum E { V(u32) }\n    pub trait T { fn m(&self); }\n    impl T for Thing { fn m(&self) {} }\n    pub use self::inner::X;\n    mod inner { pub struct X; }\n    %s\n}\npub use alpha::Thing as Reexp;\n%s\n' "${extra}" "${mod}"
}

# self_case <名前> <fixture の種類> <対応表の本文> <期待の終了コード> [出力に含む文字列]
self_case() {
  local name="$1" kind="$2" table="$3" want="$4" frag="${5:-}" fx="${TMP}/fixture" out rc=0
  rm -rf "${fx}"
  mkdir -p "${fx}/sqlx/src" "${fx}/c/src"
  printf '[package]\nname = "sqlx"\nversion = "0.0.1"\nedition = "2021"\n' >"${fx}/sqlx/Cargo.toml"
  printf 'pub struct P;\n' >"${fx}/sqlx/src/lib.rs"
  printf '[workspace]\n[package]\nname = "fandhe-auth-core"\nversion = "0.0.1"\nedition = "2021"\n[dependencies]\nsqlx = { path = "../sqlx" }\n' >"${fx}/c/Cargo.toml"
  fixture_src "${kind}" >"${fx}/c/src/lib.rs"
  printf '%b' "${table}" >"${fx}/classes.txt"
  if ! list_for "${fx}/c" fandhe-auth-core >"${fx}/list.txt"; then
    die2 "self-test ${name}: cargo public-api failed"
  fi
  [ -s "${fx}/list.txt" ] || die2 "self-test ${name}: cargo public-api produced no list"
  out="$(libapi_judge "${fx}/classes.txt" core "${fx}/list.txt" | libapi_verdict)" || rc=$?
  log "self-test ${name}: exit=${rc} expected=${want}"
  if [ "${rc}" != "${want}" ] || { [ -n "${frag}" ] && ! printf '%s\n' "${out}" | grep -qF -- "${frag}"; }; then
    echo "error: self-test ${name} mismatch (detector abnormal)" >&2
    exit 1
  fi
}

TBL_OK='core|.|type-judgment|a|T\ncore|alpha|type-judgment|a,b|T\n'
self_case positive base "${TBL_OK}" 0 "unclassified=0 lib3-violations=0"
self_case unclassified-module unclassified "${TBL_OK}" 1 "unclassified: core fandhe_auth_core::beta::b"
self_case lib3-external-type lib3 "${TBL_OK}" 1 "uses root \`sqlx\`"
# 再エクスポートは新しい経路の項目として、trait の実装のメソッドは型の module に属する項目として数えられる。
self_case surface base 'core|.|type-judgment|a|T\n' 1 "unclassified: core fandhe_auth_core::alpha::X"
self_case surface-method base 'core|.|type-judgment|a|T\n' 1 "fandhe_auth_core::alpha::Thing::m"
log "self-test passed"

: >"${TMP}/records.txt"
for c in ${LIBAPI_CRATES}; do
  if ! list_for "${ROOT_DIR}" "fandhe-auth-${c}" >"${TMP}/list-${c}.txt"; then
    die2 "cargo public-api failed for ${c}"
  fi
  [ -s "${TMP}/list-${c}.txt" ] || die2 "cargo public-api produced no list for ${c}"
  libapi_judge "${CLASSES}" "${c}" "${TMP}/list-${c}.txt" >>"${TMP}/records.txt"
done

rc=0
out="$(libapi_verdict <"${TMP}/records.txt")" || rc=$?
while IFS= read -r line; do log "${line}"; done <<EOT
${out}
EOT
if [ "${rc}" -eq 0 ]; then
  log "every public item has a class and no LIB-3 violation (the classification itself is a proposal; a human confirms it)"
fi
exit "${rc}"
