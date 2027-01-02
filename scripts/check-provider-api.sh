#!/usr/bin/env bash
# OIDC Provider の公開 API の走査（OPRV-74 の静的な期待。TASK-779）。定義は docs/records/task-779-api-scan.md。
# 判定は provider-api-lib.sh（S1・S3〜S6）、対応表は provider-api-entries.txt。S2 は check-core-deps.sh、feature の cfg と環境変数（S5）は check-test-paths.sh の合否を使う。
# 一覧は cargo-public-api の `-sss`（既定の feature。rustdoc の `--document-hidden-items` で `doc(hidden)` の公開項目も含める）。
# 限界: `cfg(doc)`・`cfg(not(doc))` と OS・アーキテクチャの `cfg` で分かれる公開項目は、流した環境の一覧に出なければ見えない。
# 実行のたびに自己試験と、道具を通した見本（合格 1 件と、違反の型・`doc(hidden)` の口の 2 件）を先に流す。
# 検査を外す引数・環境変数・例外の一覧は作らない（DPOL-30〜32）。出力は crate 名・経路・規則の id・件数だけ（道具の生の出力・絶対パスは出さない）。
# 終了コード: 0 合格 / 1 違反か自己試験の異常 / 2 検査不能（道具の欠けを含む）、または違反は 0 件だが active の口が 0 件（result の行で区別する）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# lib.sh は git rev-parse を使うので、その前に git の有無を確かめる（無ければ 2）。
command -v git >/dev/null 2>&1 || { echo "error: required command not found on PATH: git (run \`make doctor\` for details)" >&2; exit 2; }
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"
# shellcheck source=./lib-api-lib.sh
source "${DIR}/lib-api-lib.sh"
# shellcheck source=./provider-api-lib.sh
source "${DIR}/provider-api-lib.sh"
cd "${ROOT_DIR}"
export LC_ALL=C

reject_args "check-provider-api.sh" "$@"

TABLE="${DIR}/provider-api-entries.txt"
CLASSES="${DIR}/lib-api-classes.txt"
WORK=""
trap '[ -z "${WORK}" ] || rm -rf "${WORK}"' EXIT

die2() {
  echo "error: $*" >&2
  exit 2
}

for c in cargo cargo-public-api python3 mktemp mkdir rm sed sort awk; do
  require_cmd "${c}" || exit 2
done
python3 -I -c 'import tomllib' 2>/dev/null || die2 "python3 with tomllib (3.11+) is required"
[ -f "${TABLE}" ] || die2 "entry table not found"
[ -f "${CLASSES}" ] || die2 "class table not found"
mkdir -p "${ROOT_DIR}/target" 2>/dev/null || die2 "cannot create target/"
WORK="$(mktemp -d "${ROOT_DIR}/target/provider-api.XXXXXX" 2>/dev/null)" || die2 "cannot create work dir"

v="$(cargo public-api --version 2>/dev/null)" || die2 "cannot run: cargo public-api"
log "$(printf '%s' "${v%%$'\n'*}" | tr -cd "[:alnum:]. -")"

# list_for <crate のディレクトリ> <package>: 一覧を sort して標準出力へ。道具の標準エラーは捨てる。
list_for() {
  local out
  # `doc(hidden)` の公開項目は既定の一覧に出ず合格側に倒れるので含める。CARGO_ENCODED_RUSTDOCFLAGS は RUSTDOCFLAGS より優先されるので外す。
  out="$(cd "$1" && unset CARGO_ENCODED_RUSTDOCFLAGS &&
    RUSTDOCFLAGS="-Z unstable-options --document-hidden-items" cargo public-api -sss -p "$2" 2>/dev/null)" || return 1
  printf '%s\n' "${out}" | sort
}

# ---- 自己試験 ----
mkdir -p "${WORK}/selftest" || die2 "cannot create work dir"
provider_api_selftest "${WORK}/selftest" || exit 1

# 道具を通した見本（一覧の形が道具の版で変わったことを見つける。引数名を出す形への変化も見るため、引数は名前つきで書く）。DB ドライバーの型は path 依存の見本の sqlx（ネットワーク不要）。
# tool_case <名前> <引数に足す型。無ければ空> <期待の終了コード> <期待の S1 の件数> <期待の S6 の件数> <provider に足すソース。無ければ空>
tool_case() {
  local name="$1" db="$2" want="$3" s1="$4" s6="$5" extra="$6" fx="${WORK}/$1" p=fandhe_auth_core::provider out rc=0 k deps
  mkdir -p "${fx}/sqlx/src" "${fx}/c/src" || die2 "cannot write fixture"
  printf '[package]\nname = "sqlx"\nversion = "0.0.1"\nedition = "2021"\n' >"${fx}/sqlx/Cargo.toml"
  printf 'pub struct P;\n' >"${fx}/sqlx/src/lib.rs"
  printf '[workspace]\n[package]\nname = "fandhe-auth-core"\nversion = "0.0.1"\nedition = "2021"\n[dependencies]\nsqlx = { path = "../sqlx" }\n' >"${fx}/c/Cargo.toml"
  printf 'pub mod provider {\n    pub struct Req;\n    pub struct Resp;\n    pub struct Cfg;\n    pub fn token(req: Req, cfg: &Cfg%s) -> Resp { Resp }\n    %s\n}\n' \
    "${db:+, db: ${db}}" "${extra}" >"${fx}/c/src/lib.rs"
  deps="cfg:&${p}::Cfg${db:+ ;; dep:${db}}"
  {
    printf 'token|core|%s::token|%s::Req|%s::Resp|%s|active|#1|OPRV-74\n' "${p}" "${p}" "${p}" "${deps}"
    for k in authorization userinfo introspection revocation discovery jwks; do
      printf '%s|core|-|-|-|-|pending|#1|OPRV-74\n' "${k}"
    done
    for k in Req Resp Cfg; do printf 'core|%s::%s|data type|OPRV-74\n' "${p}" "${k}"; done
  } >"${fx}/table"
  printf 'core|.|type-judgment|a|T\ncore|provider|self-issued|c|T\n' >"${fx}/classes"
  CARGO_TARGET_DIR="${fx}/target" CARGO_BUILD_BUILD_DIR="${fx}/target" list_for "${fx}/c" fandhe-auth-core >"${fx}/list" ||
    die2 "self-test ${name}: cargo public-api failed"
  out="$(provider_api_judge "${fx}/table" "${fx}/classes" "${fx}/list" "${fx}/c/Cargo.toml")" || rc=$?
  log "self-test ${name}: exit=${rc} expected=${want}"
  if [ "${rc}" != "${want}" ] || [[ "${out}" != *"S1=${s1} S3=0 S4=0 S5=0 S6=${s6} errors=0 active=1"* ]]; then
    echo "error: self-test ${name} mismatch (detector abnormal)" >&2
    exit 1
  fi
}
tool_case tool-pass "" 0 0 0 ""
tool_case tool-db-type "sqlx::P" 1 1 0 ""
tool_case tool-hidden "" 1 0 1 "#[doc(hidden)] pub fn token_endpoint() {}"
log "self-test passed"

# ---- 実物 ----
list_for "${ROOT_DIR}" fandhe-auth-core >"${WORK}/core.txt" || die2 "cargo public-api failed for core"
[ -s "${WORK}/core.txt" ] || die2 "cargo public-api produced no list for core"
rc=0
out="$(provider_api_judge "${TABLE}" "${CLASSES}" "${WORK}/core.txt" "${ROOT_DIR}/crates/core/Cargo.toml")" || rc=$?
[ "${rc}" -le 2 ] || die2 "the judge failed"
summary_re='summary: S1=([0-9]+) S3=([0-9]+) S4=([0-9]+) S5=([0-9]+) S6=([0-9]+) errors=([0-9]+) active=([0-9]+) pending=([0-9]+)$'
[[ "${out}" =~ ${summary_re} ]] || die2 "the judge produced no summary"
s1="${BASH_REMATCH[1]}" s3="${BASH_REMATCH[2]}" s4="${BASH_REMATCH[3]}" s5="${BASH_REMATCH[4]}" s6="${BASH_REMATCH[5]}"
errors="${BASH_REMATCH[6]}" active="${BASH_REMATCH[7]}" pending="${BASH_REMATCH[8]}"
while IFS= read -r line; do
  case "${line}" in summary:*) ;; *) log "${line}" ;; esac
done <<EOT
${out}
EOT

# run_child <スクリプト> <規則の id>: 子の 0 は 0 件、1 は違反 1 件、そのほかは検査不能。子の出力は出さない（詳細は子を直接流す）。
child_viol=0
run_child() {
  local crc=0
  "${DIR}/$1" >/dev/null 2>&1 || crc=$?
  log "$2: $1 exit=${crc}"
  case "${crc}" in
    0) child_viol=0 ;;
    1) child_viol=1 ;;
    *)
      child_viol=0
      errors=$((errors + 1))
      log "error: $1 could not inspect (run it directly)"
      ;;
  esac
}
run_child check-core-deps.sh S2
s2="${child_viol}"
run_child check-test-paths.sh S5
s5=$((s5 + child_viol))

log "violations: S1=${s1} S2=${s2} S3=${s3} S4=${s4} S5=${s5} S6=${s6}"
log "entries: active=${active} pending=${pending}"
final="$(provider_api_verdict "${errors}" "$((s1 + s2 + s3 + s4 + s5 + s6))" "${active}")"
case "${final}" in
  0)
    log "result: no violation (exit 0)"
    if [ "${pending}" -gt 0 ]; then
      log "warn: ${pending} entries are pending; the OPRV-74 scan is not done"
    fi
    ;;
  1) log "result: violation (exit 1)" ;;
  *)
    if [ "${errors}" -gt 0 ]; then
      log "result: cannot inspect (exit 2)"
    else
      log "result: no active entry; the OPRV-74 scan is not done (exit 2)"
    fi
    ;;
esac
exit "${final}"
