#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 35（TASK-239 3/4・SESS-41・SESS-42）。
# check.sh から check-console-iso.sh への結線と、使い捨ての git の木の違反で check.sh が失敗することを固定する（検出力の対照）。
# 入口は test-hooks.sh。結線の試験は python3 が要らない。実物の対照は python3（3.11 以上。tomllib）が要り、無ければ CI では失敗、ローカルでは skip する。
# part の間で状態は引き継がない。期待は緩めない（AUDB-6）。判定は終了コードと出力の断片の両方で行う。
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

cd "${work_dir}"

# ---- 結線: check.sh が console-iso を呼び、その失敗が check.sh の失敗になる ----
# shellcheck disable=SC2016 # check.sh の行をそのまま（展開せず）探す
if grep -Fxq '"${DIR}/check-console-iso.sh"' "${HOOKS_DIR}/../check.sh"; then
  pass "check.sh calls check-console-iso.sh as a bare command line"
else
  fail "check.sh calls check-console-iso.sh as a bare command line" "line not found in scripts/check.sh"
fi

# make_check_tree <dir>: 本物の check.sh と lib.sh に、他の検査とツールの偽物（全て 0）を足した木を作る。
make_check_tree() {
  local dir="$1" s
  mkdir -p "${dir}/scripts" "${dir}/dev" "${dir}/bin"
  cp "${HOOKS_DIR}/../check.sh" "${HOOKS_DIR}/../lib.sh" "${dir}/scripts/"
  for s in check-crypto-primitives check-ci-complete check-secret-impl check-db-contract check-audit-ids check-db-writes check-test-paths check-core-calls check-storage-api check-sql-embed check-secret-expose check-set-cookie check-console-iso check-principal-exits; do
    # shellcheck disable=SC2016 # スタブ内で展開させるため単引用符のままにする
    printf '#!/usr/bin/env bash\n[ "${STUB_TARGET:-}" = "%s" ] && exit "${STUB_RC:-0}"\nexit 0\n' "${s}" > "${dir}/scripts/${s}.sh"
  done
  for s in editorconfig-checker shellcheck; do
    printf '#!/usr/bin/env bash\nexit 0\n' > "${dir}/bin/${s}"
  done
  chmod +x "${dir}/scripts/"*.sh "${dir}/bin/"*
}

ck="${work_dir}/ck"
make_check_tree "${ck}"
ck_got=0
PATH="${ck}/bin:${PATH}" "${HOOK_BASH}" "${ck}/scripts/check.sh" > /dev/null 2>&1 || ck_got=$?
if [ "${ck_got}" -eq 0 ]; then
  pass "check.sh: all checks exit 0 -> check.sh exit 0"
else
  fail "check.sh: all checks exit 0 -> check.sh exit 0" "got ${ck_got}"
fi
for ck_rc in 1 2; do
  ck_got=0
  PATH="${ck}/bin:${PATH}" STUB_TARGET=check-console-iso STUB_RC="${ck_rc}" "${HOOK_BASH}" "${ck}/scripts/check.sh" > /dev/null 2>&1 || ck_got=$?
  if [ "${ck_got}" -ne 0 ]; then
    pass "check.sh: check-console-iso.sh exit ${ck_rc} -> check.sh exit ${ck_got}"
  else
    fail "check.sh: check-console-iso.sh exit ${ck_rc} -> check.sh exit 0" "check.sh must fail when check-console-iso.sh fails"
  fi
done

if ! command -v python3 > /dev/null 2>&1 || ! python3 -I -c 'import tomllib' > /dev/null 2>&1; then
  if [ -n "${CI:-}" ] || [ -n "${GITHUB_ACTIONS:-}" ]; then
    fail "console-iso: prerequisites (python3 with tomllib) are required in CI" "missing prerequisite" ""
  else
    echo "ok - console-iso: skipped (python3 with tomllib not found)"
  fi
  finish "part 35"
  exit 0
fi

# ---- 実物の対照: 本物の check-console-iso.sh を本物の check.sh 経由で流す ----
ci="${work_dir}/ci"
make_check_tree "${ci}"
cp "${HOOKS_DIR}/../check-console-iso.sh" "${ci}/scripts/"
members="core secret db-tests client plugin-oidc backend adapter-pg console-stub it-harness"
ci_list=""
for m in ${members}; do
  mkdir -p "${ci}/crates/${m}/src"
  ci_list="${ci_list}\"crates/${m}\", "
done
printf '[workspace]\nmembers = [%s]\n' "${ci_list%, }" > "${ci}/Cargo.toml"

# ci_reset: 違反の無い木に戻す。it-harness の依存と語は、走査の実物の陽性対照（D1・N1・C1）が要る。
ci_reset() {
  local m
  for m in ${members}; do
    printf '[package]\nname = "%s"\n' "${m}" > "${ci}/crates/${m}/Cargo.toml"
    printf '// ok\n' > "${ci}/crates/${m}/src/lib.rs"
  done
  printf '[dependencies]\nconsole-stub = { path = "../console-stub" }\n' >> "${ci}/crates/it-harness/Cargo.toml"
  printf '// console_stub conversation\n' > "${ci}/crates/it-harness/src/lib.rs"
  printf 'const S: &str = "CREATE TABLE credentials (id text)";\n' > "${ci}/crates/adapter-pg/src/lib.rs"
  # 走査の起点（check-console-iso.sh の ANCHOR_LINES と同じ）。
  cat > "${ci}/crates/core/src/anchors.rs" <<'RS'
pub(crate) struct IssuedSessionValue;
pub(crate) fn derive_sid() {}
pub(crate) struct AccessTokenClaims;
pub(crate) struct LogoutTokenClaims;
pub struct NewRefresh;
pub struct PresentedSession(SecretString);
    pub(crate) fn read_session_value<'a>() {}
const CLAIM: &str = "sid";
fn a(sid: &str) {}
fn b(session_value: SecretString) {}
RS
}
ci_reset
git -C "${ci}" init -q

# ci_expect <名前> <期待の終了状態> <出力の断片>: 出力は ci_out に残す。
ci_expect() {
  local name="$1" want="$2" frag="$3" rc=0
  ci_out="$(PATH="${ci}/bin:${PATH}" "${HOOK_BASH}" "${ci}/scripts/check.sh" 2>&1)" || rc=$?
  if [ "${rc}" -eq "${want}" ] && [[ "${ci_out}" == *"${frag}"* ]]; then
    pass "console-iso: ${name}"
  else
    fail "console-iso: ${name}" "expected exit ${want} with '${frag}', got ${rc}: ${ci_out}"
  fi
}

ci_expect "CI0 clean tree -> 0" 0 "ok: no console table/stub dependency"

printf 'const Q: &str = "SELECT id FROM answers"; // source-line-marker\n' > "${ci}/crates/core/src/lib.rs"
ci_expect "CI1 console table in core SQL -> 1" 1 "violation: T1 crates/core/src/lib.rs:1"
if [[ "${ci_out}" == *"violation: T1"* && "${ci_out}" != *"source-line-marker"* && "${ci_out}" != *"${ci}"* ]]; then
  pass "console-iso: CI2 output has no source text and no absolute path"
else
  fail "console-iso: CI2 output has no source text and no absolute path" "${ci_out}"
fi

ci_reset
printf '[dependencies]\nconsole-stub = { path = "../console-stub" }\n' >> "${ci}/crates/core/Cargo.toml"
ci_expect "CI3 core depends on the console stub -> 1" 1 "violation: D1 crates/core/Cargo.toml"

ci_reset
printf 'const N: &str = "session_id";\n' > "${ci}/crates/core/src/lib.rs"
ci_expect "CI4 session identifier name other than sid -> 1" 1 "violation: C2 crates/core/src/lib.rs:1"

ci_reset
printf '// conversation\n' > "${ci}/crates/core/src/lib.rs"
ci_expect "CI5 conversation session word -> 1" 1 "violation: C1 crates/core/src/lib.rs:1"

ci_reset
grep -v 'derive_sid' "${ci}/crates/core/src/anchors.rs" > "${ci}/anchors.tmp"
mv "${ci}/anchors.tmp" "${ci}/crates/core/src/anchors.rs"
ci_expect "CI6 scan anchor missing -> 2 (cannot inspect)" 2 "cannot inspect"

finish "part 35"
