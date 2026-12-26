#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 32（TASK-515 3/4・SECR-16）。
# check-secret-expose.sh を使い捨ての git の木で実際に流し、一覧と呼び出し箇所のずれで失敗することと、check.sh への結線を固定する（検出力の対照）。
# 入口は test-hooks.sh。python3（3.11 以上。tomllib）が要る。前提が無ければ CI では失敗、ローカルでは skip する。part の間で状態は引き継がない。期待は緩めない（AUDB-6）。判定は終了コードと出力の断片の両方で行う。
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

cd "${work_dir}"

if ! command -v python3 > /dev/null 2>&1 || ! python3 -I -c 'import tomllib' > /dev/null 2>&1; then
  if [ -n "${CI:-}" ] || [ -n "${GITHUB_ACTIONS:-}" ]; then
    fail "secret-expose: prerequisites (python3 with tomllib) are required in CI" "missing prerequisite" ""
  else
    echo "ok - secret-expose: skipped (python3 with tomllib not found)"
  fi
  finish "part 32"
  exit 0
fi

sx="${work_dir}/sx"
mkdir -p "${sx}/scripts" "${sx}/crates/secret/src"
cp "${HOOKS_DIR}/../lib.sh" "${HOOKS_DIR}/../check-core-calls.sh" "${HOOKS_DIR}/../check-secret-expose.sh" "${sx}/scripts/"
printf '[workspace]\nmembers = ["crates/secret"]\n' > "${sx}/Cargo.toml"
printf '[package]\nname = "s"\n' > "${sx}/crates/secret/Cargo.toml"
git -C "${sx}" init -q
lib="${sx}/crates/secret/src/lib.rs"
list="${sx}/scripts/secret-expose-list.txt"

# 呼び出しの語は実行時に組み立てる。
sx_m="exp""ose"
# sx_lib <関数 f の本体> [<末尾に足す行>]
sx_lib() {
  printf 'pub struct S;\nimpl S {\n    pub fn %s(&self) {}\n}\npub fn f(s: S) { %s }\n%s\n' "${sx_m}" "$1" "${2:-}" > "${lib}"
}
sx_list() {
  printf '# list\ncrates/secret/src/lib.rs\tfn f\t%s\t1\n' "${sx_m}" > "${list}"
}

# sx_expect <名前> <期待の終了状態> <出力の断片> [引数...]
sx_expect() {
  local name="$1" want="$2" frag="$3" rc=0 out
  shift 3
  out="$(cd "${sx}" && "${HOOK_BASH}" scripts/check-secret-expose.sh "$@" 2>&1)" || rc=$?
  if [ "${rc}" -eq "${want}" ] && [[ "${out}" == *"${frag}"* ]]; then
    pass "secret-expose: ${name}"
  else
    fail "secret-expose: ${name}" "expected exit ${want} with '${frag}', got ${rc}: ${out}"
  fi
}

sx_lib "s.${sx_m}();"
sx_list
sx_expect "SX0 list matches -> 0" 0 "total calls=1"
sx_lib "s.${sx_m}();" "pub fn g(s: S) { s.${sx_m}(); }"
sx_expect "SX1 new call -> 1 (unlisted)" 1 "unlisted: crates/secret/src/lib.rs"
sx_lib "s.${sx_m}(); s.${sx_m}();"
sx_expect "SX2 second call in same fn -> 1" 1 "stale: crates/secret/src/lib.rs"
sx_lib "s.${sx_m}();" "pub fn g(s: S) { s.${sx_m}(); }"
printf 'crates/secret/src/lib.rs\tfn g\t%s\t1\n' "${sx_m}" >> "${list}"
sx_expect "SX3 list updated by hand -> 0" 0 "total calls=2"
sx_lib "s.${sx_m}();"
sx_expect "SX4 removed call -> 1 (stale)" 1 "stale: crates/secret/src/lib.rs"
sx_list
sx_lib "s.${sx_m}();" "#[cfg(test)]
mod t { fn g(s: super::S) { s.${sx_m}(); } }"
sx_expect "SX5 test-range call only -> 0" 0 "test-range calls (informational)=1"

sx_lib "s.${sx_m}(); let _ = \"source-line-marker\";"
: > "${list}"
sx_out="$(cd "${sx}" && "${HOOK_BASH}" scripts/check-secret-expose.sh 2>&1)" || true
if [[ "${sx_out}" == *"unlisted:"* && "${sx_out}" != *"source-line-marker"* && "${sx_out}" != *"${sx}"* ]]; then
  pass "secret-expose: SX6 output has no source text and no absolute path"
else
  fail "secret-expose: SX6 output has no source text and no absolute path" "${sx_out}"
fi

sx_list
sx_lib "s.${sx_m}();"
sx_expect "SX7 argument rejected -> 2" 2 "usage:" --bogus
rm "${list}"
sx_expect "SX8 no list -> 2 (cannot inspect)" 2 "list-missing"
sx_list
printf 'pub fn f() {}\n' > "${lib}"
sx_expect "SX9 sentinel missing -> 2 (cannot inspect)" 2 "sentinel:"

# ---- 合否と fail-closed の経路 ----
sx_lib "s.${sx_m}();"
sx_list
sx_expect "SX10 baseline before path cases -> 0" 0 "total calls=1"
build="${sx}/crates/secret/build.rs"
printf 'fn main() { s.%s(); }\n' "${sx_m}" > "${build}"
sx_expect "SX11 build.rs call counts for the verdict -> 1 (unlisted)" 1 "unlisted: crates/secret/build.rs"
rm "${build}"
mkdir "${sx}/crates/extra"
printf '[package]\nname = "e"\n' > "${sx}/crates/extra/Cargo.toml"
sx_expect "SX12 crate outside workspace.members -> 2 (cannot inspect)" 2 "crates/extra: not-a-workspace-member"
rm "${sx}/crates/extra/Cargo.toml"
printf 'pub fn f() {}\n' > "${sx}/crates/extra/a.rs"
sx_expect "SX13 source file outside members -> 2 (cannot inspect)" 2 "crates/extra/a.rs: outside-members"
rm "${sx}/crates/extra/a.rs"
rmdir "${sx}/crates/extra"

# ---- 結線: check.sh が secret-expose を呼び、その失敗が check.sh の失敗になる ----
# shellcheck disable=SC2016 # check.sh の行をそのまま（展開せず）探す
if grep -Fxq '"${DIR}/check-secret-expose.sh"' "${HOOKS_DIR}/../check.sh"; then
  pass "check.sh calls check-secret-expose.sh as a bare command line"
else
  fail "check.sh calls check-secret-expose.sh as a bare command line" "line not found in scripts/check.sh"
fi
ck="${work_dir}/ck"
mkdir -p "${ck}/scripts" "${ck}/dev" "${ck}/bin"
cp "${HOOKS_DIR}/../check.sh" "${HOOKS_DIR}/../lib.sh" "${ck}/scripts/"
for ck_s in check-crypto-primitives check-ci-complete check-secret-impl check-db-contract check-audit-ids check-db-writes check-test-paths check-core-calls check-storage-api check-sql-embed check-secret-expose check-set-cookie check-console-iso check-principal-exits; do
  # shellcheck disable=SC2016 # スタブ内で展開させるため単引用符のままにする
  printf '#!/usr/bin/env bash\n[ "${STUB_TARGET:-}" = "%s" ] && exit "${STUB_RC:-0}"\nexit 0\n' "${ck_s}" > "${ck}/scripts/${ck_s}.sh"
done
for ck_s in editorconfig-checker shellcheck; do
  printf '#!/usr/bin/env bash\nexit 0\n' > "${ck}/bin/${ck_s}"
done
chmod +x "${ck}/scripts/"*.sh "${ck}/bin/"*
ck_got=0
PATH="${ck}/bin:${PATH}" "${HOOK_BASH}" "${ck}/scripts/check.sh" > /dev/null 2>&1 || ck_got=$?
if [ "${ck_got}" -eq 0 ]; then
  pass "check.sh: all checks exit 0 -> check.sh exit 0"
else
  fail "check.sh: all checks exit 0 -> check.sh exit 0" "got ${ck_got}"
fi
for ck_rc in 1 2; do
  ck_got=0
  PATH="${ck}/bin:${PATH}" STUB_TARGET=check-secret-expose STUB_RC="${ck_rc}" "${HOOK_BASH}" "${ck}/scripts/check.sh" > /dev/null 2>&1 || ck_got=$?
  if [ "${ck_got}" -ne 0 ]; then
    pass "check.sh: check-secret-expose.sh exit ${ck_rc} -> check.sh exit ${ck_got}"
  else
    fail "check.sh: check-secret-expose.sh exit ${ck_rc} -> check.sh exit 0" "check.sh must fail when check-secret-expose.sh fails"
  fi
done

finish "part 32"
