#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 29（TASK-190 6/8・PKEY-9）。
# check-storage-api.sh を使い捨ての git の木で実際に流し、ストレージ API の語を足すと失敗することと、check.sh への結線を固定する（検出力の対照）。
# 入口は test-hooks.sh。part の間で状態は引き継がない。期待は緩めない（AUDB-6）。判定は終了コードと出力の断片の両方で行う。
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

cd "${work_dir}"

sa="${work_dir}/sa"
mkdir -p "${sa}/scripts" "${sa}/crates/x/src"
cp "${HOOKS_DIR}/../lib.sh" "${HOOKS_DIR}/../check-storage-api.sh" "${sa}/scripts/"
printf 'pub fn ok() {}\n' > "${sa}/crates/x/src/lib.rs"
git -C "${sa}" init -q

# sa_expect <名前> <期待の終了状態> <出力の断片> [引数...]
sa_expect() {
  local name="$1" want="$2" frag="$3" rc=0 out
  shift 3
  out="$(cd "${sa}" && "${HOOK_BASH}" scripts/check-storage-api.sh "$@" 2>&1)" || rc=$?
  if [ "${rc}" -eq "${want}" ] && [[ "${out}" == *"${frag}"* ]]; then
    pass "storage-api: ${name}"
  else
    fail "storage-api: ${name}" "expected exit ${want} with '${frag}', got ${rc}: ${out}"
  fi
}

# 検出させる語は実行時に組み立てる（この part 自体が走査に当たらないようにする）。
sa_ls="local""Storage"
sa_ss="session""Storage"
sa_dc="document"".cookie"

sa_expect "SA0 nothing added -> 0" 0 "scan crates/: 0"
printf '// %s.setItem\n' "${sa_ls}" > "${sa}/crates/x/src/lib.rs"
sa_expect "SA1 web storage name in rs -> 1 (B1)" 1 "violation: B1 crates/x/src/lib.rs:1 [local-storage]"
printf 'pub fn ok() {}\n' > "${sa}/crates/x/src/lib.rs"
mkdir -p "${sa}/crates/x/assets"
printf '%s = "a=1";\n' "${sa_dc}" > "${sa}/crates/x/assets/app.js"
sa_expect "SA2 js asset with cookie access -> 1 (B1)" 1 "[document-cookie]"
rm -f "${sa}/crates/x/assets/app.js"
printf 'let s = w.%s();\n' "local""_storage" > "${sa}/crates/x/src/lib.rs"
sa_expect "SA3 web-sys call in rs -> 1 (B2)" 1 "violation: B2 crates/x/src/lib.rs:1"
printf 'pub fn ok() {}\n' > "${sa}/crates/x/src/lib.rs"
printf '[dependencies.web-sys]\nfeatures = ["%s"]\n' "Stor""age" > "${sa}/crates/x/Cargo.toml"
sa_expect "SA4 web-sys feature in Cargo.toml -> 1 (B3)" 1 "violation: B3 crates/x/Cargo.toml:2"
rm -f "${sa}/crates/x/Cargo.toml"
printf 'AB\0%s\0CD\n' "${sa_ss}" > "${sa}/crates/x/assets/app.wasm"
sa_expect "SA5 binary asset -> 1" 1 "[session-storage]"
rm -f "${sa}/crates/x/assets/app.wasm"
printf 'h.insert("Set-Cookie", v); fn set_cookie() {} let idbytes = 1;\n' > "${sa}/crates/x/src/lib.rs"
sa_expect "SA6 negatives only -> 0" 0 "scan crates/: 0"
ln -s src/lib.rs "${sa}/crates/x/link.rs"
sa_expect "SA7 symlink -> 2 (cannot inspect)" 2 "cannot inspect"
rm -f "${sa}/crates/x/link.rs"
sa_expect "SA8 argument rejected -> non-zero" 2 "" --bogus
rm -rf "${sa}/crates"
sa_expect "SA9 no crates/ -> 2 (cannot inspect)" 2 "cannot inspect"

# ---- 結線: check.sh が storage-api を呼び、その失敗が check.sh の失敗になる ----
# shellcheck disable=SC2016 # check.sh の行をそのまま（展開せず）探す
if grep -Fxq '"${DIR}/check-storage-api.sh"' "${HOOKS_DIR}/../check.sh"; then
  pass "check.sh calls check-storage-api.sh as a bare command line"
else
  fail "check.sh calls check-storage-api.sh as a bare command line" "line not found in scripts/check.sh"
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
  PATH="${ck}/bin:${PATH}" STUB_TARGET=check-storage-api STUB_RC="${ck_rc}" "${HOOK_BASH}" "${ck}/scripts/check.sh" > /dev/null 2>&1 || ck_got=$?
  if [ "${ck_got}" -ne 0 ]; then
    pass "check.sh: check-storage-api.sh exit ${ck_rc} -> check.sh exit ${ck_got}"
  else
    fail "check.sh: check-storage-api.sh exit ${ck_rc} -> check.sh exit 0" "check.sh must fail when check-storage-api.sh fails"
  fi
done

finish "part 29"
