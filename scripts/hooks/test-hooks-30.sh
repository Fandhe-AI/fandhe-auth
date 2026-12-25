#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 30（TASK-632 1/6・AUDB-44）。
# check-sql-embed.sh を使い捨ての git の木で実際に流し、値を SQL へ埋め込める口を足すと失敗することと、check.sh への結線を固定する（検出力の対照）。
# 入口は test-hooks.sh。python3（3.11 以上。tomllib）が要る。前提が無ければ CI では失敗、ローカルでは skip する。part の間で状態は引き継がない。期待は緩めない（AUDB-6）。判定は終了コードと出力の断片の両方で行う。
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

cd "${work_dir}"

if ! command -v python3 > /dev/null 2>&1 || ! python3 -I -c 'import tomllib' > /dev/null 2>&1; then
  if [ -n "${CI:-}" ] || [ -n "${GITHUB_ACTIONS:-}" ]; then
    fail "sql-embed: prerequisites (python3 with tomllib) are required in CI" "missing prerequisite" ""
  else
    echo "ok - sql-embed: skipped (python3 with tomllib not found)"
  fi
  finish "part 30"
  exit 0
fi

se="${work_dir}/se"
mkdir -p "${se}/scripts" "${se}/crates/x/src"
cp "${HOOKS_DIR}/../lib.sh" "${HOOKS_DIR}/../check-sql-embed.sh" "${se}/scripts/"
printf '[dependencies]\nsqlx = { version = "=0.9.1", default-features = false, features = ["postgres"] }\n' > "${se}/crates/x/Cargo.toml"
printf '[[package]]\nname = "sqlx"\nversion = "0.9.1"\n' > "${se}/Cargo.lock"
printf 'pub fn ok() { let _ = sqlx::query("select 1"); }\n' > "${se}/crates/x/src/lib.rs"
git -C "${se}" init -q

# se_expect <名前> <期待の終了状態> <出力の断片> [引数...]
se_expect() {
  local name="$1" want="$2" frag="$3" rc=0 out
  shift 3
  out="$(cd "${se}" && "${HOOK_BASH}" scripts/check-sql-embed.sh "$@" 2>&1)" || rc=$?
  if [ "${rc}" -eq "${want}" ] && [[ "${out}" == *"${frag}"* ]]; then
    pass "sql-embed: ${name}"
  else
    fail "sql-embed: ${name}" "expected exit ${want} with '${frag}', got ${rc}: ${out}"
  fi
}

# 検出させる語は実行時に組み立てる（この part 自体が走査に当たらないようにする）。
se_a="Assert""SqlSafe"
se_l="le""ak"

se_expect "SE0 clean -> 0" 0 "scan: Q1=0 Q2=0 Q3=0 Q4=0"
printf 'pub fn f() { let _ = sqlx::query(%s(String::new())); }\n' "${se_a}" > "${se}/crates/x/src/lib.rs"
se_expect "SE1 assert-safe wrapper -> 1 (Q1)" 1 "violation: Q1 crates/x/src/lib.rs:1"
printf 'pub fn f(s: String) { let _: &str = Box::%s(s.into_boxed_str()); }\n' "${se_l}" > "${se}/crates/x/src/lib.rs"
se_expect "SE2 leak -> 1 (Q2)" 1 "violation: Q2 crates/x/src/lib.rs:1"
printf 'pub fn f(v: Vec<String>) { let _: Vec<&str> = v.into_iter().map(String::%s).collect(); }\n' "${se_l}" > "${se}/crates/x/src/lib.rs"
se_expect "SE2b leak as function value -> 1 (Q2)" 1 "violation: Q2 crates/x/src/lib.rs:1"
printf '// %s\nfn f() { let _ = "Box::%s()"; }\n' "${se_a}" "${se_l}" > "${se}/crates/x/src/lib.rs"
se_expect "SE3 comment and string only -> 0" 0 "scan: Q1=0"
printf '[[package]]\nname = "sqlx"\nversion = "0.9.2"\n' > "${se}/Cargo.lock"
se_expect "SE4 lock version changed -> 2 (cannot inspect)" 2 "P0 not satisfied"
printf '[[package]]\nname = "sqlx"\nversion = "0.9.1"\n' > "${se}/Cargo.lock"
printf '[dependencies]\nsqlx = { version = "=0.9.1", default-features = false, features = ["macros"] }\n' > "${se}/crates/x/Cargo.toml"
se_expect "SE5 macros feature -> 2 (cannot inspect)" 2 "P0 not satisfied"
se_expect "SE6 argument rejected -> 2" 2 "usage:" --bogus
rm -rf "${se}/crates"
se_expect "SE7 no crates -> 2 (cannot inspect)" 2 "no crate depends on sqlx"

# ---- 結線: check.sh が sql-embed を呼び、その失敗が check.sh の失敗になる ----
# shellcheck disable=SC2016 # check.sh の行をそのまま（展開せず）探す
if grep -Fxq '"${DIR}/check-sql-embed.sh"' "${HOOKS_DIR}/../check.sh"; then
  pass "check.sh calls check-sql-embed.sh as a bare command line"
else
  fail "check.sh calls check-sql-embed.sh as a bare command line" "line not found in scripts/check.sh"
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
  PATH="${ck}/bin:${PATH}" STUB_TARGET=check-sql-embed STUB_RC="${ck_rc}" "${HOOK_BASH}" "${ck}/scripts/check.sh" > /dev/null 2>&1 || ck_got=$?
  if [ "${ck_got}" -ne 0 ]; then
    pass "check.sh: check-sql-embed.sh exit ${ck_rc} -> check.sh exit ${ck_got}"
  else
    fail "check.sh: check-sql-embed.sh exit ${ck_rc} -> check.sh exit 0" "check.sh must fail when check-sql-embed.sh fails"
  fi
done

finish "part 30"
