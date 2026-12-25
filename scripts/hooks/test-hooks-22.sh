#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 22（TASK-663 (4/4)・DPOL-7）。
# check-db-writes.sh と check-db-deps.sh を使い捨ての workspace・git の木で実際に流し、依存・書き込みを足すと失敗することを固定する（検出力の対照）。
# db-deps は契約テストの本体 db-tests の依存の対照（DT0〜DT7。DPOL-37・TASK-684 4/8）も持つ。
# 入口は test-hooks.sh（`make test-hooks`・CI の test-hooks ジョブ）。db-deps の節は cargo が要る。無ければ CI（CI か GITHUB_ACTIONS が設定）では失敗、ローカルでは TAP の `# SKIP`（合格に数えない）。
# 作業場所は repo の target/ の下（共有の /tmp の親の .cargo/config.toml を別の利用者に置かれて任意のコードが走るのを防ぐ。part 12 と同じ理由）。
# 判定は終了コードと出力の断片の両方で行い、検査不能（2）を違反（1）・合格（0）と取り違えない。期待は緩めない（AUDB-6）。part の間で状態は引き継がない。
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

cd "${work_dir}"

dp_repo="$(cd "${HOOKS_DIR}/../.." && pwd)"
mkdir -p "${dp_repo}/target"
dp_root="$(mktemp -d "${dp_repo}/target/test-hooks-22.XXXXXX")"
# part の終了時に作業場所を消す（core の trap を引き継ぎ、自分の分を足す）。
trap 'chmod -R u+rwx "${work_dir}" "${dp_root}" 2> /dev/null; rm -rf "${work_dir}" "${dp_root}"' EXIT

# dp_crate <fx> <dir> <本文>: crates/<dir> の manifest（name は fandhe-auth-<dir>）と空の lib.rs を書く。
dp_crate() {
  mkdir -p "$1/crates/$2/src"
  printf '[package]\nname = "fandhe-auth-%s"\nversion = "0.0.0"\nedition = "2021"\n%s\n' "$2" "$3" > "$1/crates/$2/Cargo.toml"
  : > "$1/crates/$2/src/lib.rs"
}

# dp_expect <名前> <fx> <script> <期待の終了状態> <出力の断片>: script を fx の中で流し、終了コードと断片を照合する。
dp_expect() {
  local name="$1" fx="$2" sc="$3" want="$4" frag="$5" rc=0 out
  out="$(cd "${fx}" && "${HOOK_BASH}" "scripts/${sc}" 2>&1)" || rc=$?
  if [ "${rc}" -eq "${want}" ] && [[ "${out}" == *"${frag}"* ]]; then
    pass "${name}"
  else
    fail "${name}" "expected exit ${want} with '${frag}', got ${rc}: ${out}"
  fi
}

# ---- (B) db-writes の対照（cargo 不要）。足す前は 0、足した後は 1、検査不能は 2 ----
dw="${dp_root}/dw"
mkdir -p "${dw}/scripts"
cp "${HOOKS_DIR}/../lib.sh" "${HOOKS_DIR}/../check-lib-deps.sh" "${HOOKS_DIR}/../check-db-deps.sh" "${HOOKS_DIR}/../check-db-writes.sh" "${dw}/scripts/"
dw_members() { printf '[workspace]\nmembers = [\n  "crates/client",\n  "crates/core",\n%s]\n' "$1" > "${dw}/Cargo.toml"; }
dw_members ""
dp_crate "${dw}" client ""
dp_crate "${dw}" core ""
: > "${dw}/crates/core/src/db_contract.rs"
for dw_t in PrincipalStore CredentialStore SessionStore RevocationStore; do
  printf 'pub trait %s {}\n' "${dw_t}" >> "${dw}/crates/core/src/db_contract.rs"
done
printf 'pub fn ok() {}\n' > "${dw}/crates/client/src/lib.rs"
# 自前の git の木にする（repo の target/ は無視されるため、無いと追跡対象が 0 件になり 2 になる）。走査は未追跡も見るので commit は要らない。
git -C "${dw}" init -q
# 検出させる語は実行時に組み立てる（この part 自体が走査に当たらないようにする）。
dw_sql="INSERT"" INTO t (a) VALUES (1)"

dp_expect "db-writes: DW0 nothing added -> 0" "${dw}" check-db-writes.sh 0 "scan fandhe-auth-client: 0"
printf 'const Q: &str = "%s";\n' "${dw_sql}" > "${dw}/crates/client/src/lib.rs"
dp_expect "db-writes: DW1 SQL write in client -> 1 (W1)" "${dw}" check-db-writes.sh 1 "violation: fandhe-auth-client W1 crates/client/src/lib.rs:1 [insert-into]"
printf 'use fandhe_auth_core::db_contract::SessionStore;\n' > "${dw}/crates/client/src/lib.rs"
dp_expect "db-writes: DW2 storage contract name in client -> 1 (W2)" "${dw}" check-db-writes.sh 1 "violation: fandhe-auth-client W2"
printf 'pub fn ok() {}\n' > "${dw}/crates/client/src/lib.rs"
: > "${dw}/crates/client/q.sql"
dp_expect "db-writes: DW3 .sql file in client -> 1 (W3a)" "${dw}" check-db-writes.sh 1 "violation: fandhe-auth-client W3a crates/client/q.sql"
rm -f "${dw}/crates/client/q.sql"
dw_members '  "crates/rp-stub",
'
dp_crate "${dw}" rp-stub ""
printf 'const Q: &str = "%s";\n' "${dw_sql}" > "${dw}/crates/rp-stub/src/lib.rs"
dp_expect "db-writes: DW4 SQL write in rp-stub -> 1" "${dw}" check-db-writes.sh 1 "violation: fandhe-auth-rp-stub W1"
dw_members '  "crates/unlisted",
'
dp_crate "${dw}" unlisted ""
dp_expect "db-writes: DW5 crate missing from the class table -> 2 (cannot inspect)" "${dw}" check-db-writes.sh 2 "cannot inspect"
dw_members ""

# DW6（#7537）: 契約の trait の一覧がパイプの容量を大きく超え、必須の名前が先頭の側に並んでも、検査不能（2）にならない（パイプで grep -q に流すと書き手が Broken pipe になる）。
cp "${dw}/crates/core/src/db_contract.rs" "${dp_root}/db_contract.orig"
awk 'BEGIN { for (i = 0; i < 40000; i++) printf "pub trait Zz%05dAaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa {}\n", i }' >> "${dw}/crates/core/src/db_contract.rs"
dp_expect "db-writes: DW6 a very long trait list with the required names first -> 0" "${dw}" check-db-writes.sh 0 "scan fandhe-auth-client: 0"
# 対照: 同じ長い一覧で必須の名前が 1 つ欠ければ 2
sed 's/^pub trait SessionStore/pub trait SessionKtore/' "${dp_root}/db_contract.orig" > "${dw}/crates/core/src/db_contract.rs"
awk 'BEGIN { for (i = 0; i < 40000; i++) printf "pub trait Zz%05dAaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa {}\n", i }' >> "${dw}/crates/core/src/db_contract.rs"
dp_expect "db-writes: DW6 a very long trait list without a required name -> 2" "${dw}" check-db-writes.sh 2 "cannot inspect"
cp "${dp_root}/db_contract.orig" "${dw}/crates/core/src/db_contract.rs"

# ---- (C) 結線の試験（cargo 不要）。check.sh が db-writes を呼び、その失敗が check.sh の失敗になる ----
# shellcheck disable=SC2016 # check.sh の行をそのまま（展開せず）探す
if grep -Fxq '"${DIR}/check-db-writes.sh"' "${HOOKS_DIR}/../check.sh"; then
  pass "check.sh calls check-db-writes.sh as a bare command line"
else
  fail "check.sh calls check-db-writes.sh as a bare command line" "line not found in scripts/check.sh"
fi
ck="${dp_root}/ck"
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
  PATH="${ck}/bin:${PATH}" STUB_TARGET=check-db-writes STUB_RC="${ck_rc}" "${HOOK_BASH}" "${ck}/scripts/check.sh" > /dev/null 2>&1 || ck_got=$?
  if [ "${ck_got}" -ne 0 ]; then
    pass "check.sh: check-db-writes.sh exit ${ck_rc} -> check.sh exit ${ck_got}"
  else
    fail "check.sh: check-db-writes.sh exit ${ck_rc} -> check.sh exit 0" "check.sh must fail when check-db-writes.sh fails"
  fi
done

# ---- (A) db-deps の対照（cargo が要る） ----
if ! command -v cargo > /dev/null 2>&1; then
  if [ -n "${CI:-}" ] || [ -n "${GITHUB_ACTIONS:-}" ]; then
    fail "db-deps: cargo is required in CI" "missing prerequisite"
  else
    echo "ok - db-deps # SKIP cargo not found (not counted as a pass)"
  fi
  finish "part 22"
  exit 0
fi

dd="${dp_root}/dd"
# DB ドライバー名の crate は workspace の外に置く（中に置くと member になり区分の表に無く 2 になる）。
dd_ext="${dp_root}/ext/sqlx"
mkdir -p "${dd}/scripts" "${dd_ext}/src"
cp "${HOOKS_DIR}/../lib.sh" "${HOOKS_DIR}/../check-lib-deps.sh" "${HOOKS_DIR}/../check-db-deps.sh" "${dd}/scripts/"
printf '[workspace]\nresolver = "2"\nmembers = [\n  "crates/client",\n  "crates/core",\n  "crates/db-tests",\n  "crates/minimal-host",\n]\n' > "${dd}/Cargo.toml"
printf '[package]\nname = "sqlx"\nversion = "0.0.0"\nedition = "2021"\n' > "${dd_ext}/Cargo.toml"
: > "${dd_ext}/src/lib.rs"
dd_reset() {
  for dd_c in client core db-tests minimal-host; do dp_crate "${dd}" "${dd_c}" ""; done
}
# dd_run <名前> <期待の終了状態> <断片> [lock を作り直さない場合は nolock]
dd_run() {
  local name="$1" want="$2" frag="$3" rc=0 out
  if [ "${4-}" != nolock ]; then
    rm -f "${dd}/Cargo.lock"
    (cd "${dd}" && HOME="${real_home}" cargo generate-lockfile --offline > /dev/null 2>&1) || { fail "db-deps: ${name}" "cannot generate lockfile"; return 0; }
  fi
  out="$(cd "${dd}" && HOME="${real_home}" "${HOOK_BASH}" scripts/check-db-deps.sh 2>&1)" || rc=$?
  if [ "${rc}" -eq "${want}" ] && [[ "${out}" == *"${frag}"* ]]; then
    pass "db-deps: ${name}"
  else
    fail "db-deps: ${name}" "expected exit ${want} with '${frag}', got ${rc}: ${out}"
  fi
}

dd_reset
dd_run "DD0 no dependency -> 0" 0 "scan fandhe-auth-client: 0"
dd_run "DD0 ok line" 0 "ok: no storage implementation dependency"
dp_crate "${dd}" client '[dependencies]
fandhe-auth-db-tests = { path = "../db-tests" }'
dd_run "DD1 normal dependency on a db implementation crate -> 1" 1 "violation: fandhe-auth-client -> fandhe-auth-db-tests [db-impl]"
dp_crate "${dd}" client '[dev-dependencies]
fandhe-auth-db-tests = { path = "../db-tests" }'
dd_run "DD2 dev-dependency only -> 1 (dev edges count)" 1 "violation: fandhe-auth-client -> fandhe-auth-db-tests [db-impl]"
dp_crate "${dd}" client '[dependencies]
fandhe-auth-minimal-host = { path = "../minimal-host" }'
dd_run "DD3 dependency on a storage implementation crate -> 1" 1 "[storage-impl]"
dp_crate "${dd}" client '[dependencies]
sqlx = { path = "../../../ext/sqlx" }'
dd_run "DD4 dependency on a db driver crate -> 1" 1 "-> sqlx [db]"
dp_crate "${dd}" client '[dependencies]
fandhe-auth-core = { path = "../core" }'
dp_crate "${dd}" core '[dependencies]
fandhe-auth-db-tests = { path = "../db-tests" }'
dd_run "DD5 transitive dependency -> 1" 1 "-> fandhe-auth-db-tests [db-impl]"
# DD6: 依存を足して lock を作り直さない。--locked の失敗は検査不能（2）で、0 で通らない。
dd_reset
dd_run "DD6 prepare lock" 0 "scan fandhe-auth-client: 0"
dp_crate "${dd}" client '[dependencies]
fandhe-auth-db-tests = { path = "../db-tests" }'
dd_run "DD6 stale lock -> 2 (cannot inspect)" 2 "cannot" nolock

# DT: 契約テストの本体（db-tests。DPOL-37・TASK-684 4/8）。client の走査は 0 のままなので、違反はこの群だけから出る。
dt_ok="ok: no db implementation or driver dependency in the contract test crate (DPOL-37)"
dd_reset
dd_run "DT0 db-tests without dependency -> 0" 0 "scan fandhe-auth-db-tests: 0"
dd_run "DT0 ok line" 0 "${dt_ok}"
dp_crate "${dd}" db-tests '[dependencies]
sqlx = { path = "../../../ext/sqlx" }'
dd_run "DT1 db-tests normal db driver -> 1" 1 "violation: fandhe-auth-db-tests -> sqlx [db]"
dp_crate "${dd}" db-tests '[dev-dependencies]
sqlx = { path = "../../../ext/sqlx" }'
dd_run "DT2 db-tests dev-only db driver -> 1" 1 "violation: fandhe-auth-db-tests -> sqlx [db]"
dp_crate "${dd}" db-tests '[features]
x = ["dep:sqlx"]
[dependencies]
sqlx = { path = "../../../ext/sqlx", optional = true }'
dd_run "DT3 db-tests optional db driver behind a non-default feature -> 1" 1 "violation: fandhe-auth-db-tests -> sqlx [db]"
dp_crate "${dd}" db-tests '[dev-dependencies]
fandhe-auth-minimal-host = { path = "../minimal-host" }'
dd_run "DT4 db-tests dev storage implementation -> 1" 1 "violation: fandhe-auth-db-tests -> fandhe-auth-minimal-host [storage-impl]"
dp_crate "${dd}" db-tests '[dependencies]
fandhe-auth-core = { path = "../core" }'
dp_crate "${dd}" core '[dependencies]
sqlx = { path = "../../../ext/sqlx" }'
dd_run "DT5 db-tests transitive db driver -> 1" 1 "violation: fandhe-auth-db-tests -> sqlx [db]"
dd_reset
sed -i.bak '/"crates\/db-tests",/d' "${dd}/Cargo.toml"
dd_run "DT6 db-tests not in the workspace -> 2" 2 "fandhe-auth-db-tests not in workspace; cannot inspect"
mv "${dd}/Cargo.toml.bak" "${dd}/Cargo.toml"
dd_reset
dd_run "DT6 members restored -> 0" 0 "scan fandhe-auth-db-tests: 0"
# DT7: 両群が同時に違反する。片方の FAIL の直後に終了して、もう片方の報告が隠れないことを FAIL の行 2 つで確かめる。
for dd_c in client db-tests; do
  dp_crate "${dd}" "${dd_c}" '[dependencies]
sqlx = { path = "../../../ext/sqlx" }'
done
dd_run "DT7 both groups violate -> 1 (DPOL-7 reported)" 1 "FAIL: storage implementation dependency in DPOL-7 crates (DPOL-7)"
dd_run "DT7 both groups violate -> 1 (DPOL-37 reported)" 1 "FAIL: db implementation or driver dependency in the contract test crate (DPOL-37)" nolock

finish "part 22"
