#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 36（TASK-792 (1/6)・SIGN-62）。
# check-sign-deps.sh を使い捨ての workspace で実際に流し、HTTP の枠組みへの依存を足すと失敗すること（検出力の対照）と検査不能の経路を固定する。
# 入口は test-hooks.sh（`make test-hooks`・CI の test-hooks ジョブ）。結線の試験以外は cargo が要る。無ければ CI（CI か GITHUB_ACTIONS が設定）では失敗、ローカルでは TAP の `# SKIP`（合格に数えない）。
# 作業場所は repo の target/ の下（part 12 と同じ理由）。判定は終了コードと出力の断片の両方で行う。期待は緩めない（AUDB-6）。part の間で状態は引き継がない。
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

cd "${work_dir}"

sd_repo="$(cd "${HOOKS_DIR}/../.." && pwd)"
mkdir -p "${sd_repo}/target"
sd_root="$(mktemp -d "${sd_repo}/target/test-hooks-36.XXXXXX")"
# part の終了時に作業場所を消す（core の trap を引き継ぎ、自分の分を足す）。
trap 'chmod -R u+rwx "${work_dir}" "${sd_root}" 2> /dev/null; rm -rf "${work_dir}" "${sd_root}"' EXIT

# lint.sh が check-sign-deps.sh を呼ぶこと（行全体の一致。cargo 不要）。
# shellcheck disable=SC2016 # lint.sh の行をそのまま（展開せず）探す
if grep -Fxq '"${DIR}/check-sign-deps.sh"' "${HOOKS_DIR}/../lint.sh"; then
  pass "lint.sh calls check-sign-deps.sh as a bare command line"
else
  fail "lint.sh calls check-sign-deps.sh as a bare command line" "line not found in scripts/lint.sh"
fi

if ! command -v cargo > /dev/null 2>&1; then
  if [ -n "${CI:-}" ] || [ -n "${GITHUB_ACTIONS:-}" ]; then
    fail "sign-deps: cargo is required in CI" "missing prerequisite"
  else
    echo "ok - sign-deps # SKIP cargo not found (not counted as a pass)"
  fi
  finish "part 36"
  exit 0
fi

sd="${sd_root}/sd"
# 偽の axum は workspace の外に置く（中に置くと member になり区分の表に無く 2 になる）。
mkdir -p "${sd}/scripts" "${sd_root}/ext/axum/src"
cp "${HOOKS_DIR}/../lib.sh" "${HOOKS_DIR}/../check-lib-deps.sh" "${HOOKS_DIR}/../check-sign-deps.sh" "${sd}/scripts/"
printf '[package]\nname = "axum"\nversion = "0.0.0"\nedition = "2021"\n' > "${sd_root}/ext/axum/Cargo.toml"
: > "${sd_root}/ext/axum/src/lib.rs"
sd_axum='axum = { path = "../../../ext/axum" }'

# sd_crate <dir> <manifest の本文>
sd_crate() {
  mkdir -p "${sd}/crates/$1/src"
  printf '[package]\nname = "fandhe-auth-%s"\nversion = "0.0.0"\nedition = "2021"\n%s\n' "$1" "$2" > "${sd}/crates/$1/Cargo.toml"
  : > "${sd}/crates/$1/src/lib.rs"
}
# sd_part <crate> <src からのパス> <固定の文字列>: 部品の所在の表に対応するファイルを作る。
sd_part() {
  mkdir -p "$(dirname "${sd}/crates/$1/src/$2")"
  printf '// %s\n' "$3" > "${sd}/crates/$1/src/$2"
}
# sd_members <追加の member の行>
sd_members() {
  printf '[workspace]\nresolver = "2"\nmembers = [\n  "crates/core",\n  "crates/db-tests",\n  "crates/adapter-pg",\n  "crates/minimal-host",\n  "crates/backend",\n%s]\n' "$1" > "${sd}/Cargo.toml"
}
sd_reset() {
  rm -rf "${sd:?}/crates"
  sd_members ""
  for sd_c in core db-tests adapter-pg minimal-host backend; do sd_crate "${sd_c}" ""; done
  sd_part core db_contract/signing_key.rs 'pub trait SigningKeyStore'
  sd_part core es256_sign.rs 'trait Es256SignPort'
  sd_part core rs256_sign.rs 'trait Rs256SignPort'
  sd_part core jws_issue.rs 'fn issue_compact'
  sd_part core signing_key_management/generate.rs 'trait SigningKeyGeneratePort'
  sd_part core signing_key_management/kid.rs 'fn derive_kid'
  sd_part core signing_key_management/lifecycle.rs 'fn switch'
  sd_part core signing_key_management/store.rs 'trait SigningKeyRingPort'
  sd_part db-tests contract/signing_key.rs 'S: SigningKeyStore'
  sd_part adapter-pg signing_key.rs 'impl SigningKeyStore for PgSigningKeyStore'
  sd_part minimal-host memory_store/ops.rs 'impl SigningKeyStore for MemoryStore'
}
sd_lock() {
  rm -f "${sd}/Cargo.lock"
  (cd "${sd}" && HOME="${real_home}" cargo generate-lockfile --offline > /dev/null 2>&1)
}
# sd_check <名前> <期待の終了状態> <断片> [断片...]: 今の Cargo.lock のまま流す。引数は sd_args。
sd_args=()
sd_check() {
  local name="$1" want="$2" rc=0 out frag ok=1
  shift 2
  out="$(cd "${sd}" && HOME="${real_home}" "${HOOK_BASH}" scripts/check-sign-deps.sh ${sd_args[@]+"${sd_args[@]}"} 2>&1)" || rc=$?
  [ "${rc}" -eq "${want}" ] || ok=0
  for frag in "$@"; do
    [[ "${out}" == *"${frag}"* ]] || ok=0
  done
  if [ "${ok}" -eq 1 ]; then
    pass "sign-deps: ${name}"
  else
    fail "sign-deps: ${name}" "expected exit ${want} with '$*', got ${rc}: ${out}"
  fi
}
# sd_run <名前> <期待の終了状態> <断片> [断片...]: Cargo.lock を作り直してから流す。
sd_run() {
  sd_lock || { fail "sign-deps: $1" "cannot generate lockfile"; return 0; }
  sd_check "$@"
}

# 0 になる形
sd_reset
sd_run "SD0 no dependency -> 0" 0 "scan fandhe-auth-core: 0" "ok: no HTTP framework dependency"
sd_crate core "[dev-dependencies]
${sd_axum}"
sd_run "SD1 dev-dependency only -> 0" 0 "scan fandhe-auth-core: 0"
sd_reset
sd_crate backend "[dependencies]
${sd_axum}"
sd_run "SD2 dependency only in an out-of-scope crate -> 0" 0 "ok: no HTTP framework dependency"

# 1 になる形
sd_reset
sd_crate core "[dependencies]
${sd_axum}"
sd_run "SD3 direct dependency in core -> 1" 1 "violation: fandhe-auth-core -> axum [http]"
sd_reset
sd_crate adapter-pg "[dependencies]
${sd_axum}"
sd_run "SD4 direct dependency in adapter-pg -> 1" 1 "violation: fandhe-auth-adapter-pg -> axum [http]"
sd_reset
sd_crate backend "[dependencies]
${sd_axum}"
sd_crate minimal-host '[dependencies]
fandhe-auth-backend = { path = "../backend" }'
sd_part minimal-host memory_store/ops.rs 'impl SigningKeyStore for MemoryStore'
sd_run "SD5 transitive dependency in minimal-host -> 1" 1 "violation: fandhe-auth-minimal-host -> axum [http]"
sd_reset
sd_crate db-tests "[features]
x = [\"dep:axum\"]
[dependencies]
axum = { path = \"../../../ext/axum\", optional = true }"
sd_run "SD6 non-default feature in db-tests -> 1" 1 "violation: fandhe-auth-db-tests -> axum [http]"
sd_reset
sd_crate core "[dependencies]
${sd_axum}"
sd_crate adapter-pg "[dependencies]
${sd_axum}"
sd_run "SD7 two crates -> 1 with both lines" 1 "violation: fandhe-auth-core -> axum" "violation: fandhe-auth-adapter-pg -> axum"

# 2 になる形（検査不能）
sd_reset
sd_crate unlisted ""
sd_members $'  "crates/unlisted",\n'
sd_run "SD8 unclassified member -> 2" 2 "workspace member not classified (fandhe-auth-unlisted)"
sd_reset
printf '[workspace]\nresolver = "2"\nmembers = ["crates/core", "crates/db-tests", "crates/adapter-pg", "crates/backend"]\nexclude = ["crates/minimal-host"]\n' > "${sd}/Cargo.toml"
sd_run "SD9 gate crate not in the workspace -> 2" 2 "fandhe-auth-minimal-host not in workspace"
sd_reset
rm "${sd}/crates/core/src/es256_sign.rs"
sd_run "SD10 part file missing -> 2" 2 "signing key part not found (core: src/es256_sign.rs)"
sd_reset
sd_part core jws_issue.rs 'fn renamed'
sd_run "SD11 part marker missing -> 2" 2 "signing key part marker missing or unreadable (core: src/jws_issue.rs)"
sd_reset
mv "${sd}/crates/core/src/rs256_sign.rs" "${sd}/crates/core/src/moved.rs"
ln -s moved.rs "${sd}/crates/core/src/rs256_sign.rs"
sd_run "SD12 part file is a symlink -> 2" 2 "signing key part not found (core: src/rs256_sign.rs)"
sd_reset
sd_part backend store.rs 'impl SigningKeyStore for Other'
sd_run "SD13 store implementation in an out-of-scope crate -> 2" 2 "implementation outside the inspected crates (backend)"
sd_reset
sd_lock || fail "sign-deps: SD14 prepare lock" "cannot generate lockfile"
sd_crate core "[dependencies]
${sd_axum}"
sd_check "SD14 stale lock -> 2" 2 "cannot list workspace members"
sd_reset
sd_lock || fail "sign-deps: SD15 prepare lock" "cannot generate lockfile"
sed "/^  'http|/d" "${HOOKS_DIR}/../check-lib-deps.sh" > "${sd}/scripts/check-lib-deps.sh"
sd_check "SD15 no http rows in the source table -> 2" 2 "no http rows derived"
cp "${HOOKS_DIR}/../check-lib-deps.sh" "${sd}/scripts/check-lib-deps.sh"
sd_args=(--skip)
sd_check "SD16 any argument -> 2" 2 "check-sign-deps.sh"
sd_args=()
# 代表名の確認の 2 つの失敗（代表名に当たらない・当たってはならない名前に当たる）。写しの表の行を消す・差し替える。
sed "/^  'http|exact|axum'\$/d" "${HOOKS_DIR}/../check-lib-deps.sh" > "${sd}/scripts/check-lib-deps.sh"
sd_check "SD17 representative not matched -> 2" 2 "HTTP representative not matched (axum)"
sed "s/^  'http|exact|axum-core'\$/  'http|exact|tokio'/" "${HOOKS_DIR}/../check-lib-deps.sh" > "${sd}/scripts/check-lib-deps.sh"
sd_check "SD18 table matches a name that must not match -> 2" 2 "derived table matches a name that must not match (tokio)"
cp "${HOOKS_DIR}/../check-lib-deps.sh" "${sd}/scripts/check-lib-deps.sh"

finish "part 36"
