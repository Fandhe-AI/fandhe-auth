#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 38（TASK-739 (8/10)・PLG-27）。
# check-plugin-sdk.sh を使い捨ての workspace で実際に流し、SDK への依存を足すと失敗すること（検出力の対照）と検査不能の経路を固定する。
# 入口は test-hooks.sh（`make test-hooks`・CI の test-hooks ジョブ）。結線の試験以外は cargo が要る。無ければ CI（CI か GITHUB_ACTIONS が設定）では失敗、ローカルでは TAP の `# SKIP`（合格に数えない）。
# 作業場所は repo の target/ の下（part 12 と同じ理由）。判定は終了コードと出力の断片の両方で行う。期待は緩めない（AUDB-6）。part の間で状態は引き継がない。
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

cd "${work_dir}"

ps_repo="$(cd "${HOOKS_DIR}/../.." && pwd)"
mkdir -p "${ps_repo}/target"
ps_root="$(mktemp -d "${ps_repo}/target/test-hooks-38.XXXXXX")"
# part の終了時に作業場所を消す（core の trap を引き継ぎ、自分の分を足す）。
trap 'chmod -R u+rwx "${work_dir}" "${ps_root}" 2> /dev/null; rm -rf "${work_dir}" "${ps_root}"' EXIT

# lint.sh が check-plugin-sdk.sh を呼ぶこと（行全体の一致。cargo 不要）。
# shellcheck disable=SC2016 # lint.sh の行をそのまま（展開せず）探す
if grep -Fxq '"${DIR}/check-plugin-sdk.sh"' "${HOOKS_DIR}/../lint.sh"; then
  pass "lint.sh calls check-plugin-sdk.sh as a bare command line"
else
  fail "lint.sh calls check-plugin-sdk.sh as a bare command line" "line not found in scripts/lint.sh"
fi

if ! command -v cargo > /dev/null 2>&1; then
  if [ -n "${CI:-}" ] || [ -n "${GITHUB_ACTIONS:-}" ]; then
    fail "plugin-sdk: cargo is required in CI" "missing prerequisite"
  else
    echo "ok - plugin-sdk # SKIP cargo not found (not counted as a pass)"
  fi
  finish "part 38"
  exit 0
fi

ps="${ps_root}/ps"
mkdir -p "${ps}/scripts"
cp "${HOOKS_DIR}/../lib.sh" "${HOOKS_DIR}/../check-lib-deps.sh" "${HOOKS_DIR}/../check-plugin-sdk.sh" "${ps}/scripts/"
# 偽の crate は workspace の外に置く（中に置くと member になる）。
for ps_c in yup-oauth2 gcloud-zz google_zz googletest gcloudx; do
  mkdir -p "${ps_root}/ext/${ps_c}/src"
  printf '[package]\nname = "%s"\nversion = "0.0.0"\nedition = "2021"\n' "${ps_c}" > "${ps_root}/ext/${ps_c}/Cargo.toml"
  : > "${ps_root}/ext/${ps_c}/src/lib.rs"
done
ps_yup='yup-oauth2 = { path = "../../../ext/yup-oauth2" }'

# ps_crate <dir> <manifest の本文>
ps_crate() {
  mkdir -p "${ps}/crates/$1/src"
  printf '[package]\nname = "fandhe-auth-%s"\nversion = "0.0.0"\nedition = "2021"\n%s\n' "$1" "$2" > "${ps}/crates/$1/Cargo.toml"
  : > "${ps}/crates/$1/src/lib.rs"
}
# ps_members <member の一覧（TOML の配列の中身）>
ps_members() {
  printf '[workspace]\nresolver = "2"\nmembers = [%s]\n' "$1" > "${ps}/Cargo.toml"
}
ps_body='"crates/core", "crates/secret", "crates/db-tests", "crates/client"'
ps_base="${ps_body}, \"crates/plugin-oidc\""
ps_reset() {
  rm -rf "${ps:?}/crates"
  ps_members "${ps_base}"
  for ps_b in core secret db-tests client plugin-oidc; do
    ps_crate "${ps_b}" ""
  done
}
ps_lock() {
  rm -f "${ps}/Cargo.lock"
  (cd "${ps}" && HOME="${real_home}" cargo generate-lockfile --offline > /dev/null 2>&1)
}
# ps_check <名前> <期待の終了状態> <断片> [断片...]: 今の Cargo.lock のまま流す。引数は ps_args。
ps_args=()
ps_check() {
  local name="$1" want="$2" rc=0 out frag ok=1
  shift 2
  out="$(cd "${ps}" && HOME="${real_home}" "${HOOK_BASH}" scripts/check-plugin-sdk.sh ${ps_args[@]+"${ps_args[@]}"} 2>&1)" || rc=$?
  [ "${rc}" -eq "${want}" ] || ok=0
  for frag in "$@"; do
    [[ "${out}" == *"${frag}"* ]] || ok=0
  done
  if [ "${ok}" -eq 1 ]; then
    pass "plugin-sdk: ${name}"
  else
    fail "plugin-sdk: ${name}" "expected exit ${want} with '$*', got ${rc}: ${out}"
  fi
}
# ps_run <名前> <期待の終了状態> <断片> [断片...]: Cargo.lock を作り直してから流す。
ps_run() {
  ps_lock || { fail "plugin-sdk: $1" "cannot generate lockfile"; return 0; }
  ps_check "$@"
}
# ps_plugin <名前> <期待の終了状態> <plugin-oidc の manifest の本文> <断片>
ps_plugin() {
  ps_reset
  ps_crate plugin-oidc "$3"
  ps_run "$1" "$2" "$4"
}
ps_viol="violation: fandhe-auth-plugin-oidc -> yup-oauth2 [sdk]"

# 0 になる形
ps_reset
ps_run "PS0 no dependency -> 0" 0 "scan fandhe-auth-plugin-oidc: 0"
ps_reset
ps_crate other "[dependencies]
${ps_yup}"
ps_members "${ps_base}, \"crates/other\""
ps_run "PS1 dependency only in an out-of-scope crate -> 0" 0 "ok: no connector SDK dependency"
ps_plugin "PS2 near names only -> 0" 0 '[dependencies]
googletest = { path = "../../../ext/googletest" }
gcloudx = { path = "../../../ext/gcloudx" }' "scan fandhe-auth-plugin-oidc: 0"

# 1 になる形
ps_plugin "PS3 direct dependency -> 1" 1 "[dependencies]
${ps_yup}" "${ps_viol}"
ps_reset
ps_crate core "[dependencies]
${ps_yup}"
ps_crate plugin-oidc '[dependencies]
fandhe-auth-core = { path = "../core" }'
ps_run "PS4 transitive dependency -> 1" 1 "${ps_viol}"
ps_plugin "PS5 build-dependency -> 1" 1 "[build-dependencies]
${ps_yup}" "${ps_viol}"
ps_plugin "PS6 dev-dependency -> 1" 1 "[dev-dependencies]
${ps_yup}" "${ps_viol}"
ps_plugin "PS7 non-default feature -> 1" 1 '[features]
x = ["dep:yup-oauth2"]
[dependencies]
yup-oauth2 = { path = "../../../ext/yup-oauth2", optional = true }' "${ps_viol}"
ps_plugin "PS8 extra row (gcloud-) -> 1" 1 '[dependencies]
gcloud-zz = { path = "../../../ext/gcloud-zz" }' "violation: fandhe-auth-plugin-oidc -> gcloud-zz [sdk]"

# 本体の 4 crate にも同じ表・同じ範囲が掛かる
ps_reset
ps_crate client '[dependencies]
google_zz = { path = "../../../ext/google_zz" }'
ps_run "PS17 extra row (google_) in a body crate -> 1" 1 "violation: fandhe-auth-client -> google_zz [sdk]"
ps_reset
ps_crate db-tests '[features]
x = ["dep:gcloud-zz"]
[dependencies]
gcloud-zz = { path = "../../../ext/gcloud-zz", optional = true }'
ps_run "PS18 non-default feature in a body crate -> 1" 1 "violation: fandhe-auth-db-tests -> gcloud-zz [sdk]"

# 2 になる形（検査不能）
ps_reset
ps_crate plugin-zz ""
ps_members "${ps_base}, \"crates/plugin-zz\""
ps_run "PS9 unlisted plugin crate -> 2" 2 "plugin crate not in the inspected list (fandhe-auth-plugin-zz)"
ps_reset
rm -rf "${ps:?}/crates/plugin-oidc"
ps_members "${ps_body}"
ps_run "PS10 target crate not in the workspace -> 2" 2 "fandhe-auth-plugin-oidc not in workspace"
ps_reset
rm -rf "${ps:?}/crates/client"
ps_members '"crates/core", "crates/secret", "crates/db-tests", "crates/plugin-oidc"'
ps_run "PS19 body crate not in the workspace -> 2" 2 "fandhe-auth-client not in workspace"
ps_reset
ps_lock || fail "plugin-sdk: PS11 prepare lock" "cannot generate lockfile"
ps_crate plugin-oidc "[dependencies]
${ps_yup}"
ps_check "PS11 stale lock -> 2" 2 "cannot list workspace members"
ps_reset
ps_lock || fail "plugin-sdk: PS12 prepare lock" "cannot generate lockfile"
sed "/^  'sdk|/d" "${HOOKS_DIR}/../check-lib-deps.sh" > "${ps}/scripts/check-lib-deps.sh"
ps_check "PS12 no sdk rows in the source table -> 2" 2 "no sdk rows derived"
# 代表名の確認の 2 つの失敗（代表名に当たらない・当たってはならない名前に当たる）。写しの表の行を消す・差し替える。
sed "/^  'sdk|exact|yup-oauth2'\$/d" "${HOOKS_DIR}/../check-lib-deps.sh" > "${ps}/scripts/check-lib-deps.sh"
ps_check "PS13 representative not matched -> 2" 2 "SDK representative not matched (yup-oauth2)"
sed "s/^  'sdk|exact|egg-mode'\$/  'sdk|exact|ring'/" "${HOOKS_DIR}/../check-lib-deps.sh" > "${ps}/scripts/check-lib-deps.sh"
ps_check "PS14 table matches a name that must not match -> 2" 2 "SDK table matches a name that must not match (ring)"
# 導いた sdk の行に exact / prefix 以外の区分が混じる形（残りの行はあるので 0 件の枝とは別）。
sed "s/^  'sdk|exact|egg-mode'\$/  'sdk|family|egg-mode'/" "${HOOKS_DIR}/../check-lib-deps.sh" > "${ps}/scripts/check-lib-deps.sh"
ps_check "PS15 unsupported kind in sdk rows -> 2" 2 "unsupported kind in derived sdk rows"
cp "${HOOKS_DIR}/../check-lib-deps.sh" "${ps}/scripts/check-lib-deps.sh"
ps_args=(--skip)
ps_check "PS16 any argument -> 2" 2 "check-plugin-sdk.sh"
ps_args=()

finish "part 38"
