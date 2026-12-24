#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 12（TASK-714 (1/8)）。check-lib-deps.sh を使い捨ての workspace で実際に流す。
# 入口は test-hooks.sh（`make test-hooks`・CI の test-hooks ジョブ）。cargo が要る（secret-deps の試験は python3 も）。無ければ CI（CI か GITHUB_ACTIONS が設定）では失敗、ローカルでは TAP の `# SKIP`（合格に数えない）。
# 作業場所は repo の target/ の下（共有の /tmp の親の .cargo/config.toml を別の利用者に置かれて任意のコードが走るのを防ぐ。本体の check-lib-deps.sh と同じ理由）。
# check-core-deps.sh（TASK-659 2/8）の試験も含む。期待は緩めない（AUDB-6）。part の間で状態は引き継がない。
set -euo pipefail
# grep -q を pipe で受けると、先に終わった grep により書き手が SIGPIPE になり、pipefail で「一致なし」に化けるため、プロセス置換で渡す（#7505）。
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

cd "${work_dir}"

# (A) 禁止の表の試験（TASK-714・LIB-2。区分は plugin・host・sdk・http・db・runtime・http-client・browser の 8 つ）。cargo 不要。実のスクリプトを source して実の表を照合する。
# 行を消す・緩めるとここが落ちる。当たってはならない名前（本体・近い名前）も固定する。
# 前方一致の行（prefix・family）は、実在の名前に加えて合成した名前（zz-synthetic。当たる）と接頭辞の境界の近い名前（当たらない）を持つ。
# 完全一致の行は、表の名前の末尾に x を足した近い名前を持つ（名前は表から読まず、この試験に書く。fandhe- で始まる名前は family の行で host に当たる。それ以外は当たらない）。
# 前方一致を完全一致に狭める変異と、完全一致を前方一致に広げる変異を検出する（#6213）。
ld_tbl() {
  (
    # shellcheck source=../check-lib-deps.sh
    source "${HOOKS_DIR}/../check-lib-deps.sh"
    match_forbidden "$1" || true
  )
}
ld_expect() {
  local want="$1" n got
  shift
  for n in "$@"; do
    got="$(ld_tbl "${n}")"
    if [ "${got}" = "${want}" ]; then
      pass "lib-deps table: ${n} -> '${want}'"
    else
      fail "lib-deps table: ${n} -> '${want}'" "got '${got}'"
    fi
  done
}
ld_expect plugin fandhe-auth-plugin-oidc fandhe-auth-plugin-saml openidconnect oauth2 samael
ld_expect host fandhe-auth-backend fandhe-auth-db-pg fandhe-auth-db-fandhe fandhe-auth-db-migrate fandhe-auth-server fandhe-auth-db \
  fandhe-other-host fandhe-other-host-x fandhe-auth-plugin fandhe-backendx
ld_expect http axum axum-core actix-web actix-http rocket warp poem salvo hyper hyper-util tower-http fandhe-backend fandhe-backend-core fandhe-backend-http fandhe-backend-plugin-jwt
ld_expect db sqlx sqlx-core sqlx-postgres tokio-postgres postgres diesel rusqlite libsqlite3-sys sea-orm mysql mysql_async redis mongodb deadpool-postgres bb8
ld_expect runtime tokio tokio-util tokio-macros async-std smol actix-rt glommio monoio futures-executor
ld_expect "" http-body futures-core futures-util async-trait tokiox sqlxx pin-project-lite
ld_expect sdk aws-config aws-sdk-s3 aws-sdk-sts google-cloud-storage google-apis-common yup-oauth2 gcp_auth egg-mode facebook facebook-graph twitter twitter-v2 azure_core azure_identity
ld_expect "" aws-lc-rs aws-lc-sys aws-configx googletest yup-oauth2-x gcp_auth_x azure ring jsonwebtoken
ld_expect "" fandhe-auth-core fandhe-auth-secret fandhe-auth-db-tests fandhe-auth-client openidconnect-x fandhe xfandhe-a
# 足した 5 行（2026-12-12。#6213・#6204・#6209）: 区分名つきで当たる。近い名前（末尾に x）は完全一致のため当たらない。
ld_expect http-client reqwest ureq isahc surf
ld_expect browser web-sys
ld_expect "" reqwestx ureqx isahcx surfx web-sysx
# 前方一致 9 行と family 1 行: 合成した名前（当たる。区分名つき）と、接頭辞の境界の近い名前（当たらない）
# 既存の完全一致の行の近い名前（表の名前の末尾に x を足したもの。当たらない。行を前方一致に広げると当たってしまう）。
# 表から読まず名前を書く（広げた行は表の上で完全一致の行でなくなり、読む側から消えるため）。
# tokio-postgres の近い名前 tokio-postgresx は、完全一致の行ではなく前方一致 tokio- に当たる（runtime）ので、下で別に固定する。
ld_expect "" openidconnectx oauth2x samaelx gcp_authx egg-modex axumx axum-corex actix-webx actix-httpx rocketx warpx poemx salvox hyperx hyper-utilx tower-httpx \
  postgresx dieselx rusqlitex libsqlite3-sysx sea-ormx mysqlx mysql_asyncx redisx mongodbx deadpool-postgresx bb8x async-stdx smolx actix-rtx glommiox monoiox futures-executorx
ld_expect runtime tokio-postgresx
ld_expect host fandhe-auth-backendx fandhe-auth-db-pgx fandhe-auth-db-fandhex fandhe-auth-db-migratex fandhe-auth-serverx fandhe-auth-dbx
ld_expect plugin fandhe-auth-plugin-zz-synthetic
ld_expect sdk aws-sdk-zz-synthetic google-zz-synthetic facebookzz-synthetic twitterzz-synthetic azure_zz-synthetic
ld_expect http fandhe-backend-zz-synthetic
ld_expect db sqlx-zz-synthetic
ld_expect runtime tokio-zz-synthetic
ld_expect host fandhe-zz-synthetic
ld_expect "" aws-sdkx google faceboo twitte xaws-sdk-a xgoogle-a xfacebook xtwitter xazure_a xfandhe-auth-plugin-a xfandhe-backend-a xsqlx-a xtokio-a
# lint.sh の実行の試験（#5164）: cargo と各検査（check-crate-deps.sh・check-openssl-vendored.sh・check-lib-deps.sh・check-db-deps.sh・check-openssl-roots.sh・check-openssl-direct.sh・check-jwt-backend.sh・check-jwt-features.sh・check-license-exceptions.sh・check-deny-settings.sh・check-core-deps.sh・check-secret-deps.sh・check-sign-deps.sh・check-plugin-sdk.sh）をスタブにし、
# どれも 0 なら lint.sh も 0、どれか 1 つが 1・2 を返すと lint.sh も失敗する。
# 呼び出しが消える・`if false`・直前の `exit 0`・ヒアドキュメントで囲まれた形・`|| true` で効かなくなる変更を検出する。
# `set +e` は検出しない（呼び出しが lint.sh の最後の行のとき、終了コードがそのまま返り挙動が変わらないため）。
ld_lint="${work_dir}/lint-fx"
mkdir -p "${ld_lint}/scripts" "${ld_lint}/bin"
cp "${HOOKS_DIR}/../lint.sh" "${HOOKS_DIR}/../lib.sh" "${ld_lint}/scripts/"
# スタブは STUB_TARGET が自分の名前のときだけ STUB_RC で終わり、それ以外は 0 で終わる。
for ld_s in check-crate-deps check-openssl-vendored check-lib-deps check-db-deps check-openssl-roots check-openssl-direct check-jwt-backend check-jwt-features check-license-exceptions check-deny-settings check-core-deps check-secret-deps check-sign-deps check-plugin-sdk; do
  # shellcheck disable=SC2016 # スタブ内で展開させるため単引用符のままにする
  printf '#!/usr/bin/env bash\n[ "${STUB_TARGET:-}" = "%s" ] && exit "${STUB_RC:-0}"\nexit 0\n' "${ld_s}" > "${ld_lint}/scripts/${ld_s}.sh"
done
for ld_s in cargo cargo-fmt cargo-clippy; do
  printf '#!/usr/bin/env bash\nexit 0\n' > "${ld_lint}/bin/${ld_s}"
done
chmod +x "${ld_lint}/scripts/"*.sh "${ld_lint}/bin/"*
ld_got=0
PATH="${ld_lint}/bin:${PATH}" "${HOOK_BASH}" "${ld_lint}/scripts/lint.sh" > /dev/null 2>&1 || ld_got=$?
if [ "${ld_got}" -eq 0 ]; then
  pass "lint.sh: all checks exit 0 -> lint.sh exit 0"
else
  fail "lint.sh: all checks exit 0 -> lint.sh exit 0" "got ${ld_got}"
fi
for ld_s in check-crate-deps check-openssl-vendored check-lib-deps check-db-deps check-openssl-roots check-openssl-direct check-jwt-backend check-jwt-features check-license-exceptions check-deny-settings check-core-deps check-secret-deps check-sign-deps check-plugin-sdk; do
  for ld_rc in 1 2; do
    ld_got=0
    PATH="${ld_lint}/bin:${PATH}" STUB_TARGET="${ld_s}" STUB_RC="${ld_rc}" "${HOOK_BASH}" "${ld_lint}/scripts/lint.sh" > /dev/null 2>&1 || ld_got=$?
    if [ "${ld_got}" -ne 0 ]; then
      pass "lint.sh: ${ld_s}.sh exit ${ld_rc} -> lint.sh exit ${ld_got}"
    else
      fail "lint.sh: ${ld_s}.sh exit ${ld_rc} -> lint.sh exit 0" "lint.sh must fail when ${ld_s}.sh fails"
    fi
  done
done
# lint.sh が check-lib-deps.sh を呼ぶこと（#5164）。呼び出しが消える・コメントアウトされる・`|| true` が付く変更を検出する（行全体の一致）。
# shellcheck disable=SC2016 # lint.sh の行をそのまま（展開せず）探す
if grep -Fxq '"${DIR}/check-lib-deps.sh"' "${HOOKS_DIR}/../lint.sh"; then
  pass "lint.sh calls check-lib-deps.sh as a bare command line"
else
  fail "lint.sh calls check-lib-deps.sh as a bare command line" "line not found in scripts/lint.sh"
fi
# lint.sh が check-core-deps.sh を呼ぶこと（TASK-659 5/8・DPOL-1）。上と同じ形（行全体の一致）。
# shellcheck disable=SC2016 # lint.sh の行をそのまま（展開せず）探す
if grep -Fxq '"${DIR}/check-core-deps.sh"' "${HOOKS_DIR}/../lint.sh"; then
  pass "lint.sh calls check-core-deps.sh as a bare command line"
else
  fail "lint.sh calls check-core-deps.sh as a bare command line" "line not found in scripts/lint.sh"
fi
# lint.sh が check-secret-deps.sh を呼ぶこと（TASK-686 3/6・DPOL-41）。上と同じ形（行全体の一致）。
# shellcheck disable=SC2016 # lint.sh の行をそのまま（展開せず）探す
if grep -Fxq '"${DIR}/check-secret-deps.sh"' "${HOOKS_DIR}/../lint.sh"; then
  pass "lint.sh calls check-secret-deps.sh as a bare command line"
else
  fail "lint.sh calls check-secret-deps.sh as a bare command line" "line not found in scripts/lint.sh"
fi
# lint.sh が check-db-deps.sh を呼ぶこと（TASK-663 4/4・DPOL-7）。上と同じ形（行全体の一致）。
# shellcheck disable=SC2016 # lint.sh の行をそのまま（展開せず）探す
if grep -Fxq '"${DIR}/check-db-deps.sh"' "${HOOKS_DIR}/../lint.sh"; then
  pass "lint.sh calls check-db-deps.sh as a bare command line"
else
  fail "lint.sh calls check-db-deps.sh as a bare command line" "line not found in scripts/lint.sh"
fi
# lint.sh が check-openssl-roots.sh を呼ぶこと（TASK-665 5/6・DPOL-10・DPOL-11）。上と同じ形（行全体の一致）。
# shellcheck disable=SC2016 # lint.sh の行をそのまま（展開せず）探す
if grep -Fxq '"${DIR}/check-openssl-roots.sh"' "${HOOKS_DIR}/../lint.sh"; then
  pass "lint.sh calls check-openssl-roots.sh as a bare command line"
else
  fail "lint.sh calls check-openssl-roots.sh as a bare command line" "line not found in scripts/lint.sh"
fi
# lint.sh が check-openssl-direct.sh を呼ぶこと（TASK-665 5/6・DPOL-10・DPOL-11）。上と同じ形（行全体の一致）。
# shellcheck disable=SC2016 # lint.sh の行をそのまま（展開せず）探す
if grep -Fxq '"${DIR}/check-openssl-direct.sh"' "${HOOKS_DIR}/../lint.sh"; then
  pass "lint.sh calls check-openssl-direct.sh as a bare command line"
else
  fail "lint.sh calls check-openssl-direct.sh as a bare command line" "line not found in scripts/lint.sh"
fi
# lint.sh が check-jwt-backend.sh を呼ぶこと（TASK-665 5/6・DPOL-10・DPOL-11）。上と同じ形（行全体の一致）。
# shellcheck disable=SC2016 # lint.sh の行をそのまま（展開せず）探す
if grep -Fxq '"${DIR}/check-jwt-backend.sh"' "${HOOKS_DIR}/../lint.sh"; then
  pass "lint.sh calls check-jwt-backend.sh as a bare command line"
else
  fail "lint.sh calls check-jwt-backend.sh as a bare command line" "line not found in scripts/lint.sh"
fi
# lint.sh が check-jwt-features.sh を呼ぶこと（TASK-669 4/4・DPOL-17）。上と同じ形（行全体の一致）。
# shellcheck disable=SC2016 # lint.sh の行をそのまま（展開せず）探す
if grep -Fxq '"${DIR}/check-jwt-features.sh"' "${HOOKS_DIR}/../lint.sh"; then
  pass "lint.sh calls check-jwt-features.sh as a bare command line"
else
  fail "lint.sh calls check-jwt-features.sh as a bare command line" "line not found in scripts/lint.sh"
fi
# ci.yml の lint ジョブが cargo-deny の導入と make rsa-absent を呼ぶこと（TASK-669 4/4・DPOL-18）。step の削除を検出する（ci-needs は検出しない）。
ci_lint_job="$(awk '/^  lint:$/{f=1;next} f&&/^  [a-z][a-z-]*:$/{exit} f' "${HOOKS_DIR}/../../.github/workflows/ci.yml")"
for ci_run in "run: scripts/install-cargo-deny.sh" "run: make rsa-absent"; do
  if grep -Fxq "        ${ci_run}" < <(printf '%s\n' "${ci_lint_job}"); then
    pass "ci.yml lint job has '${ci_run}'"
  else
    fail "ci.yml lint job has '${ci_run}'" "step line not found in the lint job"
  fi
done
# install-cargo-deny.sh は取得の前に環境の誤りを終了コード 2 で止める（ネットワークは使わない）。
ic_sh="${HOOKS_DIR}/../install-cargo-deny.sh"
ic_tmp="$(mktemp -d)"
ic_ok_sha="$(printf '%064d' 0)"
ic_case() { # <名前> <期待> <VERSION> <SHA256>
  local ic_got=0
  CARGO_DENY_VERSION="$3" CARGO_DENY_SHA256="$4" RUNNER_TEMP="${ic_tmp}" GITHUB_PATH="${ic_tmp}/path" \
    "${HOOK_BASH}" "${ic_sh}" > /dev/null 2>&1 || ic_got=$?
  if [ "${ic_got}" -eq "$2" ]; then pass "install-cargo-deny.sh: $1 -> exit $2"; else fail "install-cargo-deny.sh: $1 -> exit $2" "got ${ic_got}"; fi
}
ic_case "missing version" 2 "" "${ic_ok_sha}"
ic_case "missing sha256" 2 "0.19.8" ""
ic_case "invalid version" 2 "0.19" "${ic_ok_sha}"
ic_case "invalid sha256" 2 "0.19.8" "xyz"
rm -rf "${ic_tmp}"
# lint.sh が check-license-exceptions.sh を呼ぶこと（TASK-673 3/6・DPOL-22・DPOL-24）。上と同じ形（行全体の一致）。
# shellcheck disable=SC2016 # lint.sh の行をそのまま（展開せず）探す
if grep -Fxq '"${DIR}/check-license-exceptions.sh"' "${HOOKS_DIR}/../lint.sh"; then
  pass "lint.sh calls check-license-exceptions.sh as a bare command line"
else
  fail "lint.sh calls check-license-exceptions.sh as a bare command line" "line not found in scripts/lint.sh"
fi
# lint.sh が check-deny-settings.sh を呼ぶこと（DPOL-20・#7500）。上と同じ形（行全体の一致）。
# shellcheck disable=SC2016 # lint.sh の行をそのまま（展開せず）探す
if grep -Fxq '"${DIR}/check-deny-settings.sh"' "${HOOKS_DIR}/../lint.sh"; then
  pass "lint.sh calls check-deny-settings.sh as a bare command line"
else
  fail "lint.sh calls check-deny-settings.sh as a bare command line" "line not found in scripts/lint.sh"
fi
# 表が本体の crate 自身に当たるなら検査不能（2）
ld_rc=0
(
  # shellcheck source=../check-lib-deps.sh
  source "${HOOKS_DIR}/../check-lib-deps.sh"
  FORBIDDEN=('x|prefix|fandhe-auth-')
  require_body_not_forbidden
) > /dev/null 2>&1 || ld_rc=$?
if [ "${ld_rc}" -eq 2 ]; then
  pass "lib-deps table: body crate hit is cannot-inspect (2)"
else
  fail "lib-deps table: body crate hit is cannot-inspect (2)" "got ${ld_rc}"
fi

if ! command -v cargo > /dev/null 2>&1; then
  if [ -n "${CI:-}" ] || [ -n "${GITHUB_ACTIONS:-}" ]; then
    fail "lib-deps: cargo is required in CI" "missing prerequisite"
  else
    echo "ok - lib-deps # SKIP cargo not found (not counted as a pass)"
  fi
  finish "part 12"
  exit 0
fi

ld_repo="$(cd "${HOOKS_DIR}/../.." && pwd)"
mkdir -p "${ld_repo}/target"
ld_root="$(mktemp -d "${ld_repo}/target/test-hooks-12.XXXXXX")"
# part の終了時に作業場所を消す（core の trap を引き継ぎ、自分の分を足す）。
trap 'chmod -R u+rwx "${work_dir}" "${ld_root}" 2> /dev/null; rm -rf "${work_dir}" "${ld_root}"' EXIT
ld_fx="${ld_root}/lib-deps-fx"
ld_pf=""
ld_bodies="core secret db-tests client"
# 禁止の crate は実の表にある完全一致の名前（runtime 区分）。表から消えたら (2) 以降が落ちて気付ける。
ld_bad="tokio"

# ld_write <crate> <追加の Cargo.toml 本文>: body の crate の manifest を書く。
ld_write() {
  mkdir -p "${ld_fx}/crates/$1/src"
  printf '[package]\nname = "fandhe-auth-%s"\nversion = "0.0.0"\nedition = "2021"\n%s\n' "$1" "$2" > "${ld_fx}/crates/$1/Cargo.toml"
  : > "${ld_fx}/crates/$1/src/lib.rs"
}

# ld_run <名前> <期待の終了状態> [期待する出力の断片]: 使い捨ての workspace で本物のスクリプトを流す。
ld_run() {
  local name="$1" want="$2" frag="${3-}" rc=0 out
  rm -f "${ld_fx}/Cargo.lock"
  out="$(cd "${ld_fx}" && export HOME="${real_home}" PROD_FEATURES="${ld_pf}" && cargo generate-lockfile --offline 2>&1 && "${HOOK_BASH}" scripts/check-lib-deps.sh 2>&1)" || rc=$?
  if [ "${rc}" -eq "${want}" ] && { [ -z "${frag}" ] || [[ "${out}" == *"${frag}"* ]]; }; then
    pass "lib-deps: ${name}"
  else
    fail "lib-deps: ${name}" "expected exit ${want} with '${frag}', got ${rc}: ${out}"
  fi
}

mkdir -p "${ld_fx}/scripts" "${ld_fx}/crates/${ld_bad}/src" "${ld_fx}/crates/mid/src"
cp "${HOOKS_DIR}/../check-lib-deps.sh" "${HOOKS_DIR}/../lib.sh" "${ld_fx}/scripts/"
printf '[workspace]\nresolver = "2"\nmembers = ["crates/*"]\n' > "${ld_fx}/Cargo.toml"
printf '[package]\nname = "%s"\nversion = "0.0.0"\nedition = "2021"\n' "${ld_bad}" > "${ld_fx}/crates/${ld_bad}/Cargo.toml"
: > "${ld_fx}/crates/${ld_bad}/src/lib.rs"
printf '[package]\nname = "mid"\nversion = "0.0.0"\nedition = "2021"\n[dependencies]\n%s = { path = "../%s" }\n' "${ld_bad}" "${ld_bad}" > "${ld_fx}/crates/mid/Cargo.toml"
: > "${ld_fx}/crates/mid/src/lib.rs"

dep_line="${ld_bad} = { path = \"../${ld_bad}\" }"
for c in ${ld_bodies}; do ld_write "${c}" ""; done

# (1) 依存なし
ld_run "OK: no dependencies" 0
# (2) core が禁止 crate に normal で依存
ld_write core "[dependencies]
${dep_line}"
ld_run "NG: direct normal dependency" 1 "violation: fandhe-auth-core -> ${ld_bad} [runtime]"
# (3) dev-dependencies だけ
ld_write core "[dev-dependencies]
${dep_line}"
ld_run "OK: dev-dependencies only" 0
ld_write core ""
# (4) client が中間 crate 経由で推移的に依存
ld_write client '[dependencies]
mid = { path = "../mid" }'
ld_run "NG: transitive dependency" 1 "violation: fandhe-auth-client -> ${ld_bad} [runtime]"
ld_write client ""
# (4a) core が plugin の crate に normal で依存（TASK-714 (2/8)）
ld_write plugin-oidc ""
ld_write core '[dependencies]
fandhe-auth-plugin-oidc = { path = "../plugin-oidc" }'
ld_run "NG: plugin crate dependency" 1 "violation: fandhe-auth-core -> fandhe-auth-plugin-oidc [plugin]"
ld_write core ""
# (4b) client が中間 crate 経由で組込み先の crate に推移的に依存
ld_write db-pg ""
mkdir -p "${ld_fx}/crates/mid-host/src"
printf '[package]\nname = "mid-host"\nversion = "0.0.0"\nedition = "2021"\n[dependencies]\nfandhe-auth-db-pg = { path = "../db-pg" }\n' > "${ld_fx}/crates/mid-host/Cargo.toml"
: > "${ld_fx}/crates/mid-host/src/lib.rs"
ld_write client '[dependencies]
mid-host = { path = "../mid-host" }'
ld_run "NG: transitive host crate dependency" 1 "violation: fandhe-auth-client -> fandhe-auth-db-pg [host]"
ld_write client ""
# (4c) core が sdk の crate に normal で直接依存（TASK-714 (3/8)）
mkdir -p "${ld_fx}/crates/aws-sdk-s3/src"
printf '[package]\nname = "aws-sdk-s3"\nversion = "0.0.0"\nedition = "2021"\n' > "${ld_fx}/crates/aws-sdk-s3/Cargo.toml"
: > "${ld_fx}/crates/aws-sdk-s3/src/lib.rs"
ld_write core '[dependencies]
aws-sdk-s3 = { path = "../aws-sdk-s3" }'
ld_run "NG: direct sdk dependency" 1 "violation: fandhe-auth-core -> aws-sdk-s3 [sdk]"
ld_write core ""
# (4d) secret が中間 crate 経由で sdk の crate に推移的に依存
mkdir -p "${ld_fx}/crates/yup-oauth2/src" "${ld_fx}/crates/mid-sdk/src"
printf '[package]\nname = "yup-oauth2"\nversion = "0.0.0"\nedition = "2021"\n' > "${ld_fx}/crates/yup-oauth2/Cargo.toml"
: > "${ld_fx}/crates/yup-oauth2/src/lib.rs"
printf '[package]\nname = "mid-sdk"\nversion = "0.0.0"\nedition = "2021"\n[dependencies]\nyup-oauth2 = { path = "../yup-oauth2" }\n' > "${ld_fx}/crates/mid-sdk/Cargo.toml"
: > "${ld_fx}/crates/mid-sdk/src/lib.rs"
ld_write secret '[dependencies]
mid-sdk = { path = "../mid-sdk" }'
ld_run "NG: transitive sdk dependency" 1 "violation: fandhe-auth-secret -> yup-oauth2 [sdk]"
ld_write secret ""
# (4e) client が近い名前（暗号の実装）の crate に依存しても誤検出しない
mkdir -p "${ld_fx}/crates/aws-lc-rs/src"
printf '[package]\nname = "aws-lc-rs"\nversion = "0.0.0"\nedition = "2021"\n' > "${ld_fx}/crates/aws-lc-rs/Cargo.toml"
: > "${ld_fx}/crates/aws-lc-rs/src/lib.rs"
ld_write client '[dependencies]
aws-lc-rs = { path = "../aws-lc-rs" }'
ld_run "OK: aws-lc-rs is not sdk" 0
ld_write client ""
# (4f) db-tests が http の crate に normal で直接依存（TASK-714 (4/8)）
mkdir -p "${ld_fx}/crates/axum/src"
printf '[package]\nname = "axum"\nversion = "0.0.0"\nedition = "2021"\n' > "${ld_fx}/crates/axum/Cargo.toml"
: > "${ld_fx}/crates/axum/src/lib.rs"
ld_write db-tests '[dependencies]
axum = { path = "../axum" }'
ld_run "NG: direct http dependency" 1 "violation: fandhe-auth-db-tests -> axum [http]"
ld_write db-tests ""
# (4g) client が中間 crate 経由で db の crate に推移的に依存
mkdir -p "${ld_fx}/crates/sqlx-postgres/src" "${ld_fx}/crates/mid-db/src"
printf '[package]\nname = "sqlx-postgres"\nversion = "0.0.0"\nedition = "2021"\n' > "${ld_fx}/crates/sqlx-postgres/Cargo.toml"
: > "${ld_fx}/crates/sqlx-postgres/src/lib.rs"
printf '[package]\nname = "mid-db"\nversion = "0.0.0"\nedition = "2021"\n[dependencies]\nsqlx-postgres = { path = "../sqlx-postgres" }\n' > "${ld_fx}/crates/mid-db/Cargo.toml"
: > "${ld_fx}/crates/mid-db/src/lib.rs"
ld_write client '[dependencies]
mid-db = { path = "../mid-db" }'
ld_run "NG: transitive db dependency" 1 "violation: fandhe-auth-client -> sqlx-postgres [db]"
ld_write client ""
# (4h) core が HTTP クライアントの具象 crate に normal で直接依存（足した 5 行の実行の試験。#6213）
mkdir -p "${ld_fx}/crates/reqwest/src"
printf '[package]\nname = "reqwest"\nversion = "0.0.0"\nedition = "2021"\n' > "${ld_fx}/crates/reqwest/Cargo.toml"
: > "${ld_fx}/crates/reqwest/src/lib.rs"
ld_write core '[dependencies]
reqwest = { path = "../reqwest" }'
ld_run "NG: direct http-client dependency" 1 "violation: fandhe-auth-core -> reqwest [http-client]"
ld_write core ""
# (4i) client が中間 crate 経由で web-sys に推移的に依存
mkdir -p "${ld_fx}/crates/web-sys/src" "${ld_fx}/crates/mid-web/src"
printf '[package]\nname = "web-sys"\nversion = "0.0.0"\nedition = "2021"\n' > "${ld_fx}/crates/web-sys/Cargo.toml"
: > "${ld_fx}/crates/web-sys/src/lib.rs"
printf '[package]\nname = "mid-web"\nversion = "0.0.0"\nedition = "2021"\n[dependencies]\nweb-sys = { path = "../web-sys" }\n' > "${ld_fx}/crates/mid-web/Cargo.toml"
: > "${ld_fx}/crates/mid-web/src/lib.rs"
ld_write client '[dependencies]
mid-web = { path = "../mid-web" }'
ld_run "NG: transitive browser dependency" 1 "violation: fandhe-auth-client -> web-sys [browser]"
ld_write client ""
# (5) 対象の crate を 1 つ外す
rm -rf "${ld_fx}/crates/secret"
ld_run "cannot inspect: body crate missing" 2
mkdir -p "${ld_fx}/crates/secret/src"
ld_write secret ""
# (6) PROD_FEATURES の crate 名が検査の対象に無い（workspace に無い名前・対象外の crate）は黙って無視せず 2
ld_pf="nonexistent/x"
ld_run "cannot inspect: PROD_FEATURES names a crate not in workspace" 2 "not in the inspected set"
ld_pf="mid/x"
ld_run "cannot inspect: PROD_FEATURES names a non-body crate" 2 "not in the inspected set"
# (7) 対象の crate 宛ての要素は名前の検査を通る。形式の誤りは従来どおり 2
ld_write core "[features]
extra = []"
ld_pf="fandhe-auth-core/extra"
ld_run "OK: PROD_FEATURES names a body crate" 0
ld_pf="fandhe-auth-core"
ld_run "cannot inspect: PROD_FEATURES malformed" 2 "must be comma-separated"
ld_pf=""
ld_write core ""
# (8) glob の文字を含む名前は展開されない。cwd に一致するファイルがあっても BODY_PKGS に無い名前として 2（#6170）
mkdir -p "${ld_fx}/co-glob-probe"
: > "${ld_fx}/co-glob-probe/x"
ld_pf="co*/x"
ld_run "cannot inspect: PROD_FEATURES with a glob character is not expanded" 2 "not in the inspected set (co*)"
ld_pf=""
rm -rf "${ld_fx}/co-glob-probe"

# (9) check-core-deps.sh（TASK-659 2/8・DPOL-1）: core だけの木を DPOL-1 の分類の行で検査する。同じ使い捨ての workspace で流す。
cp "${HOOKS_DIR}/../check-core-deps.sh" "${HOOKS_DIR}/../search-llm-deny.txt" "${ld_fx}/scripts/"
# cd_run <名前> <期待の終了状態> [期待する出力の断片] [引数...]
cd_run() {
  local name="$1" want="$2" frag="${3-}" rc=0 out
  shift 3 || shift 2
  rm -f "${ld_fx}/Cargo.lock"
  out="$(cd "${ld_fx}" && env HOME="${real_home}" cargo generate-lockfile --offline 2>&1 && env HOME="${real_home}" PROD_FEATURES="${ld_pf}" "${HOOK_BASH}" scripts/check-core-deps.sh "$@" 2>&1)" || rc=$?
  if [ "${rc}" -eq "${want}" ] && { [ -z "${frag}" ] || [[ "${out}" == *"${frag}"* ]]; }; then
    pass "core-deps: ${name}"
  else
    fail "core-deps: ${name}" "expected exit ${want} with '${frag}', got ${rc}: ${out}"
  fi
}
cd_run "OK: no dependencies" 0 "scan fandhe-auth-core: 0"
ld_write core "[dependencies]
${dep_line}"
cd_run "NG: direct runtime dependency" 1 "violation: fandhe-auth-core -> ${ld_bad} [runtime]"
ld_write core '[dependencies]
mid = { path = "../mid" }'
cd_run "NG: transitive runtime dependency" 1 "violation: fandhe-auth-core -> ${ld_bad} [runtime]"
mkdir -p "${ld_fx}/crates/fandhe-frontend/src"
printf '[package]\nname = "fandhe-frontend"\nversion = "0.0.0"\nedition = "2021"\n' > "${ld_fx}/crates/fandhe-frontend/Cargo.toml"
: > "${ld_fx}/crates/fandhe-frontend/src/lib.rs"
ld_write core '[dependencies]
fandhe-frontend = { path = "../fandhe-frontend" }'
cd_run "NG: fandhe-frontend dependency" 1 "violation: fandhe-auth-core -> fandhe-frontend [host]"
mkdir -p "${ld_fx}/crates/web-sys/src"
printf '[package]\nname = "web-sys"\nversion = "0.0.0"\nedition = "2021"\n' > "${ld_fx}/crates/web-sys/Cargo.toml"
: > "${ld_fx}/crates/web-sys/src/lib.rs"
ld_write core '[dependencies]
web-sys = { path = "../web-sys" }'
cd_run "NG: web-sys dependency" 1 "violation: fandhe-auth-core -> web-sys [browser]"
ld_write core "[dev-dependencies]
${dep_line}"
cd_run "OK: dev-only dependency is not inspected" 0 "scan fandhe-auth-core: 0"
ld_write core ""
ld_write client "[dependencies]
${dep_line}"
cd_run "OK: only core is the target (client depends on ${ld_bad})" 0 "scan fandhe-auth-core: 0"
ld_write client ""
ld_write core "[features]
extra = []"
ld_pf="fandhe-auth-secret/x"
cd_run "OK: PROD_FEATURES naming another body crate is accepted" 0 ""
ld_pf=""
ld_write core ""
cd_run "cannot inspect: arguments are rejected" 2 "" extra
# Cargo.lock を更新せずに依存を足すと --locked が失敗して 2
rm -f "${ld_fx}/Cargo.lock"
(cd "${ld_fx}" && env HOME="${real_home}" cargo generate-lockfile --offline >/dev/null 2>&1)
ld_write core "[dependencies]
${dep_line}"
cd_lock_rc=0
cd_lock_out="$(cd "${ld_fx}" && env HOME="${real_home}" "${HOOK_BASH}" scripts/check-core-deps.sh 2>&1)" || cd_lock_rc=$?
if [ "${cd_lock_rc}" -eq 2 ]; then
  pass "core-deps: stale Cargo.lock is cannot-inspect (2)"
else
  fail "core-deps: stale Cargo.lock is cannot-inspect (2)" "got ${cd_lock_rc}: ${cd_lock_out}"
fi
ld_write core ""
# 複製した check-lib-deps.sh から fandhe-frontend に当たる行を消すと 2
sed -i.bak '/host|family|fandhe-/d' "${ld_fx}/scripts/check-lib-deps.sh"
cd_run "cannot inspect: frontend row removed from the table" 2 "no rows in the derived table"
mv "${ld_fx}/scripts/check-lib-deps.sh.bak" "${ld_fx}/scripts/check-lib-deps.sh"
rm -f "${ld_fx}/scripts/check-lib-deps.sh.bak"

# SECR-28（TASK-521 2/4）: 検索・LLM の表。偽 crate fx-openai-x の直接・推移は 1、語の境界の外の名前は 0、表が壊れていれば 2。
mkdir -p "${ld_fx}/crates/fx-openai-x/src" "${ld_fx}/crates/enrollment/src"
printf '[package]\nname = "fx-openai-x"\nversion = "0.0.0"\nedition = "2021"\n' > "${ld_fx}/crates/fx-openai-x/Cargo.toml"
: > "${ld_fx}/crates/fx-openai-x/src/lib.rs"
printf '[package]\nname = "enrollment"\nversion = "0.0.0"\nedition = "2021"\n' > "${ld_fx}/crates/enrollment/Cargo.toml"
: > "${ld_fx}/crates/enrollment/src/lib.rs"
ld_write core '[dependencies]
fx-openai-x = { path = "../fx-openai-x" }'
cd_run "SECR-28 NG: direct search/LLM dependency" 1 "violation: fandhe-auth-core -> fx-openai-x [secr28:llm-api]"
printf '[package]\nname = "mid"\nversion = "0.0.0"\nedition = "2021"\n[dependencies]\nfx-openai-x = { path = "../fx-openai-x" }\n' > "${ld_fx}/crates/mid/Cargo.toml"
ld_write core '[dependencies]
mid = { path = "../mid" }'
cd_run "SECR-28 NG: transitive search/LLM dependency" 1 "[secr28:llm-api]"
ld_write core '[dependencies]
enrollment = { path = "../enrollment" }'
cd_run "SECR-28 OK: name that only contains llm inside a word" 0 "scan fandhe-auth-core (SECR-28): 0"
ld_write core ""
printf 'llm-api|regex|openai\n' >> "${ld_fx}/scripts/search-llm-deny.txt"
cd_run "SECR-28 cannot inspect: unknown kind in the deny table" 2 "unknown kind"
cp "${HOOKS_DIR}/../search-llm-deny.txt" "${ld_fx}/scripts/"
rm -f "${ld_fx}/scripts/search-llm-deny.txt"
cd_run "SECR-28 cannot inspect: deny table missing" 2 "deny table missing"
cp "${HOOKS_DIR}/../search-llm-deny.txt" "${ld_fx}/scripts/"
printf '[package]\nname = "mid"\nversion = "0.0.0"\nedition = "2021"\n[dependencies]\n%s = { path = "../%s" }\n' "${ld_bad}" "${ld_bad}" > "${ld_fx}/crates/mid/Cargo.toml"

# (10) check-secret-deps.sh（TASK-686 3/6・DPOL-41）: 専用の使い捨て workspace で本物のスクリプトを流す。python3 が要る。
sd_fx="${ld_root}/secret-deps-fx"

# sd_pkg <dir> <package 名> <追加の本文>
sd_pkg() {
  mkdir -p "${sd_fx}/$1/src"
  printf '[package]\nname = "%s"\nversion = "0.0.0"\nedition = "2021"\n%s\n' "$2" "$3" > "${sd_fx}/$1/Cargo.toml"
  : > "${sd_fx}/$1/src/lib.rs"
}
sd_edge='[dependencies]
fandhe-auth-secret = { path = "../secret" }'
# sd_reset: 合格する形の workspace を作り直す。
sd_reset() {
  local c
  rm -rf "${sd_fx}"
  mkdir -p "${sd_fx}/scripts"
  cp "${HOOKS_DIR}/../lib.sh" "${HOOKS_DIR}/../check-lib-deps.sh" "${HOOKS_DIR}/../check-secret-deps.sh" "${sd_fx}/scripts/"
  printf '[workspace]\nmembers = ["crates/*"]\nresolver = "3"\n' > "${sd_fx}/Cargo.toml"
  sd_pkg crates/secret fandhe-auth-secret ""
  for c in core client db-tests; do sd_pkg "crates/${c}" "fandhe-auth-${c}" "${sd_edge}"; done
  sd_pkg crates/backend fandhe-auth-backend ""
  sd_pkg ext/fx-extra fx-extra ""
}
sd_lock() {
  rm -f "${sd_fx}/Cargo.lock"
  (cd "${sd_fx}" && env HOME="${real_home}" cargo generate-lockfile --offline > /dev/null 2>&1)
}
# sd_check <名前> <期待の終了状態> <期待する出力の断片> [引数...]: Cargo.lock は作り直さない。
sd_check() {
  local name="$1" want="$2" frag="$3" rc=0 out
  shift 3
  out="$(cd "${sd_fx}" && env HOME="${real_home}" "${HOOK_BASH}" scripts/check-secret-deps.sh "$@" 2>&1)" || rc=$?
  if [ "${rc}" -eq "${want}" ] && [[ "${out}" == *"${frag}"* ]]; then
    pass "secret-deps: ${name}"
  else
    fail "secret-deps: ${name}" "expected exit ${want} with '${frag}', got ${rc}: ${out}"
  fi
}

if command -v python3 > /dev/null 2>&1; then
  sd_reset; sd_lock
  sd_check "OK: backend without an edge is reported only" 0 "reference fandhe-auth-backend: no edge (not counted as a pass)"
  sd_check "cannot inspect: arguments are rejected" 2 "usage:" extra
  # 何も出さず 0 で終わる python3 は合格にしない。
  sd_fake="${ld_root}/secret-deps-fake"
  mkdir -p "${sd_fake}"
  printf '#!/bin/sh\nexit 0\n' > "${sd_fake}/python3"
  chmod +x "${sd_fake}/python3"
  sd_rc=0
  sd_out="$(cd "${sd_fx}" && env HOME="${real_home}" PATH="${sd_fake}:${PATH}" "${HOOK_BASH}" scripts/check-secret-deps.sh 2>&1)" || sd_rc=$?
  if [ "${sd_rc}" -eq 2 ] && [[ "${sd_out}" == *"metadata checker did not run"* ]]; then
    pass "secret-deps: cannot inspect: silent python3"
  else
    fail "secret-deps: cannot inspect: silent python3" "got ${sd_rc}: ${sd_out}"
  fi

  sd_reset
  sd_pkg crates/secret fandhe-auth-secret '[dependencies]
fx-extra = { path = "../../ext/fx-extra" }'
  sd_lock
  sd_check "NG: direct unlisted dependency" 1 "violation: fandhe-auth-secret -> fx-extra"

  sd_reset
  sd_pkg ext/serde serde '[dependencies]
fx-extra = { path = "../fx-extra" }'
  sd_pkg crates/secret fandhe-auth-secret '[dependencies]
serde = { path = "../../ext/serde" }'
  sd_lock
  sd_check "NG: transitive unlisted dependency" 1 "violation: fandhe-auth-secret -> fx-extra"

  # 許可の表の名前（木に出るがビルドされないもの）でも、直接の宣言と serde の derive は落とす。
  sd_reset
  sd_pkg ext/syn syn ""
  sd_pkg crates/secret fandhe-auth-secret '[dependencies]
syn = { path = "../../ext/syn" }'
  sd_lock
  sd_check "NG: direct declaration of a listed name" 1 "fandhe-auth-secret declares syn directly"

  sd_reset
  sd_pkg ext/serde serde '[features]
derive = []'
  sd_pkg crates/secret fandhe-auth-secret '[dependencies]
serde = { path = "../../ext/serde", features = ["derive"] }'
  sd_lock
  sd_check "NG: serde derive feature" 1 "enables an unlisted feature of serde"

  sd_reset
  sd_pkg ext/tokio tokio ""
  sd_pkg crates/secret fandhe-auth-secret '[dependencies]
tokio = { path = "../../ext/tokio", optional = true }'
  sd_lock
  sd_check "NG: forbidden dependency behind a non-default feature" 1 "violation: fandhe-auth-secret -> tokio [runtime]"

  sd_reset
  sd_pkg crates/client fandhe-auth-client ""
  sd_lock
  sd_check "NG: missing edge from client" 1 "fandhe-auth-client has no normal dependency"

  sd_reset
  sd_pkg crates/client fandhe-auth-client '[dependencies]
fandhe-auth-secret = { package = "fx-extra", path = "../../ext/fx-extra" }'
  sd_lock
  sd_check "NG: another package renamed to the secret crate" 1 "fandhe-auth-client renames fx-extra"

  sd_reset; sd_lock
  sd_pkg crates/secret fandhe-auth-secret '[dependencies]
fx-extra = { path = "../../ext/fx-extra" }'
  sd_check "cannot inspect: stale Cargo.lock" 2 "cannot inspect"

  sd_reset
  rm -rf "${sd_fx}/crates/db-tests"
  sd_lock
  sd_check "cannot inspect: db-tests is missing" 2 "fandhe-auth-db-tests not found"
elif [ -n "${CI:-}" ] || [ -n "${GITHUB_ACTIONS:-}" ]; then
  fail "secret-deps: python3 is required in CI" "missing prerequisite"
else
  echo "ok - secret-deps # SKIP python3 not found (not counted as a pass)"
fi

finish "part 12"
