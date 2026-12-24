#!/usr/bin/env bash
# 本体の 4 crate と OIDC 共通部品（plugin-oidc）が接続先ごとの SDK に依存しないことを `cargo tree` で検査する（TASK-739 (8/10)・PLG-27。関連 LIB-2）。
# 禁止の名前は check-lib-deps.sh の FORBIDDEN の区分 sdk の行と、このスクリプトの補いの行（EXTRA_ROWS）。表・限界は docs/rules/makefile/plugin-sdk-contract.md（名前・表は暫定）。
# 走査: 対象の crate ごとに全 feature・normal,build,dev・全 target。`--all-features` は解決を見るだけでビルドしない（DPOL-31 の本番の監査ではない）。
# 本体の 4 crate（BODY_PKGS）も同じ表・同じ範囲で見る（check-lib-deps.sh より厳しい。そちらは変えない）。限界: 名前の照合だけで、表に無い名前の SDK・改名・ソースへの写し込みは見えない。
# 出力は crate 名・件数・区分だけ（cargo の生の出力は絶対パスを含み得る）。検査を外す引数・環境変数は作らない（DPOL-30〜32）。
# 呼び出し元: `make plugin-sdk` と lint.sh の末尾。
#
# 終了コード: 0 合格 / 1 違反または自己試験の異常 / 2 検査不能（fail-closed）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# lib.sh・FORBIDDEN・match_forbidden・find_violations・pkg_tree・mkpkg・expect_viol・cleanup を借りる（直接起動でなければ本体は走らない）。
# shellcheck source=./check-lib-deps.sh
source "${DIR}/check-lib-deps.sh"
LIB_FORBIDDEN=(${FORBIDDEN[@]+"${FORBIDDEN[@]}"})

# Plugin 側の対象（本体は BODY_PKGS）。workspace に fandhe-auth-plugin- で始まる member がここに無ければ検査不能（2）。
TARGET_PKGS=(
  fandhe-auth-plugin-oidc
)

# 区分 sdk の行が当たらない Google 向けのクライアント。共有の表は変えず、このスクリプトだけで足す（暫定。行の追加は利用者の判断）。
EXTRA_ROWS=(
  'sdk|prefix|gcloud-'
  'sdk|prefix|google_'
  'sdk|exact|firestore'
)

# build_table: 区分 sdk の行を FORBIDDEN に導き、補いの行を足す。導いた行が 0 件・exact/prefix 以外が混じれば検査不能（2）。
build_table() {
  local ent n=0
  FORBIDDEN=()
  for ent in ${LIB_FORBIDDEN[@]+"${LIB_FORBIDDEN[@]}"}; do
    case "${ent}" in
      sdk\|exact\|* | sdk\|prefix\|*)
        FORBIDDEN+=("${ent}")
        n=$((n + 1))
        ;;
      sdk\|*)
        log "error: unsupported kind in derived sdk rows; cannot inspect"
        exit 2
        ;;
    esac
  done
  if [ "${n}" -eq 0 ]; then
    log "error: no sdk rows derived from check-lib-deps.sh; cannot inspect"
    exit 2
  fi
  FORBIDDEN+=("${EXTRA_ROWS[@]}")
}

# require_representatives: 表が代表名に当たり、暗号の実装・近い名前・本体に当たらないことを確かめる。違えば 2。
require_representatives() {
  local n
  for n in google-cloud-auth google-apis-common yup-oauth2 gcp_auth gcloud-sdk google_maps firestore; do
    if ! match_forbidden "${n}" >/dev/null; then
      log "error: SDK representative not matched (${n}); cannot inspect"
      exit 2
    fi
  done
  for n in aws-lc-rs aws-lc-sys ring googletest gcloudx fandhe-auth-core; do
    if match_forbidden "${n}" >/dev/null; then
      log "error: SDK table matches a name that must not match (${n}); cannot inspect"
      exit 2
    fi
  done
}

# require_listed <member 名>: fandhe-auth-plugin- で始まる member が対象の一覧に無ければ検査不能（2）。
require_listed() {
  local p
  case "$1" in fandhe-auth-plugin-*) ;; *) return 0 ;; esac
  for p in "${TARGET_PKGS[@]}"; do
    [ "$1" = "${p}" ] && return 0
  done
  log "error: plugin crate not in the inspected list (${1}); cannot inspect"
  exit 2
}

# scan_tree <dir> <locked|offline> <crate>: 検査の走査の範囲（全 feature・normal,build,dev・全 target）の木を返す。
scan_tree() { pkg_tree "$1" "$2" "$3" "" --all-features -e dev; }

# selftest: 陽性・陰性対照 S1〜S10。実の表で偽の SDK を検出できることと、検査不能の経路を確かめる。
selftest() {
  local f="${WORK}/fx" t rc
  mkdir -p "${f}" 2>/dev/null || { log "error: cannot create selftest dir; cannot inspect"; exit 2; }
  mkpkg "${f}/yup-oauth2" yup-oauth2 ""
  mkpkg "${f}/googletest" googletest ""
  mkpkg "${f}/mid" mid $'[dependencies]\nyup-oauth2 = { path = "../yup-oauth2" }'

  mkpkg "${f}/s1" s1 $'[dependencies]\nyup-oauth2 = { path = "../yup-oauth2" }'
  t="$(scan_tree "${f}/s1" offline s1)" || exit 2
  expect_viol S1 "${t}" ge1 yup-oauth2
  mkpkg "${f}/s2" s2 $'[dependencies]\nmid = { path = "../mid" }'
  t="$(scan_tree "${f}/s2" offline s2)" || exit 2
  expect_viol S2 "${t}" ge1 yup-oauth2
  mkpkg "${f}/s3" s3 $'[build-dependencies]\nyup-oauth2 = { path = "../yup-oauth2" }'
  t="$(scan_tree "${f}/s3" offline s3)" || exit 2
  expect_viol S3 "${t}" ge1 yup-oauth2
  mkpkg "${f}/s4" s4 $'[dev-dependencies]\nyup-oauth2 = { path = "../yup-oauth2" }'
  t="$(scan_tree "${f}/s4" offline s4)" || exit 2
  expect_viol S4 "${t}" ge1 yup-oauth2
  mkpkg "${f}/s5" s5 $'[features]\nx = ["dep:yup-oauth2"]\n[dependencies]\nyup-oauth2 = { path = "../yup-oauth2", optional = true }'
  t="$(scan_tree "${f}/s5" offline s5)" || exit 2
  expect_viol S5 "${t}" ge1 yup-oauth2
  mkpkg "${f}/s6" s6 ""
  t="$(scan_tree "${f}/s6" offline s6)" || exit 2
  expect_viol S6 "${t}" eq0
  mkpkg "${f}/s7" s7 $'[dependencies]\ngoogletest = { path = "../googletest" }'
  t="$(scan_tree "${f}/s7" offline s7)" || exit 2
  expect_viol S7 "${t}" eq0

  if ! mkdir -p "${f}/s8/src" 2>/dev/null || ! printf 'not a manifest [[[\n' 2>/dev/null >"${f}/s8/Cargo.toml"; then
    log "error: cannot write fixture (s8); cannot inspect"
    exit 2
  fi
  rc=0
  (scan_tree "${f}/s8" offline s8) >/dev/null 2>&1 || rc=$?
  [ "${rc}" -eq 2 ] || { log "FAIL selftest S8: broken manifest not treated as cannot-inspect"; exit 1; }
  rc=0
  (LIB_FORBIDDEN=('db|exact|x'); build_table) >/dev/null 2>&1 || rc=$?
  [ "${rc}" -eq 2 ] || { log "FAIL selftest S9: empty derived table not treated as cannot-inspect"; exit 1; }
  rc=0
  (require_listed fandhe-auth-plugin-unlisted) >/dev/null 2>&1 || rc=$?
  [ "${rc}" -eq 2 ] || { log "FAIL selftest S10: unlisted plugin crate not treated as cannot-inspect"; exit 1; }
  log "selftest ok (S1-S10)"
}

main() {
  local c pkg m members tree viol v n total=0 found=" "
  reject_args "$(basename "$0")" "$@"
  for c in cargo mktemp mkdir rm grep dirname basename wc tr; do
    require_cmd "${c}" || exit 2
  done
  build_table
  require_table
  require_representatives
  cd "${ROOT_DIR}" 2>/dev/null || { log "error: cannot enter repository root; cannot inspect"; exit 2; }
  # 偽 crate は repo の target/ の下に作る（理由は check-lib-deps.sh の main）。
  mkdir -p "${ROOT_DIR}/target" 2>/dev/null || { log "error: cannot create target/; cannot inspect"; exit 2; }
  WORK="$(mktemp -d "${ROOT_DIR}/target/plugin-sdk.XXXXXX" 2>/dev/null)" || { log "error: cannot create work dir; cannot inspect"; exit 2; }
  trap cleanup EXIT

  selftest

  if ! members="$(cargo tree --locked --workspace --depth 0 --prefix none --format '{p}' 2>/dev/null)" || [ -z "${members}" ]; then
    log "error: cannot list workspace members; cannot inspect"
    exit 2
  fi
  printf '%s\n' "${members}" >"${WORK}/members"
  while IFS= read -r m; do
    m="${m%% *}"
    [ -n "${m}" ] || continue
    require_listed "${m}"
    found="${found}${m} "
  done <"${WORK}/members"
  for pkg in "${BODY_PKGS[@]}" "${TARGET_PKGS[@]}"; do
    case "${found}" in
      *" ${pkg} "*) ;;
      *) log "error: ${pkg} not in workspace; cannot inspect"; exit 2 ;;
    esac
  done

  for pkg in "${BODY_PKGS[@]}" "${TARGET_PKGS[@]}"; do
    tree="$(scan_tree "${ROOT_DIR}" locked "${pkg}")" || exit 2
    viol="$(find_violations "${tree}")"
    n=0
    if [ -n "${viol}" ]; then
      n="$(printf '%s\n' "${viol}" | wc -l | tr -d ' ')"
      printf '%s\n' "${viol}" >"${WORK}/viol"
      while IFS= read -r v; do
        log "violation: ${pkg} -> ${v%%|*} [${v#*|}]"
      done <"${WORK}/viol"
    fi
    log "scan ${pkg}: ${n}"
    total=$((total + n))
  done
  if [ "${total}" -ne 0 ]; then
    log "FAIL: connector SDK dependency in body or plugin crates (PLG-27)"
    exit 1
  fi
  log "ok: no connector SDK dependency in body or plugin crates (PLG-27)"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
