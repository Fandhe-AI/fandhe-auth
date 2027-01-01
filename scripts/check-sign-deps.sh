#!/usr/bin/env bash
# 署名鍵の部品を持つ crate の依存に、HTTP の枠組みが 0 件かを `cargo tree` で検査する（TASK-792 (1/6)・SIGN-62。関連 SIGN-41・DPOL-1・LIB-2）。
# 禁止の名前は check-lib-deps.sh の FORBIDDEN の区分 http の行から導く。区分・部品の表・限界は docs/rules/makefile/sign-deps-contract.md（名前・表・区分は暫定）。
# 走査: gate の crate ごとに全 feature・normal,build・全 target。`--all-features` は解決を見るだけでビルドしない（DPOL-31 の本番の監査ではない）。
# 限界: 依存の有無だけを見る。呼び出しの走査はせず、表に無い名前の枠組み・dev の依存・組込み先の実装は見えない。
# 出力は crate 名・件数・区分だけ（cargo の生の出力は絶対パスを含み得る）。検査を外す引数・環境変数は作らない（DPOL-30〜32）。
# 呼び出し元: `make sign-deps` と lint.sh の末尾。
#
# 終了コード: 0 合格 / 1 違反または自己試験の異常 / 2 検査不能（fail-closed）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# lib.sh・FORBIDDEN・match_forbidden・find_violations・pkg_tree・mkpkg・expect_viol・cleanup を借りる（直接起動でなければ本体は走らない）。
# shellcheck source=./check-lib-deps.sh
source "${DIR}/check-lib-deps.sh"
LIB_FORBIDDEN=(${FORBIDDEN[@]+"${FORBIDDEN[@]}"})

GATE_PKGS=(
  fandhe-auth-core
  fandhe-auth-db-tests
  fandhe-auth-adapter-pg
  fandhe-auth-minimal-host
)

# sign62_class <crate 名>: gate（合否に入れる。GATE_PKGS から導き、名前を二重に持たない）・out（対象外）を出す。表に無ければ 1。
sign62_class() {
  local g
  for g in "${GATE_PKGS[@]}"; do
    if [ "$1" = "${g}" ]; then
      echo gate
      return 0
    fi
  done
  case "$1" in
    # backend は HTTP の枠組みへの接続部品の置き場（SIGN-42）。client・plugin-oidc の JWKS は検証側の公開鍵。
    fandhe-auth-secret | fandhe-auth-client | fandhe-auth-plugin-oidc | fandhe-auth-rp-stub | fandhe-auth-console-stub | \
      fandhe-auth-it-harness | fandhe-auth-e2e-harness | fandhe-auth-load-harness | fandhe-auth-trial-deps | fandhe-auth-backend | \
      fandhe-auth-third-party-host) echo out ;;
    *) return 1 ;;
  esac
}

# 署名鍵の部品の所在（<crate の dir>|<src からのパス>|<固定の文字列>）。部品を移す・改名する PR はこの表も直す。
SENTINELS=(
  'core|db_contract/signing_key.rs|pub trait SigningKeyStore'
  'core|es256_sign.rs|trait Es256SignPort'
  'core|rs256_sign.rs|trait Rs256SignPort'
  'core|jws_issue.rs|fn issue_compact'
  'core|signing_key_management/generate.rs|trait SigningKeyGeneratePort'
  'core|signing_key_management/kid.rs|fn derive_kid'
  'core|signing_key_management/lifecycle.rs|fn switch'
  'core|signing_key_management/store.rs|trait SigningKeyRingPort'
  'db-tests|contract/signing_key.rs|S: SigningKeyStore'
  'adapter-pg|signing_key.rs|impl SigningKeyStore for PgSigningKeyStore'
  'minimal-host|memory_store/ops.rs|impl SigningKeyStore for MemoryStore'
)

# build_table: 区分 http の行を FORBIDDEN に導く。0 件・exact/prefix 以外が混じれば検査不能（2）。
build_table() {
  local ent n=0
  FORBIDDEN=()
  for ent in ${LIB_FORBIDDEN[@]+"${LIB_FORBIDDEN[@]}"}; do
    case "${ent}" in
      http\|exact\|* | http\|prefix\|*)
        FORBIDDEN+=("${ent}")
        n=$((n + 1))
        ;;
      http\|*)
        log "error: unsupported kind in derived http rows; cannot inspect"
        exit 2
        ;;
    esac
  done
  if [ "${n}" -eq 0 ]; then
    log "error: no http rows derived from check-lib-deps.sh; cannot inspect"
    exit 2
  fi
}

# require_representatives: 導いた表が代表名に当たり、他の区分・近い名前に当たらないことを確かめる。違えば 2。
require_representatives() {
  local n
  for n in axum hyper fandhe-backend fandhe-backend-core; do
    if ! match_forbidden "${n}" >/dev/null; then
      log "error: HTTP representative not matched (${n}); cannot inspect"
      exit 2
    fi
  done
  for n in sqlx tokio fandhe-auth-core fandhe-backendx; do
    if match_forbidden "${n}" >/dev/null; then
      log "error: derived table matches a name that must not match (${n}); cannot inspect"
      exit 2
    fi
  done
}

# require_class <crate 名>: 区分の表に無ければ検査不能（2）。
require_class() {
  sign62_class "$1" >/dev/null || { log "error: workspace member not classified (${1}); cannot inspect"; exit 2; }
}

# check_sentinels <root>: 表の全ファイルが通常のファイルで固定の文字列を持つことを確かめる。欠ければ 2。
check_sentinels() {
  local ent dir rest rel text file rc
  for ent in "${SENTINELS[@]}"; do
    dir="${ent%%|*}"
    rest="${ent#*|}"
    rel="${rest%%|*}"
    text="${rest#*|}"
    file="$1/crates/${dir}/src/${rel}"
    if [ -L "${file}" ] || [ ! -f "${file}" ]; then
      log "error: signing key part not found (${dir}: src/${rel}); update the table; cannot inspect"
      exit 2
    fi
    rc=0
    grep -qF -- "${text}" "${file}" 2>/dev/null || rc=$?
    if [ "${rc}" -ne 0 ]; then
      log "error: signing key part marker missing or unreadable (${dir}: src/${rel}); update the table; cannot inspect"
      exit 2
    fi
  done
}

# check_impl_places: 鍵の保存の実装が gate 以外の crate にあれば 2（区分の見直しが要る）。
check_impl_places() {
  local rc=0 file dir
  (cd "${ROOT_DIR}" && grep -rlF --include='*.rs' -- 'SigningKeyStore for ' crates/*/src) >"${WORK}/impls" 2>/dev/null || rc=$?
  if [ "${rc}" -ge 2 ]; then
    log "error: cannot scan for signing key store implementations; cannot inspect"
    exit 2
  fi
  while IFS= read -r file; do
    [ -n "${file}" ] || continue
    dir="${file#crates/}"
    dir="${dir%%/*}"
    if [ "$(sign62_class "fandhe-auth-${dir}" || true)" != gate ]; then
      log "error: signing key store implementation outside the inspected crates (${dir}); review the table; cannot inspect"
      exit 2
    fi
  done <"${WORK}/impls"
}

# selftest: 陰性・陽性対照 G1〜G8。実の表で偽の axum を検出できることと、検査不能の経路を確かめる。
selftest() {
  local f="${WORK}/fx" t rc
  mkdir -p "${f}" 2>/dev/null || { log "error: cannot create selftest dir; cannot inspect"; exit 2; }
  mkpkg "${f}/axum" axum ""
  mkpkg "${f}/mid" mid $'[dependencies]\naxum = { path = "../axum" }'

  mkpkg "${f}/g1" g1 $'[dependencies]\naxum = { path = "../axum" }'
  t="$(pkg_tree "${f}/g1" offline g1 "" --all-features)" || exit 2
  expect_viol G1 "${t}" ge1 axum
  mkpkg "${f}/g2" g2 $'[dependencies]\nmid = { path = "../mid" }'
  t="$(pkg_tree "${f}/g2" offline g2 "" --all-features)" || exit 2
  expect_viol G2 "${t}" ge1 axum
  mkpkg "${f}/g3" g3 $'[features]\nx = ["dep:axum"]\n[dependencies]\naxum = { path = "../axum", optional = true }'
  t="$(pkg_tree "${f}/g3" offline g3 "" --all-features)" || exit 2
  expect_viol G3 "${t}" ge1 axum
  mkpkg "${f}/g4" g4 $'[dev-dependencies]\naxum = { path = "../axum" }'
  t="$(pkg_tree "${f}/g4" offline g4 "" --all-features)" || exit 2
  expect_viol G4 "${t}" eq0
  mkpkg "${f}/g5" g5 ""
  t="$(pkg_tree "${f}/g5" offline g5 "" --all-features)" || exit 2
  expect_viol G5 "${t}" eq0

  rc=0
  (LIB_FORBIDDEN=('db|exact|x'); build_table) >/dev/null 2>&1 || rc=$?
  [ "${rc}" -eq 2 ] || { log "FAIL selftest G6: empty derived table not treated as cannot-inspect"; exit 1; }
  rc=0
  (require_class fandhe-auth-unlisted) >/dev/null 2>&1 || rc=$?
  [ "${rc}" -eq 2 ] || { log "FAIL selftest G7: unclassified member not treated as cannot-inspect"; exit 1; }
  rc=0
  (check_sentinels "${f}/absent") >/dev/null 2>&1 || rc=$?
  [ "${rc}" -eq 2 ] || { log "FAIL selftest G8: missing part not treated as cannot-inspect"; exit 1; }
  log "selftest ok (G1-G8)"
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
  mkdir -p "${ROOT_DIR}/target" 2>/dev/null || { log "error: cannot create target/; cannot inspect"; exit 2; }
  WORK="$(mktemp -d "${ROOT_DIR}/target/sign-deps.XXXXXX" 2>/dev/null)" || { log "error: cannot create work dir; cannot inspect"; exit 2; }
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
    require_class "${m}"
    found="${found}${m} "
  done <"${WORK}/members"
  for pkg in "${GATE_PKGS[@]}"; do
    case "${found}" in
      *" ${pkg} "*) ;;
      *) log "error: ${pkg} not in workspace; cannot inspect"; exit 2 ;;
    esac
  done
  check_sentinels "${ROOT_DIR}"
  check_impl_places

  for pkg in "${GATE_PKGS[@]}"; do
    tree="$(pkg_tree "${ROOT_DIR}" locked "${pkg}" "" --all-features)" || exit 2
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
    log "FAIL: HTTP framework dependency in signing key crates (SIGN-62)"
    exit 1
  fi
  log "ok: no HTTP framework dependency in signing key crates (SIGN-62)"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
