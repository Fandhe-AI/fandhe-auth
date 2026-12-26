#!/usr/bin/env bash
# RP 向け・共有型・frontend の crate が、ストレージ契約の実装・DB ドライバーに依存しない（0 件）ことを `cargo tree` で検査する
# （TASK-663 (2/4)・DPOL-7・LIB-16・DPOL-39・LIB-14。表の追跡先は docs/records/task-663-db-deps.md）。
# 対象（gate）: client・rp-stub、将来足される types・frontend。それ以外の workspace メンバーは対象外（out）で、区分の表（dpol7_class）に無い
# メンバーは検査不能（2。区分を書かないまま通る形を防ぐ）。区分は Claude の案で、決定は人（ACPT-7）。
# 走査（合否）: gate の crate ごとに `cargo tree --locked --all-features -e normal,build,dev --target all` を流し、推移の依存も含めて
#   表（db-impl: fandhe-auth-db と fandhe-auth-db-*、storage-impl: adapter-pg・minimal-host・third-party-host、db: check-lib-deps.sh の区分 db を source して導く）と照合する。
#   dev の辺・全 feature を合否に入れるのは厳しい側の案で、人が決める（check-lib-deps.sh は dev・全 feature を見ない）。
# 群 2（DPOL-37・TASK-684 4/8）: 契約テストの本体 db-tests も同じ木と表で照合する（根の行は除く）。gate（dpol7_class）には入れない
#   （表の prefix の行が db-tests 自身に当たる）。dev の辺・全 feature まで見るのは厳しい側の案で、人が決める。試験専用の adapter-pg の sqlx は対象外。
# 実行のたびに自己試験（陰性対照 D1〜D13）を先に流す。出力は crate 名・件数・分類名だけ（cargo の生の出力・標準エラーは絶対パスを含み得るため出さない）。
# 限界: 組込み先の最終バイナリ・crates/trial-deps/fuzz は対象外。表への書き込みの走査は scripts/check-db-writes.sh（3/4）、CI へは scripts/lint.sh（`make lint`・lint ジョブ）から呼ばれる。
# 検査を外す引数・環境変数は作らない（DPOL-30〜32）。呼び出し元: `make db-deps`（名前は暫定）。
#
# 終了コード: 0 合格 / 1 違反または自己試験の異常 / 2 検査不能（fail-closed）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# lib.sh・match_forbidden・find_violations・mkpkg・expect_viol・FORBIDDEN・BODY_PKGS を借りる（直接起動でなければ本体は走らない）。
# shellcheck source=./check-lib-deps.sh
source "${DIR}/check-lib-deps.sh"

# dpol7_class <crate 名>: gate（合否に入れる）・out（対象外）を出す。表に無ければ 1。
dpol7_class() {
  case "$1" in
    fandhe-auth-client | fandhe-auth-rp-stub | fandhe-auth-types | fandhe-auth-frontend) echo gate ;;
    # out: DPOL-7 の区分の外か判断待ち（docs/records/task-663-db-deps.md の 1/4 の表）。
    fandhe-auth-core | fandhe-auth-secret | fandhe-auth-db-tests | fandhe-auth-plugin-oidc | fandhe-auth-console-stub | \
      fandhe-auth-it-harness | fandhe-auth-e2e-harness | fandhe-auth-load-harness | fandhe-auth-backend | fandhe-auth-trial-deps | \
      fandhe-auth-minimal-host | fandhe-auth-third-party-host | fandhe-auth-adapter-pg) echo out ;;
    *) return 1 ;;
  esac
}

# 区分 db を check-lib-deps.sh の表から導く（二重に持たない）。空・exact/prefix 以外が混じれば検査不能（2）。
LIB_FORBIDDEN=(${FORBIDDEN[@]+"${FORBIDDEN[@]}"})
build_table() {
  local ent n=0
  FORBIDDEN=(
    'db-impl|exact|fandhe-auth-db'
    'db-impl|prefix|fandhe-auth-db-'
    'storage-impl|exact|fandhe-auth-adapter-pg'
    'storage-impl|exact|fandhe-auth-minimal-host'
    'storage-impl|exact|fandhe-auth-third-party-host'
  )
  for ent in ${LIB_FORBIDDEN[@]+"${LIB_FORBIDDEN[@]}"}; do
    case "${ent}" in
      db\|exact\|* | db\|prefix\|*)
        FORBIDDEN+=("${ent}")
        n=$((n + 1))
        ;;
      db\|*)
        log "error: unsupported kind in derived db rows; cannot inspect"
        exit 2
        ;;
    esac
  done
  if [ "${n}" -eq 0 ]; then
    log "error: no db rows derived from check-lib-deps.sh; cannot inspect"
    exit 2
  fi
}

# tree_of <dir> <locked|offline> <crate>: 全 feature・normal,build,dev・全 target の木。起点の行が無い出力・失敗は 2。
tree_of() {
  local dir="$1" flag="--locked" err="${WORK}/tree.err" out kind="other" line found=0 pkgs="${WORK}/tree.out"
  [ "$2" = "offline" ] && flag="--offline"
  if ! out="$({ { cd "${dir}" && cargo tree "${flag}" --all-features -e normal,build,dev --target all --prefix none --format '{p}' -p "$3"; } 2>"${err}"; } 2>/dev/null)"; then
    if grep -qi 'lock file' "${err}" 2>/dev/null; then
      kind="lockfile"
    elif grep -qiE 'failed to (parse|load) manifest|could not find|no matching package|did not match' "${err}" 2>/dev/null; then
      kind="manifest"
    fi
    log "error: cargo tree failed (${dir##*/}, cause: ${kind}); cannot inspect"
    exit 2
  fi
  printf '%s\n' "${out}" >"${pkgs}"
  # 先頭の 1 行（--prefix none の根）が「<crate> v<版> …」の形であることを確かめる（{p} は名前・版・パスを出す）。
  IFS= read -r line <"${pkgs}" || true
  case "${line}" in "$3 v"[0-9]*) found=1 ;; esac
  if [ "${found}" -eq 0 ]; then
    log "error: root package line missing in tree ($3); cannot inspect"
    exit 2
  fi
  printf '%s\n' "${out}"
}

# strip_root <木> <根の crate 名>: 根の行を除いた木を出す。
strip_root() { printf '%s\n' "$1" | grep -v "^$2 v" || true; }

# scan_pkg <crate 名>: 推移の依存を表と照合して違反と件数を出し、件数を SCAN_N に置く。
# 検査不能は exit 2 で止まるため、$( ) で包まずに呼ぶ。
SCAN_N=0
scan_pkg() {
  local pkg="$1" tree viol v
  tree="$(tree_of "${ROOT_DIR}" locked "${pkg}")" || exit 2
  tree="$(strip_root "${tree}" "${pkg}")"
  viol="$(find_violations "${tree}")"
  SCAN_N=0
  if [ -n "${viol}" ]; then
    SCAN_N="$(printf '%s\n' "${viol}" | wc -l | tr -d ' ')"
    printf '%s\n' "${viol}" >"${WORK}/viol"
    while IFS= read -r v; do
      log "violation: ${pkg} -> ${v%%|*} [${v#*|}]"
    done <"${WORK}/viol"
  fi
  log "scan ${pkg}: ${SCAN_N}"
}

# 自己試験用: 表に当たる名前の数（根の crate 自身は除く）を eq0|ge1 で確かめる。
check_tree() {
  local label="$1" tree="$2" want="$3" name="${4-}" root
  root="${tree%% *}"
  tree="$(strip_root "${tree}" "${root}")"
  expect_viol "${label}" "${tree}" "${want}" ${name:+"${name}"}
}

selftest() {
  local f="${WORK}/fx" t rc saved=(${FORBIDDEN[@]+"${FORBIDDEN[@]}"})
  mkdir -p "${f}" 2>/dev/null || { log "error: cannot create selftest dir; cannot inspect"; exit 2; }
  FORBIDDEN=('fx|exact|fx-db' 'fx|prefix|fxdb-')
  mkpkg "${f}/fx-db" fx-db ""
  mkpkg "${f}/fxdb-pg" fxdb-pg ""
  mkpkg "${f}/fx-dbx" fx-dbx ""
  mkpkg "${f}/xfxdb-a" xfxdb-a ""
  mkpkg "${f}/mid" mid $'[dependencies]\nfx-db = { path = "../fx-db" }'

  mkpkg "${f}/d1" d1 $'[dependencies]\nfx-db = { path = "../fx-db" }'
  t="$(tree_of "${f}/d1" offline d1)" || exit 2
  check_tree D1 "${t}" ge1 fx-db
  mkpkg "${f}/d2" d2 $'[dependencies]\nmid = { path = "../mid" }'
  t="$(tree_of "${f}/d2" offline d2)" || exit 2
  check_tree D2 "${t}" ge1 fx-db
  mkpkg "${f}/d3" d3 $'[dev-dependencies]\nfx-db = { path = "../fx-db" }'
  t="$(tree_of "${f}/d3" offline d3)" || exit 2
  check_tree D3 "${t}" ge1 fx-db
  mkpkg "${f}/d4" d4 $'[build-dependencies]\nfx-db = { path = "../fx-db" }'
  t="$(tree_of "${f}/d4" offline d4)" || exit 2
  check_tree D4 "${t}" ge1 fx-db
  mkpkg "${f}/d5" d5 $'[features]\nx = ["dep:fx-db"]\n[dependencies]\nfx-db = { path = "../fx-db", optional = true }'
  t="$(tree_of "${f}/d5" offline d5)" || exit 2
  check_tree D5 "${t}" ge1 fx-db
  mkpkg "${f}/d6a" d6a $'[dependencies]\nfxdb-pg = { path = "../fxdb-pg" }'
  t="$(tree_of "${f}/d6a" offline d6a)" || exit 2
  check_tree D6A "${t}" ge1 fxdb-pg
  mkpkg "${f}/d6b" d6b $'[dependencies]\nfx-dbx = { path = "../fx-dbx" }\nxfxdb-a = { path = "../xfxdb-a" }'
  t="$(tree_of "${f}/d6b" offline d6b)" || exit 2
  check_tree D6B "${t}" eq0
  mkpkg "${f}/d7" d7 ""
  t="$(tree_of "${f}/d7" offline d7)" || exit 2
  check_tree D7 "${t}" eq0

  # D8: 壊れた manifest → 2
  if ! mkdir -p "${f}/d8/src" 2>/dev/null || ! printf 'not a manifest [[[\n' 2>/dev/null >"${f}/d8/Cargo.toml"; then
    log "error: cannot write fixture (d8); cannot inspect"
    exit 2
  fi
  rc=0
  (tree_of "${f}/d8" offline d8) >/dev/null 2>&1 || rc=$?
  [ "${rc}" -eq 2 ] || { log "FAIL selftest D8: broken manifest not treated as cannot-inspect"; exit 1; }
  # D9: 空の表 → 2
  rc=0
  (FORBIDDEN=(); require_table) >/dev/null 2>&1 || rc=$?
  [ "${rc}" -eq 2 ] || { log "FAIL selftest D9: empty table not treated as cannot-inspect"; exit 1; }
  # D10: 区分の表に無いメンバー → 2（require_class が 2 で止まる）
  rc=0
  (require_class fandhe-auth-unlisted) >/dev/null 2>&1 || rc=$?
  [ "${rc}" -eq 2 ] || { log "FAIL selftest D10: unclassified member not treated as cannot-inspect"; exit 1; }
  # D11: 区分 db を導いた結果が空 → 2
  rc=0
  (LIB_FORBIDDEN=('host|exact|x'); build_table) >/dev/null 2>&1 || rc=$?
  [ "${rc}" -eq 2 ] || { log "FAIL selftest D11: empty derived db rows not treated as cannot-inspect"; exit 1; }

  # D12: 実の表の照合（cargo を使わない）
  FORBIDDEN=(${saved[@]+"${saved[@]}"})
  local n
  for n in fandhe-auth-db fandhe-auth-db-pg fandhe-auth-db-tests fandhe-auth-adapter-pg fandhe-auth-minimal-host sqlx-postgres sqlx; do
    match_forbidden "${n}" >/dev/null || { log "FAIL selftest D12: not matched (${n})"; exit 1; }
  done
  for n in fandhe-auth-dbx fandhe-auth-core fandhe-auth-client fandhe-auth-secret; do
    if match_forbidden "${n}" >/dev/null; then log "FAIL selftest D12: false positive (${n})"; exit 1; fi
  done
  # D13: 群 2 の根の行の除き方（実の表。cargo を使わない）
  local r="fandhe-auth-db-tests"
  check_tree D13 "${r} v0.0.0" eq0
  for n in fandhe-auth-adapter-pg fandhe-auth-db-pg sqlx sqlx-postgres; do
    check_tree D13 "${r} v0.0.0"$'\n'"${n} v0.0.0" ge1 "${n}"
  done
  log "selftest ok (D1-D13)"
}

# require_class <crate 名>: 区分の表に無ければ検査不能（2）。
require_class() {
  dpol7_class "$1" >/dev/null || { log "error: workspace member not classified (${1}); cannot inspect"; exit 2; }
}

cleanup() { rm -rf "${WORK}" 2>/dev/null || true; }

main() {
  local c members m cls pkg total=0 inspected=0 list body_total=0 body_found=0
  reject_args "$(basename "$0")" "$@"
  for c in cargo mktemp mkdir rm grep dirname basename wc tr; do
    require_cmd "${c}" || exit 2
  done
  build_table
  require_table
  cd "${ROOT_DIR}" 2>/dev/null || { log "error: cannot enter repository root; cannot inspect"; exit 2; }
  mkdir -p "${ROOT_DIR}/target" 2>/dev/null || { log "error: cannot create target/; cannot inspect"; exit 2; }
  WORK="$(mktemp -d "${ROOT_DIR}/target/db-deps.XXXXXX" 2>/dev/null)" || { log "error: cannot create work dir; cannot inspect"; exit 2; }
  trap cleanup EXIT
  # gate に入れる名前は表（dpol7_class）の対象自身で、禁止の表に当たってはならない（取り違えの検出）。
  for c in fandhe-auth-client fandhe-auth-rp-stub fandhe-auth-types fandhe-auth-frontend; do
    if match_forbidden "${c}" >/dev/null; then
      log "error: forbidden table matches a gate crate (${c}); cannot inspect"
      exit 2
    fi
  done

  selftest
  build_table

  if ! members="$(cargo tree --locked --workspace --depth 0 --prefix none --format '{p}' 2>/dev/null)" || [ -z "${members}" ]; then
    log "error: cannot list workspace members; cannot inspect"
    exit 2
  fi
  list="${WORK}/members"
  printf '%s\n' "${members}" >"${list}"
  local gate_found=" "
  while IFS= read -r m; do
    m="${m%% *}"
    [ -n "${m}" ] || continue
    require_class "${m}"
    [ "${m}" = fandhe-auth-db-tests ] && body_found=1
    cls="$(dpol7_class "${m}")"
    [ "${cls}" = gate ] && gate_found="${gate_found}${m} "
  done <"${list}"

  case "${gate_found}" in *" fandhe-auth-client "*) ;; *) log "error: fandhe-auth-client not in workspace; cannot inspect"; exit 2 ;; esac
  [ "${body_found}" -eq 1 ] || { log "error: fandhe-auth-db-tests not in workspace; cannot inspect"; exit 2; }
  for pkg in fandhe-auth-client fandhe-auth-rp-stub fandhe-auth-types fandhe-auth-frontend; do
    case "${gate_found}" in
      *" ${pkg} "*) ;;
      *) log "scan ${pkg}: not present (not inspected)"; continue ;;
    esac
    scan_pkg "${pkg}"
    inspected=$((inspected + 1))
    total=$((total + SCAN_N))
  done
  if [ "${inspected}" -eq 0 ]; then
    log "error: no gate crate inspected; cannot inspect"
    exit 2
  fi
  scan_pkg fandhe-auth-db-tests
  body_total="${SCAN_N}"
  # 両方を走査し終えてから終了コードを決め、片方の違反がもう片方を隠さないようにする。
  if [ "${total}" -ne 0 ]; then
    log "FAIL: storage implementation dependency in DPOL-7 crates (DPOL-7)"
  else
    log "ok: no storage implementation dependency in DPOL-7 crates (DPOL-7)"
  fi
  if [ "${body_total}" -ne 0 ]; then
    log "FAIL: db implementation or driver dependency in the contract test crate (DPOL-37)"
  else
    log "ok: no db implementation or driver dependency in the contract test crate (DPOL-37)"
  fi
  [ "$((total + body_total))" -eq 0 ] || exit 1
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
