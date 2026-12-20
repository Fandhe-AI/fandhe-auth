#!/usr/bin/env bash
# fandhe-auth-core の依存（推移を含む）に、非同期ランタイム・DB ドライバ・HTTP サーバー・fandhe-backend・fandhe-frontend・web-sys が
# 0 件であることを `cargo tree` で検査する（TASK-659 (2/8)・DPOL-1。手順と一覧は docs/records/task-659-core-purity.md）。
# 禁止の名前は check-lib-deps.sh の FORBIDDEN を source して導く（二重に持たない）。導いた表に DPOL-1 の分類の行が欠ければ検査不能（2）。
# make lib-deps（TASK-714）も core を広い表で見るため、検出力は増やさない。足すのは分類の確かめ・DPOL-1 だけの結果・依存の列挙。
# 走査: `cargo tree --locked -p fandhe-auth-core -e features,normal,build --target all`（lib-deps と同じ厳しい側。build を含める範囲は人の確認待ち）。
# 限界: dev の依存・既定でない feature・表に無い名前は見ない。secret の本番 feature の後ろの依存は lib-deps が secret として見る。
# 実行のたびに自己試験（C1〜C8）を先に流す。出力は crate 名・件数・区分だけ（cargo の生の出力は絶対パスを含み得るため出さない）。
# 検査を外す引数・環境変数は作らない（DPOL-30〜32）。呼び出し元: make core-deps（#1672）と lint.sh の末尾（#1673。CI の lint ジョブ）。名前は暫定。
#
# 終了コード: 0 合格 / 1 違反または自己試験の異常 / 2 検査不能（fail-closed）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# lib.sh・FORBIDDEN・match_forbidden・pkg_tree・mkpkg・expect_viol 等を借りる（直接起動でなければ本体は走らない）。
# shellcheck source=./check-lib-deps.sh
source "${DIR}/check-lib-deps.sh"

CORE=fandhe-auth-core
LIB_FORBIDDEN=(${FORBIDDEN[@]+"${FORBIDDEN[@]}"})

# row_hits_frontend <表の 1 行>: その行だけの表で fandhe-frontend に当たれば 0。FORBIDDEN は元に戻す。
row_hits_frontend() {
  local keep=(${FORBIDDEN[@]+"${FORBIDDEN[@]}"}) rc=1
  FORBIDDEN=("$1")
  match_forbidden fandhe-frontend >/dev/null && rc=0
  FORBIDDEN=(${keep[@]+"${keep[@]}"})
  return "${rc}"
}

# build_core_table: LIB_FORBIDDEN から DPOL-1 の行を元の順序のまま FORBIDDEN に導く（照合は先勝ち）。
# 取る行: runtime・db・http・browser の全行と、host のうち fandhe-frontend に当たる行。群が 0 行・種別が不明なら 2。
build_core_table() {
  local ent cat kind rest n_rt=0 n_db=0 n_http=0 n_br=0 n_fe=0
  FORBIDDEN=()
  for ent in ${LIB_FORBIDDEN[@]+"${LIB_FORBIDDEN[@]}"}; do
    cat="${ent%%|*}"
    rest="${ent#*|}"
    kind="${rest%%|*}"
    case "${cat}" in
      runtime | db | http | browser | host) ;;
      *) continue ;;
    esac
    case "${kind}" in
      exact | prefix | family) ;;
      *)
        log "error: unsupported kind in the forbidden table; cannot inspect"
        exit 2
        ;;
    esac
    if [ "${cat}" = host ]; then
      # 字面ではなく「fandhe-frontend に当たるか」で選ぶ。
      row_hits_frontend "${ent}" || continue
      n_fe=$((n_fe + 1))
    fi
    FORBIDDEN+=("${ent}")
    case "${cat}" in
      runtime) n_rt=$((n_rt + 1)) ;;
      db) n_db=$((n_db + 1)) ;;
      http) n_http=$((n_http + 1)) ;;
      browser) n_br=$((n_br + 1)) ;;
    esac
  done
  if [ "${n_rt}" -eq 0 ] || [ "${n_db}" -eq 0 ] || [ "${n_http}" -eq 0 ] || [ "${n_br}" -eq 0 ] || [ "${n_fe}" -eq 0 ]; then
    log "error: a DPOL-1 group has no rows in the derived table; cannot inspect"
    exit 2
  fi
}

# require_categories: 導いた表で DPOL-1 の 6 分類の代表名が当たり、本体・近い名前が当たらないことを確かめる（cargo 不要）。違えば 2。
require_categories() {
  local pair n got
  for pair in tokio=runtime sqlx=db tokio-postgres=db axum=http fandhe-backend=http fandhe-frontend=host web-sys=browser; do
    n="${pair%%=*}"
    got="$(match_forbidden "${n}")" || got=""
    if [ "${got}" != "${pair#*=}" ]; then
      log "error: DPOL-1 representative not classified as expected (${n}); cannot inspect"
      exit 2
    fi
  done
  for n in fandhe-auth-core fandhe-auth-secret psl psl-types subtle tokiox web-sysx xfandhe-a; do
    if match_forbidden "${n}" >/dev/null; then
      log "error: derived table matches a name that must not match (${n}); cannot inspect"
      exit 2
    fi
  done
}

# selftest: 陰性・陽性対照 C1〜C8。fixture 専用の表で検出器が働くことを示し、終わったら実の表に戻す。
selftest() {
  local f="${WORK}/fx" t rc saved=(${FORBIDDEN[@]+"${FORBIDDEN[@]}"}) g
  mkdir -p "${f}" 2>/dev/null || { log "error: cannot create selftest dir; cannot inspect"; exit 2; }
  FORBIDDEN=('fx|exact|fx-forbidden')
  mkpkg "${f}/fx-forbidden" fx-forbidden ""
  mkpkg "${f}/mid" mid $'[dependencies]\nfx-forbidden = { path = "../fx-forbidden" }'

  mkpkg "${f}/c1" c1 $'[dependencies]\nfx-forbidden = { path = "../fx-forbidden" }'
  t="$(pkg_tree "${f}/c1" offline c1 "")" || exit 2
  expect_viol C1 "${t}" ge1 fx-forbidden
  mkpkg "${f}/c2" c2 $'[dependencies]\nmid = { path = "../mid" }'
  t="$(pkg_tree "${f}/c2" offline c2 "")" || exit 2
  expect_viol C2 "${t}" ge1 fx-forbidden
  mkpkg "${f}/c3" c3 $'[dependencies]\nalias = { package = "fx-forbidden", path = "../fx-forbidden" }'
  t="$(pkg_tree "${f}/c3" offline c3 "")" || exit 2
  expect_viol C3 "${t}" ge1 fx-forbidden
  mkpkg "${f}/c4" c4 $'[build-dependencies]\nfx-forbidden = { path = "../fx-forbidden" }'
  t="$(pkg_tree "${f}/c4" offline c4 "")" || exit 2
  expect_viol C4 "${t}" ge1 fx-forbidden
  mkpkg "${f}/c5" c5 $'[dev-dependencies]\nfx-forbidden = { path = "../fx-forbidden" }'
  t="$(pkg_tree "${f}/c5" offline c5 "")" || exit 2
  expect_viol C5 "${t}" eq0
  mkpkg "${f}/c6" c6 ""
  t="$(pkg_tree "${f}/c6" offline c6 "")" || exit 2
  expect_viol C6 "${t}" eq0

  # C7: 壊れた manifest → 2
  if ! mkdir -p "${f}/c7/src" 2>/dev/null || ! printf 'not a manifest [[[\n' 2>/dev/null >"${f}/c7/Cargo.toml"; then
    log "error: cannot write fixture (c7); cannot inspect"
    exit 2
  fi
  rc=0
  (pkg_tree "${f}/c7" offline c7 "") >/dev/null 2>&1 || rc=$?
  [ "${rc}" -eq 2 ] || { log "FAIL selftest C7: broken manifest not treated as cannot-inspect"; exit 1; }

  # C8: DPOL-1 の群（runtime・db・http・browser・frontend）が 1 つ欠けた表 → 2
  for g in 'runtime|exact|tokio' 'db|exact|sqlx' 'http|exact|axum' 'browser|exact|web-sys' 'host|family|fandhe-'; do
    local rows=('runtime|exact|tokio' 'db|exact|sqlx' 'http|exact|axum' 'browser|exact|web-sys' 'host|family|fandhe-') kept=() r
    for r in "${rows[@]}"; do [ "${r}" = "${g}" ] || kept+=("${r}"); done
    rc=0
    (LIB_FORBIDDEN=("${kept[@]}"); build_core_table) >/dev/null 2>&1 || rc=$?
    [ "${rc}" -eq 2 ] || { log "FAIL selftest C8: missing group (${g%%|*}) not treated as cannot-inspect"; exit 1; }
  done

  FORBIDDEN=(${saved[@]+"${saved[@]}"})
  log "selftest ok (C1-C8)"
}

main() {
  local c tree viol n=0 v names
  reject_args "$(basename "$0")" "$@"
  for c in cargo mktemp mkdir rm grep dirname basename wc tr sort cut; do
    require_cmd "${c}" || exit 2
  done
  build_core_table
  require_table
  require_categories
  cd "${ROOT_DIR}" 2>/dev/null || { log "error: cannot enter repository root; cannot inspect"; exit 2; }
  mkdir -p "${ROOT_DIR}/target" 2>/dev/null || { log "error: cannot create target/; cannot inspect"; exit 2; }
  WORK="$(mktemp -d "${ROOT_DIR}/target/core-deps.XXXXXX" 2>/dev/null)" || { log "error: cannot create work dir; cannot inspect"; exit 2; }
  trap cleanup EXIT

  check_feature_targets "${PROD_FEATURES:-}"
  selftest
  build_core_table

  tree="$(pkg_tree "${ROOT_DIR}" locked "${CORE}" "${PROD_FEATURES:-}")" || exit 2
  printf '%s\n' "${tree}" >"${WORK}/tree"
  # 依存の列挙: package の行（` v<版>` を持つ行）の先頭の名前だけ。根は除く。
  names="$(grep -E '^[^ ]+ v[0-9]' "${WORK}/tree" | cut -d' ' -f1 | sort -u | grep -vx "${CORE}" || true)"
  printf '%s\n' "${names}" >"${WORK}/names"
  log "dependencies of ${CORE}: $(grep -c . "${WORK}/names" | tr -d ' ')"
  while IFS= read -r v; do
    [ -n "${v}" ] && log "  dep: ${v}"
  done <"${WORK}/names"
  viol="$(find_violations "${tree}")"
  if [ -n "${viol}" ]; then
    n="$(printf '%s\n' "${viol}" | wc -l | tr -d ' ')"
    printf '%s\n' "${viol}" >"${WORK}/viol"
    while IFS= read -r v; do
      log "violation: ${CORE} -> ${v%%|*} [${v#*|}]"
    done <"${WORK}/viol"
  fi
  log "scan ${CORE}: ${n}"
  if [ "${n}" -ne 0 ]; then
    log "FAIL: forbidden dependency in ${CORE} (DPOL-1)"
    exit 1
  fi
  log "ok: no DPOL-1 forbidden dependency in ${CORE} (DPOL-1)"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
