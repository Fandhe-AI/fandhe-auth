#!/usr/bin/env bash
# fandhe-auth-core の依存（推移を含む）に、非同期ランタイム・DB ドライバ・HTTP サーバー・fandhe-backend・fandhe-frontend・web-sys が
# 0 件であることを `cargo tree` で検査する（TASK-659 (2/8)・DPOL-1。手順と一覧は docs/records/task-659-core-purity.md）。
# 禁止の名前は check-lib-deps.sh の FORBIDDEN を source して導く（二重に持たない）。導いた表に DPOL-1 の分類の行が欠ければ検査不能（2）。
# make lib-deps（TASK-714）も core を広い表で見るため、検出力は増やさない。足すのは分類の確かめ・DPOL-1 だけの結果・依存の列挙。
# 走査: `cargo tree --locked -p fandhe-auth-core -e features,normal,build --target all`（lib-deps と同じ厳しい側。build を含める範囲は人の確認待ち）。
# 限界: dev の依存・既定でない feature・表に無い名前は見ない。secret の本番 feature の後ろの依存は lib-deps が secret として見る。
# SECR-28（TASK-521 2/4）: 同じ木の名前を scripts/search-llm-deny.txt の表（検索・LLM・回答検索）と照合する。表が壊れていれば検査不能（2）。
# 実行のたびに自己試験（C1〜C14）を先に流す。出力は crate 名・件数・区分だけ（cargo の生の出力は絶対パスを含み得るため出さない）。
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

DENY_FILE="${DIR}/search-llm-deny.txt"
DENY=()

# load_deny_table: SECR-28 の表を読む。形が違う・空・名前の 6 区分のどれかが 0 行・literal が 0 行なら 2。値は eval・glob 展開しない。
load_deny_table() {
  local file="${1:-${DENY_FILE}}" line cat kind val rest n_lit=0 c
  local seen=" "
  DENY=()
  if [ -L "${file}" ] || [ ! -f "${file}" ] || [ ! -r "${file}" ]; then
    log "error: SECR-28 deny table missing or unreadable; cannot inspect"
    return 2
  fi
  while IFS= read -r line || [ -n "${line}" ]; do
    case "${line}" in '' | '#'*) continue ;; esac
    cat="${line%%|*}"
    rest="${line#*|}"
    [ "${rest}" != "${line}" ] || { log "error: malformed SECR-28 deny table row; cannot inspect"; return 2; }
    kind="${rest%%|*}"
    val="${rest#*|}"
    if [ "${val}" = "${rest}" ] || [[ "${val}" == *'|'* ]]; then
      log "error: malformed SECR-28 deny table row; cannot inspect"
      return 2
    fi
    case "${cat}" in
      llm-api | local-inference | llm-framework | vector | fulltext | answer-search)
        case "${kind}" in exact | word | token) ;; *) log "error: unknown kind in the SECR-28 deny table; cannot inspect"; return 2 ;; esac
        [[ "${val}" =~ ^[a-z0-9_-]+$ ]] || { log "error: malformed value in the SECR-28 deny table; cannot inspect"; return 2; }
        seen="${seen}${cat} "
        ;;
      api-endpoint)
        [ "${kind}" = literal ] || { log "error: unknown kind in the SECR-28 deny table; cannot inspect"; return 2; }
        [[ "${val}" =~ ^[a-z0-9._/-]+$ ]] || { log "error: malformed value in the SECR-28 deny table; cannot inspect"; return 2; }
        n_lit=$((n_lit + 1))
        ;;
      *)
        log "error: unknown category in the SECR-28 deny table; cannot inspect"
        return 2
        ;;
    esac
    DENY+=("${cat}|${kind}|${val}")
  done <"${file}"
  for c in llm-api local-inference llm-framework vector fulltext answer-search; do
    case "${seen}" in *" ${c} "*) ;; *) log "error: SECR-28 deny table lacks category ${c}; cannot inspect"; return 2 ;; esac
  done
  [ "${n_lit}" -gt 0 ] || { log "error: SECR-28 deny table has no literal rows; cannot inspect"; return 2; }
  return 0
}

# norm_name <名前>: 小文字化し _ を - に揃える。
norm_name() { printf '%s' "$1" | LC_ALL=C tr 'A-Z_' 'a-z-'; }

# match_deny <名前>: 当たれば区分を出して 0。exact・word・token の順（先勝ち）。
match_deny() {
  local n ent cat rest kind val w
  n="$(norm_name "$1")"
  for ent in ${DENY[@]+"${DENY[@]}"}; do
    cat="${ent%%|*}"
    rest="${ent#*|}"
    kind="${rest%%|*}"
    val="${rest#*|}"
    case "${kind}" in
      exact) [ "${n}" = "${val}" ] && { printf '%s\n' "${cat}"; return 0; } ;;
      word) case "${n}" in *"${val}"*) printf '%s\n' "${cat}"; return 0 ;; esac ;;
      token)
        for w in ${n//-/ }; do
          [ "${w}" = "${val}" ] && { printf '%s\n' "${cat}"; return 0; }
        done
        ;;
    esac
  done
  return 1
}

# require_deny_categories: 代表名が当たり、近い名前・今の core の依存が当たらないことを確かめる（cargo 不要）。違えば 2。
require_deny_categories() {
  local pair n got
  for pair in openai=llm-api candle-core=local-inference llm-chain=llm-framework qdrant-client=vector tantivy=fulltext tavily=answer-search Async_OpenAI=llm-api foo-llm=llm-framework; do
    n="${pair%%=*}"
    got="$(match_deny "${n}")" || got=""
    if [ "${got}" != "${pair#*=}" ]; then
      log "error: SECR-28 representative not classified as expected (${n}); cannot inspect"
      exit 2
    fi
  done
  for n in fandhe-auth-core fandhe-auth-secret psl psl-types subtle enrollment fullmoon sort portable probing; do
    if match_deny "${n}" >/dev/null; then
      log "error: SECR-28 table matches a name that must not match (${n}); cannot inspect"
      exit 2
    fi
  done
}

# find_deny_violations <名前の一覧>: 1 行 1 名前。当たりを `名前|secr28:区分` で出す。
find_deny_violations() {
  local v c
  while IFS= read -r v; do
    [ -n "${v}" ] || continue
    c="$(match_deny "${v}")" || continue
    printf '%s|secr28:%s\n' "${v}" "${c}"
  done <<<"$1"
}

# selftest: 陰性・陽性対照 C1〜C14。fixture 専用の表で検出器が働くことを示し、終わったら実の表に戻す。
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

  # C9〜C14: SECR-28 の表。名前の照合は cargo なし、fixture の木は本物の表で見る。
  local d out
  load_deny_table || exit 2
  d="$(find_deny_violations $'Async_OpenAI\nsubtle')"
  [ "${d}" = 'Async_OpenAI|secr28:llm-api' ] || { log "FAIL selftest C9: exact name not detected after normalization"; exit 1; }
  d="$(find_deny_violations 'my-openai-wrapper')"
  [ "${d}" = 'my-openai-wrapper|secr28:llm-api' ] || { log "FAIL selftest C10: word not detected"; exit 1; }
  d="$(find_deny_violations $'llm-chain\nfoo_llm\nenrollment\nfullmoon')"
  [ "${d}" = $'llm-chain|secr28:llm-framework\nfoo_llm|secr28:llm-framework' ] || { log "FAIL selftest C11: llm token boundary"; exit 1; }
  d="$(find_deny_violations $'sort\nportable\nort')"
  [ "${d}" = 'ort|secr28:local-inference' ] || { log "FAIL selftest C12: short exact-only word"; exit 1; }
  mkpkg "${f}/fx-openai-x" fx-openai-x ""
  mkpkg "${f}/mid2" mid2 $'[dependencies]\nfx-openai-x = { path = "../fx-openai-x" }'
  mkpkg "${f}/c13a" c13a $'[dependencies]\nfx-openai-x = { path = "../fx-openai-x" }'
  mkpkg "${f}/c13b" c13b $'[dependencies]\nmid2 = { path = "../mid2" }'
  for g in c13a c13b; do
    t="$(pkg_tree "${f}/${g}" offline "${g}" "")" || exit 2
    out="$(printf '%s\n' "${t}" | grep -E '^[^ ]+ v[0-9]' | cut -d' ' -f1 | sort -u | grep -vx "${g}" || true)"
    d="$(find_deny_violations "${out}")"
    case "${d}" in *'fx-openai-x|secr28:llm-api'*) ;; *) log "FAIL selftest C13: fixture dependency not detected (${g})"; exit 1 ;; esac
  done
  # C14: 表が無い・空・壊れている・知らない kind・区分の欠けは 2
  local bad="${f}/bad.txt" case_i
  for case_i in missing empty badcols badkind nocat badval; do
    rm -f "${bad}"
    case "${case_i}" in
      empty) : >"${bad}" ;;
      badcols) printf 'llm-api|exact\n' >"${bad}" ;;
      badkind) grep -v '^#' "${DENY_FILE}" | sed 's/|exact|openai$/|regex|openai/' >"${bad}" ;;
      nocat) grep -v '^#' "${DENY_FILE}" | grep -v '^fulltext|' >"${bad}" ;;
      badval) { grep -v '^#' "${DENY_FILE}"; printf 'vector|exact|Bad Value\n'; } >"${bad}" ;;
    esac
    rc=0
    (load_deny_table "${bad}") >/dev/null 2>&1 || rc=$?
    [ "${rc}" -eq 2 ] || { log "FAIL selftest C14: broken deny table (${case_i}) not treated as cannot-inspect"; exit 1; }
  done
  load_deny_table || exit 2

  log "selftest ok (C1-C14)"
}

main() {
  local c tree viol n=0 v names
  reject_args "$(basename "$0")" "$@"
  for c in cargo mktemp mkdir rm grep dirname basename wc tr sort cut sed; do
    require_cmd "${c}" || exit 2
  done
  build_core_table
  require_table
  require_categories
  load_deny_table || exit 2
  require_deny_categories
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
  local sviol m=0
  sviol="$(find_deny_violations "${names}")"
  if [ -n "${sviol}" ]; then
    m="$(printf '%s\n' "${sviol}" | wc -l | tr -d ' ')"
    while IFS= read -r v; do
      log "violation: ${CORE} -> ${v%%|*} [${v#*|}]"
    done <<<"${sviol}"
  fi
  log "scan ${CORE} (SECR-28): ${m}"
  if [ "${n}" -ne 0 ]; then
    log "FAIL: forbidden dependency in ${CORE} (DPOL-1)"
    exit 1
  fi
  if [ "${m}" -ne 0 ]; then
    log "FAIL: search/LLM/answer-search client in ${CORE} (SECR-28)"
    exit 1
  fi
  log "ok: no DPOL-1 forbidden dependency in ${CORE} (DPOL-1)"
  log "ok: no search/LLM/answer-search client in ${CORE} (SECR-28)"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
