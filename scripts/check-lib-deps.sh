#!/usr/bin/env bash
# 本体の段階 1 の crate の通常の依存に、禁止の crate が 0 件であることを `cargo tree` で検査する（TASK-714 (1/8)・LIB-2・DPOL-1）。
# 本体（core・secret・db-tests・client）は、外部ログイン Plugin・組込み先の crate・接続先ごとの SDK・HTTP のサーバー側の枠組み・
# DB ドライバー・非同期ランタイムに依存しない（LIB-2。DPOL-1 を維持する。A-2026-10-30-2）。この検査はその機械的な入れ物で、
# 禁止の一覧（FORBIDDEN）の中身の充足は #5159（plugin・host）・#5160（sdk）・#5161（http・db・runtime）で作った。残りの判定（#6204・#6209・#6213）のうち済んだのは 5 行の追加だけで、ほかの候補は今は足さない（下の表のコメントを見よ）。
# CI への搭載は scripts/lint.sh の末尾からこの検査を呼ぶ形で結線した（#5164。CI の lint ジョブは `make lint` を呼ぶ）。手順の文書は #5165 が担う。
# 検査を外す引数・環境変数は作らない（DPOL-30〜32）。呼び出し元: `make lib-deps`（名前は暫定で、人が確定する）・scripts/lint.sh。
#
# 走査（合否）: BODY_PKGS の crate ごとに `cargo tree --locked -p <crate> -e features,normal,build --target all --prefix none` を流し、
#   出た package・feature の行の先頭の名前を FORBIDDEN の表と照合する。推移の依存・既定の feature が有効にする optional の依存も入る。
#   dev の依存は見ない。build を含めるのは LIB-2 の `-e normal` より厳しい側にするため（dependency-policy.md）。この範囲は人の確認待ち。
# feature: 既定の feature と環境変数 PROD_FEATURES（`<crate>/<feature>` のカンマ区切り。無ければ空）で足した feature。
#   PROD_FEATURES は検査を足すだけで外す効果は無い。形式が違う値・BODY_PKGS に無い crate の要素は検査不能（2。黙って無視しない）。
# 参考の走査（合否に入れない）: 各 crate の --all-features。当たれば warn を出すだけ（本番の監査に --all-features を使わない。DPOL-31）。
#   全 feature を合否に入れるかは人が決める（未定）。
# 禁止の表: 1 行 1 件の `<区分>|exact|<crate 名>`・`<区分>|prefix|<接頭辞>`・`<区分>|family|<接頭辞>`。正規表現・glob は使わず、前方一致は prefix・family の行だけに効く。
#   family は「名前が接頭辞で始まり、かつ BODY_PKGS に無いもの」に当たる（本体の名前を先に除く）。
#   行の集合は〔提案〕・暫定（PoC のパラメータは要件の値ではない）。「確定」への変更と集合の判定は人が行う（ACPT-7）。表が空なら検査不能（2）。
# 実行のたびに自己試験（陰性対照 L1〜L13）を先に流し、検出器が常に 0 を返す状態を防ぐ。実の走査は現状どの crate も外部の依存が
# 0 件で空のまま通るため、禁止の混入で失敗することの証拠はこの陰性対照が持つ。
# 出力は crate 名・件数・分類名だけ。cargo tree の生の出力・標準エラーには絶対パスが入り得るため出さない。
# 限界: dev の依存・別 workspace の fuzz・組込み先の最終バイナリは対象外。plugin-oidc・backend・試験専用の crate には広げない。
#
# 終了コード: 0 合格 / 1 違反または自己試験の異常 / 2 検査不能（fail-closed）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

# 検査の対象（LIB-2 の前提の 4 crate）。workspace に無ければ検査不能（2）。
BODY_PKGS=(
  fandhe-auth-core
  fandhe-auth-secret
  fandhe-auth-db-tests
  fandhe-auth-client
)

# 禁止の表（〔提案〕・暫定）。区分: plugin・host・sdk・http・db・runtime・http-client・browser。区分ごとの見直しは #5159（plugin・host）・#5160（sdk）・#5161（http・db・runtime）。
# 2026-12-12 に利用者が、今の表を採り HTTP クライアントの 4 名と web-sys を足すと答えた（一括の答え。範囲は会話で示した表の推奨の欄と補足の文まで。D-2026-12-12-1 の (4)(a)。#6204・#6209・#6213）。
# 表の採用と 5 名の追加の出どころは D-2026-12-12-1 の (3)(c)。区分まで含むと読むのは記録者の読み（同 (4)(d)。新しい 2 区分 http-client・browser は D-2026-12-12-3 の (4)(f)）。
# TASK-714 の対象に HOST-7・DPOL-1 を足すのは D-2026-12-12-3。区分の名前は 2026-12-12 の答えで今の名前のまま（D-2026-12-12-4）。完全一致にすることは Claude の案。足したのは検査を強める 5 行で、消した行・狭めた行は無い。
# 足さない（今は。D-2026-12-12-3 の (3)(b)）: wasm-bindgen・js-sys（js-sys は誤検出のおそれ）・AWS の SDK の下回り（aws-smithy-*・aws-sigv4・aws-types。aws-config・aws-sdk- で今の表が見つける）。
# 「誤検出のおそれ」「今の表で見つける」の理由は main の材料で、利用者の答えの範囲ではない。
# #6204・#6209 の残りの候補も今は足さない（D-2026-12-12-4 の (3)。fandhe- で始まる名前は family の行で今も当たる）。見直すのは TASK-668 の一覧を作るとき、または当たる crate を足すとき（D-2026-12-12-4 の (4)(c) の記録者の読み。早い方）。
# deny.toml の bans の一覧は TASK-668 のまま（この表は bans の代わりではない）。
# plugin・host の行の集合は #5159 で見直した〔提案〕で、決めるのは人（ACPT-7）。足した行は PoC-15 の deps_check.py の一覧・
# spec の名指し・DPOL-7 に出典を持つ。LIB-2 の「SAML の実装」は plugin の区分の samael の行で持つ（ほかの実装の名前は未確認のため足さない）。
# fandhe-backend・fandhe-backend- の区分は #5161 で host から http へ移した（fandhe-backend は HTTP のサーバー側の枠組みで、DPOL-1 は HTTP サーバーと別に名指しする）。
# 当たる範囲は変わらず、出力の区分名だけが変わる。fandhe-auth-backend（段階 2 の接続部品）は host のまま。
# sdk の行の集合は #5160 で見直した〔提案〕で、決めるのは人（ACPT-7。上の 2026-12-12 の答えを含む）。出典は LIB-2（接続先ごとの SDK）・PLG-27（Google の SDK に依存しない）・
# PoC-15 の deps_check.py の一覧（google-・yup-oauth2・gcp_auth・egg-mode・facebook・twitter）。google-cloud- は google- に広げた（当たる範囲は狭まらない）。
# 接頭辞 aws- は使わない: aws-lc-rs・aws-lc-sys は暗号の実装（DPOL-4・DPOL-47）で、誤って当たる。aws-config・aws-sdk- 経由で AWS の SDK は検出できる。
# http・db・runtime の行の集合は #5161 で見直した〔提案〕で、決めるのは人（ACPT-7。上の 2026-12-12 の答えを含む）。足した行（deadpool-postgres・bb8・glommio・monoio・futures-executor）は
# PoC-15 の deps_check.py の一覧に出典を持つ。bb8 は汎用の接続プールでドライバーそのものではなく、futures-executor は実行器で、futures の facade crate を
# 既定の feature で使うと入る（本体が futures を使うなら default-features = false が要る）。
# HTTP クライアントの具象 crate（reqwest・ureq・isahc・surf。HOST-7 の期待（具象 crate 0 件）・DPOL-46。PoC-15 の一覧）は区分 http-client、web-sys（DPOL-1・DPOL-40）は区分 browser で、
# どちらも完全一致。LIB-2 の区分（サーバー側の枠組み）とは別の区分にして、出力でどちらかが分かるようにした。web-sys は --target all で見るため、外の crate が wasm 向けの依存で
# 引き込むと、サーバーのビルドに入らなくても失敗する（今の Cargo.lock には無い。起きたら緩めずに利用者に伺う）。
# 出典の無い既存の行（salvo・libsqlite3-sys・sea-orm・redis・mongodb）は緩める向きになるため消さない。
# `host|family|fandhe-` は本体の 4 crate 以外の名前が `fandhe-` で始まる crate への依存を（推移を含め）全て拒否する（利用者の 2026-12-09 の答え。
# 組込み先のサービス名を表に書かないため）。照合は先勝ちで、既存の行の区分名を変えないよう表の末尾に置く（fandhe-backend は http のまま）。
# 足した 5 行（http-client・browser）は family の行より前に置く。
# 照合は先勝ちのため、db の tokio-postgres は runtime の tokio- より上に置く。async-trait・futures-core・futures-util は当たらない（dyn の取り方の選定を塞がない）。
# 配送事業者の SDK は TASK-765（AMTH-14）・TASK-761（AMTH-1）に委ねる。plugin-oidc の依存の検査（PLG-27）は TASK-739（check-plugin-sdk.sh）。
FORBIDDEN=(
  'plugin|prefix|fandhe-auth-plugin-'
  'plugin|exact|openidconnect'
  'plugin|exact|oauth2'
  'plugin|exact|samael'
  'host|exact|fandhe-auth-backend'
  'host|exact|fandhe-auth-db-pg'
  'host|exact|fandhe-auth-db-fandhe'
  'host|exact|fandhe-auth-db-migrate'
  'host|exact|fandhe-auth-server'
  'host|exact|fandhe-auth-db'
  'sdk|exact|aws-config'
  'sdk|prefix|aws-sdk-'
  'sdk|prefix|google-'
  'sdk|exact|yup-oauth2'
  'sdk|exact|gcp_auth'
  'sdk|exact|egg-mode'
  'sdk|prefix|facebook'
  'sdk|prefix|twitter'
  'sdk|prefix|azure_'
  'http|exact|axum'
  'http|exact|axum-core'
  'http|exact|actix-web'
  'http|exact|actix-http'
  'http|exact|rocket'
  'http|exact|warp'
  'http|exact|poem'
  'http|exact|salvo'
  'http|exact|hyper'
  'http|exact|hyper-util'
  'http|exact|tower-http'
  'http|exact|fandhe-backend'
  'http|prefix|fandhe-backend-'
  'db|exact|sqlx'
  'db|prefix|sqlx-'
  'db|exact|tokio-postgres'
  'db|exact|postgres'
  'db|exact|diesel'
  'db|exact|rusqlite'
  'db|exact|libsqlite3-sys'
  'db|exact|sea-orm'
  'db|exact|mysql'
  'db|exact|mysql_async'
  'db|exact|redis'
  'db|exact|mongodb'
  'db|exact|deadpool-postgres'
  'db|exact|bb8'
  'runtime|exact|tokio'
  'runtime|prefix|tokio-'
  'runtime|exact|async-std'
  'runtime|exact|smol'
  'runtime|exact|actix-rt'
  'runtime|exact|glommio'
  'runtime|exact|monoio'
  'runtime|exact|futures-executor'
  'http-client|exact|reqwest'
  'http-client|exact|ureq'
  'http-client|exact|isahc'
  'http-client|exact|surf'
  'browser|exact|web-sys'
  'host|family|fandhe-'
)

# require_table: 表が空なら検査不能（2）。空の表のまま常に合格になる状態を防ぐ。
require_table() {
  if [ "${#FORBIDDEN[@]}" -eq 0 ]; then
    log "error: forbidden table is empty; cannot inspect"
    exit 2
  fi
}

# require_body_not_forbidden: 表が検査対象の本体の crate 自身に当たる誤った設定は検査不能（2）。名前の一覧は持たず BODY_PKGS から導く。
# 当たったままだと本体が常に違反になるか、行の整理で黙って緩む取り違えが起きるため、止めて気付かせる。
require_body_not_forbidden() {
  local p
  for p in "${BODY_PKGS[@]}"; do
    if match_forbidden "${p}" > /dev/null; then
      log "error: forbidden table matches an inspected body crate (${p}); cannot inspect"
      exit 2
    fi
  done
}

# match_forbidden <crate 名>: 表に当たれば区分を出して 0、当たらなければ 1。完全一致は exact の行だけ、前方一致は prefix・family の行だけ（family は BODY_PKGS の名前を除く）。
match_forbidden() {
  local ent cat kind val
  for ent in ${FORBIDDEN[@]+"${FORBIDDEN[@]}"}; do
    cat="${ent%%|*}"
    kind="${ent#*|}"
    val="${kind#*|}"
    kind="${kind%%|*}"
    case "${kind}" in
      exact) [ "$1" = "${val}" ] && { echo "${cat}"; return 0; } ;;
      prefix) case "$1" in "${val}"*) echo "${cat}"; return 0 ;; esac ;;
      family)
        case "$1" in "${val}"*)
          local b is_body=0
          for b in "${BODY_PKGS[@]}"; do [ "$1" = "${b}" ] && is_body=1; done
          [ "${is_body}" -eq 0 ] && { echo "${cat}"; return 0; }
          ;;
        esac
        ;;
    esac
  done
  return 1
}

# find_violations <木の出力>: 禁止に当たる crate を `<名前>|<区分>` で 1 行ずつ出す（重複排除）。
# 行の先頭の空白区切りの語だけを名前として見るため、` v<版>`・` (*)`・` (proc-macro)`・path 依存の ` (<パス>)`・` feature "x"` の付記は照合に影響しない。
find_violations() {
  local line name cat seen=$'\n'
  while IFS= read -r line; do
    name="${line%% *}"
    [ -n "${name}" ] || continue
    cat="$(match_forbidden "${name}")" || continue
    case "${seen}" in *$'\n'"${name}"$'\n'*) continue ;; esac
    seen="${seen}${name}"$'\n'
    echo "${name}|${cat}"
  # here-string（bash 5.1 未満、または入力がパイプの容量を超えるときは TMPDIR の一時ファイルを使う）: 中身は cargo tree の stdout（crate 名・版・feature 名・path 依存のローカルの絶対パス）で、秘密値の登録簿の値は含まない（Claude の読み）。秘密値には当たらない（2026-12-12 の利用者の答え。#6203）。
  done <<<"$1"
}

# build_feature_args <PROD_FEATURES 相当> <crate>: FA に、その crate 宛ての `--features` を作る。空なら空配列。
# 形式は `<crate>/<feature>` のカンマ区切り。違えば検査不能（2）。他の crate 宛ての要素はここでは無視する（BODY_PKGS に無い名前は check_feature_targets が 2 にする）。
FA=()
build_feature_args() {
  FA=()
  [ -z "$1" ] && return 0
  # 文字列全体を bash の正規表現で照合する（grep は行ごとのため、改行入りの値の 1 行目だけが通り得る）。
  local c='[^[:space:][:cntrl:],/]'
  local re="^${c}+/${c}+(,${c}+/${c}+)*\$"
  if ! [[ "$1" =~ $re ]]; then
    log "error: PROD_FEATURES must be comma-separated <crate>/<feature>; cannot inspect"
    exit 2
  fi
  # glob の文字（`*`・`?`・`[`）は形式の検査を通るため、語分割ではなく read で配列に分ける（cwd のファイル名へ展開させない。#6170）。
  local item feats="" items
  # here-string（bash 5.1 未満、または入力がパイプの容量を超えるときは TMPDIR の一時ファイルを使う）: 中身は PROD_FEATURES（<crate>/<feature> のカンマ区切り。feature 名）で、秘密値を含まない（Claude の読み）。秘密値には当たらない（2026-12-12 の利用者の答え。#6203）。
  IFS=, read -r -a items <<< "$1"
  for item in "${items[@]}"; do
    if [ "${item%%/*}" = "$2" ]; then
      feats="${feats:+${feats},}${item#*/}"
    fi
  done
  if [ -n "${feats}" ]; then FA=(--features "${feats}"); fi
}

# check_feature_targets <PROD_FEATURES>: 各要素の crate 名が BODY_PKGS に在ることを確かめる。無い名前（workspace に無い名前を含む）は
# 誤記で検査が掛からないまま通るのを防ぐため、検査不能（2）。形式の検査は build_feature_args に任せる。
check_feature_targets() {
  [ -z "$1" ] && return 0
  build_feature_args "$1" "${BODY_PKGS[0]}"
  local item name p ok items
  # here-string（bash 5.1 未満、または入力がパイプの容量を超えるときは TMPDIR の一時ファイルを使う）: 中身は PROD_FEATURES（<crate>/<feature> のカンマ区切り。feature 名）で、秘密値を含まない（Claude の読み）。秘密値には当たらない（2026-12-12 の利用者の答え。#6203）。
  IFS=, read -r -a items <<< "$1"
  for item in "${items[@]}"; do
    name="${item%%/*}"
    ok=0
    for p in "${BODY_PKGS[@]}"; do
      [ "${p}" = "${name}" ] && ok=1
    done
    if [ "${ok}" -eq 0 ]; then
      log "error: PROD_FEATURES names a crate not in the inspected set (${name}); cannot inspect"
      exit 2
    fi
  done
}

# run_tree <dir> <locked|offline> [追加引数...]: cargo tree の出力を stdout に返す。失敗は 2（生の出力は出さない）。
run_tree() {
  local dir="$1" mode="$2" out flag="--offline" err="${WORK}/tree.err" kind="other"
  shift 2
  [ "${mode}" = "locked" ] && flag="--locked"
  if ! out="$({ { cd "${dir}" && cargo tree "${flag}" -e features,normal,build --target all --prefix none "$@"; } 2>"${err}"; } 2>/dev/null)"; then
    if grep -qi 'lock file' "${err}" 2>/dev/null; then
      kind="lockfile"
    elif grep -qiE 'failed to (download|get|fetch)|network|registry|index' "${err}" 2>/dev/null; then
      kind="fetch"
    elif grep -qiE 'failed to (parse|load) manifest|could not find|no matching package' "${err}" 2>/dev/null; then
      kind="manifest"
    fi
    log "error: cargo tree failed (${dir##*/}, cause: ${kind}); cannot inspect"
    exit 2
  fi
  printf '%s\n' "${out}"
}

# pkg_tree <dir> <locked|offline> <crate> <PROD_FEATURES 相当> [追加引数...]: crate の木を返す。
# 起点の crate の行が無い出力（空を含む）は 0 件と読まず検査不能（2）。
pkg_tree() {
  local dir="$1" mode="$2" pkg="$3" t line found=0
  build_feature_args "$4" "${pkg}"
  shift 4
  t="$(run_tree "${dir}" "${mode}" -p "${pkg}" ${FA[@]+"${FA[@]}"} "$@")" || exit 2
  while IFS= read -r line; do
    case "${line}" in "${pkg} v"[0-9]*) found=1 ;; esac
  # here-string（bash 5.1 未満、または入力がパイプの容量を超えるときは TMPDIR の一時ファイルを使う）: 中身は cargo tree の stdout（crate 名・版・feature 名・path 依存のローカルの絶対パス）で、秘密値の登録簿の値は含まない（Claude の読み）。秘密値には当たらない（2026-12-12 の利用者の答え。#6203）。
  done <<<"${t}"
  if [ "${found}" -eq 0 ]; then
    log "error: root package line missing in tree (${pkg}); cannot inspect"
    exit 2
  fi
  printf '%s\n' "${t}"
}

cleanup() { rm -rf "${WORK}" 2>/dev/null || true; }

# mkpkg <dir> <name> <Cargo.toml の追加本文>: path 依存の偽 crate を作る。[workspace] は repo の workspace に取り込まれないため。
# 書き込みの失敗は検査不能（2）。set -e の 1 では「違反」と区別できないため明示する。
mkpkg() {
  if ! mkdir -p "$1/src" 2>/dev/null ||
    ! printf '[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2021"\n%s\n[workspace]\nresolver = "3"\n' "$2" "$3" 2>/dev/null >"$1/Cargo.toml" ||
    ! : 2>/dev/null >"$1/src/lib.rs"; then
    log "error: cannot write fixture ($2); cannot inspect"
    exit 2
  fi
}

# expect_viol <label> <木の出力> <eq0|ge1> [期待する名前]: 自己試験の期待と違えば 1 で止める。
expect_viol() {
  local v n
  v="$(find_violations "$2")"
  n=0
  [ -n "${v}" ] && n="$(printf '%s\n' "${v}" | wc -l | tr -d ' ')"
  if [ "$3" = "eq0" ] && [ "${n}" -ne 0 ]; then
    log "FAIL selftest $1: false positive"
    exit 1
  fi
  if [ "$3" = "ge1" ] && [ "${n}" -lt 1 ]; then
    log "FAIL selftest $1: not detected"
    exit 1
  fi
  if [ -n "${4-}" ]; then
    case $'\n'"${v}"$'\n' in *$'\n'"$4|"*) ;; *)
      log "FAIL selftest $1: expected name not reported"
      exit 1
      ;;
    esac
  fi
}

# selftest: 陰性対照 L1〜L13。実の表の中身によらず、fixture 専用の表で検出器が働くことを示す。
selftest() {
  local f="${WORK}/fx" t rc out real=()
  if ! mkdir -p "${f}" 2>/dev/null; then
    log "error: cannot create selftest dir; cannot inspect"
    exit 2
  fi
  real=(${FORBIDDEN[@]+"${FORBIDDEN[@]}"})
  FORBIDDEN=('fx|exact|fx-forbidden' 'fx|prefix|fxpfx-')

  mkpkg "${f}/fx-forbidden" "fx-forbidden" ""
  mkpkg "${f}/fxpfx-core" "fxpfx-core" ""
  mkpkg "${f}/fx-forbidden-ish" "fx-forbidden-ish" ""
  mkpkg "${f}/xfxpfx-a" "xfxpfx-a" ""
  mkpkg "${f}/mid" "mid" $'[dependencies]\nfx-forbidden = { path = "../fx-forbidden" }'

  # L1: normal の直接の依存 → 検出
  mkpkg "${f}/l1" "l1" $'[dependencies]\nfx-forbidden = { path = "../fx-forbidden" }'
  t="$(pkg_tree "${f}/l1" offline l1 "")" || exit 2
  expect_viol L1 "${t}" ge1 fx-forbidden

  # L2: 中間の crate を経由した推移の依存 → 検出
  mkpkg "${f}/l2" "l2" $'[dependencies]\nmid = { path = "../mid" }'
  t="$(pkg_tree "${f}/l2" offline l2 "")" || exit 2
  expect_viol L2 "${t}" ge1 fx-forbidden

  # L3: dev-dependencies だけ → 0 件
  mkpkg "${f}/l3" "l3" $'[dev-dependencies]\nfx-forbidden = { path = "../fx-forbidden" }'
  t="$(pkg_tree "${f}/l3" offline l3 "")" || exit 2
  expect_viol L3 "${t}" eq0

  # L4: build-dependencies だけ → 検出（normal,build を見るため）
  mkpkg "${f}/l4" "l4" $'[build-dependencies]\nfx-forbidden = { path = "../fx-forbidden" }'
  t="$(pkg_tree "${f}/l4" offline l4 "")" || exit 2
  expect_viol L4 "${t}" ge1 fx-forbidden

  # L5: 既定の feature が有効にする optional の依存 → 検出
  mkpkg "${f}/l5" "l5" $'[features]\ndefault = ["x"]\nx = ["dep:fx-forbidden"]\n[dependencies]\nfx-forbidden = { path = "../fx-forbidden", optional = true }'
  t="$(pkg_tree "${f}/l5" offline l5 "")" || exit 2
  expect_viol L5 "${t}" ge1 fx-forbidden

  # L6: 既定でない feature の後ろの optional の依存 → PROD_FEATURES なしは 0 件、ありは検出、--all-features の参考の走査で検出。
  # 他の crate 宛ての要素は無視される。
  mkpkg "${f}/l6" "l6" $'[features]\nx = ["dep:fx-forbidden"]\n[dependencies]\nfx-forbidden = { path = "../fx-forbidden", optional = true }'
  t="$(pkg_tree "${f}/l6" offline l6 "")" || exit 2
  expect_viol L6A "${t}" eq0
  t="$(pkg_tree "${f}/l6" offline l6 "other/x")" || exit 2
  expect_viol L6B "${t}" eq0
  t="$(pkg_tree "${f}/l6" offline l6 "l6/x")" || exit 2
  expect_viol L6C "${t}" ge1 fx-forbidden
  t="$(pkg_tree "${f}/l6" offline l6 "" --all-features)" || exit 2
  expect_viol L6D "${t}" ge1 fx-forbidden

  # L7: 接頭辞 fxpfx- は fxpfx-core を検出し、近い名前（fx-forbidden-ish・xfxpfx-a）は完全一致・前方一致のどちらにも当たらない
  mkpkg "${f}/l7a" "l7a" $'[dependencies]\nfxpfx-core = { path = "../fxpfx-core" }'
  t="$(pkg_tree "${f}/l7a" offline l7a "")" || exit 2
  expect_viol L7A "${t}" ge1 fxpfx-core
  mkpkg "${f}/l7b" "l7b" $'[dependencies]\nfx-forbidden-ish = { path = "../fx-forbidden-ish" }\nxfxpfx-a = { path = "../xfxpfx-a" }'
  t="$(pkg_tree "${f}/l7b" offline l7b "")" || exit 2
  expect_viol L7B "${t}" eq0

  # L8: 付記（版・(*)・(proc-macro)・パス・feature）の付いた行は付記を外して検出する
  expect_viol L8 $'l8 v0.1.0 (/p)\nfx-forbidden v0.1.0 (/p/fx) (*)' ge1 fx-forbidden
  expect_viol L8B $'fx-forbidden v0.1.0 (proc-macro) (/p/fx)' ge1 fx-forbidden
  expect_viol L8C $'fx-forbidden feature "default"' ge1 fx-forbidden

  # L9: 依存なし → 0 件
  mkpkg "${f}/l9" "l9" ""
  t="$(pkg_tree "${f}/l9" offline l9 "")" || exit 2
  expect_viol L9 "${t}" eq0

  # L10: 壊れた manifest → 検査不能（2）
  if ! mkdir -p "${f}/l10/src" 2>/dev/null || ! printf 'not a manifest [[[\n' 2>/dev/null >"${f}/l10/Cargo.toml"; then
    log "error: cannot write fixture (l10); cannot inspect"
    exit 2
  fi
  rc=0
  (pkg_tree "${f}/l10" offline l10 "") >/dev/null 2>&1 || rc=$?
  if [ "${rc}" -ne 2 ]; then
    log "FAIL selftest L10: broken manifest not treated as cannot-inspect"
    exit 1
  fi

  # L11: 空の表 → 検査不能（2）
  rc=0
  (FORBIDDEN=(); require_table) >/dev/null 2>&1 || rc=$?
  if [ "${rc}" -ne 2 ]; then
    log "FAIL selftest L11: empty table not treated as cannot-inspect"
    exit 1
  fi

  # L12: --all-features の参考の走査は warn を stderr に出す（出力を捨てない）。禁止 crate が無ければ warn なし。
  out="$( (cd "${f}/l6" && cargo generate-lockfile --offline) >/dev/null 2>&1; info_all_features "${f}/l6" l6 2>&1 >/dev/null)" || true
  case "${out}" in
    *"all-features (info, not gated): 1"*"warn: forbidden dependency behind a non-default feature (l6)"*) ;;
    *)
      log "FAIL selftest L12: all-features warn not emitted"
      exit 1
      ;;
  esac
  out="$( (cd "${f}/l9" && cargo generate-lockfile --offline) >/dev/null 2>&1; info_all_features "${f}/l9" l9 2>&1 >/dev/null)" || true
  case "${out}" in
    *"all-features (info, not gated): 0"*) ;;
    *)
      log "FAIL selftest L12B: all-features count not emitted"
      exit 1
      ;;
  esac
  case "${out}" in
    *warn:*)
      log "FAIL selftest L12B: unexpected warn"
      exit 1
      ;;
  esac

  # L13: family は接頭辞に当たる名前を検出し、近い名前（xfxfam-a・fxfam）と本体の名前は除く
  FORBIDDEN=('fx|family|fxfam-')
  expect_viol L13A $'fxfam-a v0.1.0' ge1 fxfam-a
  expect_viol L13B $'xfxfam-a v0.1.0\nfxfam v0.1.0' eq0
  local real_body=("${BODY_PKGS[@]}")
  BODY_PKGS=(fxfam-body)
  expect_viol L13C $'fxfam-body v0.1.0' eq0
  expect_viol L13D $'fxfam-body v0.1.0\nfxfam-a v0.1.0' ge1 fxfam-a
  BODY_PKGS=("${real_body[@]}")

  FORBIDDEN=(${real[@]+"${real[@]}"})
  log "selftest ok (L1-L13)"
}

# 参考の走査（合否に入れない）: --all-features。cargo の stderr は run_tree が捨てる。log の出力（件数・warn）は捨てない。
info_all_features() {
  local dir="$1" pkg="$2" tree viol n=0
  # run_tree の fail-closed 用の "cannot inspect" 行は本検査の中断を示す文言なので、参考の走査では捨てて下の warn に置き換える。
  if tree="$(run_tree "${dir}" locked -p "${pkg}" --all-features 2>/dev/null)"; then
    viol="$(find_violations "${tree}")"
    [ -n "${viol}" ] && n="$(printf '%s\n' "${viol}" | wc -l | tr -d ' ')"
    log "scan ${pkg} all-features (info, not gated): ${n}"
    if [ "${n}" -ne 0 ]; then
      log "warn: forbidden dependency behind a non-default feature (${pkg}); confirm it is not a production dependency"
    fi
  else
    log "warn: scan ${pkg} all-features (info, not gated) could not run; result not affected"
  fi
  return 0
}

# main: 直接起動したときの本体（引数の拒否・外部コマンドの確認・表の確認・自己試験・走査の順）。
main() {
  local c pkg tree viol total=0 n v
  reject_args "$(basename "$0")" "$@"
  for c in cargo mktemp mkdir rm grep dirname basename wc tr; do
    require_cmd "${c}" || exit 2
  done
  require_table
  require_body_not_forbidden
  if ! cd "${ROOT_DIR}" 2>/dev/null; then
    log "error: cannot enter repository root; cannot inspect"
    exit 2
  fi
  # 偽 crate は repo の target/ の下に作る。誰でも書ける /tmp の下だと、親の .cargo/config.toml
  # （build.rustc-wrapper 等）を別の利用者に置かれて任意のコードが実行され得るため。
  if ! mkdir -p "${ROOT_DIR}/target" 2>/dev/null; then
    log "error: cannot create target/; cannot inspect"
    exit 2
  fi
  if ! WORK="$(mktemp -d "${ROOT_DIR}/target/lib-deps.XXXXXX" 2>/dev/null)"; then
    log "error: cannot create work dir; cannot inspect"
    exit 2
  fi
  trap cleanup EXIT

  check_feature_targets "${PROD_FEATURES:-}"
  selftest

  for pkg in "${BODY_PKGS[@]}"; do
    tree="$(pkg_tree "${ROOT_DIR}" locked "${pkg}" "${PROD_FEATURES:-}")" || exit 2
    viol="$(find_violations "${tree}")"
    n=0
    if [ -n "${viol}" ]; then
      n="$(printf '%s\n' "${viol}" | wc -l | tr -d ' ')"
      while IFS= read -r v; do
        log "violation: ${pkg} -> ${v%%|*} [${v#*|}]"
      # here-string（bash 5.1 未満、または入力がパイプの容量を超えるときは TMPDIR の一時ファイルを使う）: 中身は find_violations の出力（crate 名と区分）で、秘密値は含まない（Claude の読み）。秘密値には当たらない（2026-12-12 の利用者の答え。#6203）。
      done <<<"${viol}"
    fi
    log "scan ${pkg}: ${n}"
    total=$((total + n))
  done
  if [ "${total}" -ne 0 ]; then
    log "FAIL: forbidden dependency in body crates (LIB-2)"
    exit 1
  fi

  # 参考の走査（合否に入れない）: --all-features。失敗しても合否は変えない。
  for pkg in "${BODY_PKGS[@]}"; do
    info_all_features "${ROOT_DIR}" "${pkg}"
  done
  log "ok: no forbidden dependency in body crates (LIB-2)"
}

# source されたときは本体を走らせない。
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
