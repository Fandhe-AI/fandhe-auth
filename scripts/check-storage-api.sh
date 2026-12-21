#!/usr/bin/env bash
# crates/ のコードとアセットに、ブラウザ側のストレージ API の使用が無い（0 件）ことを走査で検査する
# （TASK-190 6/8・PKEY-9。関連 LGUI-30・UISF-11。D-2026-12-19-6 の (3)(d)「本体で確かめられる分だけ」。記録は docs/records/task-190-storage-scan.md）。
# 対象: git が持つ crates/ の全ファイル（拡張子で絞らない。js・html・wasm 等の資産が足されても効く）。除外・許可の一覧は持たない。
# 規則: B1 ブラウザの保存 API の名前（全ファイル・大文字小文字を無視）/ B2 web-sys・gloo・IndexedDB の型と API（全ファイル・大文字小文字を区別）/
#   B3 web-sys の feature 名（Cargo.toml のみ）。生の行を走査し、コメント・文字列も除かない（厳しい側）。
# 実行のたびに自己試験（陽性・陰性・検査不能の対照）を先に流す。出力は規則 ID・件数・相対パス:行・パターン名だけ（行の中身は出さない）。
# 限界: 実行時に組み立てる名前・圧縮や難読化された資産・依存先の crate の中・組込み先の最終の成果物と画面は見ない。
#   発見的な走査で、人のレビュー（TASK-83）の代わりにならず、PKEY-9 を満たしたとも確定とも扱わない（ACPT-7）。
# 検査を外す引数・環境変数は作らない（DPOL-30〜32）。呼び出し元: `make storage-api`（名前は暫定）と scripts/check.sh（`make check`・CI の check ジョブ）。
#
# 終了コード: 0 合格 / 1 違反または自己試験の異常 / 2 検査不能（fail-closed）。
set -euo pipefail
unset CDPATH
export LC_ALL=C
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

TMP_DIR=""

die2() {
  log "error: $1; cannot inspect"
  exit 2
}

cleanup_storage() {
  [ -z "${TMP_DIR}" ] || rm -rf "${TMP_DIR}" 2>/dev/null || true
}

# 規則表: <規則>|<i（大文字小文字を無視）か s（区別）>|<パターン名>|<ERE>。B3 は Cargo.toml だけ（scan_file 側で絞る）。
# 区切りは英数字と _ 以外（\b は BSD と GNU で差があるため使わない）。
RULES=(
  'B1|i|local-storage|localstorage'
  'B1|i|session-storage|sessionstorage'
  'B1|i|document-cookie|document[[:space:]]*(\.[[:space:]]*|\[[[:space:]]*.)cookie'
  'B1|i|indexeddb|indexeddb'
  'B1|i|cookie-store|cookiestore'
  'B1|i|open-database|opendatabase'
  'B1|i|global-storage|globalstorage'
  'B1|i|navigator-storage|navigator[[:space:]]*\.[[:space:]]*storage'
  'B1|i|cache-storage|cachestorage'
  'B1|i|caches-api|(^|[^a-z0-9_])caches[[:space:]]*\.[[:space:]]*(open|match|has|delete|keys)([^a-z0-9_]|$)'
  'B2|s|web-sys-storage-fn|(local|session)_storage'
  'B2|s|indexed-db-fn|indexed_db'
  'B2|s|html-document|HtmlDocument'
  'B2|s|storage-manager|StorageManager'
  'B2|s|idb-type|(^|[^A-Za-z0-9])(Idb|IDB)[A-Z]'
  'B2|s|gloo-storage|gloo[-_]storage'
  'B2|s|web-sys-storage-type|web_sys::Storage'
  "B3|s|web-sys-feature|[\"'](Storage|HtmlDocument|CacheStorage|StorageManager|CookieStore|Idb[A-Za-z]*)[\"']"
)

# check_file_list <基準ディレクトリ> <NUL 区切りの一覧>: 0 件・制御文字・シンボリックリンク・読めない／無いファイルは 2。
check_file_list() {
  local base="$1" list="$2" p n=0
  while IFS= read -r -d '' p; do
    case "${p}" in *[[:cntrl:]]*) return 2 ;; esac
    [ ! -L "${base}/${p}" ] || return 2
    [ -f "${base}/${p}" ] && [ -r "${base}/${p}" ] || return 2
    n=$((n + 1))
  done <"${list}"
  [ "${n}" -gt 0 ] || return 2
}

# scan_file <相対パス> <基準ディレクトリ>: 違反を「規則|行|パターン名」で出す。grep の異常（2 以上）は 2。
scan_file() {
  local rel="$1" f="$2/$1" spec rule mode name re fl rc ln
  for spec in "${RULES[@]}"; do
    IFS='|' read -r rule mode name re <<<"${spec}"
    if [ "${rule}" = B3 ]; then
      case "${rel}" in */Cargo.toml | Cargo.toml) ;; *) continue ;; esac
    fi
    fl=-aEn
    [ "${mode}" = i ] && fl=-aEni
    rc=0
    ln="$(grep "${fl}" -e "${re}" -- "${f}" 2>/dev/null | cut -d: -f1)" || rc=$?
    # パイプの失敗は pipefail で grep の終了コード（0 一致・1 なし・2 異常）になる。
    case "${rc}" in 0 | 1) ;; *) return 2 ;; esac
    [ -z "${ln}" ] || printf '%s\n' "${ln}" | sed -E "s/^(.*)\$/${rule}|\\1|${name}/"
  done
}

# scan_all: crates/ の全ファイルを走査し、違反の件数を出す（violation 行は標準エラー）。検査不能は 2 で止まる。
scan_all() {
  local list="${TMP_DIR}/list" out="${TMP_DIR}/out" p n=0 rule ln nm
  git -C "${ROOT_DIR}" ls-files -z --cached --others --exclude-standard -- crates/ >"${list}" 2>/dev/null || die2 "git ls-files failed"
  check_file_list "${ROOT_DIR}" "${list}" || die2 "unusable file list"
  : >"${out}"
  while IFS= read -r -d '' p; do
    scan_file "${p}" "${ROOT_DIR}" >"${TMP_DIR}/f.out" || die2 "scan failed"
    while IFS='|' read -r rule ln nm; do
      [ -n "${rule}" ] || continue
      printf '%s|%s|%s|%s\n' "${rule}" "${ln}" "${nm}" "${p}" >>"${out}"
    done <"${TMP_DIR}/f.out"
  done <"${list}"
  while IFS='|' read -r rule ln nm p; do
    [ -n "${rule}" ] || continue
    log "violation: ${rule} ${p}:${ln} [${nm}]"
    n=$((n + 1))
  done <"${out}"
  printf '%s\n' "${n}"
}

# expect_scan <ラベル> <ファイル名> <中身> <規則|パターン名|none>: fixture を scan_file にかけ、出る／何も出ないことを確かめる。
expect_scan() {
  local label="$1" name="$2" body="$3" want="$4" fx="${TMP_DIR}/fx" got
  rm -rf "${fx}"
  mkdir -p "${fx}" || die2 "cannot create selftest dir"
  printf '%s\n' "${body}" >"${fx}/${name}" || die2 "cannot write fixture (${label})"
  got="$(scan_file "${name}" "${fx}")" || { log "FAIL selftest ${label}: scan error"; exit 1; }
  if [ "${want}" = none ]; then
    [ -z "${got}" ] || { log "FAIL selftest ${label}: false positive"; exit 1; }
  else
    case "${got}" in *"${want}"*) ;; *) log "FAIL selftest ${label}: not detected (${want})"; exit 1 ;; esac
  fi
}

# expect_rc2 <ラベル> <コマンド...>: サブシェルで流し、終了コードが 2 になることを確かめる。
expect_rc2() {
  local label="$1" rc=0
  shift
  ("$@") >/dev/null 2>&1 || rc=$?
  [ "${rc}" -eq 2 ] || { log "FAIL selftest ${label}: not treated as cannot-inspect"; exit 1; }
}

selftest() {
  local fx="${TMP_DIR}/st" a b
  # 検出させる語は実行時に組み立てる（この script 自体が走査に当たらないようにする）。
  mkdir -p "${fx}" || die2 "cannot create selftest dir"
  # 陽性 B1（コメント・文字列・大文字小文字の違い）。
  expect_scan B1-local b1a.rs "// $(printf 'local')Storage.setItem" 'B1|1|local-storage'
  expect_scan B1-local-lc b1b.js "x = $(printf 'local')$(printf 'storage')" 'B1|1|local-storage'
  expect_scan B1-session b1c.html "<script>$(printf 'session')Storage.clear()</script>" 'B1|1|session-storage'
  expect_scan B1-cookie b1d.js "$(printf 'doc')ument . cookie = 1" 'B1|1|document-cookie'
  expect_scan B1-cookie-br b1e.js "$(printf 'doc')ument[\"cookie\"]" 'B1|1|document-cookie'
  expect_scan B1-idb b1f.js "webkit$(printf 'Indexed')DB.open()" 'B1|1|indexeddb'
  expect_scan B1-cookiestore b1g.js "$(printf 'cookie')Store.get()" 'B1|1|cookie-store'
  expect_scan B1-opendb b1h.js "$(printf 'open')Database()" 'B1|1|open-database'
  expect_scan B1-global b1i.js "$(printf 'global')Storage" 'B1|1|global-storage'
  expect_scan B1-nav b1j.js "$(printf 'navi')gator.storage.persist()" 'B1|1|navigator-storage'
  expect_scan B1-cachestorage b1k.js "$(printf 'Cache')Storage" 'B1|1|cache-storage'
  expect_scan B1-caches b1l.js "await $(printf 'cac')hes.open('x')" 'B1|1|caches-api'
  # 陽性 B2。
  a="$(printf 'local')_storage"
  b="$(printf 'Idb')Factory"
  expect_scan B2-fn b2a.rs "let s = window.${a}();" 'B2|1|web-sys-storage-fn'
  expect_scan B2-session-fn b2b.rs "w.$(printf 'session')_storage()" 'B2|1|web-sys-storage-fn'
  expect_scan B2-indexed b2c.rs "let f = w.$(printf 'indexed')_db();" 'B2|1|indexed-db-fn'
  expect_scan B2-htmldoc b2d.rs "use web_sys::$(printf 'Html')Document;" 'B2|1|html-document'
  expect_scan B2-manager b2e.rs "let m: $(printf 'Storage')Manager;" 'B2|1|storage-manager'
  expect_scan B2-idb-type b2f.rs "let f: ${b};" 'B2|1|idb-type'
  expect_scan B2-idb-upper b2g.rs "let f: $(printf 'IDB')Factory;" 'B2|1|idb-type'
  expect_scan B2-gloo b2h.rs "use $(printf 'gloo')_storage::LocalStorage;" 'B2|1|gloo-storage'
  expect_scan B2-gloo-dash b2i.toml "$(printf 'gloo')-storage = \"0.3\"" 'B2|1|gloo-storage'
  expect_scan B2-websys-type b2j.rs "let s: web_sys::$(printf 'Stor')age;" 'B2|1|web-sys-storage-type'
  # 陽性 B3（Cargo.toml だけ）と、他のファイル名では当たらないこと。
  mkdir -p "${fx}/x"
  printf 'features = ["%s"]\n' "$(printf 'Stor')age" >"${fx}/x/Cargo.toml"
  [ "$(scan_file x/Cargo.toml "${fx}")" = 'B3|1|web-sys-feature' ] || { log "FAIL selftest B3-cargo: not detected"; exit 1; }
  printf 'features = ["%s"]\n' "$(printf 'Idb')Factory" >"${fx}/x/Cargo.toml"
  case "$(scan_file x/Cargo.toml "${fx}")" in *'B3|1|web-sys-feature'*) ;; *) log "FAIL selftest B3-idb: not detected"; exit 1 ;; esac
  printf "features = ['%s']\n" "$(printf 'Stor')age" >"${fx}/x/Cargo.toml"
  [ "$(scan_file x/Cargo.toml "${fx}")" = 'B3|1|web-sys-feature' ] || { log "FAIL selftest B3-single-quote: not detected"; exit 1; }
  expect_scan B3-other-file notcargo.toml "features = [\"$(printf 'Stor')age\"]" none
  # 陽性: NUL を含むバイナリ（wasm 相当）。
  printf 'AB\0\0%s\0CD\n' "$(printf 'session')Storage" >"${fx}/asset.wasm"
  case "$(scan_file asset.wasm "${fx}")" in *'B1|1|session-storage'*) ;; *) log "FAIL selftest binary: not detected"; exit 1 ;; esac
  # 陰性（サーバー側の Set-Cookie・cookie_store・無関係な語）。
  expect_scan neg-set-cookie n1.rs 'headers.insert("Set-Cookie", v); fn set_cookie() {}' none
  expect_scan neg-cookie-store n2.rs 'use cookie_store::CookieJar;' none
  expect_scan neg-idbytes n3.rs 'let idbytes = [0u8; 4]; struct WebauthnStateStore;' none
  expect_scan neg-websys n4.rs '// web-sys への依存は持たない' none
  expect_scan neg-words n5.rs 'let storage = 1; let cache = 2; let cookie = 3; let caches = 4;' none
  expect_scan neg-valid n6.rs 'let ValidBytes = 1; let x = IDentity;' none
  # 検査不能（2）。
  mkdir -p "${fx}/l"
  printf 'x\n' >"${fx}/l/a.txt"
  ln -s a.txt "${fx}/l/link.txt" || die2 "cannot create symlink"
  printf 'l/link.txt\0' >"${fx}/link.list"
  expect_rc2 symlink check_file_list "${fx}" "${fx}/link.list"
  : >"${fx}/empty.list"
  expect_rc2 empty-list check_file_list "${fx}" "${fx}/empty.list"
  printf 'l/missing.txt\0' >"${fx}/miss.list"
  expect_rc2 missing-file check_file_list "${fx}" "${fx}/miss.list"
  printf 'l/a\nb.txt\0' >"${fx}/nl.list"
  expect_rc2 control-char check_file_list "${fx}" "${fx}/nl.list"
  log "selftest ok (B1-B3, negatives, cannot-inspect)"
}

main() {
  local c n
  reject_args "$(basename "$0")" "$@"
  for c in git grep sed cut mktemp rm mkdir; do
    require_cmd "${c}" || exit 2
  done
  cd "${ROOT_DIR}" 2>/dev/null || die2 "cannot enter repository root"
  [ -d "${ROOT_DIR}/crates" ] || die2 "crates/ not found"
  TMP_DIR="$(mktemp -d 2>/dev/null)" || die2 "cannot create work dir"
  trap cleanup_storage EXIT

  selftest
  n="$(scan_all)" || exit 2
  log "scan crates/: ${n}"
  if [ "${n}" -ne 0 ]; then
    log "FAIL: browser storage API reference in crates/ (PKEY-9)"
    exit 1
  fi
  log "ok: no browser storage API reference in crates/ (PKEY-9; heuristic scan, not a confirmation)"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
