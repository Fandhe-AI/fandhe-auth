#!/usr/bin/env bash
# RP 向け・共有型・frontend の crate のソースに、DB の表への書き込み（SQL の書き込み・DDL）とストレージ契約の名指しが無い（0 件）ことを
# 走査で検査する（TASK-663 (3/4)・DPOL-7・LIB-16。記録は docs/records/task-663-db-deps.md の 3/4）。
# 対象（gate）: check-db-deps.sh の区分（dpol7_class）が gate の crate。今は client・rp-stub、types・frontend は足されたら効く。
# 規則: W1 SQL の書き込み・DDL（表の名前は問わない。表は組込み先が持つため）/ W2 ストレージ契約（db_contract・core の pub trait の名前）の名指し /
#   W3a *.sql ファイル・W3b 同じ行の include 系マクロと .sql。生の行を走査し、コメント・文字列も除かない（厳しい側）。
# 実行のたびに自己試験（陽性・陰性・検査不能の対照）を先に流す。出力は規則 ID・件数・相対パス:行・パターン名だけ（行の中身は出さない）。
# 限界: 行をまたぐ文・concat!／マクロ／クエリビルダーが作る SQL・実行時に読む SQL・依存先の crate の中の書き込み（依存は db-deps）・
#   FFI・#[path]・組込み先の最終バイナリ・crates/trial-deps/fuzz は見ない。発見的な走査で、人のレビュー（TASK-83）の代わりにならず、DPOL-7 を確定にしない。
# 検査を外す引数・環境変数は作らない（DPOL-30〜32）。呼び出し元: `make db-writes`（名前は暫定。CI へは scripts/check.sh（`make check`・check ジョブ）から呼ばれる）。
#
# 終了コード: 0 合格 / 1 違反または自己試験の異常 / 2 検査不能（fail-closed）。
set -euo pipefail
unset CDPATH
export LC_ALL=C
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# lib.sh（log・reject_args・require_cmd・ROOT_DIR）と dpol7_class を借りる（直接起動でなければ本体は走らない）。
# shellcheck source=./check-db-deps.sh
source "${DIR}/check-db-deps.sh"

# gate の名前（check-db-deps.sh の dpol7_class と一致することを起動時に確かめる）。
GATES=(fandhe-auth-client fandhe-auth-rp-stub fandhe-auth-types fandhe-auth-frontend)
# 名前から導いて取り違えを検知する、4 種類の表（本人・passkey・認証セッション・失効）に当たる契約の trait。
MUST_TRAITS=(PrincipalStore CredentialStore SessionStore RevocationStore)
TMP_DIR=""
NAMES_FILE=""

die2() {
  log "error: $1; cannot inspect"
  exit 2
}

cleanup_writes() {
  [ -z "${TMP_DIR}" ] || rm -rf "${TMP_DIR}" 2>/dev/null || true
}

# list_members <Cargo.toml>: workspace の members の "crates/<dir>" を 1 行ずつ出す。想定外の形・閉じない・0 件は 2。
list_members() {
  local out
  out="$(awk '
    BEGIN { st = 0; n = 0 }
    st == 0 && /^members[[:space:]]*=[[:space:]]*\[[[:space:]]*$/ { st = 1; next }
    st == 0 && /^members[[:space:]]*=/ { print "BAD"; next }
    st == 1 {
      s = $0; sub(/[[:space:]]*#.*$/, "", s); gsub(/^[[:space:]]+|[[:space:]]+$/, "", s)
      if (s == "") next
      if (s == "]") { st = 2; next }
      if (s ~ /^"crates\/[a-z0-9-]+",?$/) { gsub(/[",]/, "", s); print s; n++ } else print "BAD"
    }
    END { if (st != 2) print "BAD"; if (n == 0) print "BAD" }
  ' "$1" 2>/dev/null)" || return 2
  case "${out}" in *BAD*) return 2 ;; "") return 2 ;; esac
  printf '%s\n' "${out}"
}

# package_name <Cargo.toml>: [package] の name を出す。無い・読めない形は 2。
package_name() {
  local n
  n="$(awk '
    /^\[/ { inpkg = ($0 ~ /^\[package\][[:space:]]*$/); next }
    inpkg && /^name[[:space:]]*=[[:space:]]*"[a-z0-9-]+"[[:space:]]*$/ { s = $0; sub(/^[^"]*"/, "", s); sub(/".*$/, "", s); print s; exit }
  ' "$1" 2>/dev/null)" || return 2
  [ -n "${n}" ] || return 2
  printf '%s\n' "${n}"
}

# derive_traits <core の src ディレクトリ>: ストレージ契約の pub trait の名前を 1 行ずつ出す。無い・0 件・必須の名前が欠ければ 2。
derive_traits() {
  local src="$1" files=() f out t nl=$'\n'
  [ -f "${src}/db_contract.rs" ] || return 2
  files=("${src}/db_contract.rs")
  if [ -d "${src}/db_contract" ]; then
    for f in "${src}"/db_contract/*.rs; do [ -f "${f}" ] && files+=("${f}"); done
  fi
  out="$(grep -hE '^[[:space:]]*pub[[:space:]]+trait[[:space:]]+[A-Za-z_][A-Za-z0-9_]*' "${files[@]}" 2>/dev/null |
    sed -E 's/^[[:space:]]*pub[[:space:]]+trait[[:space:]]+([A-Za-z_][A-Za-z0-9_]*).*$/\1/' | sort -u)" || true
  [ -n "${out}" ] || return 2
  for t in ${MUST_TRAITS[@]+"${MUST_TRAITS[@]}"}; do
    # パイプで grep -q に流さない（先に終わると書き手が Broken pipe になり、pipefail で判定が化ける。#7537）。
    case "${nl}${out}${nl}" in *"${nl}${t}${nl}"*) ;; *) return 2 ;; esac
  done
  printf '%s\n' "${out}"
}

# check_file_list <基準ディレクトリ> <NUL 区切りの一覧>: 制御文字・シンボリックリンク・読めない／無いファイル・*.rs が 0 件は 2。
check_file_list() {
  local base="$1" list="$2" p nrs=0
  while IFS= read -r -d '' p; do
    case "${p}" in *[[:cntrl:]]*) return 2 ;; esac
    [ ! -L "${base}/${p}" ] || return 2
    [ -f "${base}/${p}" ] && [ -r "${base}/${p}" ] || return 2
    case "${p}" in *.rs) nrs=$((nrs + 1)) ;; esac
  done <"${list}"
  [ "${nrs}" -gt 0 ] || return 2
}

# scan_file <相対パス> <基準ディレクトリ>: 違反を「規則|行|名前」で出す（W1・W2・W3b。W3a は呼び出し側）。
scan_file() {
  local rel="$1" base="$2" f
  f="${base}/${rel}"
  case "${rel}" in *.rs) ;; *) return 0 ;; esac
  awk '
    function chk(re, name) { if (l ~ re) print "W1|" NR "|" name }
    {
      l = tolower($0)
      chk("(^|[^a-z0-9_])insert[[:space:]]+into([^a-z0-9_]|$)", "insert-into")
      chk("(^|[^a-z0-9_])insert[[:space:]]+or[[:space:]]+(replace|ignore|abort|fail|rollback)", "insert-or")
      chk("(^|[^a-z0-9_])delete[[:space:]]+from([^a-z0-9_]|$)", "delete-from")
      chk("(^|[^a-z0-9_])update[[:space:]]+[a-z_\".][a-z0-9_.\"]*[[:space:]]+set([^a-z0-9_]|$)", "update-set")
      chk("(^|[^a-z0-9_])merge[[:space:]]+into([^a-z0-9_]|$)", "merge-into")
      chk("(^|[^a-z0-9_])replace[[:space:]]+into([^a-z0-9_]|$)", "replace-into")
      chk("(^|[^a-z0-9_])on[[:space:]]+conflict[[:space:]]*(\\(|do[[:space:]])", "on-conflict")
      chk("(^|[^a-z0-9_])copy[[:space:]]+[a-z_\"][a-z0-9_.\"]*[[:space:]]*(\\([^)]*\\))?[[:space:]]+from[[:space:]]+(stdin|program)", "copy-from")
      chk("(^|[^a-z0-9_])(create|alter|drop)[[:space:]]+((temp|temporary|unlogged)[[:space:]]+)?table([^a-z0-9_]|$)", "ddl-table")
      chk("(^|[^a-z0-9_])truncate[[:space:]]+table([^a-z0-9_]|$)", "truncate-table")
      chk("(^|[^a-z0-9_])upsert([^a-z0-9_]|$)", "upsert")
      chk("(^|[^a-z0-9_])truncate[[:space:]]+[a-z_\"]", "truncate")
      if (l ~ /(^|[^a-z0-9_])include(_str|_bytes)?!/ && l ~ /\.sql/) print "W3b|" NR "|include-sql"
    }
  ' "${f}" 2>/dev/null || return 2
  local hits rc
  rc=0
  hits="$(grep -nwFf "${NAMES_FILE}" -- "${f}" 2>/dev/null)" || rc=$?
  case "${rc}" in 0) ;; 1) return 0 ;; *) return 2 ;; esac
  printf '%s\n' "${hits}" | sed -E 's/^([0-9]+):.*$/W2|\1|contract-name/' || return 2
}

# scan_crate <crate 名> <ディレクトリ名>: 件数を出す（violation 行は標準エラー）。検査不能は 2 で止まる。
scan_crate() {
  local pkg="$1" dir="$2" list="${TMP_DIR}/list.$2" out="${TMP_DIR}/out.$2" p n=0 line rule ln nm
  git -C "${ROOT_DIR}" ls-files -z --cached --others --exclude-standard -- "crates/${dir}/" >"${list}" 2>/dev/null || die2 "git ls-files failed (${pkg})"
  check_file_list "${ROOT_DIR}" "${list}" || die2 "unusable file list (${pkg})"
  : >"${out}"
  while IFS= read -r -d '' p; do
    case "${p}" in *.[sS][qQ][lL]) printf 'W3a|0|sql-file|%s\n' "${p}" >>"${out}" ;; esac
    scan_file "${p}" "${ROOT_DIR}" >"${TMP_DIR}/f.out" || die2 "scan failed (${pkg})"
    while IFS= read -r line; do
      [ -n "${line}" ] || continue
      printf '%s|%s\n' "${line}" "${p}" >>"${out}"
    done <"${TMP_DIR}/f.out"
  done <"${list}"
  while IFS='|' read -r rule ln nm p; do
    [ -n "${rule}" ] || continue
    if [ "${rule}" = W3a ]; then
      log "violation: ${pkg} ${rule} ${p} [${nm}]"
    else
      log "violation: ${pkg} ${rule} ${p}:${ln} [${nm}]"
    fi
    n=$((n + 1))
  done <"${out}"
  printf '%s\n' "${n}"
}

# expect_scan <ラベル> <ファイル名> <中身> <規則|none>: fixture を scan_file にかけ、規則が出る／何も出ないことを確かめる。
expect_scan() {
  local label="$1" name="$2" body="$3" want="$4" fx="${TMP_DIR}/fx" got
  mkdir -p "${fx}" || die2 "cannot create selftest dir"
  printf '%s\n' "${body}" >"${fx}/${name}" || die2 "cannot write fixture (${label})"
  got="$(scan_file "${name}" "${fx}")" || { log "FAIL selftest ${label}: scan error"; exit 1; }
  if [ "${want}" = none ]; then
    [ -z "${got}" ] || { log "FAIL selftest ${label}: false positive"; exit 1; }
  else
    case "${got}" in *"${want}|"*) ;; *) log "FAIL selftest ${label}: not detected (${want})"; exit 1 ;; esac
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
  local fx="${TMP_DIR}/st" i=0 s
  mkdir -p "${fx}" || die2 "cannot create selftest dir"
  # 陽性 W1（大文字・小文字）。
  # shellcheck disable=SC2016 # SQL の $1 は展開しない
  for s in \
    'const Q: &str = "INSERT INTO t (a) VALUES ($1)";' 'const Q: &str = "DELETE FROM t";' \
    'const Q: &str = "UPDATE t SET a = 1";' 'const Q: &str = "INSERT INTO t VALUES (1) ON CONFLICT (a) DO NOTHING";' \
    'const Q: &str = "MERGE INTO t USING s";' 'const Q: &str = "REPLACE INTO t VALUES (1)";' \
    'const Q: &str = "COPY t FROM STDIN";' 'const Q: &str = "CREATE TABLE IF NOT EXISTS t (a int)";' \
    'const Q: &str = "DROP TABLE t";' 'const Q: &str = "TRUNCATE TABLE t";' 'const Q: &str = "TRUNCATE t";' \
    'const Q: &str = "truncate t";' 'const Q: &str = "truncate table t";' 'const Q: &str = "Truncate t";' \
    '// UPSERT the row' '// upsert the row' '// Upsert the row' 'const Q: &str = "insert into t values (1)";' 'const Q: &str = "delete from t";' \
    'const Q: &str = "update t set a = 1";' 'const Q: &str = "ALTER TABLE t ADD COLUMN b int";'; do
    i=$((i + 1))
    expect_scan "W1-pos${i}" "w1_${i}.rs" "${s}" 'W1'
  done
  # 陽性 W2・W3b。
  expect_scan W2-use w2a.rs 'use fandhe_auth_core::db_contract::SessionStore;' 'W2'
  expect_scan W2-impl w2b.rs 'impl CredentialStore for X {}' 'W2'
  expect_scan W3b-str w3b.rs 'const Q: &str = include_str!("q.sql");' 'W3b'
  # 陰性。
  expect_scan neg-map n1.rs 'payload.insert("iss".into(), v);' none
  expect_scan neg-set n2.rs 'seen.insert(j);' none
  expect_scan neg-trunc n3.rs 's.truncate(3);' none
  expect_scan neg-fn n4.rs 'delete_from_cache(); merge_into(a); fn update_sign_count() {}' none
  expect_scan neg-ident n5.rs 'struct MySessionStoreLike; let credential_store = 1;' none
  expect_scan neg-word n6.rs 'let s = "update"; // 更新の日本語のコメント' none
  # 検査不能（2）。
  mkdir -p "${fx}/core/db_contract" "${fx}/emptycore" "${fx}/nol" || die2 "cannot create selftest dir"
  printf 'pub trait Other {}\n' >"${fx}/core/db_contract.rs"
  expect_rc2 trait-missing-must derive_traits "${fx}/core"
  expect_rc2 trait-none derive_traits "${fx}/emptycore"
  printf 'members = ["crates/a/*"]\n' >"${fx}/m1.toml"
  expect_rc2 members-inline list_members "${fx}/m1.toml"
  printf 'members = [\n  "crates/*",\n]\n' >"${fx}/m2.toml"
  expect_rc2 members-glob list_members "${fx}/m2.toml"
  printf 'members = [\n  "crates/a",\n' >"${fx}/m3.toml"
  expect_rc2 members-unclosed list_members "${fx}/m3.toml"
  expect_rc2 class-unlisted require_class fandhe-auth-unlisted
  printf 'x\n' >"${fx}/nol/a.txt"
  printf 'nol/a.txt\0' >"${fx}/nol.list"
  expect_rc2 no-rs check_file_list "${fx}" "${fx}/nol.list"
  printf 'a\n' >"${fx}/nl.rs"
  printf 'x\ny.rs\0' >"${fx}/nl.list"
  expect_rc2 newline-path check_file_list "${fx}" "${fx}/nl.list"
  ln -s nl.rs "${fx}/link.rs" || die2 "cannot create symlink"
  printf 'link.rs\0' >"${fx}/link.list"
  expect_rc2 symlink check_file_list "${fx}" "${fx}/link.list"
  # 実物の陽性（読み取りのみ。合否の対象ではない）。
  if [ -d "${ROOT_DIR}/crates/adapter-pg/src" ]; then
    if ! grep -rqiE 'insert[[:space:]]+into|update[[:space:]]+[a-z_]+[[:space:]]+set' "${ROOT_DIR}/crates/adapter-pg/src" 2>/dev/null; then
      log "FAIL selftest real: no positive in reference implementation"
      exit 1
    fi
    local nreal=0 p
    local sr
    while IFS= read -r -d '' p; do
      [ -f "${p}" ] || continue
      sr="$(scan_file "${p#"${ROOT_DIR}/"}" "${ROOT_DIR}")" || { log "FAIL selftest real: scan error"; exit 1; }
      [ -z "${sr}" ] || nreal=$((nreal + 1))
    done < <(find "${ROOT_DIR}/crates/adapter-pg/src" -type f -name '*.rs' -print0)
    [ "${nreal}" -gt 0 ] || { log "FAIL selftest real: scan finds nothing in reference implementation"; exit 1; }
  else
    log "selftest real: skip (adapter-pg absent)"
  fi
  log "selftest ok (W1-W3, negatives, cannot-inspect)"
}

main() {
  local c mlist m cls name dir g total=0 inspected=0 n map found
  reject_args "$(basename "$0")" "$@"
  for c in git awk grep sed sort mktemp rm mkdir; do
    require_cmd "${c}" || exit 2
  done
  cd "${ROOT_DIR}" 2>/dev/null || die2 "cannot enter repository root"
  TMP_DIR="$(mktemp -d 2>/dev/null)" || die2 "cannot create work dir"
  trap cleanup_writes EXIT
  NAMES_FILE="${TMP_DIR}/names"

  # gate の名前は check-db-deps.sh の区分と一致していなければならない。
  for g in "${GATES[@]}"; do
    [ "$(dpol7_class "${g}" 2>/dev/null || true)" = gate ] || die2 "gate table out of sync (${g})"
  done
  derive_traits "${ROOT_DIR}/crates/core/src" >"${TMP_DIR}/traits" || die2 "cannot derive storage contract traits"
  { printf 'db_contract\n'; cat "${TMP_DIR}/traits"; } >"${NAMES_FILE}"

  selftest

  mlist="$(list_members "${ROOT_DIR}/Cargo.toml")" || die2 "cannot list workspace members"
  map="${TMP_DIR}/map"
  : >"${map}"
  while IFS= read -r m; do
    dir="${m#crates/}"
    [ -f "${ROOT_DIR}/${m}/Cargo.toml" ] || die2 "member manifest missing (${dir})"
    name="$(package_name "${ROOT_DIR}/${m}/Cargo.toml")" || die2 "cannot read package name (${dir})"
    require_class "${name}"
    cls="$(dpol7_class "${name}")"
    if [ "${cls}" = gate ]; then
      printf '%s|%s\n' "${name}" "${dir}" >>"${map}"
    fi
  done <<EOF
${mlist}
EOF
  grep -q '^fandhe-auth-client|' "${map}" || die2 "fandhe-auth-client not in workspace"
  while IFS='|' read -r name dir; do
    found=0
    for g in "${GATES[@]}"; do [ "${g}" = "${name}" ] && found=1; done
    [ "${found}" -eq 1 ] || die2 "gate crate not in script table (${name})"
  done <"${map}"

  for g in "${GATES[@]}"; do
    dir="$(awk -F'|' -v n="${g}" '$1 == n { print $2 }' "${map}")"
    if [ -z "${dir}" ]; then
      log "scan ${g}: not present (not inspected)"
      continue
    fi
    n="$(scan_crate "${g}" "${dir}")" || exit 2
    inspected=$((inspected + 1))
    log "scan ${g}: ${n}"
    total=$((total + n))
  done
  [ "${inspected}" -gt 0 ] || die2 "no gate crate inspected"
  if [ "${total}" -ne 0 ]; then
    log "FAIL: table write or storage contract reference in DPOL-7 crates (DPOL-7)"
    exit 1
  fi
  log "ok: no table write or storage contract reference in DPOL-7 crates (DPOL-7)"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
