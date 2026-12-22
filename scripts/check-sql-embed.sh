#!/usr/bin/env bash
# 契約の実装の SQL に、値を文字列として埋め込める口が無い（0 件）ことを走査で検査する（TASK-632 1/6・AUDB-44。AUDB-43 は移管済みで実行は組込み先）。
# 入口は `make sql-embed`（名前は暫定。人が決める）。`make check`（scripts/check.sh）からも呼ばれる。
# 発見的な走査で、人のレビュー（TASK-83）の代わりにならない（CG-2）。この repo の参照実装の合格は組込み先の合格に数えず、AUDB-43 を確定にしない（ACPT-7）。
# 検査を外す引数・環境変数・個別の除外・許可リストは作らない（DPOL-30〜32。理由つきの一覧は docs/records/task-632-sql-embed.md の 3/6 の節）。
#
# 前提（sqlx 0.9.1 の型の関門）: query 系と execute は `&'static str`・AssertSqlSafe・SqlStr しか受けない。実行時の文字列が SQL に届く口は規則の 4 つ。
# 依存の宣言は python3 3.11 以上（tomllib）で TOML として読む（無ければ検査不能で 2）。
# 範囲: `sqlx`・`sqlx-core`・`sqlx-postgres` に依存する crates/ の crate の全 *.rs（src・tests・benches。#[cfg(test)] も除かない）。足した crate も自動で入る。
# 前提の確かめ P0（外れたら 2）: Cargo.lock の sqlx が 1 件で 0.9.1・sqlx-core と sqlx-postgres は在れば全件 0.9.1、依存の行が default-features = false で macros を含まない。
# 規則（合否。コメントと文字列の中身を除いた「コード」に当てる。語の一覧は Claude の案で、人の確認を待つ）:
#   Q1 AssertSqlSafe / Q2 `.leak`・`::leak`（関数値で渡す形を含む）（'static への漏らし） / Q3 QueryBuilder・Separated / Q4 copy_in_raw・copy_out_raw・PgListener
# 終了コード: 0 合格 / 1 違反または自己試験の失敗 / 2 検査不能（対象 0・P0 の不成立・閉じないコメントや文字列・git や awk の失敗・制御文字のパス）。1 を優先。
# 出力は規則 ID・件数・相対パス:行・当たった語だけ（行の中身・絶対パスは出さない）。
# 限界: psql 経由の SQL（it-harness・dev-pg-check.sh・dev/）・マクロが作るコード・include!・#[path]・build.rs・依存先・組込み先の実装は見ない。BSD awk は未検証。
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

cleanup_sql() {
  [ -z "${TMP_DIR}" ] || rm -rf "${TMP_DIR}" 2>/dev/null || true
}

AWK_LEX="$(
  cat <<'AWK'
function emit(c, k) {
  if (k == "c") { CODE = CODE c; SK = SK c; CM = CM " " }
  else if (k == "s") { CODE = CODE c; SK = SK " "; CM = CM " " }
  else { CODE = CODE " "; SK = SK " "; CM = CM c }
}

# strip(line): CODE（コメントだけ空白）・SK（コメントと文字列の中身を空白）・CM（コメントだけ残す）を作る。状態は行をまたいで持つ。
function strip(line,   i, n, c, c2, n1, j, h, pc, pp, ok, e) {
  CODE = ""; SK = ""; CM = ""
  n = length(line); i = 1
  while (i <= n) {
    c = substr(line, i, 1)
    if (blk > 0) {
      c2 = substr(line, i, 2)
      if (c2 == "*/") { blk--; emit("*", "m"); emit("/", "m"); i += 2 }
      else if (c2 == "/*") { blk++; emit("/", "m"); emit("*", "m"); i += 2 }
      else { emit(c, "m"); i++ }
      continue
    }
    if (inraw) {
      if (c == "\"") {
        h = 0
        while (h < rawn && substr(line, i + 1 + h, 1) == "#") h++
        if (h == rawn) { inraw = 0; for (j = 0; j <= h; j++) emit(substr(line, i + j, 1), "s"); i += 1 + h }
        else { emit(c, "s"); i++ }
      } else { emit(c, "s"); i++ }
      continue
    }
    if (instr) {
      if (c == "\\") { emit(c, "s"); if (i < n) emit(substr(line, i + 1, 1), "s"); i += 2 }
      else if (c == "\"") { instr = 0; emit(c, "s"); i++ }
      else { emit(c, "s"); i++ }
      continue
    }
    c2 = substr(line, i, 2)
    if (c2 == "//") { while (i <= n) { emit(substr(line, i, 1), "m"); i++ }; break }
    if (c2 == "/*") { blk = 1; emit("/", "m"); emit("*", "m"); i += 2; continue }
    if (c == "\"") { instr = 1; emit(c, "s"); i++; continue }
    if (c == "r") {
      pc = (i > 1) ? substr(line, i - 1, 1) : ""
      pp = (i > 2) ? substr(line, i - 2, 1) : ""
      ok = (pc == "" || pc !~ /[A-Za-z0-9_]/ || ((pc == "b" || pc == "c") && (pp == "" || pp !~ /[A-Za-z0-9_]/)))
      if (ok) {
        j = i + 1; h = 0
        while (substr(line, j, 1) == "#") { h++; j++ }
        if (substr(line, j, 1) == "\"") {
          inraw = 1; rawn = h
          for (e = i; e <= j; e++) emit(substr(line, e, 1), "s")
          i = j + 1; continue
        }
      }
    }
    if (c == "'") {
      n1 = substr(line, i + 1, 1)
      if (n1 == "\\") {
        j = i + 3
        while (j <= n && substr(line, j, 1) != "'") j++
        if (j > n) j = n
        for (e = i; e <= j; e++) emit(substr(line, e, 1), "s")
        i = j + 1; continue
      }
      if (n1 != "" && substr(line, i + 2, 1) == "'") {
        for (e = i; e <= i + 2; e++) emit(substr(line, e, 1), "s")
        i += 3; continue
      }
      if (n1 != "" && index(PR, n1) == 0) {
        for (j = i + 2; j <= i + 5 && j <= n; j++) if (substr(line, j, 1) == "'") break
        if (j <= i + 5 && j <= n) {
          for (e = i; e <= j; e++) emit(substr(line, e, 1), "s")
          i = j + 1; continue
        }
      }
    }
    emit(c, "c"); i++
  }
}

AWK
)"

AWK_MAIN="$(
  cat <<'AWK'
function fin(   ) {
  if (PF != "" && (blk > 0 || instr || inraw)) print "ERR\t" PF "\tunclosed"
}
BEGIN { for (c = 32; c < 127; c++) PR = PR sprintf("%c", c) }
FNR == 1 { fin(); PF = FILENAME; blk = 0; instr = 0; inraw = 0; rawn = 0; LASTC = "" }
{
  strip($0)
  loc = FILENAME ":" FNR
  if (match(SK, /(^|[^A-Za-z0-9_])AssertSqlSafe([^A-Za-z0-9_]|$)/)) print "Q1\t" loc "\tAssertSqlSafe"
  if (match(SK, /(\.|::)[ \t]*(r#)?leak([^A-Za-z0-9_]|$)/)) print "Q2\t" loc "\tleak"
  else if (LASTC ~ /(\.|::)$/ && match(SK, /^[ \t]*(r#)?leak([^A-Za-z0-9_]|$)/)) print "Q2\t" loc "\tleak"
  if (match(SK, /(^|[^A-Za-z0-9_])QueryBuilder([^A-Za-z0-9_]|$)/)) print "Q3\t" loc "\tQueryBuilder"
  if (match(SK, /(^|[^A-Za-z0-9_])Separated([^A-Za-z0-9_]|$)/)) print "Q3\t" loc "\tSeparated"
  if (match(SK, /(^|[^A-Za-z0-9_])copy_in_raw([^A-Za-z0-9_]|$)/)) print "Q4\t" loc "\tcopy_in_raw"
  if (match(SK, /(^|[^A-Za-z0-9_])copy_out_raw([^A-Za-z0-9_]|$)/)) print "Q4\t" loc "\tcopy_out_raw"
  if (match(SK, /(^|[^A-Za-z0-9_])PgListener([^A-Za-z0-9_]|$)/)) print "Q4\t" loc "\tPgListener"
  # 行をまたぐ照合のため、直前までの「コード」の末尾 2 文字（空白・コメント・文字列の中身を除く）を持ち越す。
  t = SK; gsub(/[ \t]+$/, "", t)
  if (t != "") LASTC = (length(t) > 1) ? substr(t, length(t) - 1) : LASTC substr(t, 1, 1)
}
END { fin() }
AWK
)"
AWK_PROG="${AWK_LEX}
${AWK_MAIN}"

PY_TOML="$(
  cat <<'PY'
import sys, tomllib
SQLX = {"sqlx", "sqlx-core", "sqlx-postgres", "sqlx-macros", "sqlx-macros-core"}
d = tomllib.load(open(sys.argv[1], "rb"))
tabs = []
def deps_of(t):
    for k in ("dependencies", "dev-dependencies", "build-dependencies"):
        if isinstance(t.get(k), dict):
            tabs.append(t[k])
deps_of(d)
for tv in (d.get("target") or {}).values():
    if isinstance(tv, dict):
        deps_of(tv)
found = bad = nsqlx = 0
for t in tabs:
    for key, v in t.items():
        name = v.get("package", key) if isinstance(v, dict) else key
        if name not in SQLX:
            continue
        found += 1
        if name in ("sqlx-macros", "sqlx-macros-core"):
            bad += 1
        elif name in ("sqlx-core", "sqlx-postgres"):
            feats = v.get("features", []) if isinstance(v, dict) else []
            if (key != name or (isinstance(v, dict) and "workspace" in v)
                    or any("macros" in str(f) for f in feats)):
                bad += 1
        elif name == "sqlx":
            nsqlx += 1
            feats = v.get("features", []) if isinstance(v, dict) else []
            if (not isinstance(v, dict) or key != "sqlx" or "workspace" in v
                    or v.get("default-features", True) is not False
                    or any("macros" in str(f) for f in feats)):
                bad += 1
for vals in (d.get("features") or {}).values():
    for f in vals if isinstance(vals, list) else []:
        f = str(f)
        if f.startswith("dep:sqlx") or ("sqlx" in f and "macros" in f):
            bad += 1
if found == 0:
    print("none")
elif bad or nsqlx > 1:
    print("bad")
else:
    print("ok")
PY
)"

# inspect <root> <out>: root の木を走査し、規則の行を out に書く。戻り値 0 合格・1 違反・2 検査不能（理由は log）。
inspect() {
  local root="$1" out="$2" tl="${TMP_DIR}/tomls" fl="${TMP_DIR}/files" p d st ver nsx nbad ncrate=0 nq nerr
  local -a files=()
  : >"${out}"
  [ -d "${root}" ] || { log "error: no root"; return 2; }
  git -C "${root}" ls-files -z --cached --others --exclude-standard -- 'crates/*/Cargo.toml' >"${tl}" 2>/dev/null || { log "error: git ls-files failed"; return 2; }
  : >"${fl}"
  while IFS= read -r -d '' p; do
    case "${p}" in *[[:cntrl:]]*) log "error: control character in path"; return 2 ;; esac
    [ -f "${root}/${p}" ] && [ ! -L "${root}/${p}" ] && [ -r "${root}/${p}" ] || { log "error: unreadable ${p}"; return 2; }
    # sqlx 系への依存の宣言を TOML の構造として読む（複数行・単引用符・target・[features] の経由を含む）。見つけたら P0 の形を確かめる。
    st="$(python3 -I -c "${PY_TOML}" "${root}/${p}" 2>/dev/null)" || { log "error: cannot parse ${p}"; return 2; }
    case "${st}" in
      none) continue ;;
      ok) ;;
      *) log "P0 not satisfied: sqlx dependency form or features in ${p}"; return 2 ;;
    esac
    d="$(dirname "${p}")"
    ncrate=$((ncrate + 1))
    git -C "${root}" ls-files -z --cached --others --exclude-standard -- "${d}/" >>"${fl}" 2>/dev/null || { log "error: git ls-files failed"; return 2; }
  done <"${tl}"
  [ "${ncrate}" -gt 0 ] || { log "error: no crate depends on sqlx"; return 2; }
  ver="$(awk '/^name = "(sqlx|sqlx-core|sqlx-postgres)"$/ { n = $3; gsub(/"/, "", n); getline; v = $3; gsub(/"/, "", v); print n "|" v }' "${root}/Cargo.lock" 2>/dev/null)" || { log "error: cannot read Cargo.lock"; return 2; }
  nsx="$(printf '%s\n' "${ver}" | grep -c '^sqlx|' || true)"
  nbad="$(printf '%s\n' "${ver}" | grep -v '^$' | grep -vc '|0\.9\.1$' || true)"
  if [ "${nsx}" -ne 1 ] || [ "${nbad}" -ne 0 ]; then log "P0 not satisfied: Cargo.lock sqlx entries"; return 2; fi
  # BSD sort は -z を持たないので、NUL を改行に替えて通常の sort -u を使う（改行を含むパスは分割され、読めないパスとして 2 になる）。
  tr '\0' '\n' <"${fl}" | sort -u >"${fl}.s" || { log "error: sort failed"; return 2; }
  while IFS= read -r p; do
    case "${p}" in *[[:cntrl:]]*) log "error: control character in path"; return 2 ;; esac
    case "${p}" in *.rs) ;; *) continue ;; esac
    [ -f "${root}/${p}" ] && [ ! -L "${root}/${p}" ] && [ -r "${root}/${p}" ] || { log "error: unreadable ${p}"; return 2; }
    files+=("${p}")
  done <"${fl}.s"
  [ "${#files[@]}" -gt 0 ] || { log "error: no .rs files in scope"; return 2; }
  (cd "${root}" && awk "${AWK_PROG}" "${files[@]}") >"${out}" 2>/dev/null || { log "error: awk failed"; return 2; }
  nerr="$(awk -F'\t' '$1 == "ERR"' "${out}" | grep -c . || true)"
  if [ "${nerr}" -gt 0 ]; then
    awk -F'\t' '$1 == "ERR" { print "error: unclosed comment or string in " $2 }' "${out}" >&2
    return 2
  fi
  nq="$(grep -c . "${out}" || true)"
  [ "${nq}" -eq 0 ] || return 1
  return 0
}

# mk_tree <dir> <rs の中身> [lock の版] [sqlx の行]: 自己試験の木を作る。
mk_tree() {
  local d="$1" body="$2" ver="${3:-0.9.1}" dep="${4:-}" lockx="${5:-}"
  [ -n "${dep}" ] || dep='sqlx = { version = "=0.9.1", default-features = false, features = ["postgres"] }'
  rm -rf "${d}"
  mkdir -p "${d}/crates/a/src" || die2 "cannot create selftest tree"
  printf '[package]\nname = "a"\n[dependencies]\n%s\n' "${dep}" >"${d}/crates/a/Cargo.toml"
  printf '%s\n' "${body}" >"${d}/crates/a/src/lib.rs"
  printf '[[package]]\nname = "sqlx"\nversion = "%s"\n' "${ver}" >"${d}/Cargo.lock"
  [ -z "${lockx}" ] || printf '%s\n' "${lockx}" >>"${d}/Cargo.lock"
  git -C "${d}" init -q >/dev/null 2>&1 || die2 "git init failed"
}

# st <ラベル> <期待の戻り値> <期待の規則|-> <rs の中身> [版] [sqlx の行]
st() {
  local label="$1" want="$2" rule="$3" body="$4" rc=0 d="${TMP_DIR}/st" o="${TMP_DIR}/st.out"
  mk_tree "${d}" "${body}" "${5:-0.9.1}" "${6:-}" "${7:-}"
  inspect "${d}" "${o}" 2>/dev/null || rc=$?
  [ "${rc}" -eq "${want}" ] || { log "FAIL selftest ${label}: expected ${want}, got ${rc}"; exit 1; }
  if [ "${rule}" != - ]; then
    grep -q "^${rule}"$'\t' "${o}" || { log "FAIL selftest ${label}: ${rule} not reported"; exit 1; }
  fi
}

selftest() {
  local a="Assert""SqlSafe" q="Query""Builder" l="le""ak" c="copy_in""_raw" ok='let r = sqlx::query("select 1");'
  st clean 0 - "${ok}"
  st Q1 1 Q1 "let r = sqlx::query(${a}(format!(\"x\")));"
  st Q2 1 Q2 "let s: &'static str = Box::${l}(x);"
  st Q2-method 1 Q2 "let s = x.${l}();"
  st Q2-fnvalue 1 Q2 "let v = it.map(String::${l});"
  st Q2-fnvalue-eol 1 Q2 "let v = it.map(Box::${l}"
  st Q3 1 Q3 "let mut b = ${q}::new(\"x\");"
  st Q3-separated 1 Q3 "let s: Separated<'_, '_, Pg, &str>;"
  st Q4 1 Q4 "conn.${c}(\"COPY\");"
  st Q4-listener 1 Q4 "let l = Pg""Listener::connect();"
  st neg-comment 0 - "// ${a} ${q} Box::${l}()
/* ${c} */
${ok}"
  st neg-string 0 - "let m = \"${a} ${q}\"; let r = r#\"Box::${l}()\"#;"
  st neg-ident 0 - "let my${a}x = 1; let ${l} = 2;"
  st neg-ident-suffix 0 - "let a = x.${l}ed; let b = x.${l}_all();"
  st P0-version 2 - "${ok}" 0.9.2
  st P0-macros 2 - "${ok}" 0.9.1 'sqlx = { version = "=0.9.1", default-features = false, features = ["macros"] }'
  st P0-defaults 2 - "${ok}" 0.9.1 'sqlx = { version = "=0.9.1" }'
  st P0-workspace 2 - "${ok}" 0.9.1 'sqlx.workspace = true'
  st Q2-multiline 1 Q2 "let s: &'static str = Box::
    ${l}(x);"
  st Q2-multiline-comment 1 Q2 "let s = x.
    // note
    ${l}();"
  st Q2-dot-eol 1 Q2 "let s = x
    .${l}();"
  st P0-multiline-macros 2 - "${ok}" 0.9.1 'sqlx = { version = "=0.9.1", default-features = false, features = [
  "postgres",
  "macros",
] }'
  st P0-single-quote 2 - "${ok}" 0.9.1 "sqlx = { version = '=0.9.1', features = ['postgres'] }"
  st P0-table-form 2 - "${ok}" 0.9.1 '[dependencies.sqlx]
version = "=0.9.1"
features = ["macros"]'
  st P0-features-section 2 - "${ok}" 0.9.1 'sqlx = { version = "=0.9.1", default-features = false }
[features]
m = ["sqlx/macros"]'
  st P0-features-optional 2 - "${ok}" 0.9.1 'sqlx = { version = "=0.9.1", default-features = false }
[features]
m = ["sqlx?/macros"]'
  st P0-sqlx-macros-dep 2 - "${ok}" 0.9.1 'sqlx = { version = "=0.9.1", default-features = false }
sqlx-macros = "0.9.1"'
  st sqlx-core-in-scope 1 Q1 "let r = ${a}(x);" 0.9.1 'sqlx-core = "0.9.1"'
  st Q2-raw-ident 1 Q2 "let v = it.map(String::r#${l});"
  st Q2-raw-ident-method 1 Q2 "let s = x.r#${l}();"
  st Q2-raw-ident-eol 1 Q2 "let s = x.
    r#${l}();"
  st P0-core-version 2 - "${ok}" 0.9.1 'sqlx-core = "0.9.1"' '[[package]]
name = "sqlx-core"
version = "0.8.0"'
  st P0-postgres-version 2 - "${ok}" 0.9.1 'sqlx-postgres = "0.9.1"' '[[package]]
name = "sqlx-postgres"
version = "0.8.0"'
  st core-ok 0 - "${ok}" 0.9.1 'sqlx-core = "0.9.1"' '[[package]]
name = "sqlx-core"
version = "0.9.1"'
  st P0-core-macros 2 - "${ok}" 0.9.1 'sqlx-core = { version = "0.9.1", features = ["macros"] }'
  st unclosed 2 - '/* never closed'
  st unclosed-str 2 - 'let s = "never closed;'
  # 対象 0（sqlx に依存する crate が無い／ .rs が無い）。
  mk_tree "${TMP_DIR}/st" "${ok}" 0.9.1 'serde = "1"'
  [ "$(inspect "${TMP_DIR}/st" "${TMP_DIR}/st.out" >/dev/null 2>&1; echo $?)" -eq 2 ] || { log "FAIL selftest no-crate: not 2"; exit 1; }
  mk_tree "${TMP_DIR}/st" "${ok}"
  rm -f "${TMP_DIR}/st/crates/a/src/lib.rs"
  [ "$(inspect "${TMP_DIR}/st" "${TMP_DIR}/st.out" >/dev/null 2>&1; echo $?)" -eq 2 ] || { log "FAIL selftest no-rs: not 2"; exit 1; }
  log "selftest ok (Q1-Q4, negatives, P0, cannot-inspect)"
}

main() {
  local c rc=0 out
  reject_args "$(basename "$0")" "$@"
  for c in git awk mktemp sort grep dirname python3 tr; do
    require_cmd "${c}" || exit 2
  done
  cd "${ROOT_DIR}" 2>/dev/null || die2 "cannot enter repository root"
  TMP_DIR="$(mktemp -d 2>/dev/null)" || die2 "cannot create work dir"
  trap cleanup_sql EXIT
  selftest
  out="${TMP_DIR}/scan.out"
  inspect "${ROOT_DIR}" "${out}" || rc=$?
  if [ "${rc}" -eq 2 ]; then
    exit 2
  fi
  awk -F'\t' '{ print "violation: " $1 " " $2 " [" $3 "]" }' "${out}" >&2
  log "scan: Q1=$(grep -c '^Q1' "${out}" || true) Q2=$(grep -c '^Q2' "${out}" || true) Q3=$(grep -c '^Q3' "${out}" || true) Q4=$(grep -c '^Q4' "${out}" || true)"
  if [ "${rc}" -ne 0 ]; then
    log "FAIL: value-embedding path into SQL (AUDB-44)"
    exit 1
  fi
  log "ok: no value-embedding path into SQL (AUDB-44; heuristic scan, not a confirmation of AUDB-43)"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
