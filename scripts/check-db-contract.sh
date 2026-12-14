#!/usr/bin/env bash
# 契約テストの本体に DB 固有の語が 0 件であることを数える（TASK-584 (6/8)・AUDB-3・AUDB-81）。
# 発見的な走査で、人のレビュー（TASK-83）の代わりにならない。合格を AUDB-3 の確定の根拠にしない（CG-2・ACPT-7）。
# 検査を外す引数・環境変数・個別ファイルの除外・例外の許可リストは作らない（DPOL-30〜32）。
#
# 範囲（AUDB-81 の定義。AUDB-81 は検討中で、最終の決定と記録は TASK-798〔人〕。この走査はその充足・確定を主張しない）:
#   含める: `git ls-files --cached --others --exclude-standard -- crates/db-tests/` の *.rs の全部（src/ と tests/。足したファイルも自動で入る）。
#   除く: (1) コメント（doc コメントを含む）と (2) `#[cfg(test)]` の項目の 2 つだけ。
# 規則:
#   W1（合否）: 範囲の中の語。FOR UPDATE・SKIP LOCKED・ON CONFLICT・RETURNING・pg_・sqlx・postgres・`SELECT `・`INSERT `・`UPDATE `・`DELETE `・BEGIN
#       （大文字小文字を区別する部分一致）、sqlstate（大文字小文字を問わない）、引用符で囲んだ 5 文字 [0-9A-Z] で数字を含むもの（SQLSTATE のコード）。
#   X1・X2（参考。合否に数えない）: 除いたコメント・`#[cfg(test)]` の項目に出た同じ語の件数。
# 終了コード: 0 = W1 が 0 件で検査不能も無い。1 = W1 が 1 件以上・自己試験の失敗。
#   2 = 検査不能（括弧・コメント・文字列の不対応・対象 0 件・crates/db-tests/src/contract.rs が無い・git や awk の失敗・制御文字や通常でないパス）。
#   1 と 2 が両方あるときは 1 を優先する。
# 限界: `#[cfg(test)]` の除外は、行頭の属性で、項目の終わりの `}`／`;` が行の最後にある形だけ（それ以外は範囲に数える）。
#   `#[cfg(any(test, ..))]`・`#![cfg(test)]`・tests/ の全体・`mod x;` で分けたファイルは除外しない。
#   行をまたぐ語・文字列の連結・concat!・マクロが作る語・Unicode エスケープ・小文字の SQL・引用符の無い SQLSTATE のコードは見えない。BSD awk は未検証。
# 出力は規則 ID・件数・相対パス:行・当たった語だけ（ソースの行の中身・絶対パスは出さない）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

reject_args "$(basename "$0")" "$@"
export LC_ALL=C

for c in git awk mktemp sort find; do
  require_cmd "${c}" || exit 2
done

TARGET_DIR='crates/db-tests/'
SENTINEL='crates/db-tests/src/contract.rs'
TMP_DIR="$(mktemp -d)" || exit 2
trap 'rm -rf -- "${TMP_DIR}"' EXIT

AWK_PROG="$(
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

# hits(text, tag, loc): 語の一覧と SQLSTATE のコードに当たったものを「tag \t loc \t 語」で出す。
function hits(text, tag, loc,   k, t, rest, m, s, has) {
  if (text !~ /[A-Za-z_"]/) return
  for (k = 1; k <= NW; k++)
    if (index(text, WORDS[k]) > 0) print tag "\t" loc "\t" WLABEL[k]
  if (index(tolower(text), "sqlstate") > 0) print tag "\t" loc "\tsqlstate"
  rest = text
  while (match(rest, /"[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z][\\]?"/)) {
    s = substr(rest, RSTART + 1, 5)
    if (s ~ /[0-9]/) print tag "\t" loc "\tsqlstate-code"
    rest = substr(rest, RSTART + 1)
  }
}

# fin(j, k): 行 j の列 k より後ろが空白だけなら ENDL = j を置いて 1 を返す。
function fin(j, k) {
  if (substr(AS[j], k + 1) ~ /^[ \t]*$/) { ENDL = j; return 1 }
  return 0
}

# find_end(i, col): 行 i の列 col から、項目の終わり（深さ 0 の最初の { に対応する } か、{ の前の深さ 0 の ;）を探す。
function find_end(i, col,   j, s, k, n, c, d, bo) {
  d = 0; bo = 0
  for (j = i; j <= NL; j++) {
    s = AS[j]; n = length(s); k = (j == i) ? col : 1
    for (; k <= n; k++) {
      c = substr(s, k, 1)
      if (c == "{" || c == "(" || c == "[") { if (c == "{" && d == 0) bo = 1; d++ }
      else if (c == "}" || c == ")" || c == "]") {
        d--
        if (d < 0) return 0
        if (d == 0 && c == "}" && bo) return fin(j, k)
      } else if (c == ";" && d == 0 && !bo) return fin(j, k)
    }
  }
  return 0
}

function finish(f,   i, t, o1, c1, o2, c2, o3, c3, j, loc) {
  if (blk > 0 || instr || inraw) { print "ERR\t" f "\tunclosed"; return }
  o1 = c1 = o2 = c2 = o3 = c3 = 0
  for (i = 1; i <= NL; i++) {
    t = AS[i]
    o1 += gsub(/[{]/, "", t); c1 += gsub(/[}]/, "", t)
    o2 += gsub(/[(]/, "", t); c2 += gsub(/[)]/, "", t)
    o3 += gsub(/[[]/, "", t); c3 += gsub(/[]]/, "", t)
  }
  if (o1 != c1 || o2 != c2 || o3 != c3) { print "ERR\t" f "\tunbalanced"; return }
  for (i = 1; i <= NL; i++) EX[i] = 0
  for (i = 1; i <= NL; i++) {
    if (match(AS[i], /^[ \t]*#\[cfg\(test\)\]/) && find_end(i, RLENGTH + 1))
      for (j = i; j <= ENDL; j++) EX[j] = 1
  }
  for (i = 1; i <= NL; i++) {
    loc = f ":" i
    hits(AM[i], "X1", loc)
    hits(AC[i], EX[i] ? "X2" : "W1", loc)
  }
}

BEGIN {
  for (c = 32; c < 127; c++) PR = PR sprintf("%c", c)
  NW = split("FOR UPDATE|SKIP LOCKED|ON CONFLICT|RETURNING|pg_|sqlx|postgres|SELECT |INSERT |UPDATE |DELETE |BEGIN", WORDS, "|")
  for (k = 1; k <= NW; k++) { WLABEL[k] = WORDS[k]; sub(/ $/, "", WLABEL[k]); gsub(/ /, "_", WLABEL[k]) }
}
FNR == 1 {
  if (PF != "") finish(PF)
  PF = FILENAME; NF_FILES++; NL = 0; blk = 0; instr = 0; inraw = 0; rawn = 0
  delete AC; delete AS; delete AM
}
{
  NL = FNR; strip($0); AC[FNR] = CODE; AS[FNR] = SK; AM[FNR] = CM
}
END { if (PF != "") finish(PF); print "FILES\t" NF_FILES + 0 }
AWK
)"

# scan <出力先> <file>...: 引数のファイル（cwd からの相対パス）を 1 回の awk に渡す。
scan() {
  local out="$1"
  shift
  [ "$#" -gt 0 ] || return 2
  awk "${AWK_PROG}" "$@" >"${out}" || return 2
}

V_W1=0 V_X1=0 V_X2=0 V_ERR=0 V_CODE=2
# verdict <走査の出力>: 件数と V_CODE（0/1/2）を決める。
verdict() {
  local counts
  counts="$(awk -F'\t' '
    $1 == "W1" { w++ } $1 == "X1" { x1++ } $1 == "X2" { x2++ } $1 == "ERR" { er++ }
    END { print w + 0, x1 + 0, x2 + 0, er + 0 }' "$1")" || return 2
  read -r V_W1 V_X1 V_X2 V_ERR <<<"${counts}"
  if [ "${V_W1}" -ge 1 ]; then
    V_CODE=1
  elif [ "${V_ERR}" -ge 1 ]; then
    V_CODE=2
  else
    V_CODE=0
  fi
}

sentinel_ok() { [ -f "$1" ] && [ ! -L "$1" ]; }

# --- 自己試験: 合成の見本で検出器が働くことを毎回確かめる。ケースは子シェルで流し、失敗はログで親へ伝える ---
st_case() { # <名前> : ケースのディレクトリを作って cd する（呼び出し元は子シェル）
  mkdir -p -- "${TMP_DIR}/case-$1/src/contract" "${TMP_DIR}/case-$1/tests"
  cd -- "${TMP_DIR}/case-$1"
}
# st_fail <メッセージ>: 自己試験の失敗を、ログの出力先に依存しないフラグファイルで親へ伝える（fail-closed）。
st_fail() {
  : >>"${TMP_DIR}/selftest.failed"
  log "$@"
}
st_run() { # <ラベル> <期待の終了コード> <期待の W1> <X1 の下限> <X2 の下限>
  local label="$1" want="$2" w1="$3" x1="$4" x2="$5" out files=() f
  out="$(mktemp "${TMP_DIR}/out.XXXXXX")"
  while IFS= read -r f; do files[${#files[@]}]="${f}"; done < <(find . -type f -name '*.rs' | sort)
  if ! scan "${out}" "${files[@]}"; then
    st_fail "selftest ${label}: scan failed"
    return 0
  fi
  verdict "${out}" || V_CODE=2
  if [ "${V_CODE}" -ne "${want}" ] || [ "${V_W1}" -ne "${w1}" ] || [ "${V_X1}" -lt "${x1}" ] || [ "${V_X2}" -lt "${x2}" ]; then
    st_fail "selftest ${label}: code=${V_CODE} W1=${V_W1} X1=${V_X1} X2=${V_X2} (want ${want}/${w1}/>=${x1}/>=${x2})"
  fi
}

selftest() {
  (
    st_case excluded
    cat >src/lib.rs <<'EOF'
// FOR UPDATE in a line comment
/// SKIP LOCKED in a doc comment
//! sqlx in an inner doc comment
/* ON CONFLICT /* nested RETURNING */ still comment SELECT * */
pub fn f() -> u32 { 1 }
#[cfg(test)]
mod t {
    const C: &str = "40P01";
    const Q: &str = "SELECT 1";
}
EOF
    st_run excluded 0 0 1 1
  )
  (
    st_case sqlbody
    printf 'pub const Q: &str = "SELECT id FROM t";\n' >src/contract/x.rs
    st_run sqlbody 1 1 0 0
  )
  (
    st_case sqlstatecode
    printf 'pub const E: &str = "23505";\n' >src/runner.rs
    st_run sqlstatecode 1 1 0 0
  )
  (
    st_case slashes
    printf 'pub const A: &str = "a // b FOR UPDATE";\npub const B: &str = "/* x */ BEGIN";\n' >src/lib.rs
    st_run slashes 1 2 0 0
  )
  (
    st_case rawbyte
    cat >src/lib.rs <<'EOF'
pub const A: &str = r#"ON CONFLICT"#;
pub const B: &[u8] = b"RETURNING";
pub const C: &str = "say \"40P01\" now";
EOF
    st_run rawbyte 1 3 0 0
  )
  (
    st_case rawcstr
    cat >src/contract/c.rs <<'EOF'
pub const A: &std::ffi::CStr = cr#"a " // RETURNING"#;
pub const B: &str = "ok";
EOF
    st_run rawcstr 1 1 0 0
  )
  (
    st_case mixedcase
    printf 'pub struct SqlState;\n' >src/lib.rs
    st_run mixedcase 1 1 0 0
  )
  (
    st_case charlit
    printf "pub fn f() { let _c = '\"'; let _s = \"postgres\"; }\n" >src/lib.rs
    st_run charlit 1 1 0 0
  )
  (
    st_case lifetime
    printf "pub fn f<'a>(x: &'a str) -> &'a str { let _s = \"pg_x\"; x }\n" >src/lib.rs
    st_run lifetime 1 1 0 0
  )
  (
    st_case notexcluded
    cat >src/lib.rs <<'EOF'
#[cfg(test)] mod t { } pub const A: &str = "DELETE x";
#[cfg(not(test))]
mod u { pub const B: &str = "INSERT x"; }
#[cfg(any(test, feature = "x"))]
mod v { pub const C: &str = "UPDATE x"; }
EOF
    st_run notexcluded 1 3 0 0
  )
  (
    st_case newfile
    printf 'pub fn f() {}\n' >src/contract/a.rs
    printf 'pub const Q: &str = "SKIP LOCKED";\n' >src/contract/b.rs
    printf 'pub const Q: &str = "FOR UPDATE";\n' >tests/t.rs
    st_run newfile 1 2 0 0
  )
  (
    st_case unbalanced
    printf 'pub fn f() {\n' >src/lib.rs
    st_run unbalanced 2 0 0 0
  )
  (
    st_case unclosedstr
    printf 'pub const A: &str = "abc;\n' >src/lib.rs
    st_run unclosedstr 2 0 0 0
  )
  (
    st_case unbalancedplus
    printf 'pub fn f() {\n' >src/a.rs
    printf 'pub const Q: &str = "BEGIN";\n' >src/b.rs
    st_run unbalancedplus 1 1 0 0
  )
  (
    st_case lookalike
    cat >src/lib.rs <<'EOF'
pub const A: usize = 0usize;
pub const B: u32 = 10000;
pub fn update_count() {}
pub const C: &str = "select ";
pub const D: &str = "ABCDE";
pub const E: &str = "1234";
EOF
    st_run lookalike 0 0 0 0
  )
  (
    st_case nosentinel
    if sentinel_ok src/contract.rs; then st_fail "selftest nosentinel: sentinel reported present"; fi
  )
}

st_log="${TMP_DIR}/selftest.log"
st_rc=0
selftest 2>"${st_log}" || st_rc=$?
if [ "${st_rc}" -ne 0 ] || [ -s "${st_log}" ] || [ -e "${TMP_DIR}/selftest.failed" ]; then
  cat "${st_log}" >&2
  log "error: self-test failed; the detector is not trusted"
  exit 1
fi

# --- 本走査 ---
cd "${ROOT_DIR}"
list="${TMP_DIR}/list"
git ls-files -z --cached --others --exclude-standard -- "${TARGET_DIR}" >"${list}" || {
  log "error: failed to list files; cannot inspect"
  exit 2
}
rs_files=()
while IFS= read -r -d '' f; do
  case "${f}" in
    *[[:cntrl:]]*)
      log "error: a path contains a control character; cannot inspect"
      exit 2
      ;;
  esac
  if [ -L "${f}" ] || [ ! -f "${f}" ]; then
    log "error: a path is not a regular file; cannot inspect"
    exit 2
  fi
  case "${f}" in
    *.rs) rs_files[${#rs_files[@]}]="${f}" ;;
  esac
done <"${list}"

if [ "${#rs_files[@]}" -eq 0 ] || ! sentinel_ok "${SENTINEL}"; then
  log "error: no target files or ${SENTINEL} is missing; cannot inspect"
  exit 2
fi

log "scope: include=all *.rs under ${TARGET_DIR} (git ls-files); exclude=(1) comments incl. doc comments (2) #[cfg(test)] items; definition per AUDB-81 (under review, TASK-798)"
out="${TMP_DIR}/scan.out"
if ! scan "${out}" "${rs_files[@]}"; then
  log "error: scan failed; cannot inspect"
  exit 2
fi
verdict "${out}" || {
  log "error: cannot read the scan result"
  exit 2
}

log "W1 (words in scope): ${V_W1}; scan errors: ${V_ERR}; files: ${#rs_files[@]}"
awk -F'\t' '$1 == "W1" || $1 == "ERR" { print "  " $1 ": " $2 ($3 != "" ? " " $3 : "") }' "${out}" >&2
log "reference only (not counted): X1 (comments)=${V_X1} X2 (#[cfg(test)] items)=${V_X2}"
awk -F'\t' '$1 == "X1" || $1 == "X2" { print "  " $1 ": " $2 " " $3 }' "${out}" >&2
case "${V_CODE}" in
  0) log "ok: no DB-specific words in the contract test body" ;;
  1) log "violation: DB-specific words found in the contract test body" ;;
  *) log "cannot inspect: the scan was incomplete" ;;
esac
exit "${V_CODE}"
