#!/usr/bin/env bash
# 群 A: 契約テストの本体に DB 固有の語が 0 件であることを数える（TASK-584 (6/8)・AUDB-3・AUDB-81）。
# 群 B: 汎用 CRUD の trait が 0 個であることを数える（TASK-584 (7/8)・AUDB-1。下の「群 B」）。
# 群 C: 契約 trait の crate が SQL・ロック・誤りコードを持たないことを数える（TASK-684 (3/8)・DPOL-37・DPOL-38。下の「群 C」）。
# 入口は `make db-contract`。`make check`（scripts/check.sh）からも呼ばれる（TASK-584 8/8）。
# 発見的な走査で、人のレビュー（TASK-83）の代わりにならない。合格を AUDB-3 の確定の根拠にしない（CG-2・ACPT-7）。
# 検査を外す引数・環境変数・個別ファイルの除外・例外の許可リストは作らない（DPOL-30〜32）。
#
# 範囲（AUDB-81 の定義。AUDB-81 は検討中で、最終の決定と記録は TASK-798〔人〕。この走査はその充足・確定を主張しない）:
#   含める: 本体の全ソースと試験の道具の実行コード。実体は `git ls-files --cached --others --exclude-standard -- crates/db-tests/` の *.rs の全部。
#   除く: (1) コメント（doc コメントを含む）と (2) `#[cfg(test)]` の項目の 2 つだけ（定義の詳細は docs/records/ の TASK-798 の記録）。
# 規則:
#   W1（合否）: 範囲の中の語。FOR UPDATE・SKIP LOCKED・ON CONFLICT・RETURNING・pg_・sqlx・postgres・`SELECT `・`INSERT `・`UPDATE `・`DELETE `・BEGIN
#       （大文字小文字を区別する部分一致）、sqlstate（大文字小文字を問わない）、引用符で囲んだ 5 文字 [0-9A-Z] で数字を含むもの（SQLSTATE のコード）。
#   X1・X2（参考。合否に数えない）: 除いたコメント・`#[cfg(test)]` の項目に出た同じ語の件数。
# 終了コード: 0 = W1 が 0 件で検査不能も無い。1 = W1 が 1 件以上・自己試験の失敗。
#   2 = 検査不能（括弧・コメント・文字列の不対応・対象 0 件・crates/db-tests/src/contract.rs が無い・git や awk の失敗・制御文字や通常でないパス）。
#   1 と 2 が両方あるときは 1 を優先する。
# 限界: `#[cfg(test)]` の除外は、行頭の属性で、項目の終わりの `}`／`;` が行の最後にある形だけ（それ以外は範囲に数える）。
#   `#[cfg(any(test, ..))]`・`#![cfg(test)]`・tests/ の全体・`#[cfg(test)] mod x;` で分けたファイルは除外せず数える。
#   行をまたぐ語・文字列の連結・concat!・マクロが作る語・Unicode エスケープ・小文字の SQL・引用符の無い SQLSTATE のコードは見えない。BSD awk は未検証。
#
# 群 B（AUDB-1。語の一覧は Claude の案で、決定ではない。誤検出は走査を緩めず名前・形を直すか人に伺う）:
#   範囲 C: crates/core/src/db_contract.rs と crates/core/src/db_contract/ の下の *.rs（G1〜G3）。範囲 W: crates/ の全 *.rs（G1 だけ）。
#   除くのはコメントと文字列の中身だけ（#[cfg(test)] は除かない）。
#   G1（名前）: trait 名の語が crud・repository・repo・dao・entity・table・row・generic・kv など、key+value、
#       store・storage・db 等だけの名前、any/all+store のどれか。末尾の Store は禁止しない。
#   G2（範囲 C の見出し）: trait の型引数・const 引数（寿命は可）、関連型の名前に entity・row・table・column・item・model・key・value・any。
#   G3（範囲 C の trait 本体の fn）: 引数名に table・column・sql・query・filter など選ぶ口の語、メソッドの型引数、impl／dyn の引数、
#       署名に Any・Value・Row・Entity・Table・Column の識別子か serde_json。
#   G0: crates/core/src/db_contract.rs が無い、または範囲 C に trait が 0 個なら検査不能（2）。
#   限界: マクロが作る trait・include!・#[path]・語の一覧の外の汎用の名前は見えない。where 句は見ない。BSD awk は未検証。
#
# 群 C（DPOL-37・DPOL-38。範囲と規則は Claude の案で、決定ではない。誤検出は走査を緩めず名前・形を直すか人に伺う）:
#   範囲: crates/core/src/ の全 *.rs（契約 trait を今置いている crate）。除くのはコメントと `#[cfg(test)]` の項目の 2 つだけ（群 A と同じ）。
#   W2（合否）: W1 と同じ語の一覧（sqlstate を含む）を範囲の全体で。引用符で囲んだ 5 文字のコードは
#       crates/core/src/db_contract.rs と db_contract/ の下だけ（外は署名方式の名前と区別できないので X3 の参考の件数）。
#   X1・X2・X3（参考。合否に数えない）。db_contract.rs が無い・対象 0 件は検査不能（2）。
#   限界: 上の群 A の限界と同じ。一覧に無いロックの語と、db_contract の外のコードの直書きは見えない。
#       合格を DPOL-37 の確定の根拠にしない。依存の検査（lib-deps・core-deps）の代わりにならない。
# 終了コードは群 A〜C を合わせ、どれかが 1 なら 1、検査不能があれば 2。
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
CSENTINEL='crates/core/src/db_contract.rs'
CSCOPE='crates/core/src/db_contract.rs and crates/core/src/db_contract/**/*.rs'
TMP_DIR="$(mktemp -d)" || exit 2
trap 'rm -rf -- "${TMP_DIR}"' EXIT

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

AWK_A="$(
  cat <<'AWK'
# hits(text, tag, ctag, loc): 語の一覧に当たれば「tag \t loc \t 語」、SQLSTATE の形のコードは ctag で出す。
function hits(text, tag, ctag, loc,   k, rest, s) {
  if (text !~ /[A-Za-z_"]/) return
  for (k = 1; k <= NW; k++)
    if (index(text, WORDS[k]) > 0) print tag "\t" loc "\t" WLABEL[k]
  if (index(tolower(text), "sqlstate") > 0) print tag "\t" loc "\tsqlstate"
  rest = text
  while (match(rest, /"[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z][\\]?"/)) {
    s = substr(rest, RSTART + 1, 5)
    if (s ~ /[0-9]/) print ctag "\t" loc "\tsqlstate-code"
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

function finish(f,   i, t, o1, c1, o2, c2, o3, c3, j, loc, w, c) {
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
  w = "W1"; c = "W1"
  if (GROUP == "C") {
    w = "W2"; c = (f == CFILE || index(f, CDIR) == 1) ? "W2" : "X3"
    if (f == CFILE) print "SENTINEL\t" f
  }
  for (i = 1; i <= NL; i++) {
    loc = f ":" i
    hits(AM[i], "X1", "X1", loc)
    hits(AC[i], EX[i] ? "X2" : w, EX[i] ? "X2" : c, loc)
  }
}

BEGIN {
  CFILE = "crates/core/src/db_contract.rs"; CDIR = "crates/core/src/db_contract/"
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
AWK_PROG="${AWK_LEX}
${AWK_A}"

# 群 B（TASK-584 (7/8)・AUDB-1）: 汎用 CRUD の trait の走査。
AWK_B="$(
  cat <<'AWK'
function wsplit(id,   i, n, c, p, nx, r) {
  sub(/^r#/, "", id)
  r = ""; n = length(id)
  for (i = 1; i <= n; i++) {
    c = substr(id, i, 1); p = (i > 1) ? substr(id, i - 1, 1) : ""; nx = substr(id, i + 1, 1)
    if (c == "_") { r = r ","; continue }
    if (c ~ /[A-Z]/ && p != "" && p != "_" && (p ~ /[a-z0-9]/ || (p ~ /[A-Z]/ && nx ~ /[a-z]/))) r = r ","
    r = r tolower(c)
  }
  gsub(/,+/, ",", r); sub(/^,/, "", r); sub(/,$/, "", r)
  return "," r ","
}
function inset(w, list,   a, n, k) {
  n = split(list, a, ",")
  for (k = 1; k <= n; k++) if (index(w, "," a[k] ",") > 0) return a[k]
  return ""
}
function line_of(pos,   i) {
  for (i = NL; i >= 1; i--) if (LS[i] <= pos) return i
  return 1
}
# skipto(s, pos, o, c): s の pos にある o に対応する c の位置（無ければ 0）。-> の > は数えない。
function skipto(s, pos, o, c,   k, n, ch, d) {
  d = 0; n = length(s)
  for (k = pos; k <= n; k++) {
    ch = substr(s, k, 1)
    if (ch == o) d++
    else if (ch == c) {
      if (c == ">" && substr(s, k - 1, 1) == "-") continue
      d--
      if (d == 0) return k
    }
  }
  return 0
}
# endhdr(s, pos): pos から深さ 0 の最初の { か ; の位置（無ければ 0）。
function endhdr(s, pos,   k, n, ch, d) {
  d = 0; n = length(s)
  for (k = pos; k <= n; k++) {
    ch = substr(s, k, 1)
    if (ch == "(" || ch == "[" || ch == "<") d++
    else if (ch == ")" || ch == "]") d--
    else if (ch == ">") { if (substr(s, k - 1, 1) != "-") d-- }
    else if ((ch == "{" || ch == ";") && d <= 0) return k
  }
  return 0
}
# splittop(s, arr): 深さ 0 の , で分けた項を arr に入れ、個数を返す。
function splittop(s, arr,   k, n, ch, d, cur, m) {
  d = 0; n = length(s); cur = ""; m = 0
  for (k = 1; k <= n; k++) {
    ch = substr(s, k, 1)
    if (ch == "(" || ch == "[" || ch == "<" || ch == "{") d++
    else if (ch == ")" || ch == "]" || ch == "}") d--
    else if (ch == ">") { if (substr(s, k - 1, 1) != "-") d-- }
    if (ch == "," && d == 0) { arr[++m] = cur; cur = "" } else cur = cur ch
  }
  if (cur ~ /[^ \t]/) arr[++m] = cur
  return m
}
# generic_bad(inner): 寿命でない項があれば 1。
function generic_bad(inner,   it, n, k, t) {
  delete it
  n = splittop(inner, it)
  for (k = 1; k <= n; k++) {
    t = it[k]; sub(/^[ \t]+/, "", t)
    if (t != "" && substr(t, 1, 1) != "'") return 1
  }
  return 0
}
function sigcheck(f, loc, fname, sig,   tk, n, k) {
  gsub(/[^A-Za-z0-9_]/, " ", sig)
  n = split(sig, tk, " ")
  for (k = 1; k <= n; k++)
    if (tk[k] ~ /^(Any|Value|JsonValue|Row|Rows|Entity|Table|Column|Columns|serde_json)$/) { print "G3\t" loc "\t" fname " type:" tk[k]; return }
}
function fns(B, bs, f,   rest, off, m, nm, p, q, gen, args, ret, it, n, k, a, ids, ni, j, e, loc, hit, w) {
  rest = B; off = 0
  while (match(rest, /(^|[^A-Za-z0-9_])fn[ \t]+(r#)?[A-Za-z_][A-Za-z0-9_]*/)) {
    m = substr(rest, RSTART, RLENGTH)
    nm = m; sub(/^.*fn[ \t]+/, "", nm); sub(/^r#/, "", nm)
    p = off + RSTART + RLENGTH
    off += RSTART + RLENGTH - 1
    rest = substr(rest, RSTART + RLENGTH)
    loc = f ":" line_of(bs + p)
    gen = ""; args = ""; ret = ""
    q = p
    while (substr(B, q, 1) ~ /[ \t]/) q++
    if (substr(B, q, 1) == "<") {
      e = skipto(B, q, "<", ">")
      if (e == 0) { print "ERR\t" f "\tsig"; continue }
      gen = substr(B, q + 1, e - q - 1)
      if (generic_bad(gen)) print "G3\t" loc "\t" nm " generic"
      q = e + 1
    }
    while (substr(B, q, 1) ~ /[ \t]/) q++
    if (substr(B, q, 1) != "(") { print "ERR\t" f "\tsig"; continue }
    e = skipto(B, q, "(", ")")
    if (e == 0) { print "ERR\t" f "\tsig"; continue }
    args = substr(B, q + 1, e - q - 1)
    if (args ~ /(^|[^A-Za-z0-9_])(impl|dyn)[ \t]/) print "G3\t" loc "\t" nm " impl-or-dyn"
    delete it
    n = splittop(args, it)
    for (k = 1; k <= n; k++) {
      a = it[k]; sub(/:.*$/, "", a)
      gsub(/[^A-Za-z0-9_]/, " ", a)
      ni = split(a, ids, " ")
      hit = ""
      for (j = 1; j <= ni; j++) {
        w = wsplit(ids[j])
        if (hit == "") hit = inset(w, ARGWORDS)
      }
      if (hit != "") print "G3\t" loc "\t" nm " arg:" hit
    }
    e = e + 1
    j = endhdr(B, e)
    ret = substr(B, e, (j == 0 ? length(B) + 1 : j) - e)
    sigcheck(f, loc, nm, gen " " args " " ret)
  }
}
function finish(f,   S, i, t, o1, c1, o2, c2, o3, c3, rest, off, m, nm, w, e, k, hdr, hc, body, bs, close_, inC, ntr, hit, g, re, nn) {
  if (blk > 0 || instr || inraw) { print "ERR\t" f "\tunclosed"; return }
  S = ""
  for (i = 1; i <= NL; i++) { LS[i] = length(S) + 1; S = S AS[i] " " }
  t = S
  o1 = gsub(/[{]/, "", t); c1 = gsub(/[}]/, "", t)
  o2 = gsub(/[(]/, "", t); c2 = gsub(/[)]/, "", t)
  o3 = gsub(/[[]/, "", t); c3 = gsub(/[]]/, "", t)
  if (o1 != c1 || o2 != c2 || o3 != c3) { print "ERR\t" f "\tunbalanced"; return }
  inC = (f == CFILE || (index(f, CDIR) == 1 && f ~ /\.rs$/))
  rest = S; off = 0; ntr = 0
  while (match(rest, /(^|[^A-Za-z0-9_])trait[ \t]+(r#)?[A-Za-z_][A-Za-z0-9_]*/)) {
    m = substr(rest, RSTART, RLENGTH)
    nm = m; sub(/^.*trait[ \t]+/, "", nm); sub(/^r#/, "", nm)
    e = off + RSTART + RLENGTH
    off += RSTART + RLENGTH - 1
    rest = substr(rest, RSTART + RLENGTH)
    ntr++
    loc = f ":" line_of(e - 1)
    w = wsplit(nm)
    hit = inset(w, NAMEWORDS)
    if (hit == "" && index(w, ",key,value,") > 0) hit = "key,value"
    if (hit == "" && (w == ",store," || w == ",storage," || w == ",persistence," || w == ",database," || w == ",db," || w == ",datastore," || w == ",data,store,")) hit = "generic-noun"
    if (hit == "" && (index(w, ",any,") > 0 || index(w, ",all,") > 0) && (index(w, ",store,") > 0 || index(w, ",stores,") > 0 || index(w, ",storage,") > 0)) hit = "any-store"
    if (hit != "") print "G1\t" loc "\t" nm " word:" hit
    if (!inC) continue
    k = endhdr(S, e)
    if (k == 0) { print "ERR\t" f "\ttrait"; continue }
    hdr = substr(S, e, k - e)
    sub(/^[ \t]+/, "", hdr)
    if (substr(hdr, 1, 1) == "<") {
      hc = skipto(hdr, 1, "<", ">")
      if (hc == 0) { print "ERR\t" f "\ttrait"; continue }
      if (generic_bad(substr(hdr, 2, hc - 2))) print "G2\t" loc "\t" nm " generic"
    }
    if (substr(S, k, 1) != "{") continue
    close_ = skipto(S, k, "{", "}")
    if (close_ == 0) { print "ERR\t" f "\ttrait"; continue }
    body = substr(S, k + 1, close_ - k - 1); bs = k
    g = body
    while (match(g, /(^|[^A-Za-z0-9_])type[ \t]+(r#)?[A-Za-z_][A-Za-z0-9_]*/)) {
      m = substr(g, RSTART, RLENGTH)
      nn = m; sub(/^.*type[ \t]+/, "", nn); sub(/^r#/, "", nn)
      g = substr(g, RSTART + RLENGTH)
      hit = inset(wsplit(nn), ASSOCWORDS)
      if (hit != "") print "G2\t" loc "\t" nm " assoc:" nn
    }
    fns(body, bs, f)
  }
  if (inC) print "TRAITS\t" f "\t" ntr
}

BEGIN {
  CFILE = "crates/core/src/db_contract.rs"; CDIR = "crates/core/src/db_contract/"
  for (c = 32; c < 127; c++) PR = PR sprintf("%c", c)
  NAMEWORDS = "crud,repository,repo,dao,entity,entities,table,tables,row,rows,generic,kv"
  ASSOCWORDS = "entity,row,table,column,item,model,key,value,any"
  ARGWORDS = "table,tables,column,columns,col,cols,entity,entities,collection,sql,query,field,fields,filter,predicate,where,row,rows"
}
FNR == 1 {
  if (PF != "") finish(PF)
  PF = FILENAME; NL = 0; blk = 0; instr = 0; inraw = 0; rawn = 0
  delete AS; delete LS
}
{
  NL = FNR; strip($0); AS[FNR] = SK
}
END { if (PF != "") finish(PF) }
AWK
)"
AWK_PROG_B="${AWK_LEX}
${AWK_B}"

# scan <出力先> <file>...: 引数のファイル（cwd からの相対パス）を 1 回の awk に渡す。
scan() {
  local out="$1"
  shift
  [ "$#" -gt 0 ] || return 2
  awk "${AWK_PROG}" "$@" >"${out}" || return 2
}

# scan_c <出力先> <file>...: 群 C（契約 trait の crate の SQL・ロック・誤りコード）の走査。
scan_c() {
  local out="$1"
  shift
  [ "$#" -gt 0 ] || return 2
  awk -v GROUP=C "${AWK_PROG}" "$@" >"${out}" || return 2
}

# scan_b <出力先> <file>...: 群 B（汎用 CRUD の trait）の走査。
scan_b() {
  local out="$1"
  shift
  [ "$#" -gt 0 ] || return 2
  awk "${AWK_PROG_B}" "$@" >"${out}" || return 2
}

V_G1=0 V_G2=0 V_G3=0 V_ERRB=0 V_TRAITS=0 V_CODE_B=2
# verdict_b <群 B の走査の出力>: 件数と V_CODE_B（0/1/2）を決める。G0: 範囲 C に trait が 0 個なら検査不能。
verdict_b() {
  local counts
  counts="$(awk -F'\t' '
    $1 == "G1" { g1++ } $1 == "G2" { g2++ } $1 == "G3" { g3++ } $1 == "ERR" { er++ }
    $1 == "TRAITS" { tr += $3 }
    END { print g1 + 0, g2 + 0, g3 + 0, er + 0, tr + 0 }' "$1")" || return 2
  read -r V_G1 V_G2 V_G3 V_ERRB V_TRAITS <<<"${counts}"
  if [ $((V_G1 + V_G2 + V_G3)) -ge 1 ]; then
    V_CODE_B=1
  elif [ "${V_ERRB}" -ge 1 ] || [ "${V_TRAITS}" -lt 1 ]; then
    V_CODE_B=2
  else
    V_CODE_B=0
  fi
}

V_W2=0 V_X1C=0 V_X2C=0 V_X3=0 V_ERRC=0 V_CODE_C=2
# verdict_c <群 C の走査の出力>: 件数と V_CODE_C（0/1/2）を決める。db_contract.rs を走査していなければ検査不能。
verdict_c() {
  local counts seen
  counts="$(awk -F'\t' '
    $1 == "W2" { w++ } $1 == "X1" { x1++ } $1 == "X2" { x2++ } $1 == "X3" { x3++ } $1 == "ERR" { er++ }
    $1 == "SENTINEL" { sn++ }
    END { print w + 0, x1 + 0, x2 + 0, x3 + 0, er + 0, sn + 0 }' "$1")" || return 2
  read -r V_W2 V_X1C V_X2C V_X3 V_ERRC seen <<<"${counts}"
  if [ "${V_W2}" -ge 1 ]; then
    V_CODE_C=1
  elif [ "${V_ERRC}" -ge 1 ] || [ "${seen}" -lt 1 ]; then
    V_CODE_C=2
  else
    V_CODE_C=0
  fi
}

# combine <終了コード>...: 1 を 2 より優先する。
combine() {
  local c r=0
  for c in "$@"; do
    case "${c}" in
      0) ;;
      1) r=1 ;;
      *) [ "${r}" -eq 1 ] || r=2 ;;
    esac
  done
  echo "${r}"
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

# st_runb <ラベル> <期待の終了コード> <G1> <G2> <G3>: 群 B の自己試験（本走査と同じ awk と判定を通す）。
st_runb() {
  local label="$1" want="$2" g1="$3" g2="$4" g3="$5" out files=() f
  out="$(mktemp "${TMP_DIR}/outb.XXXXXX")"
  while IFS= read -r f; do files[${#files[@]}]="${f#./}"; done < <(find . -type f -name '*.rs' | sort)
  if ! scan_b "${out}" "${files[@]}"; then
    st_fail "selftest ${label}: scan failed"
    return 0
  fi
  verdict_b "${out}" || V_CODE_B=2
  if [ "${V_CODE_B}" -ne "${want}" ] || [ "${V_G1}" -ne "${g1}" ] || [ "${V_G2}" -ne "${g2}" ] || [ "${V_G3}" -ne "${g3}" ]; then
    st_fail "selftest ${label}: code=${V_CODE_B} G1=${V_G1} G2=${V_G2} G3=${V_G3} (want ${want}/${g1}/${g2}/${g3})"
  fi
}
# st_cfile <名前> <中身>: 範囲 C の見本ファイルを置く。
st_cfile() {
  mkdir -p crates/core/src/db_contract
  printf '%s\n' "$2" >"crates/core/src/db_contract/$1.rs"
}
st_sentinel() {
  mkdir -p crates/core/src
  printf 'pub trait AuditStore {}\n' >crates/core/src/db_contract.rs
}

selftest_b() {
  (
    st_case b_ok
    st_sentinel
    st_cfile ok "pub trait SessionStore: Send + Sync {
    type Error;
    fn revoke_session<'a>(&self, s: &'a str) -> impl Future<Output = ()> + Send;
    fn apply(&self, r: Recorded<u8>, rec: ChangeRecord);
}
pub trait Lt<'a> {}"
    mkdir -p crates/other/src
    cat >crates/other/src/lib.rs <<'EOF'
pub trait BoundReceiver<R> {}
trait OnceStore {}
pub trait AmbiguousIfImpl<A> {}
// trait Crud in a comment
pub const S: &str = "pub trait Repository<T>";
impl<C> Recorded<C> { pub fn new<X>(x: X) {} }
EOF
    st_runb b_ok 0 0 0 0
  )
  (
    st_case b_g1
    st_sentinel
    mkdir -p crates/a/src crates/minimal-host/src
    printf 'pub trait Repository {}\ntrait Store {}\npub trait AnyStore {}\npub trait DbRepo {}\npub trait r#Crud {}\npub trait\n    Crud {}\n' >crates/a/src/x.rs
    printf 'trait TableAccess {}\ntrait KeyValueStore {}\n' >crates/minimal-host/src/a.rs
    st_runb b_g1 1 8 0 0
  )
  (
    st_case b_g2
    st_sentinel
    st_cfile g2 'pub trait SessionStore<T>: Send {}
pub trait Other
<T> {}
pub trait Third { type Row; type Error; }'
    st_runb b_g2 1 0 3 0
  )
  (
    st_case b_raw
    st_sentinel
    st_cfile raw 'pub trait SessionStore { type r#Row; fn r#type(&self); }'
    st_runb b_raw 1 0 1 0
  )
  (
    st_case b_g3
    st_sentinel
    st_cfile g3 'pub trait S1 {
    fn read(&self, table: &str);
    fn get<E>(&self);
    fn put(&self, v: impl Into<u8>);
    fn dynf(&self, f: &dyn Fn());
    fn json(&self) -> serde_json::Value;
    fn rows(&self) -> Vec<Row>;
    fn dflt(&self, query: u8) { }
}'
    st_runb b_g3 1 0 0 7
  )
  (
    st_case b_nosent
    mkdir -p crates/core/src
    printf 'pub trait Ok1 {}\n' >crates/core/src/lib.rs
    st_runb b_nosent 2 0 0 0
    if sentinel_ok crates/core/src/db_contract.rs; then st_fail "selftest b_nosent: sentinel reported present"; fi
  )
  (
    st_case b_notrait
    mkdir -p crates/core/src
    printf 'pub fn f() {}\n' >crates/core/src/db_contract.rs
    st_runb b_notrait 2 0 0 0
  )
  (
    st_case b_unbal
    st_sentinel
    st_cfile bad 'pub trait X {'
    st_runb b_unbal 2 0 0 0
  )
  (
    st_case b_prio
    st_sentinel
    st_cfile bad 'pub trait X {'
    mkdir -p crates/a/src
    printf 'trait Repository {}\n' >crates/a/src/x.rs
    st_runb b_prio 1 1 0 0
  )
  (
    if [ "$(combine 1 2 0)" != 1 ] || [ "$(combine 0 2 1)" != 1 ] || [ "$(combine 0 0 2)" != 2 ] || [ "$(combine 0 0 0)" != 0 ]; then
      st_fail "selftest combine"
    fi
  )
}

# st_runc <ラベル> <期待の終了コード> <期待の W2> <X1 の下限> <X2 の下限> <X3 の下限>: 群 C の自己試験。
st_runc() {
  local label="$1" want="$2" w2="$3" x1="$4" x2="$5" x3="$6" out files=() f
  out="$(mktemp "${TMP_DIR}/outc.XXXXXX")"
  while IFS= read -r f; do files[${#files[@]}]="${f#./}"; done < <(find . -type f -name '*.rs' | sort)
  if ! scan_c "${out}" "${files[@]}"; then
    st_fail "selftest ${label}: scan failed"
    return 0
  fi
  verdict_c "${out}" || V_CODE_C=2
  if [ "${V_CODE_C}" -ne "${want}" ] || [ "${V_W2}" -ne "${w2}" ] || [ "${V_X1C}" -lt "${x1}" ] || [ "${V_X2C}" -lt "${x2}" ] || [ "${V_X3}" -lt "${x3}" ]; then
    st_fail "selftest ${label}: code=${V_CODE_C} W2=${V_W2} X1=${V_X1C} X2=${V_X2C} X3=${V_X3} (want ${want}/${w2}/>=${x1}/>=${x2}/>=${x3})"
  fi
}

selftest_c() {
  (
    st_case c_ok
    st_sentinel
    st_cfile ok '// FOR UPDATE in a comment
pub const S: &str = "select ";
#[cfg(test)]
mod t {
    const C: &str = "40P01 SKIP LOCKED";
}'
    printf 'pub const A: &str = "ES256";\n' >crates/core/src/sign.rs
    st_runc c_ok 0 0 1 1 1
  )
  (
    st_case c_bad
    st_sentinel
    st_cfile sql 'pub const Q: &str = "SELECT id FROM t";'
    st_cfile code 'pub const E: &str = "40P01";'
    printf 'pub const L: &str = "x FOR UPDATE";\npub struct SqlState;\n' >crates/core/src/lib.rs
    st_runc c_bad 1 4 0 0 0
  )
  (
    st_case c_rootcode
    mkdir -p crates/core/src
    printf 'pub const E: &str = "23505";\n' >crates/core/src/db_contract.rs
    st_runc c_rootcode 1 1 0 0 0
  )
  (
    st_case c_nosent
    mkdir -p crates/core/src
    printf 'pub fn f() {}\n' >crates/core/src/lib.rs
    st_runc c_nosent 2 0 0 0 0
  )
  (
    st_case c_unbal
    st_sentinel
    st_cfile bad 'pub fn f() {'
    st_runc c_unbal 2 0 0 0 0
  )
  (
    st_case c_prio
    st_sentinel
    st_cfile bad 'pub fn f() {'
    printf 'pub const Q: &str = "BEGIN";\n' >crates/core/src/lib.rs
    st_runc c_prio 1 1 0 0 0
  )
}

selftest() {
  selftest_b
  selftest_c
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
    st_case toolscope
    cat >src/suite.rs <<'EOS'
// SKIP LOCKED in a comment
#[cfg(test)]
mod t {
    const Q: &str = "SELECT 1";
}
pub const E: &str = "23505";
EOS
    st_run toolscope 1 1 1 1
  )
  (
    st_case splitmod
    mkdir -p src/contract/x
    printf '#[cfg(test)]\nmod mocks;\n' >src/contract/x.rs
    printf 'pub const Q: &str = "SKIP LOCKED";\n' >src/contract/x/mocks.rs
    st_run splitmod 1 1 0 0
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

# list_rs <パス>: git ls-files のパスから *.rs を集めて配列 LIST_RS_OUT に入れる（名前参照を使わない。Bash 3.2 互換）。
# 制御文字・通常でないファイルは検査不能（2）。
LIST_RS_OUT=()
list_rs() {
  local list="${TMP_DIR}/list.rs" f
  git ls-files -z --cached --others --exclude-standard -- "$1" >"${list}" || {
    log "error: failed to list files; cannot inspect"
    exit 2
  }
  LIST_RS_OUT=()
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
      *.rs) LIST_RS_OUT[${#LIST_RS_OUT[@]}]="${f}" ;;
    esac
  done <"${list}"
}

rs_files=()
list_rs "${TARGET_DIR}"
rs_files=(${LIST_RS_OUT[@]+"${LIST_RS_OUT[@]}"})
all_rs=()
list_rs 'crates/'
all_rs=(${LIST_RS_OUT[@]+"${LIST_RS_OUT[@]}"})
core_rs=()
list_rs 'crates/core/src/'
core_rs=(${LIST_RS_OUT[@]+"${LIST_RS_OUT[@]}"})

if [ "${#rs_files[@]}" -eq 0 ] || ! sentinel_ok "${SENTINEL}"; then
  log "error: no target files or ${SENTINEL} is missing; cannot inspect"
  exit 2
fi

log "scope A: include=contract test body (all sources) and executed code of the test tooling, i.e. all *.rs under ${TARGET_DIR} (git ls-files); exclude=(1) comments incl. doc comments (2) #[cfg(test)] items, nothing else (tests/ and files split out by #[cfg(test)] mod are counted); definition per AUDB-81 (under review, TASK-798)"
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

# 群 B: 汎用 CRUD の trait（AUDB-1）。範囲 C = ${CSCOPE}（G1〜G3）、範囲 W = crates/ の全 *.rs（G1 だけ）。
# 検査不能でも即 exit せず V_CODE_B=2 を置き、末尾の combine で A の 1 を優先して終了コードを決める。
V_CODE_B=2
if [ "${#all_rs[@]}" -eq 0 ] || ! sentinel_ok "${CSENTINEL}"; then
  log "error: no files under crates/ or ${CSENTINEL} is missing; cannot inspect"
else
  log "scope B: C=${CSCOPE} (G1,G2,G3), W=all *.rs under crates/ (G1); exclude=comments and string contents only"
  outb="${TMP_DIR}/scan-b.out"
  if ! scan_b "${outb}" "${all_rs[@]}"; then
    log "error: scan failed; cannot inspect"
    V_CODE_B=2
  elif ! verdict_b "${outb}"; then
    log "error: cannot read the scan result"
    V_CODE_B=2
  else
    log "G1: ${V_G1}; G2: ${V_G2}; G3: ${V_G3}; traits in scope C: ${V_TRAITS}; scan errors: ${V_ERRB}; files: ${#all_rs[@]}"
    awk -F'\t' '$1 == "G1" || $1 == "G2" || $1 == "G3" || $1 == "ERR" { print "  " $1 ": " $2 ($3 != "" ? " " $3 : "") }' "${outb}" >&2
  fi
fi

# 群 C: 契約 trait の crate の SQL・ロック・誤りコード（DPOL-37）。
V_CODE_C=2
if [ "${#core_rs[@]}" -eq 0 ] || ! sentinel_ok "${CSENTINEL}"; then
  log "error: no files under crates/core/src/ or ${CSENTINEL} is missing; cannot inspect"
else
  log "scope C: all *.rs under crates/core/src/ (words); quoted 5-char codes only in ${CSCOPE}; exclude=comments and #[cfg(test)] items"
  outc="${TMP_DIR}/scan-c.out"
  if ! scan_c "${outc}" "${core_rs[@]}"; then
    log "error: scan failed; cannot inspect"
  elif ! verdict_c "${outc}"; then
    log "error: cannot read the scan result"
    V_CODE_C=2
  else
    log "W2 (SQL, lock words and error codes in the contract trait crate): ${V_W2}; scan errors: ${V_ERRC}; files: ${#core_rs[@]}"
    awk -F'\t' '$1 == "W2" || $1 == "ERR" { print "  " $1 ": " $2 ($3 != "" ? " " $3 : "") }' "${outc}" >&2
    log "reference only (not counted): X1 (comments)=${V_X1C} X2 (#[cfg(test)] items)=${V_X2C} X3 (quoted codes outside db_contract)=${V_X3}"
  fi
fi

code="$(combine "${V_CODE}" "${V_CODE_B}" "${V_CODE_C}")"
case "${code}" in
  0) log "ok: no DB-specific words in the contract test body or the contract trait crate; no generic CRUD trait" ;;
  1) log "violation: DB-specific words (W1 or W2) or a generic CRUD trait found" ;;
  *) log "cannot inspect: the scan was incomplete" ;;
esac
exit "${code}"
