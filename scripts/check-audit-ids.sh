#!/usr/bin/env bash
# 監査の記録が持つ内部の ID（本人 ID・認証イベント ID）が、公開 API の戻り値・照会の口・カーソルに出ないことを数える（TASK-785 (2/4)・AAUD-42）。
# 関連: AAUD-2・AAUD-4。照会・エクスポートの口は組込み先が持ち、本体は持たない（TASK-785 の内容）。所在の一覧は docs/records の TASK-785 の記録。
# 入口は `make audit-ids`（名前は暫定。人が決める）。`make check`（CI の check ジョブ）からも呼ばれる（TASK-785 4/4）。
# 公開の戻り値・欄の PrincipalId を見る範囲は check-principal-exits.sh と重なる。重なる範囲の規則を変えるときは 2 か所を直す（D-2026-12-25-2）。
# 発見的な走査で、人のレビュー（TASK-83）の代わりにならない。合格を AAUD-42 の確定の根拠にしない（CG-2・ACPT-7）。
# 検査を外す引数・環境変数・個別ファイルの除外・例外の許可リストは作らない（DPOL-30〜32）。規則 ID・境界・型名の形・語の一覧は Claude の案で、決定ではない。
#
# 範囲: 本番メンバー（PROD_DIRS。合否に入る）と試験専用メンバー（TEST_ONLY_DIRS。規則ごとの件数だけを参考に出す）の crates/<名前>/src/ の *.rs。
#   分類は check-crypto-primitives.sh と同じに保つ。除くのはコメント・文字列の中身・#[cfg(test)] の項目。字句解析は check-db-contract.sh から写した。
# 境界 B（保存の契約の口。組込み先のストレージへ渡す口で、内部 ID が通ってよい）:
#   crates/core/src/db_contract.rs と db_contract/ の下、crates/db-tests/src/contract.rs と contract/ の下。
# 内部 ID の型の集合 T: PrincipalId・AuditActor・AuditTarget・AuditAuthnEventId（マクロで作る型で、名前の形でも閉包でも拾えないため固定の名前で持つ）、名前の形 AuthEventId・Internal*Id・*InternalId、
#   および本番メンバーの struct・enum・union・type・use-as のうち、定義が T の名前を含むものの閉包。
# 規則:
#   R0（検査不能=2）: 番兵の型・ファイルが無い（名前の変更で黙って合格しないため）。
#   R1a: 境界の外の「公開の口」の fn の戻り値が T を含む。R1b: 境界の外の pub struct の pub の欄・pub enum の中身が T を含む。
#   R1c: 名前が View で終わるか Export を含む struct・enum の定義が T を含む、またはその impl の公開の口の戻り値が T を含む（境界の内外を問わない）。
#   R2: 公開の口の fn の名前が audit と照会系の語、または trait の名前が監査の照会・エクスポートの形（本体は照会の口を持たない）。
#       crates/db-tests/src/contract* で当たったものは参考の X2（試験専用の AuditReadBack。合否に入れるかは人が決める）。
#   R3a: Cursor を含む型が形を見せる（pub enum・pub の欄・type 別名・Serialize/Deserialize）。R3b: その型の公開の口の戻り値が整数・タプル・T。
#   R3c: cursor・continuation・page_token の名前の引数・戻り値・pub の欄の型が整数・タプル・T。R3d: Cursor を含む型の定義が T を含む。
#   「公開の口」: 素の pub fn・pub trait の fn・trait impl の fn（pub(crate) 等と非公開の inherent fn は除く。fn の本体の中は見ない）。
# 終了コード: 0 = R1〜R3 が 0 件で検査不能も無い。1 = 違反・自己試験の失敗。2 = 検査不能。1 と 2 が両方あるときは 1 を優先する。
# 限界: マクロが作る項目・include!・#[path]・`mod x;` で分けたファイル・where 句の中・dyn Trait の先で T を返す形・行頭にない cfg(test) の別形は見えない。
#   秘密値（AAUD-32）と他の sector の値はこの走査の範囲外。0 件の規則は「対象が無い」ことを表すだけで、満たした証明ではない。BSD awk は未検証。
# 誤検出は走査を緩めず、名前・形を直すか人に伺う。
# 出力は規則 ID・件数・相対パス:行・型名や識別子だけ（ソースの行の中身・絶対パスは出さない）。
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

# check-crypto-primitives.sh と同じ分類に保つ。
PROD_DIRS=(core secret db-tests client plugin-oidc backend)
TEST_ONLY_DIRS=(rp-stub console-stub it-harness e2e-harness load-harness trial-deps adapter-pg third-party-host minimal-host)
TMP_DIR="$(mktemp -d)" || exit 2
trap 'rm -rf -- "${TMP_DIR}"' EXIT

# 字句解析は check-db-contract.sh の AWK_LEX の写し。
# bash 3.2 は $( ) 内の here-document の引用符を数え誤るため、read で受ける。
# read -d '' は区切りが無いまま EOF に達すると 1 を返すので、set -e のために || true を付ける（AWK_LEX・AWK_P とも）。
IFS= read -r -d '' AWK_LEX <<'AWK' || true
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
[ -n "${AWK_LEX}" ] || { echo "[check-audit-ids.sh] error: awk lexer program is empty; cannot inspect" >&2; exit 2; }

# bash 3.2 は $( ) 内の here-document の引用符を数え誤るため、read で受ける。
IFS= read -r -d '' AWK_P <<'AWK' || true
function isT(id) { return (id in TSET) || id ~ /^AuthEventId$/ || id ~ /^Internal[A-Za-z0-9_]*Id$/ || id ~ /InternalId$/ }
function hasT(t,   a, n, k, x) {
  x = t; gsub(/[^A-Za-z0-9_]/, " ", x); n = split(x, a, " ")
  for (k = 1; k <= n; k++) if (isT(a[k])) return a[k]
  return ""
}
function badcur(t) {
  if (hasT(t) != "") return 1
  if (t ~ /(^|[^A-Za-z0-9_])(u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize)([^A-Za-z0-9_]|$)/) return 1
  if (t ~ /[(][ \t]*[^ \t)]/) return 1
  return 0
}
function blanks(n,   s) { s = ""; while (length(s) < n) s = s "                    "; return substr(s, 1, n) }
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
function rep(tag, pos, what) { print tag "\t" CUR ":" line_of(pos) "\t" what }
function inB(f) {
  return (f == "crates/core/src/db_contract.rs" || index(f, "crates/core/src/db_contract/") == 1 ||
          f == "crates/db-tests/src/contract.rs" || index(f, "crates/db-tests/src/contract/") == 1)
}
function inDbtc(f) { return (f == "crates/db-tests/src/contract.rs" || index(f, "crates/db-tests/src/contract/") == 1) }
function curname(n) { return (n ~ /cursor/ || n ~ /continuation/ || n ~ /page_token/) }
function audq(nm,   a, n, k, t, ha, hv) {
  n = split(nm, a, "_"); ha = 0; hv = 0
  for (k = 1; k <= n; k++) {
    t = a[k]
    if (t ~ /^audit/) ha = 1
    if (t ~ /^(query|queries|export|search|list|find|fetch|lookup|read|get|page|scan|iter|stream|dump)(s|es)?$/) hv = 1
  }
  return (ha && hv)
}
function audtrait(nm) {
  return (nm ~ /Audit.*(Query|Export|Reader|Read|Search|Lookup|Source)/ || nm ~ /(Query|Export).*Audit/)
}
# attrs_strip(h): 先頭の属性を ATTR に集め、残りを返す。
function attrs_strip(h,   e) {
  ATTR = ""
  while (match(h, /^[ \t]*#!?\[/)) {
    e = skipto(h, RLENGTH, "[", "]")
    if (e == 0) break
    ATTR = ATTR " " substr(h, 1, e)
    h = substr(h, e + 1)
  }
  sub(/^[ \t]+/, "", h)
  return h
}
# vis_strip(h): VIS を "pub"・"restricted"・"" にして残りを返す。
function vis_strip(h) {
  VIS = ""
  if (match(h, /^pub[ \t]*[(]/)) {
    VIS = "restricted"; h = substr(h, RLENGTH)
    h = substr(h, skipto(h, 1, "(", ")") + 1)
  } else if (match(h, /^pub[ \t]+/)) { VIS = "pub"; h = substr(h, RLENGTH + 1) }
  sub(/^[ \t]+/, "", h)
  return h
}
function lastident(s,   a, n, x) {
  x = s; gsub(/<.*$/, "", x); gsub(/[^A-Za-z0-9_]/, " ", x)
  n = split(x, a, " ")
  return (n > 0) ? a[n] : ""
}
# idents(s): 識別子を空白区切りで返す。
function idents(s,   x) { x = s; gsub(/[^A-Za-z0-9_]/, " ", x); return x }

# fields(body, pos, kindname, vis, tuple): 欄の解析。pub の欄の型が T を含めば R1b。cursor 名の pub の欄は R3c。
function fields(body, pos, nm, vis, f,   it, n, k, x, fv, ty, fname) {
  delete it
  n = splittop(body, it)
  for (k = 1; k <= n; k++) {
    x = attrs_strip(it[k])
    x = vis_strip(x); fv = VIS
    if (fv != "pub") continue
    fname = ""; ty = x
    if (match(x, /^[A-Za-z_][A-Za-z0-9_]*[ \t]*:/)) { fname = substr(x, 1, RLENGTH - 1); gsub(/[ \t]/, "", fname); ty = substr(x, RLENGTH + 1) }
    PUBTY = PUBTY " " ty
    if (!inB(f) && vis == "pub" && hasT(ty) != "") rep("R1b", pos, nm " field:" hasT(ty))
    if (curname(tolower(fname)) && badcur(ty)) rep("R3c", pos, nm " field:" fname)
  }
}

# typedef(kind, nm, vis, body, pos, attrs, whole): struct・enum・union・alias の検査と DEF の出力。
function typedef(kind, nm, vis, body, pos, attrs, whole, tuple,   isv) {
  if (MODE == "defs") { print "DEF\t" nm "\t" idents(whole); return }
  PUBTY = ""
  if (kind == "enum") {
    if (vis == "pub" && !inB(CUR) && hasT(body) != "") rep("R1b", pos, nm " variant:" hasT(body))
  } else if (kind == "struct" || kind == "union") {
    fields(body, pos, nm, vis, CUR)
  }
  if (nm ~ /View$/ || nm ~ /Export/) {
    rep("INFO", pos, "view " nm)
    if (hasT(whole) != "") rep("R1c", pos, nm " def:" hasT(whole))
  }
  if (nm ~ /Cursor/) {
    rep("INFO", pos, "cursor " nm)
    if (vis == "pub") {
      if (kind == "enum") rep("R3a", pos, nm " pub-enum")
      else if (kind == "alias") rep("R3a", pos, nm " alias")
      else if (PUBTY != "") rep("R3a", pos, nm " pub-field")
      if (attrs ~ /(Serialize|Deserialize)/) rep("R3a", pos, nm " serde")
    }
    if (hasT(whole) != "") rep("R3d", pos, nm " def:" hasT(whole))
  }
}

# fnsig(h, pos, ctx, trpub, selft): fn の見出しを検査する。
function fnsig(h, pos, vis, ck, trpub, selft,   nm, q, e, args, ret, gen, it, n, k, a, an, at, pubf, cv, hit, x) {
  if (!match(h, /fn[ \t]+(r#)?[A-Za-z_][A-Za-z0-9_]*/)) return
  nm = substr(h, RSTART, RLENGTH); sub(/^fn[ \t]+(r#)?/, "", nm)
  pubf = 0
  if (ck == "trait") pubf = trpub
  else if (ck == "timpl") pubf = 1
  else if (ck == "top" || ck == "mod" || ck == "iimpl") pubf = (vis == "pub")
  if (!pubf) return
  q = RSTART + RLENGTH
  while (substr(h, q, 1) ~ /[ \t]/) q++
  if (substr(h, q, 1) == "<") { e = skipto(h, q, "<", ">"); if (e == 0) { print "ERR\t" CUR "\tsig"; return }; q = e + 1 }
  while (substr(h, q, 1) ~ /[ \t]/) q++
  if (substr(h, q, 1) != "(") { print "ERR\t" CUR "\tsig"; return }
  e = skipto(h, q, "(", ")")
  if (e == 0) { print "ERR\t" CUR "\tsig"; return }
  args = substr(h, q + 1, e - q - 1)
  ret = substr(h, e + 1)
  if (match(ret, /^[ \t]*->/)) { ret = substr(ret, RLENGTH + 1); sub(/[ \t]where[ \t].*$/, "", ret) } else ret = ""
  if (MODE == "defs") return
  # Self は impl の対象の型に解決して判定する（Self::Item のような関連型は解決しない）。
  if (selft != "") { x = " " ret " "; while (match(x, /[^A-Za-z0-9_:]Self[^A-Za-z0-9_:]/)) x = substr(x, 1, RSTART) selft substr(x, RSTART + RLENGTH - 1); ret = x }
  hit = hasT(ret)
  if (selft ~ /View$/ || selft ~ /Export/) { if (hit != "") rep("R1c", pos, selft "::" nm " ret:" hit) }
  else if (!inB(CUR) && hit != "") rep("R1a", pos, nm " ret:" hit)
  if (audq(nm)) rep(inDbtc(CUR) ? "X2" : "R2", pos, nm)
  if (selft ~ /Cursor/ && ret != "" && badcur(ret)) rep("R3b", pos, selft "::" nm)
  if (curname(tolower(nm)) && ret != "" && badcur(ret)) rep("R3c", pos, nm " ret")
  delete it
  n = splittop(args, it)
  for (k = 1; k <= n; k++) {
    a = attrs_strip(it[k])
    if (!match(a, /^[A-Za-z_][A-Za-z0-9_]*[ \t]*:/)) continue
    an = substr(a, 1, RLENGTH - 1); gsub(/[ \t]/, "", an)
    at = substr(a, RLENGTH + 1)
    if (curname(tolower(an)) && badcur(at)) rep("R3c", pos, nm " arg:" an)
  }
}

# decl(h, pos, ck, trpub, selft): `;` で終わる見出し（本体なしの fn・タプル struct・type・use）。
function decl(h, pos, ck, trpub, selft,   ho, nm, e, q, body, whole, ids, x, rest, a, b) {
  ho = attrs_strip(h); h = ho
  if (h ~ /^[ \t]*$/) return
  h = vis_strip(h)
  if (match(h, /^((const|async|unsafe|default|safe|extern)[ \t]*("[ \t]*")?[ \t]+)*fn[ \t]/)) { fnsig(h, pos, VIS, ck, trpub, selft); return }
  if (match(h, /^struct[ \t]+(r#)?[A-Za-z_][A-Za-z0-9_]*/)) {
    nm = substr(h, 1, RLENGTH); sub(/^struct[ \t]+(r#)?/, "", nm)
    q = index(h, "(")
    body = ""
    if (q > 0) { e = skipto(h, q, "(", ")"); if (e > 0) body = substr(h, q + 1, e - q - 1) }
    typedef("struct", nm, VIS, body, pos, ATTR, h, 1)
    return
  }
  if (match(h, /^type[ \t]+(r#)?[A-Za-z_][A-Za-z0-9_]*/)) {
    nm = substr(h, 1, RLENGTH); sub(/^type[ \t]+(r#)?/, "", nm)
    if (ck == "top" || ck == "mod") typedef("alias", nm, VIS, "", pos, ATTR, h, 0)
    return
  }
  if (h ~ /^use[ \t]/) {
    x = h
    while (match(x, /[A-Za-z_][A-Za-z0-9_]*[ \t]+as[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
      a = substr(x, RSTART, RLENGTH); x = substr(x, RSTART + RLENGTH)
      b = a; sub(/[ \t]+as[ \t]+.*$/, "", a); sub(/^.*[ \t]as[ \t]+/, "", b)
      if (MODE == "defs") print "DEF\t" b "\t" a
      else if (b ~ /Cursor/ && VIS == "pub") rep("R3a", pos, b " alias")
    }
  }
}

# blk_open(h, pos): `{` で始まるブロックを分類して積む。
function blk_open(h, pos,   ho, nm, e, rest, ft, tr, ge, k, tp) {
  ho = attrs_strip(h); h = ho
  KA[sp + 1] = ATTR
  h = vis_strip(h)
  sp++
  K[sp] = "other"; KS[sp] = pos + 1; KN[sp] = ""; KV[sp] = VIS; KT[sp] = ""; KP[sp] = 0; KPOS[sp] = pos
  if (match(h, /^((const|async|unsafe|default|safe|extern)[ \t]*("[ \t]*")?[ \t]+)*fn[ \t]/)) {
    fnsig(h, pos, VIS, PK[sp], PP[sp], PT[sp]); K[sp] = "skip"; return
  }
  if (match(h, /^(unsafe[ \t]+)?(auto[ \t]+)?trait[ \t]+(r#)?[A-Za-z_][A-Za-z0-9_]*/)) {
    nm = substr(h, 1, RLENGTH); sub(/^.*trait[ \t]+(r#)?/, "", nm)
    K[sp] = "trait"; KN[sp] = nm; KP[sp] = (VIS == "pub")
    if (MODE != "defs" && VIS == "pub" && audtrait(nm)) rep(inDbtc(CUR) ? "X2" : "R2", pos, nm " trait")
    return
  }
  if (match(h, /^(unsafe[ \t]+)?impl[ \t<]/)) {
    rest = h; sub(/^(unsafe[ \t]+)?impl[ \t]*/, "", rest)
    if (substr(rest, 1, 1) == "<") { ge = skipto(rest, 1, "<", ">"); rest = (ge > 0) ? substr(rest, ge + 1) : "" }
    sub(/[ \t]where[ \t].*$/, "", rest)
    k = index(rest, " for ")
    if (k > 0) {
      tr = substr(rest, 1, k - 1); tp = substr(rest, k + 5)
      K[sp] = "timpl"; KT[sp] = lastident(tp)
      if (MODE != "defs" && lastident(tp) ~ /Cursor/ && lastident(tr) ~ /^(Serialize|Deserialize)$/) rep("R3a", pos, lastident(tp) " serde-impl")
    } else { K[sp] = "iimpl"; KT[sp] = lastident(rest) }
    return
  }
  if (match(h, /^(struct|enum|union)[ \t]+(r#)?[A-Za-z_][A-Za-z0-9_]*/)) {
    nm = substr(h, 1, RLENGTH); ft = nm; sub(/[ \t].*$/, "", ft); sub(/^[a-z]+[ \t]+(r#)?/, "", nm)
    K[sp] = "def"; KN[sp] = nm; KT[sp] = ft; KHDR[sp] = h
    return
  }
  if (match(h, /^mod[ \t]/)) { K[sp] = "mod"; return }
  if (h ~ /^macro_rules[ \t]*!/) { K[sp] = "skip"; return }
  K[sp] = "skip"
}

function parse(f,   rest, off, pos, ch, hs, pd, h, ck, t, body, ho, top, ud, uh) {
  off = 0; hs = 1; pd = 0; ud = 0; sp = 0; K[0] = "top"; PK[0] = "top"
  rest = S
  while (match(rest, /[][{};()]/)) {
    ch = substr(rest, RSTART, 1); pos = off + RSTART
    rest = substr(rest, RSTART + 1); off = pos
    # use 文の {...} は ; までを 1 つの見出しとして decl に渡す（as 別名を落とさない）。
    if (ud > 0) { if (ch == "{") ud++; else if (ch == "}") ud--; continue }
    if (ch == "(" || ch == "[") { pd++; continue }
    if (ch == ")" || ch == "]") { pd--; continue }
    if (pd > 0) continue
    ck = K[sp]
    if (ck == "skip" || ck == "def") {
      if (ch == "{") { sp++; K[sp] = "skip"; PK[sp] = ""; }
      else if (ch == "}") {
        if (ck == "def") finish_def(pos)
        sp--; hs = pos + 1
      }
      continue
    }
    if (ch == "{") {
      h = substr(S, hs, pos - hs)
      if (vis_strip(attrs_strip(h)) ~ /^use[ \t]/) { ud = 1; continue }
      PK[sp + 1] = ck; PP[sp + 1] = KP[sp]; PT[sp + 1] = KT[sp]
      blk_open(h, pos)
      hs = pos + 1
    } else if (ch == "}") {
      sp--; hs = pos + 1
      if (sp < 0) { print "ERR\t" f "\tunbalanced"; return }
    } else {
      h = substr(S, hs, pos - hs)
      decl(h, pos, (ck == "other") ? "mod" : ck, KP[sp], KT[sp])
      hs = pos + 1
    }
  }
  if (sp != 0 || pd != 0) print "ERR\t" f "\tunbalanced"
}
function finish_def(pos,   body, b) {
  body = substr(S, KS[sp], pos - KS[sp])
  typedef(KT[sp], KN[sp], KV[sp], body, KPOS[sp], KA[sp], KHDR[sp] " " body, 0)
}

function finish(f,   i, t, o1, c1, o2, c2, o3, c3, e, st, en, rest, len) {
  CUR = f
  if (blk > 0 || instr || inraw) { print "ERR\t" f "\tunclosed"; return }
  S = ""
  for (i = 1; i <= NL; i++) { LS[i] = length(S) + 1; S = S AS[i] " " }
  t = S
  o1 = gsub(/[{]/, "", t); c1 = gsub(/[}]/, "", t)
  o2 = gsub(/[(]/, "", t); c2 = gsub(/[)]/, "", t)
  o3 = gsub(/[[]/, "", t); c3 = gsub(/[]]/, "", t)
  if (o1 != c1 || o2 != c2 || o3 != c3) { print "ERR\t" f "\tunbalanced"; return }
  # #[cfg(test)] の項目を空白に置く。
  while (match(S, /#\[cfg\(test\)\]/)) {
    st = RSTART; en = cfg_end(st + RLENGTH)
    if (en == 0) { print "ERR\t" f "\tcfg"; return }
    S = substr(S, 1, st - 1) blanks(en - st + 1) substr(S, en + 1)
  }
  parse(f)
}
# cfg_end(p): p から項目の終わり（深さ 0 の最初の { に対応する } か、{ の前の深さ 0 の ;）の位置。
function cfg_end(p,   k, n, ch, d, bo) {
  d = 0; bo = 0; n = length(S)
  for (k = p; k <= n; k++) {
    ch = substr(S, k, 1)
    if (ch == "{" || ch == "(" || ch == "[") { if (ch == "{" && d == 0) bo = 1; d++ }
    else if (ch == "}" || ch == ")" || ch == "]") { d--; if (d == 0 && ch == "}" && bo) return k; if (d < 0) return 0 }
    else if (ch == ";" && d == 0 && !bo) return k
  }
  return 0
}

BEGIN {
  for (c = 32; c < 127; c++) PR = PR sprintf("%c", c)
  TSET["PrincipalId"] = 1; TSET["AuditActor"] = 1; TSET["AuditTarget"] = 1; TSET["AuditAuthnEventId"] = 1
  if (TFILE != "") while ((getline line < TFILE) > 0) if (line != "") TSET[line] = 1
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
[ -n "${AWK_P}" ] || { echo "[check-audit-ids.sh] error: awk scan program is empty; cannot inspect" >&2; exit 2; }
AWK_SCAN="${AWK_LEX}
${AWK_P}"

# defs_of <出力先> <file>...: 定義の一覧（DEF 行）を作る。
defs_of() {
  local out="$1"
  shift
  [ "$#" -gt 0 ] || return 2
  awk -v MODE=defs -v TFILE= "${AWK_SCAN}" "$@" >"${out}" || return 2
}
# closure <DEF 行の出力> <T の出力先>: 基本の 3 つと名前の形から、定義が T を含む型を足して増えなくなるまで繰り返す。
closure() {
  awk -F'\t' '
    function isT(id) { return (id in T) || id ~ /^AuthEventId$/ || id ~ /^Internal[A-Za-z0-9_]*Id$/ || id ~ /InternalId$/ }
    BEGIN { T["PrincipalId"] = 1; T["AuditActor"] = 1; T["AuditTarget"] = 1; T["AuditAuthnEventId"] = 1 }
    $1 == "DEF" { nd++; DN[nd] = $2; DI[nd] = $3 }
    END {
      do {
        ch = 0
        for (i = 1; i <= nd; i++) {
          if (DN[i] in T) continue
          n = split(DI[i], a, " ")
          for (k = 1; k <= n; k++) if (isT(a[k])) { T[DN[i]] = 1; ch = 1; break }
        }
      } while (ch)
      for (x in T) print x
    }' "$1" | sort >"$2" || return 2
}
# scan_with <出力先> <T の一覧> <file>...: 走査の本体。
scan_with() {
  local out="$1" tf="$2"
  shift 2
  [ "$#" -gt 0 ] || return 2
  awk -v MODE=scan -v TFILE="${tf}" "${AWK_SCAN}" "$@" >"${out}" || return 2
}
# pipeline <走査の出力先> <T の出力先> <file>...: 定義 → 閉包 → 走査。
pipeline() {
  local out="$1" tf="$2" d
  shift 2
  d="$(mktemp "${TMP_DIR}/defs.XXXXXX")"
  defs_of "${d}" "$@" || return 2
  closure "${d}" "${tf}" || return 2
  scan_with "${out}" "${tf}" "$@"
}
cnt() { awk -F'\t' -v k="$2" '$1 == k { n++ } END { print n + 0 }' "$1"; }
RULES="R1a R1b R1c R2 R3a R3b R3c R3d"
# verdict_code <走査の出力>: 0 = R1〜R3 が 0 件で検査不能も無い。1 = 違反。2 = 検査不能。
verdict_code() {
  local r n=0 e
  for r in ${RULES}; do n=$((n + $(cnt "$1" "${r}"))); done
  e="$(cnt "$1" ERR)"
  if [ "${n}" -ge 1 ]; then echo 1; elif [ "${e}" -ge 1 ]; then echo 2; else echo 0; fi
}
combine() {
  if [ "$1" -eq 1 ] || [ "$2" -eq 1 ]; then echo 1; elif [ "$1" -ne 0 ] || [ "$2" -ne 0 ]; then echo 2; else echo 0; fi
}

# 番兵（R0）: 型の名前の変更・ファイルの移動で黙って合格しないための確認。足りなければ 2。
sentinels_ok() {
  local f
  for f in crates/core/src/db_contract/principal.rs crates/core/src/db_contract/audit.rs crates/db-tests/src/contract/audit.rs; do
    if [ ! -f "${f}" ] || [ -L "${f}" ]; then return 1; fi
  done
  grep -q 'pub struct PrincipalId' crates/core/src/db_contract/principal.rs || return 1
  grep -q 'pub enum AuditActor' crates/core/src/db_contract/audit.rs || return 1
  grep -q 'pub enum AuditTarget' crates/core/src/db_contract/audit.rs || return 1
  grep -q 'pub trait AuditStore' crates/core/src/db_contract/audit.rs || return 1
  grep -q -E '^[[:space:]]*AuditAuthnEventId[[:space:]]*$' crates/core/src/db_contract/audit.rs || return 1
  return 0
}

# --- 自己試験: 合成の見本で検出器が働くことを毎回確かめる（常に 0 を返す状態を防ぐ）。ケースは子シェルで流す ---
st_fail() {
  : >>"${TMP_DIR}/selftest.failed"
  log "$@"
}
st_case() {
  mkdir -p -- "${TMP_DIR}/case-$1"
  cd -- "${TMP_DIR}/case-$1"
}
# w <path> <中身>
w() {
  mkdir -p -- "$(dirname "$1")"
  printf '%s\n' "$2" >"$1"
}
# st_check <ラベル> <期待の終了コード> <規則=件数>...
st_check() {
  local label="$1" want="$2" out tf files=() f pair got
  shift 2
  out="$(mktemp "${TMP_DIR}/out.XXXXXX")"
  tf="$(mktemp "${TMP_DIR}/t.XXXXXX")"
  while IFS= read -r f; do files[${#files[@]}]="${f#./}"; done < <(find . -type f -name '*.rs' | sort)
  if ! pipeline "${out}" "${tf}" "${files[@]}"; then
    st_fail "selftest ${label}: scan failed"
    return 0
  fi
  got="$(verdict_code "${out}")"
  if [ "${got}" -ne "${want}" ]; then
    st_fail "selftest ${label}: code=${got} (want ${want})"
  fi
  for pair in "$@"; do
    if [ "$(cnt "${out}" "${pair%%=*}")" -ne "${pair#*=}" ]; then
      st_fail "selftest ${label}: ${pair%%=*}=$(cnt "${out}" "${pair%%=*}") (want ${pair#*=})"
    fi
  done
}
PRINC='pub struct PrincipalId(Vec<u8>);'
selftest() {
  (
    st_case neg
    w crates/core/src/db_contract/principal.rs "${PRINC}
impl PrincipalId { pub fn as_bytes(&self) -> &[u8] { &self.0 } pub fn me(&self) -> &PrincipalId { self } }"
    w crates/core/src/db_contract/audit.rs 'pub enum AuditActor { Principal(PrincipalId) }
pub enum AuditTarget { Principal(PrincipalId) }
pub struct NewAuditEntry { actor: Option<AuditActor> }
impl NewAuditEntry { pub fn actor(&self) -> Option<&AuditActor> { None } }
pub trait AuditStore { fn append_audit_entry(&self, e: NewAuditEntry); }'
    w crates/db-tests/src/contract/audit.rs 'pub struct ReadBackAuditEntry { a: AuditActor }
pub trait AuditReadBack { fn read_back_audit_entries(&self) -> Vec<ReadBackAuditEntry>; }'
    w crates/core/src/x.rs 'pub fn f(p: &PrincipalId) -> u8 { 0 }
pub(crate) fn g() -> PrincipalId { todo!() }
fn h() -> PrincipalId { todo!() }
// pub fn c() -> PrincipalId
pub const S: &str = "pub fn k() -> PrincipalId";
#[cfg(test)]
mod t { pub fn z() -> PrincipalId { todo!() } }
pub struct ExportCursor(Vec<u8>);
pub struct Plain { pub n: u8, hidden: PrincipalId }
pub fn arr(a: [u8; 32]) -> u8 { let _ = a; 0 }
pub struct InviteRecordView { pub n: u8 }'
    st_check neg 0 R1a=0 R1b=0 R1c=0 R2=0 R3a=0 R3b=0 R3c=0 R3d=0 X2=2
  )
  (
    st_case r1a
    w crates/core/src/db_contract/principal.rs "${PRINC}"
    w crates/core/src/a.rs 'pub struct W { p: PrincipalId }
impl W { pub fn who(&self) -> Option<PrincipalId> { None } pub fn w2(&self) -> Vec<W> { vec![] } }
type Pid = PrincipalId;
pub fn f() -> Pid { todo!() }
pub trait Tr { fn q(&self) -> (u8, PrincipalId); }
pub struct Ix; impl Iterator for Ix { type Item = u8; fn next(&mut self) -> Option<PrincipalId> { None } }'
    st_check r1a 1 R1a=5
  )
  (
    st_case r1aself
    w crates/core/src/db_contract/principal.rs "${PRINC}"
    w crates/core/src/a.rs 'pub struct W { p: PrincipalId }
impl W { pub fn mk() -> Self { todo!() } pub fn opt(&self) -> Option<Self> { None } pub fn it(&self) -> Self::Item { todo!() } }
pub struct Ok2 { n: u8 }
impl Ok2 { pub fn mk() -> Self { todo!() } }'
    st_check r1aself 1 R1a=2
  )
  (
    st_case grpuse
    w crates/core/src/db_contract/principal.rs "${PRINC}"
    w crates/core/src/a.rs 'pub use crate::db_contract::principal::{PrincipalId as Pid};
pub fn f() -> Pid { todo!() }
pub use crate::x::{Foo as PageCursor, Bar};'
    st_check grpuse 1 R1a=1 R3a=1
  )
  (
    st_case r1b
    w crates/core/src/db_contract/principal.rs "${PRINC}"
    w crates/core/src/a.rs 'pub struct S1 { pub p: PrincipalId }
pub struct S2(pub PrincipalId);
pub enum E1 { A(PrincipalId) }
pub struct Ok1 { p: PrincipalId }'
    st_check r1b 1 R1b=3
  )
  (
    st_case r1c
    w crates/core/src/db_contract/principal.rs "${PRINC}"
    w crates/core/src/db_contract/audit.rs 'pub struct AuditRecordView { p: PrincipalId }'
    w crates/core/src/b.rs 'pub struct FooExport { n: u8 }
impl FooExport { pub fn id(&self) -> PrincipalId { todo!() } }'
    st_check r1c 1 R1c=2
  )
  (
    st_case r2
    w crates/core/src/db_contract/principal.rs "${PRINC}"
    w crates/core/src/a.rs 'pub trait AuditQuery { fn list_audit_entries(&self); }
pub fn export_audit() {}'
    w crates/core/src/db_contract/audit.rs 'pub trait AuditStore { fn export_audit(&self); }'
    st_check r2 1 R2=4
  )
  (
    st_case r3a
    w crates/core/src/db_contract/principal.rs "${PRINC}"
    w crates/core/src/a.rs 'pub struct PageCursor { pub pos: u64 }
pub enum ExportCursor { A }
pub type OldCursor = u64;
#[derive(Clone, Serialize)]
pub struct SerCursor(Vec<u8>);
pub struct SafeCursor(Vec<u8>);'
    st_check r3a 1 R3a=4
  )
  (
    st_case r3bcd
    w crates/core/src/db_contract/principal.rs "${PRINC}"
    w crates/core/src/a.rs 'pub struct NextCursor(Vec<u8>);
impl NextCursor { pub fn position(&self) -> u64 { 0 } }
pub fn next(cursor: u64) {}
pub fn page(x: u8) -> (u8, u8) { (x, x) }
pub fn cursor_of(v: &[u8]) -> usize { 0 }
pub struct HoldCursor { who: PrincipalId }
pub struct Req { pub cursor: u64 }'
    st_check r3bcd 1 R3b=1 R3c=3 R3d=1
  )
  (
    st_case authnid
    w crates/core/src/db_contract/principal.rs "${PRINC}"
    w crates/core/src/db_contract/audit.rs 'audit_bytes_id!(
    AuditAuthnEventId
);
pub struct AuditAuthnEventPair { internal: AuditAuthnEventId }
pub struct AuditSectorAuthnEventId(Vec<u8>);'
    w crates/core/src/a.rs 'pub fn f() -> AuditAuthnEventId { todo!() }'
    st_check authnid 1 R1a=1
  )
  (
    st_case authnpair
    w crates/core/src/db_contract/principal.rs "${PRINC}"
    w crates/core/src/db_contract/audit.rs 'audit_bytes_id!(
    AuditAuthnEventId
);
pub struct AuditAuthnEventPair { internal: AuditAuthnEventId }
pub struct AuditSectorAuthnEventId(Vec<u8>);'
    w crates/core/src/a.rs 'pub fn g() -> AuditAuthnEventPair { todo!() }'
    st_check authnpair 1 R1a=1
  )
  (
    st_case authnsector
    w crates/core/src/db_contract/principal.rs "${PRINC}"
    w crates/core/src/db_contract/audit.rs 'audit_bytes_id!(
    AuditAuthnEventId
);
pub struct AuditSectorAuthnEventId(Vec<u8>);'
    w crates/core/src/a.rs 'pub fn s() -> AuditSectorAuthnEventId { todo!() }'
    st_check authnsector 0 R1a=0 R1b=0 R1c=0
  )
  (
    st_case sent
    w crates/core/src/a.rs 'pub fn f() {}'
    if sentinels_ok; then st_fail "selftest sent: sentinels reported present"; fi
  )
  (
    st_case unbal
    w crates/core/src/db_contract/principal.rs "${PRINC}"
    w crates/core/src/a.rs 'pub fn f() {'
    st_check unbal 2 ERR=1
  )
  (
    st_case unbal2
    w crates/core/src/db_contract/principal.rs "${PRINC}"
    w crates/core/src/a.rs 'pub fn f() {'
    w crates/core/src/b.rs 'pub fn g() -> PrincipalId { todo!() }'
    st_check unbal2 1 R1a=1 ERR=1
  )
  (
    if [ "$(combine 1 2)" != 1 ] || [ "$(combine 2 0)" != 2 ] || [ "$(combine 0 0)" != 0 ]; then st_fail "selftest combine"; fi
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

in_list() {
  local x="$1"
  shift
  local y
  for y in "$@"; do [ "${x}" = "${y}" ] && return 0; done
  return 1
}
# 分類の照合: 重複・分類漏れは検査不能（2）。
for p in "${PROD_DIRS[@]}"; do
  if in_list "${p}" "${TEST_ONLY_DIRS[@]}"; then
    log "error: crate classified as both production and test-only: ${p}; cannot inspect"
    exit 2
  fi
done
TRACKED="$(git ls-files -z -- crates/ | tr '\0' '\n' | cut -d/ -f2 | sort -u)" || {
  log "error: cannot list crates; cannot inspect"
  exit 2
}
for name in ${TRACKED}; do
  if ! in_list "${name}" "${PROD_DIRS[@]}" && ! in_list "${name}" "${TEST_ONLY_DIRS[@]}"; then
    log "error: crate not classified (add to PROD_DIRS or TEST_ONLY_DIRS): ${name}; cannot inspect"
    exit 2
  fi
done

if ! sentinels_ok; then
  log "error: sentinel type or file is missing (R0); cannot inspect"
  exit 2
fi

LIST_RS_OUT=()
# list_rs <dir>: crates/<dir>/src/ の *.rs を LIST_RS_OUT に集める。制御文字・通常でないファイルは検査不能（2）。
list_rs() {
  local list="${TMP_DIR}/list.rs" f
  git ls-files -z --cached --others --exclude-standard -- "crates/$1/src/" >"${list}" || {
    log "error: failed to list files; cannot inspect"
    exit 2
  }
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

prod_rs=()
for d in "${PROD_DIRS[@]}"; do
  LIST_RS_OUT=()
  list_rs "${d}"
  prod_rs=(${prod_rs[@]+"${prod_rs[@]}"} ${LIST_RS_OUT[@]+"${LIST_RS_OUT[@]}"})
done
test_rs=()
for d in "${TEST_ONLY_DIRS[@]}"; do
  LIST_RS_OUT=()
  list_rs "${d}"
  test_rs=(${test_rs[@]+"${test_rs[@]}"} ${LIST_RS_OUT[@]+"${LIST_RS_OUT[@]}"})
done
if [ "${#prod_rs[@]}" -eq 0 ]; then
  log "error: no production target files; cannot inspect"
  exit 2
fi

log "scope: production members=${PROD_DIRS[*]} (${#prod_rs[@]} files, crates/<name>/src/); exclude=comments, string contents, #[cfg(test)] items"
out="${TMP_DIR}/scan.out"
tfile="${TMP_DIR}/t.list"
if ! pipeline "${out}" "${tfile}" "${prod_rs[@]}"; then
  log "error: scan failed; cannot inspect"
  exit 2
fi
log "internal-id types T ($(wc -l <"${tfile}" | tr -d ' ') names, from the 4 base types, name forms and the closure over definitions):"
sed 's/^/  /' "${tfile}" >&2
for r in ${RULES}; do
  log "${r}: $(cnt "${out}" "${r}")"
done
awk -F'\t' '$1 ~ /^R[0-9]/ || $1 == "ERR" { print "  " $1 ": " $2 ($3 != "" ? " " $3 : "") }' "${out}" >&2
log "scan errors: $(cnt "${out}" ERR)"
log "reference only (not counted): X2 (audit read-back in crates/db-tests/src/contract*)=$(cnt "${out}" X2)"
awk -F'\t' '$1 == "X2" { print "  X2: " $2 " " $3 }' "${out}" >&2
log "inspected: view/export types=$(awk -F'\t' '$1 == "INFO" && $3 ~ /^view / { n++ } END { print n + 0 }' "${out}"), cursor types=$(awk -F'\t' '$1 == "INFO" && $3 ~ /^cursor / { n++ } END { print n + 0 }' "${out}") (0 means no target, not a proof of satisfaction)"

# 試験専用メンバー: 規則ごとの件数だけを参考に出す（合否に入れない）。
if [ "${#test_rs[@]}" -gt 0 ]; then
  tout="${TMP_DIR}/scan-test.out"
  if scan_with "${tout}" "${tfile}" "${test_rs[@]}"; then
    line=""
    for r in ${RULES}; do line="${line} ${r}=$(cnt "${tout}" "${r}")"; done
    log "reference only, test-only members (${#test_rs[@]} files, not counted):${line}"
  else
    log "warning: scan of test-only members failed (reference only)"
  fi
fi

code="$(verdict_code "${out}")"
case "${code}" in
  0) log "ok: no internal id in public return values, query/export entry points or cursors" ;;
  1) log "violation: an internal id may leave through a public return value, a query entry point or a cursor" ;;
  *) log "cannot inspect: the scan was incomplete" ;;
esac
exit "${code}"
