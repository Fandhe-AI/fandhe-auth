#!/usr/bin/env bash
# deprecated と移行期間の規則（LIB-9・TASK-717 (4/8)）の判定部。道具（cargo・cargo-semver-checks）を使わない関数だけを持つ。
# check-deprecation.sh と scripts/hooks/test-hooks-20.sh が source する。lintcfg_count_stdin は lintcfg-lib.sh（呼ぶ側が source する）。bash 3.2 互換。
# 規則（書き手の提案。確定は人）:
#   DP0 今の木の #[deprecated] は since = "X.Y.Z" と空でない note を持つ。
#   DP1 削除された公開項目は、基準の木で #[deprecated] が付いていた。
#   DP2 その since は基準の版以下（deprecated と削除を同じ版で行っていない）。
#   DP3 削除が 1 件以上なら、版は cargo の読みで major に上がっている。
# 発見的な走査（ファイル全体を 1 回写して前から読む）。マクロが作る項目は見ず、マクロ呼び出し・macro_rules! の括弧の中の行・同じ行に複数の項目がある行・閉じないコメントや文字列・閉じない \\u{ の文字リテラル・括弧が閉じない属性は検査不能（終了コード 2）にする。ASCII 以外の文字リテラルは 1 つの文字リテラルとして読む。
# 公開の事実・移行期間の長さ・変更記録は見ない。

# dep_ver_valid <版>: X.Y.Z（数字だけ。各桁は 9 桁まで。算術の回り込みを避ける）なら 0。
dep_ver_valid() {
  local x y z
  case "$1" in
    "" | *[!0-9.]* | .* | *. | *..*) return 1 ;;
  esac
  case "$1" in
    *.*.*.*) return 1 ;;
    *.*.*) ;;
    *) return 1 ;;
  esac
  IFS=. read -r x y z <<EOT
$1
EOT
  [ "${#x}" -le 9 ] && [ "${#y}" -le 9 ] && [ "${#z}" -le 9 ]
}

# dep_ver_cmp <a> <b>: a<b なら lt、等しければ eq、a>b なら gt、形の誤りなら bad を出す。
dep_ver_cmp() {
  local a1 a2 a3 b1 b2 b3
  if ! dep_ver_valid "$1" || ! dep_ver_valid "$2"; then echo bad; return 0; fi
  IFS=. read -r a1 a2 a3 <<EOT
$1
EOT
  IFS=. read -r b1 b2 b3 <<EOT
$2
EOT
  a1=$((10#${a1})) a2=$((10#${a2})) a3=$((10#${a3})) b1=$((10#${b1})) b2=$((10#${b2})) b3=$((10#${b3}))
  if [ "${a1}" -ne "${b1}" ]; then [ "${a1}" -lt "${b1}" ] && echo lt || echo gt
  elif [ "${a2}" -ne "${b2}" ]; then [ "${a2}" -lt "${b2}" ] && echo lt || echo gt
  elif [ "${a3}" -ne "${b3}" ]; then [ "${a3}" -lt "${b3}" ] && echo lt || echo gt
  else echo eq
  fi
}

# dep_major_raised <基準の版> <今の版>: cargo の読みで major に上がれば major、同じか上がっても major でなければ no、
# 形の誤り（pre-release を含む）・版を下げた形は bad を出す。
dep_major_raised() {
  local a1 a2 a3 b1 b2 b3 i j c
  c="$(dep_ver_cmp "$1" "$2")"
  case "${c}" in
    bad | gt) echo bad; return 0 ;;
    eq) echo no; return 0 ;;
  esac
  IFS=. read -r a1 a2 a3 <<EOT
$1
EOT
  IFS=. read -r b1 b2 b3 <<EOT
$2
EOT
  a1=$((10#${a1})) a2=$((10#${a2})) a3=$((10#${a3})) b1=$((10#${b1})) b2=$((10#${b2})) b3=$((10#${b3}))
  # i: 最初に違う桁、j: 基準の左端の 0 でない桁（全て 0 なら 2）。i <= j なら major。
  if [ "${a1}" -ne "${b1}" ]; then i=0; elif [ "${a2}" -ne "${b2}" ]; then i=1; else i=2; fi
  if [ "${a1}" -ne 0 ]; then j=0; elif [ "${a2}" -ne 0 ]; then j=1; else j=2; fi
  [ "${i}" -le "${j}" ] && echo major || echo no
}

# 属性の本文（複数行を連結した文字列）を読む awk の関数。結果: none | unknown | bad | ok:<since>。
# bad は since が X.Y.Z でない・無い、note が無い・空、または裸の #[deprecated]・#[deprecated = "..."]。unknown は cfg_attr の中の deprecated。
# shellcheck disable=SC2016
DEP_AWK_PARSE='
function dep_rep(c, n,    o) { o = ""; while (n-- > 0) o = o c; return o }
# seg の改行以外の全文字を c に置き換える（改行は残し、行番号と位置を保つ）。
function dep_fill(seg, c) { gsub(/[^\n]/, c, seg); return seg }
# 文字列の中身用。改行も x にする（文字列の内部の改行をトークン間の改行と区別するため。nlx が真のときだけ）。
function dep_fillq(seg, nlx) { if (nlx) { gsub(/./, "x", seg); return seg } return dep_fill(seg, "x") }
# 文字列（通常・raw）とコメントの中身を同じ長さで潰した写しを返す。属性名・括弧の判定は写しで行い、値は元の文字列から位置で取る。
# 閉じないブロックコメント・通常文字列・raw 文字列は、読み取りの誤り（読めない）として大域の DEP_MERR を 1 にする（呼んだ直後に見る）。
function dep_mask(s, nlx,    out, i, n, ch, p, ok, j, h, cl, k, c, e, ap, dp) {
  DEP_MERR = 0
  n = length(s); out = ""; i = 1; ap = "\047"
  while (i <= n) {
    ch = substr(s, i, 1)
    if (ch == "/" && substr(s, i + 1, 1) == "/") {
      j = i; while (j <= n && substr(s, j, 1) != "\n") j++
      out = out dep_rep(" ", j - i); i = j; continue
    }
    if (ch == "/" && substr(s, i + 1, 1) == "*") {
      # ブロックコメントは入れ子を数え、複数行にまたがっても閉じるまで潰す（改行は残す）。
      dp = 1; j = i + 2
      while (j <= n && dp > 0) {
        c = substr(s, j, 2)
        if (c == "/*") { dp++; j += 2 } else if (c == "*/") { dp--; j += 2 } else j++
      }
      if (dp > 0) DEP_MERR = 1
      out = out dep_fill(substr(s, i, j - i), " "); i = j; continue
    }
    if (ch == "r") {
      p = (i > 1) ? substr(s, i - 1, 1) : ""
      ok = (p == "" || p !~ /[A-Za-z0-9_]/)
      if (!ok && (p == "b" || p == "c") && (i == 2 || substr(s, i - 2, 1) !~ /[A-Za-z0-9_]/)) ok = 1
      if (ok) {
        j = i + 1; while (substr(s, j, 1) == "#") j++
        if (substr(s, j, 1) == "\"") {
          h = j - i - 1; cl = "\"" dep_rep("#", h)
          k = index(substr(s, j + 1), cl)
          if (k == 0) { DEP_MERR = 1; out = out substr(s, i, j - i + 1) dep_fillq(substr(s, j + 1), nlx); i = n + 1; continue }
          out = out substr(s, i, j - i + 1) dep_fillq(substr(s, j + 1, k - 1), nlx) cl
          i = j + k + length(cl); continue
        }
      }
    }
    if (ch == ap) {
      # 文字リテラル（引用符・スラッシュ・unicode エスケープ等）の中身を x にする。ライフタイムは触らない。
      c = substr(s, i + 1, 1)
      # ASCII 以外の文字リテラル（LC_ALL=C のバイト単位では 2〜4 単位になる）。引用符の間が全て ASCII 以外なら、同じ長さの x にする。
      if (c != "" && c !~ /^[\t -~]$/ && c != "\n" && c != "\r") {
        k = index(substr(s, i + 1, 5), ap)
        if (k > 1 && substr(s, i + 1, k - 1) !~ /[\t -~\n\r]/) { out = out ap dep_rep("x", k - 1) ap; i += k + 1; continue }
      }
      if (c == "\\") {
        if (substr(s, i + 2, 2) == "u{") {
          # \u{...} は閉じ括弧まで長さで切らずに読む（16 進と _ だけ。_ で長くなる形を含む）。閉じ括弧・閉じの引用符が無ければ読めない。
          k = index(substr(s, i + 4), "}")
          if (k == 0 || substr(s, i + 4, k - 1) !~ /^[0-9A-Fa-f_]+$/ || substr(s, i + 4 + k, 1) != ap) DEP_MERR = 1
          else { out = out ap dep_rep("x", k + 3) ap; i += k + 5; continue }
        } else {
          k = index(substr(s, i + 3), ap)
          if (k > 0 && k <= 10 && index(substr(s, i + 2, k), "\n") == 0) { out = out ap dep_rep("x", k + 1) ap; i += k + 3; continue }
        }
      } else if (c != "" && c != ap && c != "\n" && substr(s, i + 2, 1) == ap) { out = out ap "x" ap; i += 3; continue }
    }
    if (ch == "\"") {
      j = i + 1
      while (j <= n) { c = substr(s, j, 1); if (c == "\\") j += 2; else if (c == "\"") break; else j++ }
      if (j > n) { DEP_MERR = 1; out = out "\"" dep_fillq(substr(s, i + 1), nlx); i = n + 1; continue }
      out = out "\"" dep_fillq(substr(s, i + 1, j - i - 1), nlx) "\""; i = j + 1; continue
    }
    out = out ch; i++
  }
  return out
}
# 16 進の文字列を数にする。不正なら -1。
function dep_hex(h,    r, i, d) {
  if (h == "") return -1
  r = 0; h = tolower(h)
  for (i = 1; i <= length(h); i++) { d = index("0123456789abcdef", substr(h, i, 1)); if (d == 0) return -1; r = r * 16 + d - 1 }
  return r
}
function dep_chr(c) { return (c >= 1 && c < 128) ? sprintf("%c", c) : "?" }
# Rust の通常文字列のエスケープ（16 進・unicode・n・t・r・0・バックスラッシュ・引用符・行継続）を復号する。ASCII 以外と NUL は ? にする。
function dep_unesc(v,    out, i, n, d, k, hx) {
  out = ""; n = length(v); i = 1
  while (i <= n) {
    d = substr(v, i, 1)
    if (d != "\\") { out = out d; i++; continue }
    d = substr(v, i + 1, 1)
    if (d == "x") { out = out dep_chr(dep_hex(substr(v, i + 2, 2))); i += 4; continue }
    if (d == "u" && substr(v, i + 2, 1) == "{") {
      k = index(substr(v, i + 3), "}")
      if (k == 0) { out = out "?"; break }
      hx = substr(v, i + 3, k - 1); gsub(/_/, "", hx)
      out = out dep_chr(dep_hex(hx)); i += k + 3; continue
    }
    if (d == "n") { out = out dep_chr(10); i += 2; continue }
    if (d == "r") { out = out dep_chr(13); i += 2; continue }
    if (d == "t") { out = out dep_chr(9); i += 2; continue }
    if (d == "0") { out = out "?"; i += 2; continue }
    if (d == " " || d == "\t" || d == "\n" || d == "\r") { i += 2; while (substr(v, i, 1) ~ /[ \t\r\n]/) i++; continue }
    out = out d; i += 2
  }
  return out
}
# key = "文字列" または key = r#"文字列"# の値を返す。無ければ SOH（\001）。m は写し、o は元（同じ長さ）。
function dep_strval(m, o, key,    pre, v, p, h, st, en, mv) {
  pre = 1
  while (match(substr(m, pre), key "[ \t]*=[ \t]*(r#*\"x*\"#*|\"x*\")")) {
    p = pre + RSTART - 1
    if (p > 1 && substr(m, p - 1, 1) ~ /[A-Za-z0-9_]/) { pre = p + 1; continue }
    # 値の開始は写しで求める（キーと = の間にコメントがあっても、写しでは空白なので位置が合う）。値そのものは元の文字列から位置で取る。
    mv = substr(m, p, RLENGTH)
    sub(/^[A-Za-z_]+[ \t]*=[ \t]*/, "", mv)
    v = substr(o, p + RLENGTH - length(mv), length(mv))
    if (substr(v, 1, 1) == "r") {
      sub(/^r#*"/, "", v); sub(/"#*$/, "", v)
    } else {
      v = substr(v, 2, length(v) - 2)
      v = dep_unesc(v)
    }
    return v
  }
  return "\001"
}
function dep_parse(text, pm,    m, rest, rm, c, s, n, dd, pi, ch) {
  # 写しは文字列の中の改行も x にして作り直す（pm は使わない）。トークン間の改行だけを空白にし、文字列の内部の改行は元のまま残す。
  m = dep_mask(text, 1)
  if (DEP_MERR) return "unknown"
  for (pi = 1; pi <= length(m); pi++) if (substr(m, pi, 1) == "\n") { m = substr(m, 1, pi - 1) " " substr(m, pi + 1); text = substr(text, 1, pi - 1) " " substr(text, pi + 1) }
  if (m ~ /cfg_attr[ \t]*\(/ && m ~ /deprecated/) return "unknown"
  if (!match(m, /#[ \t]*!?[ \t]*\[[ \t]*deprecated/)) return "none"
  pi = RSTART + RLENGTH
  rest = substr(text, pi); rm = substr(m, pi)
  c = substr(rm, 1, 1)
  if (c !~ /^[] \t(=]$/) return "none"
  sub(/^[ \t]+/, "", rm)
  rest = substr(rest, length(rest) - length(rm) + 1)
  if (substr(rm, 1, 1) != "(") return "bad"
  rm = substr(rm, 2); rest = substr(rest, 2)
  # 対応する閉じ括弧までを切り出す（後続の属性の since・note を拾わない）。写しでは文字列の中身が潰れている。
  dd = 1
  for (pi = 1; pi <= length(rm); pi++) {
    ch = substr(rm, pi, 1)
    if (ch == "(") dd++
    else if (ch == ")") { dd--; if (dd == 0) break }
  }
  if (dd != 0) return "bad"
  rm = substr(rm, 1, pi - 1); rest = substr(rest, 1, pi - 1)
  s = dep_strval(rm, rest, "since")
  if (s !~ /^[0-9]+\.[0-9]+\.[0-9]+$/) return "bad"
  n = dep_strval(rm, rest, "note")
  if (n == "\001" || n ~ /^[ \t\r\n]*$/) return "bad"
  return "ok:" s
}
# --- 厳格な形の許可リストと「数の照合」（属性の字句の取りこぼしを種類ごと検査不能にする）---
# 認める deprecated 属性は 1 行の次の 3 形だけ（空白・タブの揺れだけ許す。コメント・raw 識別子・raw 文字列・cfg_attr・行をまたぐ形・末尾のカンマ・その他は外）:
#   #[deprecated]  /  #[deprecated = "<文字列>"]  /  #[deprecated(since = "<文字列>", note = "<文字列>")]（キーは since・note の順不同・片方でも可）。#!（inner）も同じ。
function dep_strict(t,    s, h, ks, kn) {
  if (index(t, "\n") > 0) return 0
  s = "\"([^\"\\\\]|\\\\.)*\""
  h = "^#[ \t]*!?[ \t]*\\[[ \t]*deprecated[ \t]*"
  ks = "since[ \t]*=[ \t]*" s
  kn = "note[ \t]*=[ \t]*" s
  if (t ~ (h "\\]$")) return 1
  if (t ~ (h "=[ \t]*" s "[ \t]*\\]$")) return 1
  if (t ~ (h "\\([ \t]*(" ks "|" kn "|" ks "[ \t]*,[ \t]*" kn "|" kn "[ \t]*,[ \t]*" ks ")[ \t]*\\)[ \t]*\\]$")) return 1
  return 0
}
function dep_line(M, p,    t) { t = substr(M, 1, p - 1); return gsub(/\n/, "", t) + 1 }
# 写し M（コメント・文字列を除いたもの）の識別子トークン deprecated（r#deprecated を含む。前後が識別子の文字でないもの）の数を、
# 許可リストどおりに読めた属性（W は元の文字列）の数と照合する。トークンが許可リストの属性の外にあれば、その最初の行番号を返す（無ければ 0）。
# 閉じない属性も、その行番号を返す。ファイル全体を検査不能にする根拠で、let deprecated = 1; のような変数名も数える（過検出で安全側）。
function dep_attr_mismatch(W, M,    n, i, j, c, ch, d, gs, ge, nacc, nt, pos, k, p, bef, aft, q, hit, t) {
  n = length(M); nacc = 0; nt = 0
  split("", TK); split("", AR); split("", AE)
  pos = 1
  while ((k = index(substr(M, pos), "deprecated")) > 0) {
    p = pos + k - 1
    bef = (p > 1) ? substr(M, p - 1, 1) : ""; aft = substr(M, p + 10, 1)
    if (bef !~ /[A-Za-z0-9_]/ && aft !~ /[A-Za-z0-9_]/) TK[++nt] = p
    pos = p + 10
  }
  i = 1
  while (i <= n) {
    c = substr(M, i, 1)
    if (c == "#") {
      j = i + 1; while (dep_ws(substr(M, j, 1))) j++
      if (substr(M, j, 1) == "!") { j++; while (dep_ws(substr(M, j, 1))) j++ }
      if (substr(M, j, 1) == "[") {
        gs = i; d = 0
        for (; j <= n; j++) { ch = substr(M, j, 1); if (ch == "[") d++; else if (ch == "]") { d--; if (d == 0) break } }
        if (d != 0) return dep_line(M, gs)
        ge = j
        if (dep_strict(substr(W, gs, ge - gs + 1))) { nacc++; AR[nacc] = gs; AE[nacc] = ge }
        i = ge + 1; continue
      }
    }
    i++
  }
  for (t = 1; t <= nt; t++) {
    hit = 0
    for (q = 1; q <= nacc; q++) if (TK[t] >= AR[q] && TK[t] <= AE[q]) { hit = 1; break }
    if (!hit) return dep_line(M, TK[t])
  }
  if (nt != nacc) return 1
  return 0
}
# --- dep_attr_at の本体（ファイル全体を 1 回写した上で、前から読む）---
function dep_ws(c) { return (c == " " || c == "\t" || c == "\n" || c == "\r" || c == "\f") }
function dep_trim(r) { sub(/^[ \t\r]+/, "", r); sub(/[ \t\r]+$/, "", r); return r }
# 属性群の並び（RUNS[1..NRUN]）を畳む。unknown > bad > ok > none。
function dep_fold(nrun,    k, r, res, okv) {
  res = "none"; okv = ""
  for (k = 1; k <= nrun; k++) {
    r = dep_parse(RUNS[k])
    if (r == "unknown") return "unknown"
    if (r == "bad") res = "bad"
    else if (r != "none" && okv == "") okv = r
  }
  if (res == "bad") return "bad"
  return (okv != "") ? okv : "none"
}
# 項目の頭の行（頭の語から行末までの写し seg）が、宣言 1 つの形と言えれば 1、言えなければ 0（検査不能にする）。
# 言えない形: マクロ呼び出し・$ を含む行、行頭が識別子でない行、深さが負になる行、項目の終わりの後に別のトークンが続く行、
# 同じ行の中に別の属性、struct・enum・union・trait・mod・impl の波括弧の中身が同じ行にある行、メンバー行の中の 2 つ目以降のメンバー。
function dep_head_ok(seg, field,    n, j, ch, d, a, pv, r, w, kw, bo, mem, s2) {
  n = length(seg)
  if (seg !~ /^[A-Za-z_]/) return 0
  if (index(seg, "$") > 0) return 0
  if (match(seg, /^[A-Za-z_][A-Za-z0-9_]*([ \t]*::[ \t]*[A-Za-z_][A-Za-z0-9_]*)*[ \t]*!/)) { if (substr(seg, RSTART + RLENGTH, 1) != "=") return 0 }
  kw = ""; r = seg
  while (kw == "" && match(r, /[A-Za-z_][A-Za-z0-9_]*/)) {
    w = substr(r, RSTART, RLENGTH); r = substr(r, RSTART + RLENGTH)
    if (w ~ /^(fn|struct|enum|union|trait|mod|impl|const|static|type|use)$/) kw = w
    else if (w !~ /^(pub|unsafe|async|extern|default|auto|crate|super|self|in)$/) break
  }
  mem = (kw ~ /^(struct|enum|union|trait|mod|impl)$/)
  # フィールドの削除（field が真）で、行が容器（struct・enum・union の宣言）・タプル型の variant・波括弧の variant の行なら、
  # その行の属性は容器のものでフィールドのものと言えないので読めない。
  if (field) {
    if (kw ~ /^(struct|enum|union)$/) return 0
    s2 = seg; sub(/^pub[ \t]*(\([^)]*\))?[ \t]*/, "", s2)
    if (s2 ~ /^[A-Za-z_][A-Za-z0-9_]*[ \t]*[({]/) return 0
  }
  d = 0; a = 0; bo = 0
  for (j = 1; j <= n; j++) {
    ch = substr(seg, j, 1)
    if (ch == "#") { if (substr(seg, j + 1) ~ /^[ \t]*!?[ \t]*\[/) return 0; continue }
    if (ch == "(" || ch == "[" || ch == "{") {
      d++
      if (ch == "{" && d == 1 && !bo) {
        bo = 1
        if (mem) { r = dep_trim(substr(seg, j + 1)); if (r != "" && r != "}") return 0 }
      }
      continue
    }
    if (ch == ")" || ch == "]" || ch == "}") {
      d--
      if (d < 0) return 0
      if (d == 0 && ch == "}") { r = dep_trim(substr(seg, j + 1)); if (r != "" && r != "," && r != ";") return 0 }
      continue
    }
    if (d == 0) {
      if (ch == ";") { r = dep_trim(substr(seg, j + 1)); if (r != "") return 0 }
      else if (ch == "<") { pv = substr(seg, j - 1, 1); if (pv ~ /[A-Za-z0-9_:]/ && substr(seg, j + 1, 1) != "=") a++ }
      else if (ch == ">") { pv = substr(seg, j - 1, 1); if (pv != "-" && pv != "=" && a > 0) a-- }
      else if (ch == "," && a == 0 && kw == "") { r = dep_trim(substr(seg, j + 1)); if (r != "") return 0 }
    }
  }
  return 1
}
# W（ファイル全体）の target 行の項目に付く属性の状態を返す。ファイル全体を 1 回写し（コメントの入れ子・文字列・文字リテラルは dep_mask が扱う）、
# 先頭から読んで「直前の属性群（間は空白・コメントだけ）」を持ち回り、行 target 以降の最初の属性でないトークン（項目の頭）で止める。
# 別の項目のトークンが出たら持ち回しは捨てる（直前の宣言の属性を継がない）。確実に言えない形は unreadable（検査不能。fail-closed）。
function dep_attr_for(W, target, field,    M, n, i, j, k, c, ts, te, d, gs, ge, nrun, line, tm, tr, he, seg, ch, inner, plast, e, w, q, mend) {
  M = dep_mask(W, 0)
  if (DEP_MERR) return "unreadable"
  if (dep_attr_mismatch(W, M) > 0) return "unknown"
  n = length(M)
  ts = 1
  for (line = 1; line < target; line++) { k = index(substr(M, ts), "\n"); if (k == 0) return "none"; ts += k }
  k = index(substr(M, ts), "\n"); te = (k > 0) ? ts + k - 2 : n
  tm = substr(M, ts, te - ts + 1); tr = substr(W, ts, te - ts + 1)
  if (tm ~ /^[ \t\r\f]*$/ && tr ~ /^[ \t\r\f]*$/) return "unreadable"
  nrun = 0; i = 1; plast = ""; mend = 0
  while (i <= n) {
    c = substr(M, i, 1)
    if (dep_ws(c)) { i++; continue }
    if (c == "#") {
      j = i + 1; while (dep_ws(substr(M, j, 1))) j++
      inner = 0
      if (substr(M, j, 1) == "!") { inner = 1; j++; while (dep_ws(substr(M, j, 1))) j++ }
      if (substr(M, j, 1) == "[") {
        gs = i; d = 0
        for (; j <= n; j++) { ch = substr(M, j, 1); if (ch == "[") d++; else if (ch == "]") { d--; if (d == 0) break } }
        if (d != 0) return "unreadable"
        ge = j
        # 行 target が属性の途中（その行で閉じない）なら読めない。
        if (gs < ts && ge > te && ge >= ts) return "unreadable"
        if (!inner) { nrun++; RUNS[nrun] = substr(W, gs, ge - gs + 1) }
        i = ge + 1; plast = "]"; continue
      }
    }
    # マクロ呼び出し（識別子 ! の後の括弧、macro_rules! は名前の後の括弧）の範囲を覚える。その中の行は通常の項目として読まない。
    if (c == "!" && plast != "" && plast !~ /^[-+*\/%^&|<>=!~?,;:.(){}\[\]@#$]$/ && substr(M, i + 1, 1) != "=") {
      k = i - 1; while (k > 0 && dep_ws(substr(M, k, 1))) k--
      e = k; while (k > 0 && substr(M, k, 1) ~ /[A-Za-z0-9_]/) k--
      w = substr(M, k + 1, e - k)
      j = i + 1; while (dep_ws(substr(M, j, 1))) j++
      if (w == "macro_rules") {
        while (j <= n && substr(M, j, 1) !~ /[ \t\r\n(\[{]/) j++
        while (dep_ws(substr(M, j, 1))) j++
      }
      if (substr(M, j, 1) ~ /[([{]/) {
        d = 0
        for (q = j; q <= n; q++) {
          ch = substr(M, q, 1)
          if (ch ~ /[([{]/) d++
          else if (ch ~ /[)}\]]/) { d--; if (d == 0) break }
        }
        if (d != 0) return "unreadable"
        if (q > mend) mend = q
      }
    }
    if (i >= ts) { if (i <= mend) return "unreadable"; break }
    nrun = 0; plast = c; i++
  }
  if (i > n) return "unreadable"
  he = index(substr(M, i), "\n"); he = (he > 0) ? i + he - 2 : n
  seg = substr(M, i, he - i + 1)
  if (!dep_head_ok(seg, field)) return "unreadable"
  return dep_fold(nrun)
}
'

# dep_lib_entry_ok <Cargo.toml>: [lib] の path が無い、または src の中の素の相対パス（.. ・絶対パス・\\ を含まず src/ で始まり .rs で終わる文字列）なら 0。
# それ以外（src の外を指す・文字列でない・TOML が読めない）は 1（走査の対象外のライブラリの入口。検査不能の扱い）。python3 の tomllib（3.11 以上）を使う。
dep_lib_entry_ok() {
  python3 -I -c '
import sys, tomllib
try:
    with open(sys.argv[1], "rb") as f:
        d = tomllib.load(f)
except Exception:
    sys.exit(1)
lib = d.get("lib")
if lib is None:
    sys.exit(0)
if not isinstance(lib, dict):
    sys.exit(1)
if "path" not in lib:
    sys.exit(0)
p = lib["path"]
if not isinstance(p, str) or p.startswith("/") or "\\" in p or ".." in p.split("/") or not p.startswith("src/") or not p.endswith(".rs"):
    sys.exit(1)
sys.exit(0)
' "$1" 2>/dev/null
}

# dep_ctl_bytes <ファイル>: NUL・制御バイト（タブ・改行・CR を除く。0x00-0x08・0x0b・0x0c・0x0e-0x1f・0x7f）を含む、または読めなければ 0（読めない扱い）。無ければ 1。
# awk は NUL の扱いが処理系で違う（途中で切る・落とす）ので、awk に渡す前に確かめる（fail-closed）。
dep_ctl_bytes() {
  local rc=0
  LC_ALL=C grep -aq $'[\001-\010\013\014\016-\037\177]' "$1" 2>/dev/null || rc=$?
  [ "${rc}" -eq 1 ] || return 0
  # shellcheck disable=SC2094 # cmp は読むだけ（読み書きの同時ではない）
  tr -d '\000' <"$1" 2>/dev/null | cmp -s - "$1" || return 0
  return 1
}

# dep_attr_at <ファイル> <行> [field]: その行の項目に付く #[deprecated] の状態（none|unknown|bad|ok:<since>|unreadable）を出す。
# ファイル全体を 1 回写して前から読む（dep_attr_for）。項目の直前の属性群（間は空白・コメント・空行）だけを読み、別の項目の宣言が先に出たらそこで切る
# （同じ行に属性と宣言があれば、その属性はその行の宣言のもの）。マクロ・同じ行の複数の項目・閉じないコメントや文字列・括弧の不一致は unreadable（検査不能）。
dep_attr_at() {
  if dep_ctl_bytes "$1"; then echo unreadable; return 0; fi
  awk -v target="$2" -v kind="${3:-}" "${DEP_AWK_PARSE}"'
    { L[NR] = $0 }
    END {
      if (target !~ /^[0-9]+$/ || target < 1 || target > NR) { print "none"; exit }
      W = L[1]
      for (k = 2; k <= NR; k++) W = W "\n" L[k]
      print dep_attr_for(W, target + 0, kind == "field")
    }
  ' "$1"
}

# dep_scan_static <ファイル>...: DP0。V<TAB>ファイル:行 は違反、U<TAB>ファイル:行 は検査不能（cfg_attr の中の deprecated・閉じないコメントや文字列）を 1 行ずつ出す。
# コメント行は読まない。属性は #[ の行から括弧が閉じるまで連結し、属性名が次の行にあっても読む。
dep_scan_static() {
  local f ok=()
  [ "$#" -gt 0 ] || return 0
  for f in "$@"; do
    if dep_ctl_bytes "${f}"; then printf 'U\t%s:1\n' "${f}"; else ok+=("${f}"); fi
  done
  [ "${#ok[@]}" -gt 0 ] || return 0
  awk "${DEP_AWK_PARSE}"'
    # マクロの括弧（! の後の ( [ {）の中にある識別子 path を探す。読んだ属性のうち属性の走査が値を確かめる素の #[path = "…"]（PL[a] = 1）の範囲の中だけは数えない。$x:path の指定子も数える（検査不能の側）。
    # 戻り値: 0 なし、-1 括弧が閉じない、それ以外は最初の path の位置。
    function macro_path(mm, na,    n, p, j, k, c, id, q, d, e, ms, me, nm, s, off, pos, a, ok) {
      n = length(mm); nm = 0
      for (p = 1; p <= n; p++) {
        if (substr(mm, p, 1) != "!" || substr(mm, p + 1, 1) == "=") continue
        j = p - 1; while (j >= 1 && dep_ws(substr(mm, j, 1))) j--
        # 直前が ASCII の記号なら識別子ではない。識別子（ASCII・Unicode・r#）かもしれない文字は全てマクロ名として読む（読めない名前は検査不能の側）。
        if (j < 1 || substr(mm, j, 1) ~ /[-+*\/%^&|<>=!~?,;:.(){}\[\]@#$]/) continue
        k = j; while (k > 1 && substr(mm, k - 1, 1) ~ /[A-Za-z0-9_]/) k--
        id = substr(mm, k, j - k + 1)
        q = p + 1; while (dep_ws(substr(mm, q, 1))) q++
        if (id == "macro_rules") { while (q <= n && substr(mm, q, 1) !~ /[ \t\r\n(\[{]/) q++; while (dep_ws(substr(mm, q, 1))) q++ }
        c = substr(mm, q, 1)
        if (c != "(" && c != "[" && c != "{") continue
        d = 0; e = 0
        for (j = q; j <= n; j++) { c = substr(mm, j, 1); if (c == "(" || c == "[" || c == "{") d++; else if (c == ")" || c == "]" || c == "}") { d--; if (d == 0) { e = j; break } } }
        if (e == 0) return -1
        nm++; ms[nm] = q; me[nm] = e
      }
      if (nm == 0) return 0
      s = mm; off = 0
      while (match(s, /path/)) {
        pos = off + RSTART
        off += RSTART + RLENGTH - 1; s = substr(s, RSTART + RLENGTH)
        if (pos > 1 && substr(mm, pos - 1, 1) ~ /[A-Za-z0-9_]/) continue
        if (substr(mm, pos + 4, 1) ~ /[A-Za-z0-9_]/) continue
        ok = 0
        for (a = 1; a <= nm; a++) if (pos > ms[a] && pos < me[a]) { ok = 1; break }
        if (!ok) continue
        for (a = 1; a <= na; a++) if (PL[a] && pos >= AS[a] && pos <= AE[a]) { ok = 0; break }
        if (!ok) continue
        return pos
      }
      return 0
    }
    # ファイル全体を 1 度に写す（複数行のブロックコメント・文字列の状態を行をまたいで持つ）。写しの行は元の行と同じ番号・同じ長さ。
    function scan_file(name,    na, mp, whole, i, j, k, n, mm, c, ch, d, gs, ln, text, r, pm, pv) {
      if (NL == 0) return
      whole = FL[1]
      for (i = 2; i <= NL; i++) whole = whole "\n" FL[i]
      mm = dep_mask(whole)
      if (DEP_MERR) { print "U\t" name ":1"; return }
      # 識別子 include（include! の呼び出し・use の別名を含む。OUT_DIR の生成物・src の外のファイル・.rs 以外を取り込みうる）は取り込み先を読まないので、そのファイルは検査不能。
      if (match(mm, /(^|[^A-Za-z0-9_])include($|[^A-Za-z0-9_])/)) print "U\t" name ":" dep_line(mm, RSTART + (substr(mm, RSTART, 1) == "i" ? 0 : 1))
      # 写しの上で属性（# の後の空白・改行・コメントを挟んでよい [ ... ]。inner の #! を含む）を 1 つずつ読む。同じ行の複数の属性も別々に判定する。
      n = length(mm); ln = 1; i = 1; na = 0; split("", AS); split("", AE); split("", PL)
      while (i <= n) {
        c = substr(mm, i, 1)
        if (c == "\n") { ln++; i++; continue }
        if (c == "#") {
          j = i + 1; while (dep_ws(substr(mm, j, 1))) j++
          if (substr(mm, j, 1) == "!") { j++; while (dep_ws(substr(mm, j, 1))) j++ }
          if (substr(mm, j, 1) == "[") {
            gs = i; d = 0
            for (; j <= n; j++) { ch = substr(mm, j, 1); if (ch == "[") d++; else if (ch == "]") { d--; if (d == 0) break } }
            # 括弧が閉じないまま EOF に着いた属性は読めない。黙って捨てない。
            if (d != 0) { print "U\t" name ":" ln; return }
            text = substr(whole, gs, j - gs + 1)
            na++; AS[na] = gs; AE[na] = j
            PL[na] = (text ~ /^#[ \t\r\n]*!?[ \t\r\n]*\[[ \t\r\n]*path[ \t\r\n]*=[ \t\r\n]*"([^"\\]|\\.)*"[ \t\r\n]*\]$/) ? 1 : 0
            # モジュールの場所を変える path 属性（cfg_attr の中を含む）。値が src の外を指しうる（.. か / か \\ を含む）・文字列として読めないものは検査不能。
            pm = substr(mm, gs, j - gs + 1)
            # raw 識別子（r#path）・cfg_attr の中・先頭以外の位置も含め、識別子 path の直後に = が来る属性は全て対象にする（過検出は安全側）。
            if (pm ~ /(^|[^A-Za-z0-9_])path[ \t\r\n]*=/) {
              # 属性全体が素の #[path = "文字列"] のときだけ値を読む。cfg_attr の中・他の引数・式など、それ以外の形は全て検査不能（先頭の 1 件だけを見て素通りさせない）。
              pv = text
              if (pm ~ /cfg_attr/ || text !~ /^#[ \t\r\n]*!?[ \t\r\n]*\[[ \t\r\n]*path[ \t\r\n]*=[ \t\r\n]*"([^"\\]|\\.)*"[ \t\r\n]*\]$/) print "U\t" name ":" ln
              else {
                sub(/^#[ \t\r\n]*!?[ \t\r\n]*\[[ \t\r\n]*path[ \t\r\n]*=[ \t\r\n]*/, "", pv)
                if (pv ~ /(\.\.|\\|^"\/)/ || pv !~ /\.rs"[ \t\r\n]*\]$/) print "U\t" name ":" ln
              }
            }
            # 許可リストの形だけ判定する。外の形は、下の数の照合でファイルごと検査不能にする。
            if (dep_strict(text)) {
              r = dep_parse(text)
              if (r == "bad") print "V\t" name ":" ln
              else if (r == "unknown") print "U\t" name ":" ln
            }
            for (k = gs; k <= j; k++) if (substr(mm, k, 1) == "\n") ln++
            i = j + 1; continue
          }
        }
        i++
      }
      # マクロの括弧の中の識別子 path（属性を引数から組み立てて path 属性を作る形）は読めないので検査不能。
      mp = macro_path(mm, na)
      if (mp != 0) print "U\t" name ":" dep_line(mm, mp < 0 ? 1 : mp)
      # 数の照合: deprecated のトークンが許可リストの属性の外にあれば、このファイルは検査不能。
      n = dep_attr_mismatch(whole, mm)
      if (n > 0) print "U\t" name ":" n
    }
    FNR == 1 { if (NR > 1) scan_file(CUR); NL = 0; CUR = FILENAME }
    { FL[++NL] = $0 }
    END { scan_file(CUR) }
  ' "${ok[@]}"
}

# dep_judge <基準の版> <今の版> <記録のファイル>: 記録は 1 行 1 件で「lint<TAB>項目<TAB>状態」。状態は dep_attr_at の値か unreadable。
# 出力: V<TAB>規則<TAB>説明（違反）、U<TAB>説明（検査不能）。削除が 0 件なら何も出さない。
dep_judge() {
  local base="$1" now="$2" rec="$3" n lint item st maj c
  n="$(awk 'END { print NR }' "${rec}")"
  maj="$(dep_major_raised "${base}" "${now}")"
  # 版の形式・引き下げの検証は削除件数によらず先に行う（不正なら検査不能）。
  if [ "${maj}" = bad ]; then
    printf 'U\tversion %s -> %s is not a plain raise or has an unreadable form\n' "${base}" "${now}"
    return 0
  fi
  [ "${n}" -gt 0 ] || return 0
  case "${maj}" in
    no) printf 'V\tDP3\t%s removed public item(s) but the version %s -> %s is not a major raise\n' "${n}" "${base}" "${now}" ;;
  esac
  while IFS="$(printf '\t')" read -r lint item st; do
    case "${st}" in
      none) printf 'V\tDP1\t%s (%s) was removed without #[deprecated] in the baseline\n' "${item}" "${lint}" ;;
      bad) printf 'V\tDP1\t%s (%s) had #[deprecated] without a valid since and note in the baseline\n' "${item}" "${lint}" ;;
      unknown) printf 'U\t%s (%s) is in a file with a deprecated form outside the strict allowlist (cfg_attr, comments, raw identifier, multi-line, etc.); cannot inspect\n' "${item}" "${lint}" ;;
      ok:*)
        c="$(dep_ver_cmp "${st#ok:}" "${base}")"
        case "${c}" in
          gt) printf 'V\tDP2\t%s (%s) was deprecated since %s, newer than the baseline version %s\n' "${item}" "${lint}" "${st#ok:}" "${base}" ;;
          bad) printf 'U\t%s (%s) has an unreadable version form\n' "${item}" "${lint}" ;;
        esac
        ;;
      *) printf 'U\t%s (%s) location could not be read\n' "${item}" "${lint}" ;;
    esac
  done <"${rec}"
}

# lint 設定の検出（TOML の構造読み）は lintcfg-lib.sh の lintcfg_count_stdin を使う（check-api-diff.sh と共有。別実装にしない）。
