#!/usr/bin/env bash
# 公開 API の一覧の分類（LIB-1）と LIB-3 の走査の判定部（TASK-717 追記・#6330。D-2026-11-21-7 の (4)(b)(c)(d)(l)・D-2026-11-21-12 の (4)(a)）。
# 道具（cargo・cargo-public-api）を使わない純粋な関数だけを持つ。check-lib-api.sh と test-hooks-17.sh が source する。
# 入力は `cargo public-api -sss` の一覧（LC_ALL=C で sort 済み）と、対応表（scripts/lib-api-classes.txt の形）。
# 判定は 2 つの別の検査で、どちらも 0 件でなければ通らない。
#   分類: 数える公開項目（型・trait・関数・メソッド・定数・再エクスポート・macro・static）の module が、対応表の行に当たらないものを数える。
#   LIB-3: 一覧の全ての行の型の経路の根の crate が、許可の集合（std・core・alloc と本体の 4 crate）の外なら数える。名前の手がかりでは判定しない。
# 出力は、タブ区切りの記録。
#   U<TAB>crate<TAB>path<TAB>kind    区分の無い項目
#   L<TAB>crate<TAB>where<TAB>root<TAB>hint  LIB-3 の違反
#   C<TAB>crate<TAB>kind<TAB>n  数えた件数。 S<TAB>crate<TAB>kind<TAB>n  数えない件数
#   W<TAB>message  警告（落とさない）。 E<TAB>message  検査不能（終了コード 2）
# 対応表は区分のキーと要素と根拠の ID だけを持ち、spec の本文は写さない。

LIBAPI_CRATES="core secret db-tests client"

# libapi_judge <対応表> <crate の短い名前> <一覧>: 記録を標準出力へ出す。常に 0 を返す（異常は E の記録）。
libapi_judge() {
  local classes="$1" crate="$2" list="$3"
  if [ ! -s "${classes}" ]; then
    printf 'E\tclass table is missing or empty\n'
    return 0
  fi
  if [ ! -s "${list}" ]; then
    printf 'E\t%s: public API list is missing or empty\n' "${crate}"
    return 0
  fi
  LC_ALL=C awk -v crate="${crate}" -v crates="${LIBAPI_CRATES}" '
    function ident(s) { return s ~ /^[A-Za-z0-9_]+$/ }
    function err(m) { printf "E\t%s\n", m; bad = 1 }
    function rustname(c) { gsub(/-/, "_", c); return "fandhe_auth_" c }
    # 経路の先頭の識別子の連なり（::で繋ぐ）を取り出す。generics・引数・! の手前まで。
    function pathof(s) { if (match(s, /^[A-Za-z0-9_]+(::[A-Za-z0-9_]+)*/)) return substr(s, 1, RLENGTH); return "" }
    BEGIN {
      FS = "\n"
      n = split(crates, cl, " "); for (i = 1; i <= n; i++) okcrate[cl[i]] = 1
      allow["type-judgment"] = "a,b,i,j,k"; allow["self-issued"] = "c"; allow["state"] = "d"; allow["secret"] = "e"
      allow["outbound"] = "g"; allow["event-audit"] = "g,-"; allow["screen"] = "-"; allow["operation"] = "h"
      allow["extension"] = "f"; allow["contract-test"] = "-"
      roots = "std core alloc fandhe_auth_core fandhe_auth_secret fandhe_auth_db_tests fandhe_auth_client"
      n = split(roots, rl, " "); for (i = 1; i <= n; i++) okroot[rl[i]] = 1
      hint["http"] = "http"; hint["hyper"] = "http"; hint["axum"] = "http"; hint["actix_web"] = "http"; hint["warp"] = "http"; hint["rocket"] = "http"
      hint["sqlx"] = "db"; hint["tokio_postgres"] = "db"; hint["diesel"] = "db"; hint["rusqlite"] = "db"; hint["postgres"] = "db"
      hint["fandhe_backend"] = "host"; hint["fandhe_db"] = "host"; hint["tokio"] = "runtime"
      myname = rustname(crate); fi = 0
    }
    FNR == 1 { fi++ }
    fi == 1 {
      line = $0
      if (line ~ /^[ \t]*(#|$)/) next
      nf = split(line, f, "|")
      if (nf != 5) { err("class table: wrong number of fields"); next }
      c = f[1]; m = f[2]; k = f[3]; el = f[4]; id = f[5]
      if (!(c in okcrate)) { err("class table: unknown crate " c); next }
      if (m != "." && !(m ~ /^[a-z_][a-z0-9_]*(::[a-z_][a-z0-9_]*)*$/)) { err("class table: bad module path"); next }
      if (!(k in allow)) { err("class table: unknown class key " k); next }
      if (id == "") { err("class table: missing basis id"); next }
      ne = split(el, ea, ","); if (el == "") ne = 0
      if (ne < 1) { err("class table: missing element"); next }
      for (i = 1; i <= ne; i++) if (index("," allow[k] ",", "," ea[i] ",") == 0) { err("class table: element " ea[i] " does not belong to key " k); break }
      key = c "|" m
      if (key in row) { err("class table: duplicate row " key); next }
      row[key] = k; nrows++
      next
    }
    fi == 2 {
      line = $0; sub(/^(#\[[^]]*\] )+/, "", line)
      if (line ~ /^pub mod /) { p = pathof(substr(line, 9)); if (p != "") modset[p] = 1 }
      next
    }
    fi == 3 {
      line = $0; sub(/^(#\[[^]]*\] )+/, "", line)
      kind = ""; p = ""; counted = 1
      if (line ~ /^pub mod /) { kind = "mod"; counted = 0 }
      else if (line ~ /^impl/) { kind = "impl"; counted = 0 }
      else if (line ~ /^pub [A-Za-z0-9_]+::/) { kind = "field"; counted = 0 }
      else if (line ~ /^pub (struct|enum|union|type) /) { kind = "type"; t = line; sub(/^pub [a-z]+ /, "", t); p = pathof(t) }
      else if (line ~ /^pub (unsafe |auto )*trait /) { kind = "trait"; t = line; sub(/^pub (unsafe |auto )*trait /, "", t); p = pathof(t) }
      else if (line ~ /^pub (const |unsafe |async )*(extern "[^"]*" |extern )?fn /) { kind = "fn"; t = line; sub(/^pub (const |unsafe |async )*(extern "[^"]*" |extern )?fn /, "", t); p = pathof(t) }
      else if (line ~ /^pub const /) { kind = "const"; t = line; sub(/^pub const /, "", t); p = pathof(t) }
      else if (line ~ /^pub use /) { kind = "use"; t = line; sub(/^pub use /, "", t); p = pathof(t) }
      else if (line ~ /^pub static /) { kind = "static"; t = line; sub(/^pub static (mut )?/, "", t); p = pathof(t) }
      else if (line ~ /^pub macro /) { kind = "macro"; t = line; sub(/^pub macro /, "", t); p = pathof(t) }
      else { err(crate ": unknown line kind: " substr(line, 1, 40)); next }

      # LIB-3: 全ての行の型の経路の根を見る。
      s = line; seen = ""
      while (match(s, /(^|[^A-Za-z0-9_:])[a-z_][a-z0-9_]*::/)) {
        tok = substr(s, RSTART, RLENGTH); sub(/^[^a-z_]/, "", tok); sub(/::$/, "", tok)
        s = substr(s, RSTART + RLENGTH - 1)
        if (!(tok in okroot) && index(" " seen " ", " " tok " ") == 0) {
          seen = seen " " tok
          w = (p != "") ? p : substr(line, 1, 100)
          printf "L\t%s\t%s\t%s\t%s\n", crate, w, tok, ((tok in hint) ? hint[tok] : "-")
          nl++
        }
      }
      if (!counted) { skipped[kind]++; next }

      # 分類: 経路の先頭は crate 自身、module は最長一致。
      if (p == "") { err(crate ": cannot read item path"); next }
      ns = split(p, seg, "::")
      if (seg[1] != myname) { err(crate ": item path outside the crate: " p); next }
      mod = ""
      for (i = ns - 1; i >= 1; i--) {
        cand = seg[1]; for (j = 2; j <= i; j++) cand = cand "::" seg[j]
        if (cand in modset) { mod = cand; mi = i; break }
      }
      if (mod == "") { err(crate ": no module found for " p); next }
      cnt[kind]++
      if (mi == 1) { rel = "." } else { rel = seg[2]; for (j = 3; j <= mi; j++) rel = rel "::" seg[j] }
      hit = ""
      if (rel == ".") { if ((crate "|.") in row) hit = crate "|." }
      else {
        for (i = mi; i >= 2; i--) {
          cand = seg[2]; for (j = 3; j <= i; j++) cand = cand "::" seg[j]
          if ((crate "|" cand) in row) { hit = crate "|" cand; break }
        }
      }
      if (hit == "") { printf "U\t%s\t%s\t%s\n", crate, p, kind; nu++ } else used[hit] = 1
      next
    }
    END {
      if (nrows == 0) err("class table has no rows")
      if (!(myname in modset)) err(crate ": crate root module line not found in the list")
      for (k in cnt) printf "C\t%s\t%s\t%d\n", crate, k, cnt[k]
      for (k in skipped) printf "S\t%s\t%s\t%d\n", crate, k, skipped[k]
      for (k in row) { split(k, kk, "|"); if (kk[1] == crate && !(k in used)) printf "W\tclass row matches no public item: %s\n", k }
    }
  ' "${classes}" "${list}" "${list}"
}

# libapi_verdict: 記録を標準出力から読み、要約を出す。0 全て 0 件・1 区分の無い項目か LIB-3 の違反が 1 件以上・2 検査不能。
libapi_verdict() {
  LC_ALL=C awk -F '\t' '
    $1 == "E" { print "error: " $2; e++ ; next }
    $1 == "W" { print "warn: " $2; next }
    $1 == "U" { print "unclassified: " $2 " " $3 " (" $4 ")"; u++; next }
    $1 == "L" { print "lib-3: " $2 " " $3 " uses root `" $4 "`" (($5 != "-") ? " (" $5 ")" : ""); l++; next }
    $1 == "C" { print "counted: " $2 " " $3 "=" $4; next }
    $1 == "S" { print "not-counted: " $2 " " $3 "=" $4; next }
    END {
      printf "summary: unclassified=%d lib3-violations=%d errors=%d\n", u, l, e
      if (e > 0) exit 2
      if (u > 0 || l > 0) exit 1
      exit 0
    }
  '
}
