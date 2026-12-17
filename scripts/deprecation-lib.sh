#!/usr/bin/env bash
# deprecated と移行期間の規則（LIB-9・TASK-717 (4/8)）の判定部。道具（cargo・cargo-semver-checks）を使わない関数だけを持つ。
# check-deprecation.sh と scripts/hooks/test-hooks-20.sh が source する。bash 3.2 互換。
# 規則（書き手の提案。確定は人）:
#   DP0 今の木の #[deprecated] は since = "X.Y.Z" と空でない note を持つ。
#   DP1 削除された公開項目は、基準の木で #[deprecated] が付いていた。
#   DP2 その since は基準の版以下（deprecated と削除を同じ版で行っていない）。
#   DP3 削除が 1 件以上なら、版は cargo の読みで major に上がっている。
# 行単位の発見的な走査で、マクロが作る項目は見ない。公開の事実・移行期間の長さ・変更記録は見ない。

# dep_ver_valid <版>: X.Y.Z（数字だけ）なら 0。
dep_ver_valid() {
  case "$1" in
    "" | *[!0-9.]* | .* | *. | *..*) return 1 ;;
  esac
  case "$1" in
    *.*.*.*) return 1 ;;
    *.*.*) return 0 ;;
  esac
  return 1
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
function dep_parse(text,    m, rest, c, s, n, sv, nv, dd, q, e, pi, ch) {
  if (text ~ /cfg_attr[ \t]*\(/ && text ~ /deprecated/) return "unknown"
  if (!match(text, /#\[[ \t]*deprecated/)) return "none"
  rest = substr(text, RSTART + RLENGTH)
  c = substr(rest, 1, 1)
  if (c !~ /^[] \t(=]$/) return "none"
  sub(/^[ \t]+/, "", rest)
  if (substr(rest, 1, 1) != "(") return "bad"
  rest = substr(rest, 2)
  # 対応する閉じ括弧までを切り出す（後続の属性の since・note を拾わない）。文字列の中の括弧は数えない。
  dd = 1; q = 0; e = 0
  for (pi = 1; pi <= length(rest); pi++) {
    ch = substr(rest, pi, 1)
    if (q) { if (e) e = 0; else if (ch == "\\") e = 1; else if (ch == "\"") q = 0 }
    else if (ch == "\"") q = 1
    else if (ch == "(") dd++
    else if (ch == ")") { dd--; if (dd == 0) break }
  }
  if (dd != 0) return "bad"
  rest = substr(rest, 1, pi - 1)
  if (!match(rest, /since[ \t]*=[ \t]*"[^"]*"/)) return "bad"
  s = substr(rest, RSTART, RLENGTH); sub(/^since[ \t]*=[ \t]*"/, "", s); sub(/"$/, "", s)
  if (s !~ /^[0-9]+\.[0-9]+\.[0-9]+$/) return "bad"
  if (!match(rest, /note[ \t]*=[ \t]*"[^"]*"/)) return "bad"
  n = substr(rest, RSTART, RLENGTH); sub(/^note[ \t]*=[ \t]*"/, "", n); sub(/"$/, "", n)
  if (n ~ /^[ \t]*$/) return "bad"
  return "ok:" s
}
function dep_strip(l) { gsub(/\\"/, "", l); gsub(/"[^"]*"/, "\"\"", l); return l }
function dep_bal(l, t, o, cl) { t = dep_strip(l); o = gsub(/[[(]/, "", t); cl = gsub(/[])]/, "", t); return cl - o }
'

# dep_attr_at <ファイル> <行>: その行の項目に付く #[deprecated] の状態（none|unknown|bad|ok:<since>）を出す。
# 項目の行から上へ、属性・コメント・空行・複数行の属性の続きだけをたどる（別の項目で止まる）。項目の行に属性が同居するとき（列挙子・trait のメソッド）はその行も読む。
dep_attr_at() {
  awk -v target="$2" "${DEP_AWK_PARSE}"'
    { L[NR] = $0 }
    END {
      if (target !~ /^[0-9]+$/ || target < 1 || target > NR) { print "none"; exit }
      text = ""
      if (L[target] ~ /#\[/) text = L[target]
      open = 0
      for (k = target - 1; k >= 1; k--) {
        t = L[k]; sub(/^[ \t]+/, "", t)
        if (t == "" && open == 0) continue
        if (open > 0 || t ~ /^(#\[|#!\[|\/\/)/ || (t ~ /\]$/ && dep_bal(t) > 0)) {
          if (t !~ /^\/\//) { text = t " " text; open += dep_bal(t) }
          if (open < 0) open = 0
        } else break
      }
      print dep_parse(text)
    }
  ' "$1"
}

# dep_scan_static <ファイル>...: DP0。V<TAB>ファイル:行 は違反、U<TAB>ファイル:行 は検査不能（cfg_attr の中の deprecated）を 1 行ずつ出す。
# コメント行は読まない。属性は #[ の行から括弧が閉じるまで連結し、属性名が次の行にあっても読む。
dep_scan_static() {
  [ "$#" -gt 0 ] || return 0
  awk "${DEP_AWK_PARSE}"'
    FNR == 1 { buf = ""; bal = 0; start = 0 }
    {
      l = $0
      if (buf == "") {
        t = l; sub(/^[ \t]+/, "", t)
        if (t ~ /^\/\//) next
        if (l !~ /#\[/) next
        buf = l; start = FNR; bal = dep_bal(l)
        bal = -bal
        # dep_bal は閉じ - 開きを返すので、未閉じの量は開き - 閉じ = -dep_bal
        if (bal > 0) next
      } else {
        buf = buf " " l; bal = bal - dep_bal(l)
        if (bal > 0) next
      }
      r = dep_parse(buf)
      if (r == "bad") print "V\t" FILENAME ":" start
      else if (r == "unknown") print "U\t" FILENAME ":" start
      buf = ""
    }
  ' "$@"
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
      unknown) printf 'U\t%s (%s) is deprecated through cfg_attr; cannot inspect\n' "${item}" "${lint}" ;;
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

# dep_lintcfg_count: 標準入力の Cargo.toml を tomllib で構造として読み、キー名（引用・Unicode エスケープを復号し、小文字にして _ を - に揃えた後）に "semver-checks" を含むキーの数を出す（LIB-9。
# 引用キーのエスケープは文字列検索で見落とすため。check-api-diff.sh の lintcfg_count_stdin と同じ向きで、依存の表の名前は除く）。TOML として不正・UTF-8 でない・数字以外は return 2（検査不能。fail-closed）。
DEP_LINTCFG_PY='
import sys, tomllib
SKIP = ("dependencies", "dev-dependencies", "build-dependencies", "features", "patch", "replace")
def norm(k):
    return k.lower().replace("_", "-")
def skipped(p):
    return (len(p) == 1 and p[0] in SKIP) or (len(p) == 2 and p[0] == "workspace" and p[1] in SKIP) or (len(p) == 3 and p[0] == "target" and p[2] in SKIP)
def walk(v, p):
    n = 0
    if isinstance(v, dict):
        for k, x in v.items():
            q = p + [norm(k)]
            if skipped(q):
                continue
            if "semver-checks" in q[-1]:
                n += 1
            n += walk(x, q)
    elif isinstance(v, list):
        for x in v:
            n += walk(x, p)
    return n
try:
    d = tomllib.loads(sys.stdin.buffer.read().decode("utf-8"))
except Exception:
    sys.exit(2)
print(walk(d, []))
'
dep_lintcfg_count() {
  local out
  out="$(python3 -I -c "${DEP_LINTCFG_PY}" 2>/dev/null)" || return 2
  case "${out}" in '' | *[!0-9]*) return 2 ;; esac
  echo "${out}"
}
