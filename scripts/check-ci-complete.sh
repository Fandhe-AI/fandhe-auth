#!/usr/bin/env bash
# CI の集約ジョブ（ci-complete）の静的検査（TASK-6 10/10・#57。集約の位置づけは D-2026-11-21-18）。読み取りのみで、何も変更しない。
#
# なぜ要るか: ci-complete は必須チェックを 1 件にまとめる集約で、needs に入っていないジョブは
# 失敗しても required に現れないまま PR がマージできてしまう（.claude/rules/github-actions.md）。
# 今までは規約で人が見張っていたため、ここで機械の検査にする。呼び出し元: scripts/check.sh（make check・CI の check ジョブ）・
# make ci-needs（名前は暫定）。回帰テストは scripts/hooks/test-hooks-14.sh。
#
# 検査（ci.yml の jobs と ci-complete だけを見る）:
#   (a) ci-complete 以外の全ジョブの集合 == ci-complete の needs の集合（漏れ・余り・重複）
#       jq の入力は `echo "${VAR}" | jq ...`（VAR は env の toJSON(needs)）、閉じ引用符の後は空か `> /dev/null` だけ。`|| true`・`&`・`echo '{}'` 等は 2
#   (b) ci-complete のジョブ単位の if が always()（失敗したジョブがあっても集約が走るため）
#   (c) skipped の許容の対: ci-complete の判定式の `.key == "<id>" and .value.result == "skipped"`（シェルの引用符の外の jq コマンドの最初の単一引用符の引数の中だけ。引数全体が `to_entries | map(select((.value.result == "success" or (許容)...) | not)) | length == 0` の形に完全一致するときだけ認め、否定・別の式は 2。echo 等の文字列・コメントは数えない）。この形の集約が無ければ違反の id の集合 == ジョブ単位の if を持つジョブの集合
#       （条件付きジョブの許容の書き忘れ＝常に赤、条件の無いジョブの許容＝skipped の素通し、の両方を検出する）
# required の登録（ruleset）との照合はネットワークと認証が要るためしない（記録: docs/records/task-6-required-checks.md）。
#
# 終了コード: 0 = 一致、1 = 違反、2 = 使い方の誤り・読めない・構造を解釈できない（解釈できないものは合格にしない）。
# 発見的な行の走査で、YAML の完全な解釈ではない。ジョブ直下のプロパティのキーは引用符付き（"if"・'if'）も解釈し、解釈できない形は 2 で止まる。
# skipped の許容は ci-complete の run の本文の判定式だけを数え、run 以外（env のブロックスカラー等）の `.key ==`・skipped と run 内の heredoc は 2 で止まる。ジョブ ID のインデント幅は jobs 直下の最初の行で決め、プロパティの幅はジョブごとの最初のプロパティで決める。jobs 直下の解釈できないキー行（引用符付き・アンカー付き等）と、
# 対の形でない skipped・`.key ==` は 2 で止まる（アンカー・別名・複数行のフロー形式は扱わない）。
# 検査を外す引数・環境変数は無い。引数は試験のための workflow ファイルのパス 1 個だけ。出力へ出す名前は ID の文字集合で検査したものだけ。
# bash 3.2・BSD awk で動く書き方にする（連想配列の bash 版・mapfile を使わない。awk の配列は POSIX の範囲）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

if [ "$#" -gt 1 ]; then
  echo "usage: $(basename "$0") [workflow-file]" >&2
  exit 2
fi
case "${1:-}" in
  -*)
    echo "usage: $(basename "$0") [workflow-file]" >&2
    exit 2
    ;;
esac
require_cmd awk
require_cmd sort
require_cmd comm
require_cmd uniq

wf="${1:-${ROOT_DIR}/.github/workflows/ci.yml}"
if [ ! -f "${wf}" ] || [ ! -r "${wf}" ]; then
  echo "error: workflow file is not readable" >&2
  exit 2
fi

# 行の走査。出力は 1 行 1 事実（G=-e の無い jq・J=ジョブ・C=条件付きジョブ・N=needs・A=許容・W=always・M=集約ジョブ無し・E=解釈不能）。
parsed="$(awk '
  function id_ok(s) { return s ~ /^[A-Za-z0-9_-]+$/ }
  function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
  # 行末のシェル・YAML のコメントを落とす（引用符の中の # は残す）。
  function strip_comment(s,    i, c, sq, dq, out) {
    sq = 0; dq = 0; out = ""
    for (i = 1; i <= length(s); i++) {
      c = substr(s, i, 1)
      if (c == "\047" && !dq) sq = !sq
      else if (c == "\"" && !sq) dq = !dq
      else if (c == "#" && !sq && !dq && (i == 1 || substr(s, i - 1, 1) ~ /[ \t]/)) break
      out = out c
    }
    return out
  }
  function indent(s) { match(s, /^ */); return RLENGTH }
  # シェルの引用符を考慮して、実行される jq コマンドの最初の単一引用符の引数を返す。
  # jq が無ければ ""、引用符が閉じない等で解釈できなければ "\001"。コマンド位置は行頭・先頭の `run:`・`-` の後と、引用符の外の | ; & の後。
  # jq の引数の列（フィルタの前）は大域の jq_pre に入れる。引用符が行をまたいで開いたままなら "\002"（複数行の引用は検査不能）。
  function find_filter(s,    i, n, c, sq, dq, cmd, state, start, jqend) {
    jq_pre = ""; jq_head = ""; jq_post = ""
    sub(/^[ \t]*(-[ \t]+)?(run:[ \t]*([|>][-+0-9]*[ \t]*)?)?/, "", s)
    n = length(s); sq = 0; dq = 0; cmd = 1; state = 0
    for (i = 1; i <= n; i++) {
      c = substr(s, i, 1)
      if (state == 1) {
        # jq の引数を読み、引用符の外で最初に現れる単一引用符を引数の始まりとする。
        if (sq) { if (c == "\047") { jq_pre = substr(s, jqend + 1, start - jqend - 2); jq_post = substr(s, i + 1); return substr(s, start, i - start) } continue }
        if (dq) { if (c == "\\") i++; else if (c == "\"") dq = 0; continue }
        if (c == "\\") { i++; continue }
        if (c == "\"") { dq = 1; continue }
        if (c == "\047") { sq = 1; start = i + 1; continue }
        continue
      }
      if (sq) { if (c == "\047") sq = 0; continue }
      if (dq) { if (c == "\\") i++; else if (c == "\"") dq = 0; continue }
      if (c == "\\") { i++; cmd = 0; continue }
      if (c == "\047") { sq = 1; cmd = 0; continue }
      if (c == "\"") { dq = 1; cmd = 0; continue }
      if (c == "|" || c == ";" || c == "&") { cmd = 1; continue }
      if (c == " " || c == "\t") continue
      if (cmd && substr(s, i, 3) ~ /^jq[ \t]/) { state = 1; jq_head = substr(s, 1, i - 1); i += 2; jqend = i; cmd = 0; continue }
      cmd = 0
    }
    if (state == 1) return "\001"
    if (sq || dq) return "\002"
    return ""
  }
  # jq の引数の列に -e / --exit-status があるか（--arg 等の値は飛ばす）。false・null の結果が非ゼロ終了になる呼び出しだけを有効とする。
  function has_exit_status(pre,    n, toks, i, t, skip) {
    n = split(pre, toks, /[ \t]+/); skip = 0
    for (i = 1; i <= n; i++) {
      if (skip > 0) { skip--; continue }
      t = toks[i]
      if (t ~ /^--(arg|argjson|slurpfile|rawfile)$/) { skip = 2; continue }
      if (t == "--indent") { skip = 1; continue }
      if (t == "--exit-status") return 1
      if (t ~ /^-[A-Za-z]+$/ && t ~ /e/) return 1
    }
    return 0
  }
  BEGIN {
    allow_re = " or [(][.]key == \"[A-Za-z0-9_-]+\" and [.]value[.]result == \"skipped\"( and [$][A-Za-z_][A-Za-z0-9_]* (==|!=) \"[A-Za-z0-9_-]+\")?[)]"
    full_re = "^to_entries [|] map[(]select[(][(][.]value[.]result == \"success\"(" allow_re ")*[)] [|] not[)][)] [|] length == 0$"
  }
  BEGIN { inrun = 0; rind = 0; injobs = 0; cur = ""; mode = ""; seen_jobs = 0; got_needs = 0; ji = 0; pi = 0 }
  /^[ \t]*#/ || /^[ \t]*$/ { next }
  /^[A-Za-z0-9_-]+:/ {
    if ($0 ~ /^jobs:[ \t]*(#.*)?$/) { injobs = 1; seen_jobs = 1; ji = 0 } else { injobs = 0 }
    cur = ""; mode = ""; next
  }
  injobs == 0 { next }
  # jobs 配下のタブ・桁 0 の解釈できない行は、ジョブを数え漏らすため検査不能にする。
  /^\t/ || /^ *\t/ || /^[^ \t]/ { print "E unsupported job key line"; fail = 1; exit }
  {
    ind = indent($0); t = trim($0)
    if (ji == 0) ji = ind
    if (ind < ji) { print "E unsupported job key line"; fail = 1; exit }
    if (ind == ji) {
      # ジョブ ID の行（インデント幅は jobs 直下の最初の行で決める）。引用符付き・アンカー付き等は検査不能にする。
      if (t !~ /^[A-Za-z0-9_-]+:[ \t]*(#.*)?$/) { print "E unsupported job key line"; fail = 1; exit }
      cur = t; sub(/:.*$/, "", cur); mode = ""; pi = 0; inrun = 0
      if (cur in jobs) { print "E duplicate job id"; fail = 1; exit }
      jobs[cur] = 1; print "J " cur; next
    }
    if (pi == 0) pi = ind
  }
  # ジョブ直下のプロパティのキーを正規化する（引用符付き・コロン前の空白を許す）。解釈できない形（アンカー・マージキー・複合キー等）は検査不能にする。
  ind == pi && t !~ /^-/ {
    if (match(t, /^("[A-Za-z0-9_-]+"|\047[A-Za-z0-9_-]+\047|[A-Za-z0-9_-]+)[ \t]*:/)) {
      pk = substr(t, 1, RLENGTH); prest = substr(t, RLENGTH + 1)
      sub(/[ \t]*:$/, "", pk); gsub(/["\047]/, "", pk)
      t = pk ":" prest
    } else { print "E unsupported job property line"; fail = 1; exit }
  }
  # ジョブ直下のプロパティは、そのジョブの最初のプロパティのインデント幅（pi）の行だけ。
  ind == pi && t ~ /^if:/ {
    mode = ""
    if (cur == "ci-complete") {
      v = t; sub(/^if:[ \t]*/, "", v); sub(/[ \t]*#.*$/, "", v)
      if (v ~ /^(\$\{\{[ \t]*)?always\(\)[ \t]*(\}\})?$/) print "W"
    } else print "C " cur
    next
  }
  cur == "ci-complete" && ind == pi && t ~ /^needs:/ {
    v = t; sub(/^needs:[ \t]*/, "", v); sub(/[ \t]*#.*$/, "", v); v = trim(v)
    got_needs = 1
    if (v == "") { mode = "list"; next }
    mode = ""
    if (v ~ /^\[.*\]$/) {
      sub(/^\[/, "", v); sub(/\]$/, "", v); n = split(v, parts, ",")
      for (i = 1; i <= n; i++) { p = trim(parts[i]); if (!id_ok(p)) { print "E bad needs entry"; fail = 1; exit } print "N " p }
    } else if (id_ok(v)) print "N " v
    else { print "E bad needs form"; fail = 1; exit }
    next
  }
  mode == "list" && ind >= pi && t ~ /^-[ \t]/ {
    v = t; sub(/^-[ \t]+/, "", v); sub(/[ \t]*#.*$/, "", v); v = trim(v)
    if (!id_ok(v)) { print "E bad needs entry"; fail = 1; exit }
    print "N " v; next
  }
  ind == pi && t ~ /^[A-Za-z]/ { mode = "" }
  cur == "ci-complete" {
    line = strip_comment($0)
    # 判定式を数えるのは、実際に実行される run の本文だけ。env のブロックスカラー・name 等の文字列は数えず、
    # そこに `.key ==`・skipped があれば検査不能にする。run の中の heredoc（<<）も解釈しない（検査不能）。
    if (inrun && ind <= rind) inrun = 0
    rtext = 0
    if (match(line, /^[ \t]*(-[ \t]+)?run:[ \t]*/)) {
      rhead = substr(line, 1, RLENGTH); rval = substr(line, RLENGTH + 1)
      rind = index(rhead, "run:") - 1
      if (rval ~ /^[|>][-+0-9]*[ \t]*$/) inrun = 1
      else { inrun = 0; rtext = 1 }
    } else if (inrun) rtext = 1
    if (rtext && line ~ /<</) { print "E heredoc in ci-complete run"; fail = 1; exit }
    # 集約ステップが必ず実行され、失敗が伝わること: continue-on-error は false だけ、ステップの if は always() だけを認める。
    # それ以外（false になりうる if・continue-on-error: true・式）は検査不能にする（ジョブ単位の if は上で扱う）。
    if (!rtext && match(t, /^(-[ \t]+)?("continue-on-error"|\047continue-on-error\047|continue-on-error)[ \t]*:/)) {
      cv = substr(t, RLENGTH + 1); sub(/[ \t]*#.*$/, "", cv); cv = trim(cv); gsub(/["\047]/, "", cv)
      if (cv !~ /^(false|\$\{\{[ \t]*false[ \t]*\}\})$/) { print "E continue-on-error in ci-complete"; fail = 1; exit }
    }
    if (!rtext && ind != pi && match(t, /^(-[ \t]+)?("if"|\047if\047|if)[ \t]*:/)) {
      cv = substr(t, RLENGTH + 1); sub(/[ \t]*#.*$/, "", cv); cv = trim(cv)
      if (cv !~ /^(\$\{\{[ \t]*)?always\(\)[ \t]*(\}\})?$/) { print "E step-level if in ci-complete"; fail = 1; exit }
    }
    if (!rtext && t ~ /^[A-Za-z_][A-Za-z0-9_]*:[ \t]*[$][{][{][ \t]*toJSON[(]needs[)][ \t]*[}][}][ \t]*$/) {
      vn = t; sub(/:.*$/, "", vn); print "V " vn
    }
    if (!rtext) {
      if (line ~ /\.key[ \t]*==/ || line ~ /skipped/) { print "E skipped allowance outside run"; fail = 1; exit }
      next
    }
    # skipped の許容は、シェルの引用符の外にある jq コマンドの最初の単一引用符の引数（フィルタ）だけを見る
    # （引用符の中の echo 等の文字列は実行されないため数えない）。フィルタは次の 1 形に完全に一致するものだけを認める:
    #   to_entries | map(select((.value.result == "success" [or (.key == "<id>" and .value.result == "skipped" [and $var ==|!= "lit"])]...) | not)) | length == 0
    # 否定・追加の式・別の構造は検査不能にする（success 以外を拒否する集約であることを構造で確かめる）。
    nk = gsub(/\.key[ \t]*==/, "&", line); ns = gsub(/skipped/, "&", line); np = 0
    filt = find_filter(line)
    if (filt == "\001") { print "E unterminated or unparsable jq command"; fail = 1; exit }
    if (filt == "\002") { print "E multi-line quoted string in ci-complete run"; fail = 1; exit }
    if (filt != "") {
      if (filt !~ full_re) { print "E unrecognised jq filter"; fail = 1; exit }
      rest = filt
      while (match(rest, allow_re)) {
        tok = substr(rest, RSTART, RLENGTH); sub(/^ or [(]\.key == "/, "", tok); sub(/".*$/, "", tok)
        print "A " tok; np++; rest = substr(rest, RSTART + RLENGTH)
      }
      # jq の入力と、閉じ引用符より後の構文を検証する（失敗を無視・変換し得る形、入力の差し替えは検査不能）。
      # 入力は `echo "${VAR}" | jq ...` の形だけ（VAR は toJSON(needs) を入れた env。照合はシェル側）。
      # 引数の列は安全な文字だけ、後ろは空か `> /dev/null` だけ（`|| true`・`&`・`;`・パイプ・`!` 等は不可）。
      if (jq_head !~ /^echo "[$][{][A-Za-z_][A-Za-z0-9_]*[}]" [|] $/ || jq_pre !~ /^[ A-Za-z0-9_"${}.-]*$/ || jq_post !~ /^([ \t]*>[ \t]*\/dev\/null)?[ \t]*$/) { print "E unverifiable jq invocation"; fail = 1; exit }
      vn = jq_head; sub(/^echo "[$][{]/, "", vn); sub(/[}]".*$/, "", vn); print "I " vn
      if (has_exit_status(jq_pre)) print "F"; else print "G"
    }
    if (nk != np || ns != np) { print "E unrecognised skipped allowance expression"; fail = 1; exit }
  }
  END {
    if (fail) exit
    if (!seen_jobs) print "E no jobs section"
    else if (!("ci-complete" in jobs)) print "M"
    else if (!got_needs) print "E no needs"
  }
' "${wf}")" || {
  echo "error: cannot parse the workflow file" >&2
  exit 2
}

if printf '%s\n' "${parsed}" | grep -q '^E '; then
  echo "error: cannot interpret the workflow file ($(printf '%s\n' "${parsed}" | grep '^E ' | head -n 1 | cut -c3-))" >&2
  exit 2
fi

# pick <tag>: tag の行の値を重複を残したまま並べ替えて出す。
pick() { printf '%s\n' "${parsed}" | grep "^$1 " | cut -c3- | sort || true; }
rc=0
bad() {
  echo "violation: $*" >&2
  rc=1
}

if printf '%s\n' "${parsed}" | grep -qx 'M'; then
  bad "ci-complete job is missing"
  exit 1
fi

jobs_all="$(pick J | grep -vx 'ci-complete' || true)"
needs="$(pick N)"
cond="$(pick C)"
allow="$(pick A | sort -u)"
needs_u="$(printf '%s\n' "${needs}" | sort -u)"

dup="$(printf '%s\n' "${needs}" | uniq -d || true)"
for j in ${dup}; do bad "ci-complete needs lists '${j}' more than once"; done
for j in $(comm -23 <(printf '%s\n' "${jobs_all}") <(printf '%s\n' "${needs_u}")); do
  bad "job '${j}' is not in ci-complete needs"
done
for j in $(comm -13 <(printf '%s\n' "${jobs_all}") <(printf '%s\n' "${needs_u}")); do
  bad "ci-complete needs '${j}' but no such job exists"
done
if ! printf '%s\n' "${parsed}" | grep -qx 'W'; then
  bad "ci-complete must have a job-level 'if: always()'"
fi
if printf '%s\n' "${parsed}" | grep -qx 'G'; then
  bad "ci-complete's jq must use -e/--exit-status so that a false result fails the job"
elif ! printf '%s\n' "${parsed}" | grep -qx 'F'; then
  bad "ci-complete has no recognised aggregation (a jq filter rejecting every result but success)"
fi
# jq の入力の変数は toJSON(needs) を入れた env でなければならない（空の入力は集約式が true になる）。
for v in $(pick I | sort -u); do
  if ! printf '%s\n' "${parsed}" | grep -qx "V ${v}"; then
    bad "ci-complete's jq input '${v}' is not an env of toJSON(needs)"
  fi
done
for j in $(comm -23 <(printf '%s\n' "${cond}") <(printf '%s\n' "${allow}")); do
  bad "conditional job '${j}' has no skipped allowance in ci-complete"
done
for j in $(comm -13 <(printf '%s\n' "${cond}") <(printf '%s\n' "${allow}")); do
  bad "ci-complete allows skipped for '${j}' which has no job-level if"
done

if [ "${rc}" -eq 0 ]; then
  log "ci-complete needs: $(printf '%s\n' "${needs_u}" | grep -c .) jobs, all covered"
fi
exit "${rc}"
