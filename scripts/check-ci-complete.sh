#!/usr/bin/env bash
# CI の集約ジョブ（ci-complete）の静的検査（TASK-6 10/10・#57。集約の位置づけは D-2026-11-21-18）。読み取りのみで、何も変更しない。
#
# なぜ要るか: ci-complete は必須チェックを 1 件にまとめる集約で、needs に入っていないジョブは
# 失敗しても required に現れないまま PR がマージできてしまう（.claude/rules/github-actions.md）。
# 今までは規約で人が見張っていたため、ここで機械の検査にする。呼び出し元: scripts/check.sh（make check・CI の check ジョブ）・
# make ci-needs（名前は暫定）。回帰テストは scripts/hooks/test-hooks-15.sh。
#
# 構造（許可リスト方式。fail-closed）: 集約の処理（jq の呼び出し・入力・終了コードの扱い）は、指摘の形ごとに拒否を足す方式では
# 同種の迂回（run 全体の制御・変数の再代入・フィルタを実行しない jq のオプション・env の重複等）が尽きないため、
# ci-complete のジョブ全体を下の canon（正規形）と照合し、一致しないものはすべて検査不能（2）にする。
#   - 正規形と比べるのは ci-complete のジョブの本文全体（name・if・permissions・runs-on・timeout-minutes・needs・steps。
#     steps は 1 ステップ・env の 3 つのキーと値・run の本文を含む）。needs の項目だけは任意の ID の並びで、下の (a) で別に照合する。
#   - 正規化は、各行の末尾の空白・共通のインデント（ジョブ ID の行を基準にした相対幅は保つ）・YAML のコメント行（run のブロックスカラーの外だけ）
#     ・空行を除くことだけ。改行や行内の空白は畳まない。run は `run: |` のブロックスカラーだけを認め、その中のコメント行も本文として比べる
#     （jq のコメントは行末の \ で次の行へ続くため）。
#   - ワークフローの最上位のキーは name・on・permissions・concurrency・env・jobs だけ（defaults 等は run のシェルを変える）。
#     最上位の env のキーは `*_VERSION`・`*_SHA256` の形だけ（BASH_ENV・PATH 等を足せない）。
#   - ci-complete を変更するときは、同じ変更で本スクリプトの canon も直す（直さないと check が 2 で止まる）。
#
# 検査:
#   (0) ci-complete のジョブの本文が canon と一致する（しなければ 2）
#   (a) ci-complete 以外の全ジョブの集合 == ci-complete の needs の集合（漏れ・余り・重複）
#   (b) skipped の許容の対: canon の判定式に現れるジョブ ID の集合 == ジョブ単位の if を持つジョブの集合
#       （条件付きジョブの許容の書き忘れ＝常に赤、条件の無いジョブの許容＝skipped の素通し、の両方を検出する）
#   （ci-complete のジョブ単位の if: always() と、集約の jq が success 以外を拒否することは canon に含まれるため (0) で保たれる）
# required の登録（ruleset）との照合はネットワークと認証が要るためしない（記録: docs/records/task-6-required-checks.md）。
#
# 終了コード: 0 = 一致、1 = 違反、2 = 使い方の誤り・読めない・必要なコマンドが無い・構造を解釈できない（解釈できないものは合格にしない）。
# 発見的な行の走査で、YAML の完全な解釈ではない（アンカー・別名・複数行のフロー形式は扱わず、解釈できない形は 2 で止まる）。
# ジョブ ID のインデント幅は jobs 直下の最初の行で決め、プロパティの幅はジョブごとの最初のプロパティで決める。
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
# 必要なコマンドが無いのは「検査できない」（2）。違反（1）にしない。
for cmd in awk sort comm uniq grep cut head; do
  require_cmd "${cmd}" || exit 2
done

wf="${1:-${ROOT_DIR}/.github/workflows/ci.yml}"
if [ ! -f "${wf}" ] || [ ! -r "${wf}" ]; then
  echo "error: workflow file is not readable" >&2
  exit 2
fi

# 行の走査。出力は 1 行 1 事実（J=ジョブ・C=条件付きジョブ・N=ci-complete の needs・B=ci-complete の本文の 1 行・M=集約ジョブ無し・E=解釈不能）。
parsed="$(awk '
  function id_ok(s) { return s ~ /^[A-Za-z0-9_-]+$/ }
  function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
  function rtrim(s) { sub(/[ \t]+$/, "", s); return s }
  function indent(s) { match(s, /^ */); return RLENGTH }
  function spaces(n,    r) { r = ""; while (n-- > 0) r = r " "; return r }
  function bad(msg) { print "E " msg; fail = 1; exit }
  # ci-complete の本文の 1 行を出す（ジョブ ID の行を基準にした相対のインデントを保つ）。
  function emit(ind, text) { print "B " spaces(ind - ji) text }
  BEGIN {
    injobs = 0; seen_jobs = 0; ji = 0; pi = 0; cur = ""; incc = 0; inneeds = 0; inrun = 0; rind = 0; ncount = 0
    top_ok = " name on permissions concurrency env jobs "
  }
  /^[ \t]*$/ { next }
  # コメント行。ci-complete の run のブロックスカラーの中では本文（jq のコメントは行末の \ で次の行へ続くため落とさない）。
  /^[ \t]*#/ {
    if (incc && inrun && indent($0) > rind) {
      if ($0 ~ /\t/) bad("tab in ci-complete")
      t = $0; sub(/^ +/, "", t); emit(indent($0), rtrim(t))
    }
    next
  }
  # 最上位のキー。許可したキーだけ（defaults 等は run のシェルを変える）。重複・解釈できない行は検査不能。
  /^[^ \t]/ {
    if (!match($0, /^[A-Za-z0-9_-]+:/)) bad("unsupported top-level line")
    key = substr($0, 1, RLENGTH - 1); rest = substr($0, RLENGTH + 1)
    if (index(top_ok, " " key " ") == 0) bad("unsupported top-level key")
    if (key in topseen) bad("duplicate top-level key")
    topseen[key] = 1
    if ((key == "jobs" || key == "env") && rest !~ /^[ \t]*(#.*)?$/) bad("unsupported top-level value")
    top = key; injobs = (key == "jobs"); cur = ""; incc = 0; inrun = 0; inneeds = 0
    if (key == "jobs") { seen_jobs = 1; ji = 0 }
    next
  }
  # 最上位の env: キーは *_VERSION・*_SHA256 の形だけ（BASH_ENV・PATH 等で ci-complete の run を変えられないようにする）。
  injobs == 0 {
    if (top == "env" && $0 !~ /^[ \t]+[A-Z][A-Z0-9_]*_(VERSION|SHA256):[ \t]+"[A-Za-z0-9._-]*"[ \t]*$/) bad("unsupported top-level env entry")
    next
  }
  # jobs 配下のタブは、ジョブを数え漏らすため検査不能にする。
  /^\t/ || /^ *\t/ { bad("unsupported job key line") }
  {
    ind = indent($0); t = trim($0)
    if (ji == 0) ji = ind
    if (ind < ji) bad("unsupported job key line")
    if (ind == ji) {
      # ジョブ ID の行（インデント幅は jobs 直下の最初の行で決める）。引用符付き・アンカー付き等は検査不能にする。
      if (t !~ /^[A-Za-z0-9_-]+:[ \t]*(#.*)?$/) bad("unsupported job key line")
      cur = t; sub(/:.*$/, "", cur); pi = 0; inrun = 0; inneeds = 0; incc = 0
      if (cur in jobs) bad("duplicate job id")
      jobs[cur] = 1; print "J " cur
      if (cur == "ci-complete") { incc = 1; print "B ci-complete:" }
      next
    }
    if (pi == 0) pi = ind
  }
  # ci-complete の本文を正規化して出す（照合はシェル側。needs の項目だけ N に分ける）。
  incc {
    if ($0 ~ /\t/) bad("tab in ci-complete")
    if (inrun) {
      if (ind > rind) { raw = $0; sub(/^ +/, "", raw); emit(ind, rtrim(raw)); next }
      inrun = 0
    }
    if (inneeds) {
      if (ind > needs_ind && t ~ /^-[ \t]/) {
        v = t; sub(/^-[ \t]+/, "", v); sub(/[ \t]+#.*$/, "", v); v = trim(v)
        if (!id_ok(v)) bad("bad needs entry")
        if (ncount == 0) { nind = ind; emit(ind, "- @NEEDS@") } else if (ind != nind) bad("bad needs entry")
        ncount++; print "N " v; next
      }
      inneeds = 0
    }
    # 引用符を含まない行だけ、行末のコメントを落とす（引用符を含む行は一致しなければ検査不能になる）。
    if (t !~ /["\047]/) sub(/[ \t]+#.*$/, "", t)
    if (t == "needs:") { inneeds = 1; needs_ind = ind; ncount = 0 }
    if (t == "run: |") { inrun = 1; rind = ind }
    emit(ind, t)
    next
  }
  # ci-complete 以外のジョブ: プロパティのキーを正規化し（引用符付き・コロン前の空白を許す）、解釈できない形は検査不能にする。
  ind == pi && t !~ /^-/ {
    if (match(t, /^("[A-Za-z0-9_-]+"|\047[A-Za-z0-9_-]+\047|[A-Za-z0-9_-]+)[ \t]*:/)) {
      pk = substr(t, 1, RLENGTH); prest = substr(t, RLENGTH + 1)
      sub(/[ \t]*:$/, "", pk); gsub(/["\047]/, "", pk)
      t = pk ":" prest
    } else bad("unsupported job property line")
    if (t ~ /^if:/) print "C " cur
  }
  END {
    if (fail) exit
    if (!seen_jobs) print "E no jobs section"
    else if (!("ci-complete" in jobs)) print "M"
  }
' "${wf}")" || {
  echo "error: cannot parse the workflow file" >&2
  exit 2
}

# pick <tag>: tag の行の値を重複を残したまま並べ替えて出す（失敗は呼び出し側が 2 にする）。
pick() { printf '%s\n' "${parsed}" | { grep "^$1 " || true; } | cut -c3- | sort; }
# setdiff <comm のオプション> <集合 a> <集合 b>: comm の失敗を 2 にするため、呼び出し側は `x="$(setdiff ...)" || exit 2` で受ける。
setdiff() { comm "$1" <(printf '%s\n' "$2") <(printf '%s\n' "$3"); }
cannot() {
  echo "error: cannot interpret the workflow file ($*)" >&2
  exit 2
}
bad() {
  echo "violation: $*" >&2
  rc=1
}
rc=0

if printf '%s\n' "${parsed}" | grep -q '^E '; then
  cannot "$(printf '%s\n' "${parsed}" | grep '^E ' | head -n 1 | cut -c3-)"
fi

if printf '%s\n' "${parsed}" | grep -qx 'M'; then
  bad "ci-complete job is missing"
  exit 1
fi

# canon: ci-complete のジョブの正規形（.github/workflows/ci.yml の ci-complete を (0) の正規化にかけたもの。needs の項目は @NEEDS@ の 1 行）。
# 変更するときは ci.yml と同じ変更で直す。ここに無い形（追加のキー・ステップ・env・run の行・shell の指定・continue-on-error 等）は検査不能（2）。
# 注: ここの run の本文は検査される側の正規形であって、本スクリプトが実行するものではない。
IFS= read -r -d '' canon << 'CANON_EOF' || true
ci-complete:
  name: ci-complete
  if: always()
  permissions: {}
  runs-on: ubuntu-latest
  timeout-minutes: 5
  needs:
    - @NEEDS@
  steps:
    - name: 全ジョブ結果の検証
      env:
        RESULTS: ${{ toJSON(needs) }}
        EVENT_NAME: ${{ github.event_name }}
        BASE_REF: ${{ github.base_ref }}
      run: |
        echo "${RESULTS}" | jq -e --arg ev "${EVENT_NAME}" --arg base "${BASE_REF}" '
          (.check.outputs.macos // "") as $macos
          | to_entries
          | map(select((
              .value.result == "success"
              or (.key == "pr-title" and .value.result == "skipped" and $ev != "pull_request")
              or ((.key == "test-hooks-macos" or .key == "test-hooks-bash32") and .value.result == "skipped"
                  and $ev == "pull_request" and $base == "main" and $macos == "false")
            ) | not))
          | length == 0' > /dev/null
CANON_EOF
canon="${canon%$'\n'}"

got="$(printf '%s\n' "${parsed}" | { grep '^B ' || true; } | cut -c3-)" || exit 2
if [ "${got}" != "${canon}" ]; then
  cannot "ci-complete differs from the accepted form; if intended, change canon in scripts/check-ci-complete.sh in the same change"
fi

jobs_all="$(pick J | { grep -vx 'ci-complete' || true; })" || exit 2
needs="$(pick N)" || exit 2
cond="$(pick C | sort -u)" || exit 2
# skipped の許容の対象は canon の判定式の `.key == "<id>"`（ID は固定。ジョブ単位の if を持つジョブの集合と一致しなければならない）。
allow="$(printf '%s\n' "${canon}" | { grep -o '[.]key == "[A-Za-z0-9_-]*"' || true; } | cut -d'"' -f2 | sort -u)" || exit 2
needs_u="$(printf '%s\n' "${needs}" | sort -u)" || exit 2

dup="$(printf '%s\n' "${needs}" | uniq -d)" || exit 2
for j in ${dup}; do bad "ci-complete needs lists '${j}' more than once"; done
d="$(setdiff -23 "${jobs_all}" "${needs_u}")" || exit 2
for j in ${d}; do bad "job '${j}' is not in ci-complete needs"; done
d="$(setdiff -13 "${jobs_all}" "${needs_u}")" || exit 2
for j in ${d}; do bad "ci-complete needs '${j}' but no such job exists"; done
d="$(setdiff -23 "${cond}" "${allow}")" || exit 2
for j in ${d}; do bad "conditional job '${j}' has no skipped allowance in ci-complete"; done
d="$(setdiff -13 "${cond}" "${allow}")" || exit 2
for j in ${d}; do bad "ci-complete allows skipped for '${j}' which has no job-level if"; done

if [ "${rc}" -eq 0 ]; then
  log "ci-complete needs: $(printf '%s\n' "${needs_u}" | grep -c .) jobs, all covered"
fi
exit "${rc}"
