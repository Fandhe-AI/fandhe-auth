#!/usr/bin/env bash
# pr-title.yml から呼ぶ、PR の base の付け替えの後に ci.yml が走ったかの確かめ
# （.claude/rules/github-actions.md の「PR タイトルの検査（pr-title.yml）」の節の決定 6。利用者の決定 2026-11-30）。
#
# ci.yml は edited で走り直さないため、base を付け替えた後に同じ head でタイトル・本文を編集すると、
# 新しい base で ci.yml を走らせ直さないまま PR title が success に戻りうる。これを毎回の実行で塞ぐ。
# 1. GraphQL の PR の timeline から、base の付け替え（BASE_REF_CHANGED_EVENT と、base のブランチの削除による
#    AUTOMATIC_BASE_CHANGE_SUCCEEDED_EVENT）の createdAt の最大 T を取る。無ければ合格（run の一覧は取らない）。
#    同じ応答の baseRefName がイベントの base と違えば失敗（実行中に付け替えられた）。
#    totalCount は itemTypes で絞る前の件数のため使わず、絞った後の件数 pageCount と nodes の件数の一致を確かめる。
# 2. head の SHA に対する ci.yml の run（event=pull_request）を REST で取り、display_title が
#    「CI pr <PR_NUMBER> base <BASE_REF>」（ci.yml の run-name の形）と完全に一致し、created_at が T より後（同じ秒は数えない）で、
#    cancelled で終わっていないものが 1 つでもあれば合格。display_title で、同じ head の別の PR の run と、付け替えの前の
#    イベント（古い base）の run を除く（欠け・文字列でない値は数えない）。created_at で比べるのは、付け替えの前の run の re-run は
#    run_started_at が新しくなっても古い base のイベントのまま走るため。pull_requests[] は使わない
#    （マージ済み・fork の PR で空になり、run の時点の PR と base を表さない）。
# 3. opened・synchronize・reopened では、同じイベントの ci.yml の run がまだ一覧に出ないことがあるため取り直す（edited では取り直さない）。
#
# 入力（環境変数。pr-title.yml が github コンテキストから渡す。PR の文字列は run に直接展開しない）:
#   REPO          github.repository（owner/name）
#   PR_NUMBER     github.event.pull_request.number
#   HEAD_SHA      github.event.pull_request.head.sha
#   BASE_REF      github.event.pull_request.base.ref
#   EVENT_ACTION  github.event.action（opened / synchronize / reopened / edited）
#   GH_TOKEN      gh の認証（GITHUB_TOKEN。pull-requests: read・actions: read）
#   PR_BASE_CHECK_RETRIES・PR_BASE_CHECK_SLEEP  取り直しの回数（既定 6）と間隔の秒（既定 10）。試験で縮める
# 終了コード: 0 合格・1 付け替えの後に ci.yml が走っていない（または実行中に付け替えられた）・2 検査不能
# （入力の欠け、gh・jq の失敗、JSON・時刻の形の誤り、一覧の打ち切り）。0 以外はどれも step を失敗させる（fail-closed）。
# 出力は固定の文言と時刻（epoch 秒）・run の ID（数値）だけで、ブランチ名・タイトル・display_title など API の文字列は出さない。
# gh api は REST の GET と GraphQL の照会（query）だけを使い、mutation を送らない。
# 既知の限界: PR の版が走るため、PR はこのスクリプトを書き換えられる（規約の同じ節の既知の限界）。
set -euo pipefail
# 相対パスの cd が CDPATH に左右されないように、DIR の解決より前に外す
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"
reject_args "$(basename "$0")" "$@"

# err <終了コード> <文言>: 固定の文言を出して終える。GitHub Actions では注釈にする。
err() {
  local code="$1"
  shift
  if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
    echo "::error::pr-base-check: $*" >&2
  else
    echo "pr-base-check: $*" >&2
  fi
  exit "${code}"
}

require_cmd gh || exit 2
require_cmd jq || exit 2

# 入力の形を確かめる（欠け・想定外の値は検査不能）
case "${REPO:-}" in
  "" | */*/* | /* | */ | *[!A-Za-z0-9._/-]*) err 2 "REPO is missing or malformed" ;;
  */*) ;;
  *) err 2 "REPO is missing or malformed" ;;
esac
case "${PR_NUMBER:-}" in
  "" | 0* | *[!0-9]*) err 2 "PR_NUMBER is missing or malformed" ;;
esac
case "${HEAD_SHA:-}" in
  "" | *[!0-9a-f]*) err 2 "HEAD_SHA is missing or malformed" ;;
esac
[ "${#HEAD_SHA}" -eq 40 ] || err 2 "HEAD_SHA is missing or malformed"
[ -n "${BASE_REF:-}" ] || err 2 "BASE_REF is missing"
case "${EVENT_ACTION:-}" in
  opened | synchronize | reopened) retries="${PR_BASE_CHECK_RETRIES:-6}" ;;
  edited) retries=0 ;;
  *) err 2 "EVENT_ACTION is missing or not handled" ;;
esac
interval="${PR_BASE_CHECK_SLEEP:-10}"
case "${retries}" in
  "" | *[!0-9]*) err 2 "PR_BASE_CHECK_RETRIES is malformed" ;;
esac
case "${interval}" in
  "" | *[!0-9]*) err 2 "PR_BASE_CHECK_SLEEP is malformed" ;;
esac

owner="${REPO%%/*}"
name="${REPO#*/}"

# 1. 最新の付け替えの時刻
# shellcheck disable=SC2016 # $owner 等は GraphQL の変数で、シェルで展開しない
query='query($owner: String!, $name: String!, $number: Int!) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      baseRefName
      timelineItems(last: 100, itemTypes: [BASE_REF_CHANGED_EVENT, AUTOMATIC_BASE_CHANGE_SUCCEEDED_EVENT]) {
        pageCount
        nodes {
          __typename
          ... on BaseRefChangedEvent { createdAt }
          ... on AutomaticBaseChangeSucceededEvent { createdAt }
        }
      }
    }
  }
}'
if ! timeline="$(gh api graphql -f query="${query}" -f owner="${owner}" -f name="${name}" -F number="${PR_NUMBER}" 2> /dev/null)"; then
  err 2 "failed to read the PR timeline"
fi
# 出力は「same|diff <T の epoch 秒|none>」の 1 行。形の誤りは jq の error で非 0 にする
if ! tl_result="$(printf '%s' "${timeline}" | jq -r --arg base "${BASE_REF}" '
  if type != "object" then error("not an object") else . end
  | if has("errors") then error("graphql errors") else . end
  | .data.repository.pullRequest
  | if type != "object" then error("no pull request") else . end
  | if (.baseRefName | type) != "string" then error("no baseRefName") else . end
  | if (.timelineItems | type) != "object" then error("no timelineItems") else . end
  | if (.timelineItems.pageCount | type) != "number" then error("no pageCount") else . end
  | if (.timelineItems.nodes | type) != "array" then error("no nodes") else . end
  | if .timelineItems.pageCount != (.timelineItems.nodes | length) then error("nodes missing") else . end
  | [.timelineItems.nodes[]
      | if type != "object" or (.createdAt | type) != "string" then error("no createdAt") else . end
      | .createdAt | fromdateiso8601] as $ts
  | (if .baseRefName == $base then "same" else "diff" end)
    + " " + (if ($ts | length) == 0 then "none" else ($ts | max | tostring) end)
' 2> /dev/null)"; then
  err 2 "the PR timeline response is malformed"
fi
# here-string（bash 5.1 未満、または入力がパイプの容量を超えるときは TMPDIR の一時ファイルを使う）: 中身は jq が整えた 2 語の出力（same か diff と、時刻の数値か none）で、秘密値を含まない（Claude の読み）。秘密値には当たらない（2026-12-12 の利用者の答え。#6203）。
read -r base_state changed_at extra <<< "${tl_result}"
[ -z "${extra:-}" ] || err 2 "the PR timeline response is malformed"
case "${base_state}" in
  same) ;;
  diff) err 1 "the base branch of this PR changed after this run was triggered; push a new commit (an empty commit is fine) or close and reopen the PR to rerun all checks." ;;
  *) err 2 "the PR timeline response is malformed" ;;
esac
if [ "${changed_at}" = "none" ]; then
  echo "pr-base-check: ok (no base change in the PR timeline)"
  exit 0
fi
case "${changed_at}" in
  "" | *[!0-9]*) err 2 "the PR timeline response is malformed" ;;
esac

# 2. 付け替えの後の ci.yml の run。ci.yml の run-name が出す display_title が、この PR と今の base
#    （上で baseRefName と一致を確かめたイベントの base）と完全に一致する run だけを数える。display_title は出力に出さない
want_title="CI pr ${PR_NUMBER} base ${BASE_REF}"
attempt=0
while :; do
  if ! runs="$(gh api "repos/${REPO}/actions/workflows/ci.yml/runs?head_sha=${HEAD_SHA}&event=pull_request&per_page=100" 2> /dev/null)"; then
    err 2 "failed to list the ci.yml runs"
  fi
  # 出力は「found <run の ID>」「truncated」「none」の 1 行
  if ! run_result="$(printf '%s' "${runs}" | jq -r --argjson t "${changed_at}" --arg sha "${HEAD_SHA}" --arg title "${want_title}" '
    if type != "object" then error("not an object") else . end
    | if (.total_count | type) != "number" or (.workflow_runs | type) != "array" then error("no runs") else . end
    | [.workflow_runs[]
        | if type != "object" or (.id | type) != "number" or (.created_at | type) != "string"
            or (.status | type) != "string" or (.head_sha | type) != "string" or (.event | type) != "string"
            or (.path | type) != "string"
          then error("bad run") else . end
        | select(.head_sha == $sha and .event == "pull_request" and .path == ".github/workflows/ci.yml")
        | select((.display_title | type) == "string" and .display_title == $title)
        | select((.created_at | fromdateiso8601) > $t)
        | select((.status == "completed" and .conclusion == "cancelled") | not)
        | .id] as $hits
    | if ($hits | length) > 0 then "found " + ($hits | max | tostring)
      elif .total_count > (.workflow_runs | length) then "truncated"
      else "none" end
  ' 2> /dev/null)"; then
    err 2 "the ci.yml runs response is malformed"
  fi
  case "${run_result}" in
    "found "*)
      run_id="${run_result#found }"
      case "${run_id}" in
        "" | *[!0-9]*) err 2 "the ci.yml runs response is malformed" ;;
      esac
      echo "pr-base-check: ok (ci.yml run ${run_id} was created after the latest base change at ${changed_at})"
      exit 0
      ;;
    truncated) err 2 "the ci.yml run list is truncated; cannot decide" ;;
    none) ;;
    *) err 2 "the ci.yml runs response is malformed" ;;
  esac
  if [ "${attempt}" -ge "${retries}" ]; then
    break
  fi
  attempt=$((attempt + 1))
  sleep "${interval}"
done
err 1 "the base branch of this PR was changed (at ${changed_at}) and ci.yml has not run on this head since; push a new commit (an empty commit is fine) or close and reopen the PR to rerun all checks."
