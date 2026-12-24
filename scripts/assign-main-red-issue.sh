#!/usr/bin/env bash
# main の赤の通知の open の issue に、担当者がいなければ Fandhe-Nancy を付ける（通知が人に届くように。#7724。利用者の決定 2026-12-24）。
# 呼び出し元: .github/workflows/main-red-notify.yml の notify ジョブ（Make のターゲットは無い）。
# 管理対象の見分けは Fandhe-AI/actions の main-red-issue と同じ（ラベル・作成者・本文の 1 行目の目印）。番号が最小の 1 件だけを見て、
#   担当者が 0 人のときだけ付ける。起票の直後は一覧に出ないことがあるので、3 回まで読む。本文は目印の照合にだけ使い、ログに出さない。
# 入力（環境変数）: GH_REPO（owner/name）・WORKFLOW_ID（監視する workflow の ID）・GH_TOKEN。
# 終了コード: 0 付けた・付ける必要が無い・GitHub の読み書きの失敗（警告だけを残す）/ 2 誤用・入力の誤り・gh が無い。
set -euo pipefail

assignee="Fandhe-Nancy"

if [ "$#" -ne 0 ] || ! [[ "${GH_REPO:-}" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] || ! [[ "${WORKFLOW_ID:-}" =~ ^[1-9][0-9]*$ ]]; then
  echo "error: main-red-assign: takes no argument and needs GH_REPO (owner/name) and WORKFLOW_ID (digits)" >&2
  exit 2
fi
# lib.sh は source しない（scheduled.yml の notify-scheduled-audit.sh と同じ形。make から呼ばない）。
if ! command -v gh > /dev/null 2>&1; then
  echo "error: required command not found on PATH: gh" >&2
  exit 2
fi

warn() { echo "::warning::main-red-assign: $*; the notification may not reach anyone"; }

filter='[.[] | select((.pull_request | not) and .user.login == "github-actions[bot]" and ((.body // "") | split("\n")[0] // "" | rtrimstr("\r")) == "<!-- main-red-issue:'"${WORKFLOW_ID}"' -->")] | sort_by(.number) | .[0] | if . == null then "none" else "\(.number) \(.assignees | length)" end'
query="state=open&labels=main-red%3A${WORKFLOW_ID}&creator=github-actions%5Bbot%5D&sort=created&direction=asc&per_page=100"
found='^[1-9][0-9]* [0-9]+$'
row=none
for attempt in 1 2 3; do
  row="$(gh api "repos/${GH_REPO}/issues?${query}" --jq "${filter}" 2> /dev/null)" || row=error
  if [[ "${row}" =~ ${found} ]]; then break; fi
  [ "${attempt}" -eq 3 ] || sleep 5
done
if ! [[ "${row}" =~ ${found} ]]; then
  if [ "${row}" = none ]; then warn "no open main-red issue was found"; else warn "could not read the open main-red issues"; fi
  exit 0
fi
number="${row% *}"
[ "${row#* }" = 0 ] || exit 0
result="$(gh api -X POST "repos/${GH_REPO}/issues/${number}/assignees" -f "assignees[]=${assignee}" --jq "any(.assignees[]?; .login == \"${assignee}\")" 2> /dev/null)" || result=false
if [ "${result}" = true ]; then echo "main-red-assign: assigned ${assignee}"; else warn "could not assign ${assignee}"; fi
