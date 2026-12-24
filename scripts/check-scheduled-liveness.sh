#!/usr/bin/env bash
# 定期の監査（scheduled.yml）が動き続けていることの検査（TASK-120。#7724。利用者の決定 2026-12-24。記録は #1090 のコメントと #7724 の issuecomment-8022618313）。
# 呼び出し元: .github/workflows/ci.yml の scheduled-liveness ジョブ（main への push だけ。Make のターゲットは無い）。
# 止まった定期の処理は自分では知らせられないため、main への push の CI から、scheduled.yml の定期の実行の成功が古くないかを見る。
# 失敗は CI の失敗になり、main の赤の通知（main-red-notify.yml）の対象になる。PR は止めない。main への push が長く無い間は気づけない。
#
# 数える run: event が schedule・ブランチが main・conclusion が success・path が .github/workflows/scheduled.yml・run_attempt が 1 のもの。
#   手動実行（workflow_dispatch。訓練を含む）と再実行（人の操作）の成功は数えない。query の絞り込みは信頼せず、応答の側でも確かめる。
#   時刻は created_at（定期の起動の時刻）で見る。run_started_at・updated_at は再実行で新しくなるため使わない。
# 合格: 数える run のうち最も新しいものが、今から 48 時間（172800 秒）以内（ちょうど 48 時間は合格）で、その run の監査のジョブ
#   （check 名 scheduled dependency audit）がちょうど 1 件あり success であること。run の結論だけでは、ジョブの skip・continue-on-error が成功に見えるため。
#   scheduled.yml のジョブ名を変えるときは、ここの audit_job も同じ変更で直す（直さないと失敗する）。
# 入力（環境変数）: REPOSITORY（owner/name）・GH_TOKEN（actions: read で足りる）。gh api は GET だけを使う。
# GET は失敗したら数秒空けて 3 回まで試す（API の一時の失敗の誤報を減らす）。3 回とも失敗なら 2。応答の形の誤りは取り直さない。
# 出力は固定の文言と、時刻（epoch 秒）・run の ID（数値）だけで、API の文字列は出さない。
# 終了コード: 0 合格 / 1 48 時間を超えた・数える成功が 1 件も無い・監査のジョブが success でない（無い・別の名前を含む） / 2 検査不能（誤用・入力の欠け・読み取りの失敗・応答の形の誤り・未来の時刻）。
#   0 以外はどれも step を失敗させる（fail-closed）。
set -euo pipefail
# 相対パスの cd が CDPATH に左右されないように、DIR の解決より前に外す
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"
reject_args "$(basename "$0")" "$@"

limit=172800
audit_job="scheduled dependency audit"
attempts=3
pause=5

# err <終了コード> <文言>: 固定の文言を出して終える。GitHub Actions では注釈にする。
err() {
  local code="$1"
  shift
  if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
    echo "::error::check-scheduled-liveness: $*" >&2
  else
    echo "check-scheduled-liveness: $*" >&2
  fi
  exit "${code}"
}

require_cmd gh || exit 2
require_cmd jq || exit 2
require_cmd date || exit 2
require_cmd sleep || exit 2

[[ "${REPOSITORY:-}" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || err 2 "REPOSITORY is missing or malformed"

# api_get <パス>: GET を attempts 回まで試す。応答の本文・gh のエラーはログに出さない
api_get() {
  local i=1 out
  while :; do
    if out="$(gh api "$1" 2> /dev/null)"; then
      printf '%s' "${out}"
      return 0
    fi
    [ "${i}" -lt "${attempts}" ] || return 1
    i=$((i + 1))
    sleep "${pause}"
  done
}

response="$(api_get "repos/${REPOSITORY}/actions/workflows/scheduled.yml/runs?branch=main&event=schedule&status=success&per_page=30")" ||
  err 2 "cannot read the runs of scheduled.yml from the GitHub API"

now="$(date -u +%s)" || err 2 "cannot read the current time"
[[ "${now}" =~ ^[1-9][0-9]*$ ]] || err 2 "cannot read the current time"

# 出力は「<created_at の epoch 秒> <run の ID>」か none の 1 行。形の合わない要素が 1 つでもあれば全体を失敗にする。
# shellcheck disable=SC2016 # jq の変数は展開しない
filter='
  if length != 1 then error("documents") else .[0] end
  | if type != "object" or (.workflow_runs | type) != "array" then error("shape") else .workflow_runs end
  | map(
      if type == "object"
        and (.id | type) == "number" and (.run_attempt | type) == "number"
        and (.event | type) == "string" and (.path | type) == "string"
        and ((.head_branch | type) | . == "string" or . == "null")
        and ((.conclusion | type) | . == "string" or . == "null")
        and (.created_at | type) == "string"
        and (.created_at | test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"))
      then . else error("element") end)
  | map(select(.event == "schedule" and .head_branch == "main" and .conclusion == "success"
      and .path == ".github/workflows/scheduled.yml" and .run_attempt == 1))
  | map({t: (.created_at | fromdateiso8601), id: (.id | floor)})
  | if length == 0 then "none" else (max_by(.t) | "\(.t) \(.id)") end'
latest="$(printf '%s' "${response}" | jq -r -s "${filter}" 2> /dev/null)" || err 2 "the API response is not in the expected shape"

if [ "${latest}" = "none" ]; then
  err 1 "no successful scheduled run of scheduled.yml on main was found"
fi
[[ "${latest}" =~ ^([0-9]+)\ ([0-9]+)$ ]] || err 2 "the API response is not in the expected shape"
created="${BASH_REMATCH[1]}"
run_id="${BASH_REMATCH[2]}"
[ "${created}" -le "${now}" ] || err 2 "the latest run is in the future (created=${created} now=${now} run=${run_id})"
age=$((now - created))
if [ "${age}" -gt "${limit}" ]; then
  err 1 "the last successful scheduled run is older than 48 hours (age_seconds=${age} run=${run_id})"
fi
jobs="$(api_get "repos/${REPOSITORY}/actions/runs/${run_id}/jobs?filter=latest&per_page=100")" ||
  err 2 "cannot read the jobs of the latest run from the GitHub API (run=${run_id})"
# shellcheck disable=SC2016 # jq の変数は展開しない
jobs_filter='
  if length != 1 then error("documents") else .[0] end
  | if type != "object" or (.jobs | type) != "array" then error("shape") else .jobs end
  | map(
      if type == "object" and (.name | type) == "string" and (.status | type) == "string"
        and ((.conclusion | type) | . == "string" or . == "null")
      then . else error("element") end)
  | map(select(.name == $job))
  | if length == 1 and .[0].status == "completed" and .[0].conclusion == "success" then "ok" else "no" end'
audit="$(printf '%s' "${jobs}" | jq -r -s --arg job "${audit_job}" "${jobs_filter}" 2> /dev/null)" || err 2 "the jobs response is not in the expected shape"
case "${audit}" in
  ok) ;;
  no) err 1 "the audit job of the latest run did not succeed (run=${run_id})" ;;
  *) err 2 "the jobs response is not in the expected shape" ;;
esac
log "check-scheduled-liveness: ok (age_seconds=${age} run=${run_id})"
