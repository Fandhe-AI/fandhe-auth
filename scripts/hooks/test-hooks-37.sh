#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 37。scripts/check-scheduled-liveness.sh（ci.yml の scheduled-liveness ジョブが呼ぶ、
# scheduled.yml の定期の実行の途絶の検査。TASK-120・#7724）を、偽の gh と date で流す（通信しない）。
# 入口は test-hooks.sh（`make test-hooks`・CI の test-hooks ジョブ）。jq が要る。無ければ CI（CI か GITHUB_ACTIONS が設定）では失敗、ローカルでは TAP の `# SKIP`（合格に数えない）。
# 期待は緩めない（AUDB-6）。偽の gh のため、GitHub の API の実際の応答の形は示さない。
# shellcheck disable=SC2016 # 単引用符の中の変数は偽の道具の本文で、展開させない
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

if ! command -v jq > /dev/null 2>&1; then
  if [ -n "${CI:-}" ] || [ -n "${GITHUB_ACTIONS:-}" ]; then
    fail "scheduled-liveness: jq is required in CI" "missing prerequisite"
  else
    echo "ok - scheduled-liveness # SKIP jq not found (not counted as a pass)"
  fi
  finish "part 37"
  exit 0
fi

sl="${HOOKS_DIR}/../check-scheduled-liveness.sh"
sl_dir="${work_dir}/sl"
mkdir -p "${sl_dir}/bin"
cat > "${sl_dir}/bin/gh" << 'FAKE'
#!/bin/bash
echo "$*" >> "${SL_DIR}/calls"
case "$2" in
  */jobs*) kind=jobs ;;
  *) kind=runs ;;
esac
# FAKE_GH_FAIL（runs と jobs の両方）・FAKE_JOBS_FAIL（jobs だけ）は「何回目まで失敗するか」
n=$(($(cat "${SL_DIR}/n-${kind}" 2> /dev/null || echo 0) + 1))
echo "${n}" > "${SL_DIR}/n-${kind}"
limit="${FAKE_GH_FAIL:-0}"
[ "${kind}" = runs ] || limit="${FAKE_JOBS_FAIL:-${limit}}"
[ "${n}" -gt "${limit}" ] || { echo "secret-looking error" >&2; exit 1; }
if [ "${kind}" = jobs ]; then cat "${SL_DIR}/jobs"; else cat "${SL_DIR}/response"; fi
FAKE
cat > "${sl_dir}/bin/sleep" << 'FAKE'
#!/bin/bash
echo "$*" >> "${SL_DIR}/sleeps"
FAKE
cat > "${sl_dir}/bin/date" << 'FAKE'
#!/bin/bash
[ -z "${FAKE_DATE_FAIL:-}" ] || exit 1
echo "${FAKE_NOW}"
FAKE
chmod +x "${sl_dir}/bin/gh" "${sl_dir}/bin/date" "${sl_dir}/bin/sleep"
sl_now=1800000000

# sl_at <今から何秒前か（負は未来）>: created_at の文字列
sl_at() { jq -rn --argjson t "$((sl_now - $1))" '$t | todate'; }
# sl_runobj <何秒前> [event] [branch] [conclusion] [run_attempt] [path]
sl_runobj() {
  jq -cn --arg at "$(sl_at "$1")" --arg ev "${2:-schedule}" --arg br "${3:-main}" --arg c "${4:-success}" --argjson a "${5:-1}" \
    --arg p "${6:-.github/workflows/scheduled.yml}" \
    '{id: 77, event: $ev, head_branch: $br, conclusion: $c, run_attempt: $a, path: $p, created_at: $at, display_title: "MARK-TITLE"}'
}
# sl_runs <run の JSON...>
sl_runs() {
  local IFS=,
  printf '{"total_count":%s,"workflow_runs":[%s]}' "$#" "$*" > "${sl_dir}/response"
}
# sl_job <name> [conclusion] [status]
sl_job() {
  jq -cn --arg n "$1" --arg c "${2:-success}" --arg st "${3:-completed}" '{name: $n, status: $st, conclusion: $c, html_url: "MARK-URL"}'
}
# sl_jobs <job の JSON...>
sl_jobs() {
  local IFS=,
  printf '{"total_count":%s,"jobs":[%s]}' "$#" "$*" > "${sl_dir}/jobs"
}
sl_audit="scheduled dependency audit"
sl_notify="scheduled dependency audit notification"
sl_jobs "$(sl_job "${sl_audit}")" "$(sl_job "${sl_notify}")"
sl_calls() { grep -c -- "$1" "${sl_dir}/calls" || true; }
sl_check() { # <名前> <期待の終了コード> <期待する出力の断片> [env...]
  local name="$1" want="$2" frag="$3" rc=0
  shift 3
  : > "${sl_dir}/calls"
  : > "${sl_dir}/sleeps"
  rm -f "${sl_dir}/n-runs" "${sl_dir}/n-jobs"
  sl_out="$(env PATH="${sl_dir}/bin:${PATH}" SL_DIR="${sl_dir}" FAKE_NOW="${sl_now}" REPOSITORY=o/r GITHUB_ACTIONS= ${@+"$@"} \
    "${HOOK_BASH}" "${sl}" 2>&1 < /dev/null)" || rc=$?
  if [ "${rc}" -eq "${want}" ] && [[ "${sl_out}" == *"${frag}"* ]] && [[ "${sl_out}" != *MARK* ]] && [[ "${sl_out}" != *secret-looking* ]]; then
    pass "scheduled-liveness: ${name}"
  else
    fail "scheduled-liveness: ${name}" "expected exit ${want} with '${frag}', got ${rc}: ${sl_out}"
  fi
}

# ---- 48 時間の境界 ----
sl_runs "$(sl_runobj 3600)"
sl_check "a recent success passes" 0 "ok (age_seconds=3600 run=77)"
if [ "$(cat "${sl_dir}/calls")" = "api repos/o/r/actions/workflows/scheduled.yml/runs?branch=main&event=schedule&status=success&per_page=30
api repos/o/r/actions/runs/77/jobs?filter=latest&per_page=100" ]; then
  pass "scheduled-liveness: one GET for the runs and one for the jobs of the selected run"
else
  fail "scheduled-liveness: one GET for the runs and one for the jobs of the selected run" "$(cat "${sl_dir}/calls")"
fi
sl_runs "$(sl_runobj 172799)"
sl_check "one second inside 48 hours passes" 0 "age_seconds=172799"
sl_runs "$(sl_runobj 172800)"
sl_check "exactly 48 hours passes" 0 "age_seconds=172800"
sl_runs "$(sl_runobj 172801)"
sl_check "one second over 48 hours fails" 1 "older than 48 hours (age_seconds=172801"
sl_runs "$(sl_runobj 400000)" "$(sl_runobj 100)" "$(sl_runobj 300000)"
sl_check "the newest run counts regardless of the order" 0 "age_seconds=100 "

# ---- 数える成功が無い ----
sl_runs
sl_check "no run at all fails" 1 "no successful scheduled run"
sl_runs "$(sl_runobj 100 workflow_dispatch)"
sl_check "a manual run (and a drill) does not count" 1 "no successful scheduled run"
sl_runs "$(sl_runobj 100 schedule other)"
sl_check "a run on another branch does not count" 1 "no successful scheduled run"
sl_runs "$(sl_runobj 100 schedule main failure)"
sl_check "a failed run does not count" 1 "no successful scheduled run"
sl_runs "$(sl_runobj 100 schedule main success 2)"
sl_check "a re-run does not count" 1 "no successful scheduled run"
sl_runs "$(sl_runobj 100 schedule main success 1 .github/workflows/other.yml)"
sl_check "a run of another workflow does not count" 1 "no successful scheduled run"
sl_runs "$(sl_runobj 100 workflow_dispatch)" "$(sl_runobj 200000)"
sl_check "a manual success does not refresh an old scheduled success" 1 "older than 48 hours (age_seconds=200000"

# 監査のジョブの結論（run の結論だけでは、ジョブの skip・continue-on-error が成功に見える）
sl_runs "$(sl_runobj 100)"
for sl_c in skipped failure cancelled neutral; do
  sl_jobs "$(sl_job "${sl_audit}" "${sl_c}")" "$(sl_job "${sl_notify}")"
  sl_check "an audit job that ended ${sl_c} fails" 1 "audit job of the latest run did not succeed"
done
sl_jobs "$(sl_job "${sl_audit}" success in_progress)"
sl_check "an unfinished audit job fails" 1 "audit job of the latest run did not succeed"
sl_jobs
sl_check "a run with no job fails" 1 "audit job of the latest run did not succeed"
sl_jobs "$(sl_job "${sl_notify}")" "$(sl_job "scheduled audit")"
sl_check "a job with another name does not count" 1 "audit job of the latest run did not succeed"
sl_jobs "$(sl_job "${sl_audit}")" "$(sl_job "${sl_audit}" failure)"
sl_check "two jobs with the audit name fail" 1 "audit job of the latest run did not succeed"
# ---- 読み取りの失敗・不正な応答・未来の時刻（どれも 2） ----
sl_bad_jobs() { # <名前> <応答>
  printf '%s' "$2" > "${sl_dir}/jobs"
  sl_check "$1 is cannot-inspect" 2 "not in the expected shape"
}
sl_bad_jobs "an empty jobs response" ""
sl_bad_jobs "a non-JSON jobs response" "<html>"
sl_bad_jobs "a missing jobs array" '{"message":"Not Found"}'
sl_bad_jobs "a non-object job" '{"jobs":[1]}'
sl_bad_jobs "a job without a name" '{"jobs":[{"status":"completed","conclusion":"success"}]}'
sl_jobs "$(sl_job "${sl_audit}")" "$(sl_job "${sl_notify}")"

# 一時の失敗は 3 回まで取り直す
sl_check "two failed reads then a success passes" 0 "ok (age_seconds=100" FAKE_GH_FAIL=2
if [ "$(sl_calls 'workflows/scheduled.yml/runs')" = 3 ] && [ "$(sl_calls '/jobs')" = 3 ] && [ "$(wc -l < "${sl_dir}/sleeps" | tr -d ' ')" = 4 ]; then
  pass "scheduled-liveness: each GET is retried with a pause"
else
  fail "scheduled-liveness: each GET is retried with a pause" "$(cat "${sl_dir}/calls" "${sl_dir}/sleeps")"
fi
sl_check "a failed read is cannot-inspect" 2 "cannot read the runs" FAKE_GH_FAIL=3
if [ "$(sl_calls 'workflows/scheduled.yml/runs')" = 3 ]; then pass "scheduled-liveness: the runs GET stops at 3 attempts"; else fail "scheduled-liveness: the runs GET stops at 3 attempts" "$(cat "${sl_dir}/calls")"; fi
sl_check "a failed jobs read is cannot-inspect" 2 "cannot read the jobs" FAKE_JOBS_FAIL=3
if [ "$(sl_calls '/jobs')" = 3 ]; then pass "scheduled-liveness: the jobs GET stops at 3 attempts"; else fail "scheduled-liveness: the jobs GET stops at 3 attempts" "$(cat "${sl_dir}/calls")"; fi
sl_check "a failed clock is cannot-inspect" 2 "cannot read the current time" FAKE_DATE_FAIL=1
sl_check "an empty clock is cannot-inspect" 2 "cannot read the current time" FAKE_NOW=
sl_bad() { # <名前> <応答>
  printf '%s' "$2" > "${sl_dir}/response"
  sl_check "$1 is cannot-inspect" 2 "not in the expected shape"
}
sl_good="$(sl_runobj 100)"
sl_bad "an empty response" ""
sl_bad "a non-JSON response" "<html>"
sl_bad "an array response" "[]"
sl_bad "two documents" '{"workflow_runs":[]}{"workflow_runs":[]}'
sl_bad "a missing workflow_runs" '{"message":"Not Found"}'
sl_bad "a null workflow_runs" '{"workflow_runs":null}'
sl_bad "a non-object run" "{\"workflow_runs\":[${sl_good},1]}"
for sl_key in id run_attempt event path head_branch conclusion created_at; do
  sl_bad "a run without a usable ${sl_key}" "{\"workflow_runs\":[${sl_good},$(printf '%s' "${sl_good}" | jq -c --arg k "${sl_key}" '.[$k] = {}')]}"
done
sl_bad "a malformed time" "{\"workflow_runs\":[$(printf '%s' "${sl_good}" | jq -c '.created_at = "2027-01-01 00:00:00"')]}"
sl_runs "$(sl_runobj -1)"
sl_check "a time in the future is cannot-inspect" 2 "in the future"
sl_runs "$(sl_runobj 100)" "$(sl_runobj -86400)"
sl_check "a future run next to a recent one is cannot-inspect" 2 "in the future"

# ---- 監査のジョブの名前は scheduled.yml の audit ジョブの name と一致する ----
if grep -qxF "    name: ${sl_audit}" "${HOOKS_DIR}/../../.github/workflows/scheduled.yml"; then
  pass "scheduled-liveness: the audit job name is the one in scheduled.yml"
else
  fail "scheduled-liveness: the audit job name is the one in scheduled.yml" "name not found"
fi

# ---- 入力と引数 ----
sl_runs "$(sl_runobj 100)"
sl_check "a malformed repository is cannot-inspect" 2 "REPOSITORY" 'REPOSITORY=o/r?x=1'
if [ ! -s "${sl_dir}/calls" ]; then pass "scheduled-liveness: invalid input does not call gh"; else fail "scheduled-liveness: invalid input does not call gh" "$(cat "${sl_dir}/calls")"; fi
sl_check "a missing repository is cannot-inspect" 2 "REPOSITORY" REPOSITORY=
sl_runs "$(sl_runobj 172801)"
sl_check "GitHub Actions gets an error annotation" 1 "::error::check-scheduled-liveness:" GITHUB_ACTIONS=true
sl_rc=0
sl_out="$("${HOOK_BASH}" "${sl}" extra 2>&1 < /dev/null)" || sl_rc=$?
if [ "${sl_rc}" -eq 2 ]; then pass "scheduled-liveness: arguments are rejected"; else fail "scheduled-liveness: arguments are rejected" "rc=${sl_rc}: ${sl_out}"; fi

finish "part 37"
