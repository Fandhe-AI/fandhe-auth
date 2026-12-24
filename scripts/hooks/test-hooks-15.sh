#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 15。scripts/pr-base-check.sh（pr-title.yml が呼ぶ、base の付け替えの後に
# ci.yml が走ったかの確かめ。.claude/rules/github-actions.md の「PR タイトルの検査（pr-title.yml）」の節の決定 6）をネットワークなしで流す。
# 入口は test-hooks.sh（`make test-hooks`・CI の test-hooks ジョブ）。jq が要る。無ければ CI（CI か GITHUB_ACTIONS が設定）では失敗、ローカルでは TAP の `# SKIP`（合格に数えない）。
# API は PATH の先頭に置いた偽の gh で返し、REST は GET だけ・GraphQL は照会だけを使うことを確かめる。
# 取得の失敗・形の誤りが必ず 0 以外（fail-closed）になることを確かめる。期待は緩めない（AUDB-6）。part の間で状態は引き継がない。
# 末尾の節は、main-red-notify.yml が呼ぶ scripts/assign-main-red-issue.sh（#7724）を偽の gh で流し、呼び出し側の形を確かめる（同じく jq が要る）。
set -euo pipefail
# grep -q を pipe で受けると、先に終わった grep により書き手が SIGPIPE になり、pipefail で「一致なし」に化けるため、プロセス置換で渡す（#7505）。
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

cd "${work_dir}"

if ! command -v jq > /dev/null 2>&1; then
  if [ -n "${CI:-}" ] || [ -n "${GITHUB_ACTIONS:-}" ]; then
    fail "pr-base-check: jq is required in CI" "missing prerequisite"
  else
    echo "ok - pr-base-check # SKIP jq not found (not counted as a pass)"
  fi
  finish "part 15"
  exit 0
fi

pb="${HOOKS_DIR}/../pr-base-check.sh"
pb_in="${work_dir}/pb-in"
pb_bin="${work_dir}/pb-bin"
pb_log="${work_dir}/pb-gh.log"
mkdir -p "${pb_in}" "${pb_bin}"
sha="0123456789abcdef0123456789abcdef01234567"
other_sha="fedcba9876543210fedcba9876543210fedcba98"

# 偽の gh。引数を 1 行ずつ記録し（呼び出しの間は「--」の行で区切る）、GraphQL は FAKE_GH_TL、
# REST の run の一覧は FAKE_GH_RUNS_<n>（n は run の一覧の呼び出しの回数。無ければ FAKE_GH_RUNS）を返す。
# FAKE_GH_TL_RC・FAKE_GH_RUNS_RC が 0 以外ならその終了コードで失敗する。
cat > "${pb_bin}/gh" << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
for a in "$@"; do printf '%s\n' "${a}" >> "${FAKE_GH_LOG}"; done
printf -- '--\n' >> "${FAKE_GH_LOG}"
if [ "${1:-}" = "api" ] && [ "${2:-}" = "graphql" ]; then
  [ "${FAKE_GH_TL_RC:-0}" = "0" ] || exit "${FAKE_GH_TL_RC}"
  cat "${FAKE_GH_TL}"
  exit 0
fi
case "${2:-}" in
  repos/*/actions/workflows/ci.yml/runs\?*)
    [ "${FAKE_GH_RUNS_RC:-0}" = "0" ] || exit "${FAKE_GH_RUNS_RC}"
    n=1
    [ ! -f "${FAKE_GH_LOG}.runs" ] || n=$(($(cat "${FAKE_GH_LOG}.runs") + 1))
    printf '%s\n' "${n}" > "${FAKE_GH_LOG}.runs"
    f="${FAKE_GH_RUNS}"
    [ ! -f "${FAKE_GH_RUNS}.${n}" ] || f="${FAKE_GH_RUNS}.${n}"
    cat "${f}"
    exit 0
    ;;
esac
echo "fake gh: unexpected call" >&2
exit 99
EOF
chmod +x "${pb_bin}/gh"

# 付け替えなし・付け替えあり（T = 2026-01-01T00:10:00Z = 1767226200）・自動の付け替えを含むもの
tl() { # tl <ファイル> <baseRefName> <nodes の JSON>
  local n
  n="$(printf '%s' "$3" | jq 'length')"
  printf '{"data":{"repository":{"pullRequest":{"baseRefName":"%s","timelineItems":{"pageCount":%s,"nodes":%s}}}}}\n' "$2" "${n}" "$3" > "$1"
}
tl "${pb_in}/tl-none.json" main '[]'
tl "${pb_in}/tl-changed.json" main '[{"__typename":"BaseRefChangedEvent","createdAt":"2026-01-01T00:05:00Z"},{"__typename":"BaseRefChangedEvent","createdAt":"2026-01-01T00:10:00Z"}]'
tl "${pb_in}/tl-auto.json" main '[{"__typename":"BaseRefChangedEvent","createdAt":"2026-01-01T00:05:00Z"},{"__typename":"AutomaticBaseChangeSucceededEvent","createdAt":"2026-01-01T00:10:00Z"}]'
tl "${pb_in}/tl-otherbase.json" develop '[]'
cp "${pb_in}/tl-changed.json" "${pb_in}/tl-pr43.json"
# 並びが降順の timeline と、最初の付け替えだけの timeline（最大を取ることの対照）
tl "${pb_in}/tl-desc.json" main '[{"__typename":"BaseRefChangedEvent","createdAt":"2026-01-01T00:10:00Z"},{"__typename":"BaseRefChangedEvent","createdAt":"2026-01-01T00:05:00Z"}]'
tl "${pb_in}/tl-early.json" main '[{"__typename":"BaseRefChangedEvent","createdAt":"2026-01-01T00:05:00Z"}]'
tl "${pb_in}/tl-badtime.json" main '[{"__typename":"BaseRefChangedEvent","createdAt":"yesterday"}]'
tl "${pb_in}/tl-notime.json" main '[{"__typename":"BaseRefChangedEvent"}]'
printf '{"data":{"repository":{"pullRequest":{"baseRefName":"main","timelineItems":{"pageCount":2,"nodes":[{"__typename":"BaseRefChangedEvent","createdAt":"2026-01-01T00:10:00Z"}]}}}}}\n' > "${pb_in}/tl-short.json"
printf '{"errors":[{"message":"x"}],"data":null}\n' > "${pb_in}/tl-errors.json"
printf '{"data":{"repository":{"pullRequest":null}}}\n' > "${pb_in}/tl-nopr.json"
printf 'not json\n' > "${pb_in}/tl-garbage.json"
: > "${pb_in}/tl-empty.json"

# runs <ファイル> <total_count> <workflow_runs の JSON>
runs() {
  printf '{"total_count":%s,"workflow_runs":%s}\n' "$2" "$3" > "$1"
}
# display_title の既定は、ci.yml の run-name がこの PR（42）と base main で出す形
run_obj() { # run_obj <id> <created_at> <status> <conclusion|null> [head_sha] [event] [path] [display_title]
  local concl="$4"
  [ "${concl}" = "null" ] || concl="\"${concl}\""
  printf '{"id":%s,"name":"MARK-NAME","display_title":"%s","head_branch":"MARK-BRANCH","head_sha":"%s","event":"%s","path":"%s","created_at":"%s","run_started_at":"2026-01-01T00:30:00Z","updated_at":"2026-01-01T00:31:00Z","status":"%s","conclusion":%s,"pull_requests":[]}' \
    "$1" "${8:-CI pr 42 base main}" "${5:-${sha}}" "${6:-pull_request}" "${7:-.github/workflows/ci.yml}" "$2" "$3" "${concl}"
}
# run_obj_title <id> <display_title の JSON の値（null・数値など）>: created_at は付け替えの後
run_obj_title() {
  printf '{"id":%s,"name":"MARK-NAME","display_title":%s,"head_branch":"MARK-BRANCH","head_sha":"%s","event":"pull_request","path":".github/workflows/ci.yml","created_at":"2026-01-01T00:12:00Z","status":"completed","conclusion":"success","pull_requests":[]}' \
    "$1" "$2" "${sha}"
}
runs "${pb_in}/runs-empty.json" 0 '[]'
runs "${pb_in}/runs-after.json" 2 "[$(run_obj 11 2026-01-01T00:11:00Z completed success),$(run_obj 10 2026-01-01T00:01:00Z completed success)]"
# 付け替えの前の run の re-run（run_started_at・updated_at は後だが created_at は前）だけ
runs "${pb_in}/runs-rerun.json" 1 "[$(run_obj 10 2026-01-01T00:01:00Z completed success)]"
runs "${pb_in}/runs-cancelled.json" 1 "[$(run_obj 12 2026-01-01T00:12:00Z completed cancelled)]"
runs "${pb_in}/runs-inprogress.json" 1 "[$(run_obj 13 2026-01-01T00:12:00Z in_progress null)]"
runs "${pb_in}/runs-queued.json" 1 "[$(run_obj 14 2026-01-01T00:12:00Z queued null)]"
runs "${pb_in}/runs-failed.json" 1 "[$(run_obj 15 2026-01-01T00:12:00Z completed failure)]"
runs "${pb_in}/runs-samesec.json" 1 "[$(run_obj 16 2026-01-01T00:10:00Z completed success)]"
runs "${pb_in}/runs-foreign.json" 3 "[$(run_obj 17 2026-01-01T00:12:00Z completed success "${other_sha}"),$(run_obj 18 2026-01-01T00:12:00Z completed success "${sha}" push),$(run_obj 19 2026-01-01T00:12:00Z completed success "${sha}" pull_request .github/workflows/pr-title.yml)]"
# display_title がこの PR と今の base（42・main）に完全一致しない run は数えない
w="2026-01-01T00:12:00Z"
runs "${pb_in}/runs-otherpr.json" 2 "[$(run_obj 31 "${w}" completed success "${sha}" pull_request .github/workflows/ci.yml "CI pr 43 base main"),$(run_obj 32 "${w}" completed success "${sha}" pull_request .github/workflows/ci.yml "CI pr 420 base main")]"
runs "${pb_in}/runs-oldbase.json" 1 "[$(run_obj 33 "${w}" completed success "${sha}" pull_request .github/workflows/ci.yml "CI pr 42 base develop")]"
runs "${pb_in}/runs-neartitle.json" 4 "[$(run_obj 34 "${w}" completed success "${sha}" pull_request .github/workflows/ci.yml "CI pr 42 base main "),$(run_obj 35 "${w}" completed success "${sha}" pull_request .github/workflows/ci.yml "CI pr 42 base main2"),$(run_obj 36 "${w}" completed success "${sha}" pull_request .github/workflows/ci.yml "x CI pr 42 base main"),$(run_obj 37 "${w}" completed success "${sha}" pull_request .github/workflows/ci.yml "MARK-TITLE")]"
runs "${pb_in}/runs-badtitle.json" 2 "[$(run_obj_title 38 null),$(run_obj_title 39 42)]"
printf '{"total_count":1,"workflow_runs":[{"id":40,"head_sha":"%s","event":"pull_request","path":".github/workflows/ci.yml","created_at":"2026-01-01T00:12:00Z","status":"completed","conclusion":"success"}]}\n' "${sha}" > "${pb_in}/runs-notitle.json"
# 付け替えの前のイベントの run（古い base）が後から作られ、今の base の run も後にある
runs "${pb_in}/runs-mixed.json" 2 "[$(run_obj 41 "${w}" completed success "${sha}" pull_request .github/workflows/ci.yml "CI pr 42 base develop"),$(run_obj 42 2026-01-01T00:13:00Z completed success)]"
# 最初の付け替え（00:05）の後、最新の付け替え（00:10）の前に作られた run
runs "${pb_in}/runs-between.json" 1 "[$(run_obj 43 2026-01-01T00:07:00Z completed success)]"
runs "${pb_in}/runs-truncated.json" 150 "[$(run_obj 10 2026-01-01T00:01:00Z completed success)]"
runs "${pb_in}/runs-truncated-hit.json" 150 "[$(run_obj 11 2026-01-01T00:11:00Z completed success)]"
runs "${pb_in}/runs-badtime.json" 1 "[$(run_obj 20 not-a-time completed success)]"
printf '{"total_count":1,"workflow_runs":[{"id":"21","head_sha":"%s","event":"pull_request","path":".github/workflows/ci.yml","created_at":"2026-01-01T00:12:00Z","status":"completed","conclusion":"success"}]}\n' "${sha}" > "${pb_in}/runs-badid.json"
printf '{"total_count":1}\n' > "${pb_in}/runs-nolist.json"
printf 'not json\n' > "${pb_in}/runs-garbage.json"

# pb_run <名前> <期待の終了コード> <出力の断片（空可）> <timeline> <runs> [ACTION] [追加の環境変数...]
# 既定の入力は edited・base main・正しい head。出力は pb_out、gh の呼び出しの記録は pb_log に残す。
pb_out=""
pb_run() {
  local name="$1" want="$2" frag="$3" tlf="$4" rf="$5" action="${6:-edited}" rc=0
  shift 6 2> /dev/null || shift $#
  rm -f "${pb_log}" "${pb_log}.runs"
  : > "${pb_log}"
  pb_out="$(env PATH="${pb_bin}:${PATH}" FAKE_GH_LOG="${pb_log}" FAKE_GH_TL="${pb_in}/${tlf}" FAKE_GH_RUNS="${pb_in}/${rf}" \
    REPO=example-owner/example-repo PR_NUMBER=42 HEAD_SHA="${sha}" BASE_REF=main EVENT_ACTION="${action}" \
    PR_BASE_CHECK_SLEEP=0 GITHUB_ACTIONS= ${@+"$@"} "${HOOK_BASH}" "${pb}" 2>&1 < /dev/null)" || rc=$?
  if [ "${rc}" -eq "${want}" ] && { [ -z "${frag}" ] || [[ "${pb_out}" == *"${frag}"* ]]; }; then
    pass "pr-base-check: ${name}"
  else
    fail "pr-base-check: ${name}" "expected exit ${want} with '${frag}', got ${rc}: ${pb_out}"
  fi
}
runs_calls() {
  if [ -f "${pb_log}.runs" ]; then cat "${pb_log}.runs"; else echo 0; fi
}

# (1) 付け替えなし: 合格し、run の一覧は取らない
pb_run "no base change passes" 0 "no base change" tl-none.json runs-empty.json
if [ "$(runs_calls)" = "0" ]; then
  pass "pr-base-check: no base change does not list runs"
else
  fail "pr-base-check: no base change does not list runs" "runs calls: $(runs_calls)"
fi

# (2) 付け替えの後の run の有無
pb_run "run created after the change passes" 0 "ci.yml run 11 was created after" tl-changed.json runs-after.json
pb_run "no run after the change fails" 1 "has not run on this head since" tl-changed.json runs-empty.json
pb_run "a re-run of an older run does not count" 1 "has not run on this head since" tl-changed.json runs-rerun.json
pb_run "a cancelled run does not count" 1 "has not run on this head since" tl-changed.json runs-cancelled.json
pb_run "an in-progress run counts" 0 "ci.yml run 13" tl-changed.json runs-inprogress.json
pb_run "a queued run counts" 0 "ci.yml run 14" tl-changed.json runs-queued.json
pb_run "a failed run counts (required checks judge it)" 0 "ci.yml run 15" tl-changed.json runs-failed.json
pb_run "a run in the same second does not count" 1 "has not run on this head since" tl-changed.json runs-samesec.json
pb_run "runs of another head, event or workflow do not count" 1 "has not run on this head since" tl-changed.json runs-foreign.json
pb_run "a run of another PR on the same head does not count" 1 "has not run on this head since" tl-changed.json runs-otherpr.json
pb_run "a run of the old base event created after the change does not count" 1 "has not run on this head since" tl-changed.json runs-oldbase.json
pb_run "a display_title that only resembles the expected one does not count" 1 "has not run on this head since" tl-changed.json runs-neartitle.json
pb_run "a non-string display_title does not count" 1 "has not run on this head since" tl-changed.json runs-badtitle.json
pb_run "a missing display_title does not count" 1 "has not run on this head since" tl-changed.json runs-notitle.json
pb_run "the run of this PR and the current base counts among others" 0 "ci.yml run 42" tl-changed.json runs-mixed.json
pb_run "the expected display_title follows PR_NUMBER and BASE_REF" 0 "ci.yml run 31" tl-pr43.json runs-otherpr.json edited PR_NUMBER=43
pb_run "a run between the first and the latest change does not count" 1 "has not run on this head since" tl-changed.json runs-between.json
pb_run "the latest change is taken regardless of the node order" 1 "at 1767226200" tl-desc.json runs-between.json
pb_run "control: the same run counts when the only change is earlier" 0 "ci.yml run 43" tl-early.json runs-between.json
pb_run "the latest change is taken across both event types" 1 "has not run on this head since" tl-auto.json runs-rerun.json
pb_run "an automatic base change after the run fails" 1 "at 1767226200" tl-auto.json runs-samesec.json
pb_run "a hit in a truncated list passes" 0 "ci.yml run 11" tl-changed.json runs-truncated-hit.json
pb_run "a truncated list without a hit is exit 2" 2 "truncated" tl-changed.json runs-truncated.json

# (3) edited は取り直さない。opened・synchronize・reopened は取り直し、出てきた run で合格する
pb_run "edited does not retry" 1 "" tl-changed.json runs-empty.json edited
if [ "$(runs_calls)" = "1" ]; then
  pass "pr-base-check: edited lists runs once"
else
  fail "pr-base-check: edited lists runs once" "runs calls: $(runs_calls)"
fi
cp "${pb_in}/runs-after.json" "${pb_in}/runs-empty.json.3"
pb_run "synchronize retries until the run appears" 0 "ci.yml run 11" tl-changed.json runs-empty.json synchronize
if [ "$(runs_calls)" = "3" ]; then
  pass "pr-base-check: synchronize stopped at the attempt that found the run"
else
  fail "pr-base-check: synchronize stopped at the attempt that found the run" "runs calls: $(runs_calls)"
fi
rm -f "${pb_in}/runs-empty.json.3"
pb_run "reopened retries and then fails" 1 "has not run on this head since" tl-changed.json runs-empty.json reopened PR_BASE_CHECK_RETRIES=2
if [ "$(runs_calls)" = "3" ]; then
  pass "pr-base-check: reopened lists runs 1 + retries times"
else
  fail "pr-base-check: reopened lists runs 1 + retries times" "runs calls: $(runs_calls)"
fi
pb_run "opened with a run passes" 0 "ci.yml run 11" tl-changed.json runs-after.json opened

# (4) 実行中に付け替えられた（API の base がイベントの base と違う）
pb_run "a base different from the event fails" 1 "changed after this run was triggered" tl-otherbase.json runs-empty.json

# (5) 取得の失敗・形の誤りは exit 2（fail-closed）
pb_run "graphql failure is exit 2" 2 "failed to read the PR timeline" tl-none.json runs-empty.json edited FAKE_GH_TL_RC=1
pb_run "graphql errors are exit 2" 2 "malformed" tl-errors.json runs-empty.json
pb_run "a missing pull request is exit 2" 2 "malformed" tl-nopr.json runs-empty.json
pb_run "a non-JSON timeline is exit 2" 2 "malformed" tl-garbage.json runs-empty.json
pb_run "an empty timeline response is exit 2" 2 "malformed" tl-empty.json runs-empty.json
pb_run "a malformed createdAt is exit 2" 2 "malformed" tl-badtime.json runs-empty.json
pb_run "a missing createdAt is exit 2" 2 "malformed" tl-notime.json runs-empty.json
pb_run "a pageCount that does not match the nodes is exit 2" 2 "malformed" tl-short.json runs-empty.json
pb_run "runs failure is exit 2" 2 "failed to list the ci.yml runs" tl-changed.json runs-empty.json edited FAKE_GH_RUNS_RC=1
pb_run "a non-JSON run list is exit 2" 2 "malformed" tl-changed.json runs-garbage.json
pb_run "a run list without workflow_runs is exit 2" 2 "malformed" tl-changed.json runs-nolist.json
pb_run "a malformed run created_at is exit 2" 2 "malformed" tl-changed.json runs-badtime.json
pb_run "a non-numeric run id is exit 2" 2 "malformed" tl-changed.json runs-badid.json

# (6) 入力の欠け・誤りは exit 2（API を呼ばない）
pb_run "a short HEAD_SHA is exit 2" 2 "HEAD_SHA" tl-none.json runs-empty.json edited HEAD_SHA=0123abc
pb_run "an uppercase HEAD_SHA is exit 2" 2 "HEAD_SHA" tl-none.json runs-empty.json edited HEAD_SHA=0123456789ABCDEF0123456789abcdef01234567
pb_run "an empty HEAD_SHA is exit 2" 2 "HEAD_SHA" tl-none.json runs-empty.json edited HEAD_SHA=
pb_run "a malformed PR_NUMBER is exit 2" 2 "PR_NUMBER" tl-none.json runs-empty.json edited PR_NUMBER=4x
pb_run "a zero-padded PR_NUMBER is exit 2" 2 "PR_NUMBER" tl-none.json runs-empty.json edited PR_NUMBER=042
pb_run "a malformed REPO is exit 2" 2 "REPO" tl-none.json runs-empty.json edited REPO=example-owner
pb_run "a REPO with an extra segment is exit 2" 2 "REPO" tl-none.json runs-empty.json edited REPO=a/b/c
pb_run "a REPO with a query is exit 2" 2 "REPO" tl-none.json runs-empty.json edited "REPO=a/b?x=1"
pb_run "an empty BASE_REF is exit 2" 2 "BASE_REF" tl-none.json runs-empty.json edited BASE_REF=
pb_run "an unhandled EVENT_ACTION is exit 2" 2 "EVENT_ACTION" tl-none.json runs-empty.json labeled
pb_run "a malformed retry count is exit 2" 2 "PR_BASE_CHECK_RETRIES" tl-none.json runs-empty.json synchronize PR_BASE_CHECK_RETRIES=x
if [ ! -s "${pb_log}" ]; then
  pass "pr-base-check: invalid input does not call gh"
else
  fail "pr-base-check: invalid input does not call gh" "$(cat "${pb_log}")"
fi
pb_rc=0
pb_out="$(env -u HEAD_SHA PATH="${pb_bin}:${PATH}" FAKE_GH_LOG="${pb_log}" REPO=example-owner/example-repo PR_NUMBER=42 BASE_REF=main EVENT_ACTION=edited \
  "${HOOK_BASH}" "${pb}" 2>&1 < /dev/null)" || pb_rc=$?
if [ "${pb_rc}" -eq 2 ] && [[ "${pb_out}" == *"HEAD_SHA is missing"* ]]; then
  pass "pr-base-check: an unset HEAD_SHA is exit 2"
else
  fail "pr-base-check: an unset HEAD_SHA is exit 2" "rc=${pb_rc}: ${pb_out}"
fi
pb_out="$("${HOOK_BASH}" "${pb}" extra 2>&1)" && pb_rc=0 || pb_rc=$?
if [ "${pb_rc}" -eq 2 ]; then
  pass "pr-base-check: arguments are rejected with exit 2"
else
  fail "pr-base-check: arguments are rejected with exit 2" "rc=${pb_rc}: ${pb_out}"
fi

# (7) GitHub Actions では注釈で出す
pb_run "GitHub Actions gets an error annotation" 1 "::error::pr-base-check:" tl-changed.json runs-empty.json edited GITHUB_ACTIONS=true

# (8) gh の使い方: REST は GET だけ（-f・-F・-X・--method・--input を渡さない）、GraphQL は照会だけ（mutation を送らない）
pb_run "call log: run" 0 "" tl-changed.json runs-after.json
pb_calls="$(cat "${pb_log}")"
pb_rest="$(printf '%s\n' "${pb_calls}" | awk 'BEGIN{c=""} /^--$/{print c; c=""; next} {c=c" "$0}' | grep -v ' api graphql ' || true)"
# 「含まれない」はファイルを読んで判定する（入力のリダイレクトの失敗を「一致なし」と読まない）
if [ -n "${pb_rest}" ] && printf '%s\n' "${pb_rest}" > "${work_dir}/pb-rest" \
  && grep_absent -E '(^| )(-f|-F|-X|--method|--input|--field|--raw-field)( |=|$)' "${work_dir}/pb-rest"; then
  pass "pr-base-check: REST calls are GET only"
else
  fail "pr-base-check: REST calls are GET only" "${pb_rest}"
fi
case "${pb_rest}" in
  *"repos/example-owner/example-repo/actions/workflows/ci.yml/runs?head_sha=${sha}&event=pull_request&per_page=100"*)
    pass "pr-base-check: runs are filtered by head and event" ;;
  *) fail "pr-base-check: runs are filtered by head and event" "${pb_rest}" ;;
esac
if grep_absent -i 'mutation' "${pb_log}"; then
  pass "pr-base-check: GraphQL is a query only"
else
  fail "pr-base-check: GraphQL is a query only" "mutation found or the call log could not be read"
fi
case "${pb_calls}" in
  *"BASE_REF_CHANGED_EVENT"*"AUTOMATIC_BASE_CHANGE_SUCCEEDED_EVENT"*) pass "pr-base-check: both base change event types are queried" ;;
  *) fail "pr-base-check: both base change event types are queried" "${pb_calls}" ;;
esac

# (9) API の文字列（名前・タイトル・ブランチ名）を出力に出さない
pb_run "no API strings: run" 1 "" tl-changed.json runs-neartitle.json
case "${pb_out}" in
  *"MARK-"*) fail "pr-base-check: output excludes names, titles and branches" "${pb_out}" ;;
  *) pass "pr-base-check: output excludes names, titles and branches" ;;
esac

# ---- main の赤の issue に担当者を付けるスクリプト（#7724） ----
mr_wf="${HOOKS_DIR}/../../.github/workflows/main-red-notify.yml"
mr_script="${HOOKS_DIR}/../assign-main-red-issue.sh"
mr_dir="${work_dir}/mr"
mkdir -p "${mr_dir}/bin"
cat > "${mr_dir}/bin/gh" << 'FAKE'
#!/bin/bash
echo "$*" >> "${MR_DIR}/calls"
post=0
filter=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -X) post=1; shift ;;
    --jq) filter="$2"; shift ;;
  esac
  shift
done
if [ "${post}" -eq 1 ]; then
  [ -z "${FAKE_POST_FAIL:-}" ] || { echo "secret-looking error" >&2; exit 1; }
  jq -r "${filter}" "${MR_DIR}/assigned"
else
  [ -z "${FAKE_GET_FAIL:-}" ] || { echo "secret-looking error" >&2; exit 1; }
  # FAKE_GET_LAG: 最初の N 回の読み取りは、一覧にまだ出ていない（空）を返す
  if [ "$(awk '$2 != "-X"' "${MR_DIR}/calls" | wc -l)" -le "${FAKE_GET_LAG:-0}" ]; then
    echo '[]' | jq -r "${filter}"
  else
    jq -r "${filter}" "${MR_DIR}/issues"
  fi
fi
FAKE
# shellcheck disable=SC2016 # 偽の sleep の本文で、ここでは展開させない
printf '#!/bin/bash\necho "$*" >> "${MR_DIR}/sleeps"\n' > "${mr_dir}/bin/sleep"
chmod +x "${mr_dir}/bin/gh" "${mr_dir}/bin/sleep"
# mr_issue <番号> [担当者の人数] [1 行目] [login] [pr]
mr_issue() {
  jq -cn --argjson n "$1" --argjson a "${2:-0}" --arg first "${3:-<!-- main-red-issue:399642103 -->}" --arg login "${4:-github-actions[bot]}" --argjson pr "${5:-false}" \
    '{number: $n, user: {login: $login}, body: ($first + "\r\nMARK-BODY"), assignees: [range($a) | {login: "someone"}]} + (if $pr then {pull_request: {}} else {} end)'
}
mr_issues() {
  local IFS=,
  printf '[%s]' "$*" > "${mr_dir}/issues"
}
printf '{"assignees":[{"login":"Fandhe-Nancy"}]}' > "${mr_dir}/assigned"
mr_run() { # <名前> <期待する POST の path（無ければ空）> <期待する出力の断片> [env...]
  local name="$1" want="$2" frag="$3" rc=0 posted
  shift 3
  : > "${mr_dir}/calls"
  : > "${mr_dir}/sleeps"
  mr_out="$(env PATH="${mr_dir}/bin:${PATH}" MR_DIR="${mr_dir}" GH_REPO=o/r WORKFLOW_ID=399642103 ${@+"$@"} "${HOOK_BASH}" -p "${mr_script}" 2>&1 < /dev/null)" || rc=$?
  posted="$(awk '$2 == "-X" { print $4 }' "${mr_dir}/calls")"
  if [ "${rc}" -eq 0 ] && [ "${posted}" = "${want}" ] && [[ "${mr_out}" == *"${frag}"* ]] && [[ "${mr_out}" != *MARK* ]] && [[ "${mr_out}" != *secret-looking* ]]; then
    pass "main-red-assign: ${name}"
  else
    fail "main-red-assign: ${name}" "rc=${rc} posted='${posted}': ${mr_out}"
  fi
}
mr_to="repos/o/r/issues/7/assignees"
mr_reads() { # <名前> <読み取りの回数> <5 秒の待ちの回数>
  local gets waits
  gets="$(awk '$2 != "-X"' "${mr_dir}/calls" | wc -l | tr -d ' ')"
  waits="$(grep -cx 5 "${mr_dir}/sleeps" || true)"
  if [ "${gets}" = "$2" ] && [ "${waits}" = "$3" ]; then
    pass "main-red-assign: $1"
  else
    fail "main-red-assign: $1" "reads=${gets} waits=${waits}"
  fi
}
mr_issues "$(mr_issue 7)"
mr_run "an unassigned red issue is assigned" "${mr_to}" "assigned Fandhe-Nancy"
if [[ "$(cat "${mr_dir}/calls")" == "api repos/o/r/issues?state=open&labels=main-red%3A399642103&creator=github-actions%5Bbot%5D&sort=created&direction=asc&per_page=100 --jq "*"assignees[]=Fandhe-Nancy"* ]]; then
  pass "main-red-assign: lists open bot issues with the label and posts the login"
else
  fail "main-red-assign: lists open bot issues with the label and posts the login" "$(cat "${mr_dir}/calls")"
fi
mr_issues "$(mr_issue 9)" "$(mr_issue 7)"
mr_run "only the smallest numbered issue is assigned" "${mr_to}" "assigned Fandhe-Nancy"
mr_issues "$(mr_issue 7 1)" "$(mr_issue 9)"
mr_run "an issue with an assignee is left as it is" "" ""
mr_issues
mr_run "no managed issue warns and writes nothing" "" "::warning::main-red-assign: no open main-red issue was found"
mr_issues "$(mr_issue 7 0 "text before")" "$(mr_issue 8 0 "<!-- main-red-issue:1 -->")" "$(mr_issue 9 0 "" someone)" "$(mr_issue 10 0 "" "" true)" \
  "$(mr_issue 11 0 "<!-- main-red-issue:399642103 --> x")"
mr_run "issues without the marker, by others, or pull requests are ignored" "" "no open main-red issue was found"
mr_issues "$(mr_issue 7)"
mr_run "a failed read does not fail the job" "" "::warning::main-red-assign: could not read" FAKE_GET_FAIL=1
mr_reads "a failing read is tried 3 times with 2 waits" 3 2
mr_run "an issue listed on the second read is assigned" "${mr_to}" "assigned Fandhe-Nancy" FAKE_GET_LAG=1
mr_reads "the second read ends the retries" 2 1
mr_run "a failed assignment warns" "${mr_to}" "::warning::main-red-assign: could not assign Fandhe-Nancy" FAKE_POST_FAIL=1
printf '{"assignees":[]}' > "${mr_dir}/assigned"
mr_run "a silently ignored assignment warns" "${mr_to}" "::warning::main-red-assign: could not assign Fandhe-Nancy"
mr_bad() { # <名前> <引数（- は無し）> [env...]
  local name="$1" arg="$2" rc=0
  shift 2
  : > "${mr_dir}/calls"
  set -- env PATH="${mr_dir}/bin:${PATH}" MR_DIR="${mr_dir}" GH_REPO=o/r WORKFLOW_ID=399642103 ${@+"$@"} "${HOOK_BASH}" -p "${mr_script}"
  [ "${arg}" = "-" ] || set -- "$@" "${arg}"
  "$@" > /dev/null 2>&1 < /dev/null || rc=$?
  if [ "${rc}" -eq 2 ] && [ ! -s "${mr_dir}/calls" ]; then
    pass "main-red-assign: ${name}"
  else
    fail "main-red-assign: ${name}" "rc=${rc}: $(cat "${mr_dir}/calls")"
  fi
}
mr_bad "an argument is refused" --force
mr_bad "a missing repository is refused" - GH_REPO=
mr_bad "a malformed repository is refused" - 'GH_REPO=o/r?x=1'
mr_bad "a missing workflow id is refused" - WORKFLOW_ID=
mr_bad "a malformed workflow id is refused" - 'WORKFLOW_ID=1) or true'
mkdir -p "${mr_dir}/empty"
mr_bad "a missing gh is refused" - PATH="${mr_dir}/empty"
# 呼び出し側の形: 前の step の結果が open の issue を示すときだけ main の版を checkout してスクリプトを呼び、式を展開しない
mr_shape() { # <名前> <コマンド...>
  local name="$1"
  shift
  if "$@"; then pass "main-red-assign: ${name}"; else fail "main-red-assign: ${name}" "unexpected main-red-notify.yml or script"; fi
}
mr_count() { grep -cxF -- "$1" "${mr_wf}" || true; }
mr_shape "checkout and the call run only when an open issue is expected" test \
  "$(mr_count "        if: contains(fromJSON('[\"opened\",\"already-open\",\"updated\"]'), steps.red.outputs.result)")" = 2
mr_shape "the workflow calls the script" test "$(mr_count "        run: bash -p scripts/assign-main-red-issue.sh")" = 1
mr_shape "the only run line is that call" test "$(grep -cE '^ +(- )?run:' "${mr_wf}" || true)" = 1
mr_shape "the only checkout is the pinned actions/checkout" test "$(grep -E '^ +(- )?uses: actions/' "${mr_wf}" || true)" = \
  "        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
mr_shape "checkout gets no ref or repository" test -z "$(grep -E '^ +(ref|repository):' "${mr_wf}" || true)"
mr_shape "checkout keeps no credentials" test "$(mr_count "          persist-credentials: false")" = 1
mr_shape "the job if, the action input and the step env hold the same workflow id" test \
  "$(mr_count "      github.event.workflow_run.workflow_id == 399642103 &&")$(mr_count "          workflow-id: '399642103'")$(mr_count "          WORKFLOW_ID: '399642103' # 上の if・workflow-id と同じ値")" = 111
mr_shape "the script holds no workflow id" test -z "$(grep -F '399642103' "${mr_script}" || true)"

finish "part 15"
