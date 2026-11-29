#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 14（TASK-6 10/10・#57）。check-ci-complete.sh を使い捨ての workflow で実際に流す。
# 入口は test-hooks.sh（`make test-hooks`・CI の test-hooks ジョブ）。bash・awk・sort・comm だけで動く（bash 3.2 互換）。
# 陽性（合格）・陰性（漏れ・余り・always の欠け・許容の不一致）・検査不能（2）の期待を固定する。期待は緩めない（AUDB-6）。
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

cc="${HOOKS_DIR}/../check-ci-complete.sh"
cc_dir="${work_dir}/cc"
mkdir -p "${cc_dir}"

# cc_wf <name> <本文>: fixture を書く
cc_wf() {
  # 既存の fixture は jq を素で書いているため、集約ジョブに toJSON(needs) の env を足し、行頭の jq の前に入力の受け渡しを足す。
  printf '%s\n' "$2" | awk '
    /^  ci-complete:$/ { print; print "    env:"; print "      RESULTS: ${{ toJSON(needs) }}"; next }
    match($0, /^ *(- )?(run: )?jq /) { print substr($0, 1, RLENGTH - 3) "echo \"${RESULTS}\" | jq " substr($0, RLENGTH + 1); next }
    { print }' > "${cc_dir}/$1.yml"
}
# 変換なしで書く（入力・後続構文の負例用）
cc_wf_raw() {
  printf '%s\n' "$2" > "${cc_dir}/$1.yml"
}

# cc_expect <ケース名> <期待の終了コード> <fixture 名または絶対パス> [期待する出力の断片]
cc_expect() {
  local label="$1" want="$2" target="$3" frag="${4:-}" rc=0 out path
  case "${target}" in
    /*) path="${target}" ;;
    *) path="${cc_dir}/${target}.yml" ;;
  esac
  out="$("${HOOK_BASH}" "${cc}" "${path}" 2>&1 < /dev/null)" || rc=$?
  if [ "${rc}" -eq "${want}" ] && { [ -z "${frag}" ] || [[ "${out}" == *"${frag}"* ]]; }; then
    pass "ci-needs: ${label}"
  else
    fail "ci-needs: ${label}" "want rc=${want} frag='${frag}', got rc=${rc}: ${out}"
  fi
}

base_head='name: CI
on:
  push:
jobs:
  a:
    runs-on: x
    steps:
      - run: echo a
  b:
    runs-on: x
    steps:
      - run: echo b'
tail_ok='  ci-complete:
    if: always()
    needs:
      - a
      - b
    steps:
      - run: jq -e '"'"'to_entries | map(select((.value.result == "success") | not)) | length == 0'"'"''

cc_wf ok "${base_head}
${tail_ok}"
cc_expect "the repository ci.yml passes" 0 "${HOOKS_DIR}/../../.github/workflows/ci.yml" "all covered"
cc_expect "a minimal list-form workflow passes" 0 ok

cc_wf flow "${base_head}
  ci-complete:
    if: \${{ always() }}
    needs: [a, b]
    steps:
      - run: jq -e 'to_entries | map(select((.value.result == \"success\") | not)) | length == 0'"
cc_expect "flow-form needs passes" 0 flow

cc_wf missing "${base_head}
  ci-complete:
    if: always()
    needs:
      - a
    steps:
      - run: echo"
cc_expect "a job missing from needs fails and is named" 1 missing "job 'b' is not in ci-complete needs"

cc_wf extra "${base_head}
  ci-complete:
    if: always()
    needs:
      - a
      - b
      - ghost
    steps:
      - run: echo"
cc_expect "a needs entry without a job fails" 1 extra "needs 'ghost' but no such job"

cc_wf dup "${base_head}
  ci-complete:
    if: always()
    needs:
      - a
      - b
      - b
    steps:
      - run: echo"
cc_expect "a duplicated needs entry fails" 1 dup "more than once"

cc_wf noalways "${base_head}
  ci-complete:
    needs:
      - a
      - b
    steps:
      - run: echo"
cc_expect "a missing always() fails" 1 noalways "always()"

cc_wf condnoallow "${base_head}
  c:
    if: github.event_name == 'pull_request'
    runs-on: x
    steps:
      - run: echo c
  ci-complete:
    if: always()
    needs:
      - a
      - b
      - c
    steps:
      - run: echo"
cc_expect "a conditional job without a skipped allowance fails" 1 condnoallow "conditional job 'c'"

cc_wf condok "${base_head}
  c:
    if: github.event_name == 'pull_request'
    runs-on: x
    steps:
      - run: echo c
  ci-complete:
    if: always()
    needs:
      - a
      - b
      - c
    steps:
      - run: |
          jq -e 'to_entries | map(select((.value.result == \"success\" or (.key == \"c\" and .value.result == \"skipped\")) | not)) | length == 0'"
cc_expect "a conditional job with its allowance passes" 0 condok

cc_wf allowuncond "${base_head}
  ci-complete:
    if: always()
    needs:
      - a
      - b
    steps:
      - run: |
          jq -e 'to_entries | map(select((.value.result == \"success\" or (.key == \"a\" and .value.result == \"skipped\")) | not)) | length == 0'"
cc_expect "an allowance for an unconditional job fails" 1 allowuncond "allows skipped for 'a'"

cc_wf nocomplete "${base_head}"
cc_expect "a missing ci-complete fails" 1 nocomplete "ci-complete job is missing"

cc_wf nojobs 'name: CI
on:
  push:'
cc_expect "a workflow without jobs is cannot-inspect" 2 nojobs

cc_expect "a missing file is cannot-inspect" 2 "${cc_dir}/does-not-exist.yml"

cc_wf stepif "name: CI
jobs:
  a:
    runs-on: x
    steps:
      - if: always()
        run: echo a
  # a comment line

  b: # trailing comment
    runs-on: x
    steps:
      - run: echo b
  ci-complete:
    if: always() # keep
    needs:
      - a # first
      # a comment in the list
      - b
    steps:
      - run: jq -e 'to_entries | map(select((.value.result == \"success\") | not)) | length == 0'"
cc_expect "step-level if, comments and blank lines are handled" 0 stepif

cc_wf badneeds "${base_head}
  ci-complete:
    if: always()
    needs: \${{ fromJSON(x) }}
    steps:
      - run: echo"
cc_expect "an uninterpretable needs form is cannot-inspect" 2 badneeds

cc_wf dupjob "${base_head}
  a:
    runs-on: x
${tail_ok}"
cc_expect "a duplicated job id is cannot-inspect" 2 dupjob

cc_wf quotedjob "${base_head}
  \"new-job\":
    runs-on: x
${tail_ok}"
cc_expect "a quoted job id is cannot-inspect" 2 quotedjob "cannot interpret"

cc_wf anchorjob "${base_head}
  new-job: &job
    runs-on: x
${tail_ok}"
cc_expect "an anchored job definition is cannot-inspect" 2 anchorjob "cannot interpret"

allow_pair='(.key == \"c\" and .value.result == \"skipped\")'
cond_head="${base_head}
  c:
    if: github.event_name == 'pull_request'
    runs-on: x
    steps:
      - run: echo c"
cc_wf allowcomment "${cond_head}
  ci-complete:
    if: always()
    needs:
      - a
      - b
      - c
    steps:
      - run: |
          # ${allow_pair}
          jq -e 'to_entries | map(select((.value.result == \"success\") | not)) | length == 0' # ${allow_pair}"
cc_expect "an allowance left only in comments fails" 1 allowcomment "conditional job 'c'"

cc_wf allowall "${cond_head}
  ci-complete:
    if: always()
    needs:
      - a
      - b
      - c
    steps:
      - run: |
          jq -e 'to_entries | map(select((.value.result == \"success\" or .value.result == \"skipped\") | not)) | length == 0'"
cc_expect "a skipped allowance for all jobs is cannot-inspect" 2 allowall "cannot interpret"

cc_wf allowecho "${cond_head}
  ci-complete:
    if: always()
    needs:
      - a
      - b
      - c
    steps:
      - run: |
          echo '${allow_pair}'
          jq -e 'to_entries | map(select((.value.result == \"success\") | not)) | length == 0 | length == 0'"
cc_expect "an allowance only inside echo is cannot-inspect" 2 allowecho "cannot interpret"

cc_wf allowafter "${cond_head}
  ci-complete:
    if: always()
    needs:
      - a
      - b
      - c
    steps:
      - run: |
          jq -e 'to_entries | map(select((.value.result == \"success\") | not)) | length == 0' ; echo '${allow_pair}'"
cc_expect "an allowance outside the jq filter is cannot-inspect" 2 allowafter "cannot interpret"

# shellcheck disable=SC2016 # fixture に ${{ }} を書くため（単一引用符の中で展開しない）
cc_wf_raw indent4 'name: CI
jobs:
    a:
        runs-on: x
        steps:
          - run: echo a
    c:
        if: github.event_name == '"'pull_request'"'
        runs-on: x
        steps:
          - run: echo c
    ci-complete:
        if: always()
        env:
          RESULTS: ${{ toJSON(needs) }}
        needs:
          - a
          - c
        steps:
          - run: |
              echo "${RESULTS}" | jq -e '"'"'to_entries | map(select((.value.result == "success" or (.key == "c" and .value.result == "skipped")) | not)) | length == 0'"'"''
cc_expect "a 4-space job indent with an allowance passes" 0 indent4

cc_wf indent4noallow 'name: CI
jobs:
    a:
        runs-on: x
        steps:
          - run: echo a
    c:
        if: github.event_name == '"'pull_request'"'
        runs-on: x
        steps:
          - run: echo c
    ci-complete:
        if: always()
        needs:
          - a
          - c
        steps:
          - run: echo'
cc_expect "a conditional job at a non-default indent without an allowance fails" 1 indent4noallow "conditional job 'c'"

cc_wf_raw indent2x6 'name: CI
jobs:
  a:
      runs-on: x
      steps:
        - run: echo a
  c:
      if: github.event_name == '"'pull_request'"'
      runs-on: x
      steps:
        - run: echo c
  ci-complete:
      if: always()
      needs:
        - a
        - c
      steps:
        - run: echo'
cc_expect "2-space job ids with 6-space properties still see the job-level if" 1 indent2x6 "conditional job 'c'"

# 引用符付きの if キーも条件付きジョブとして数える（許容が無ければ 1）。
cc_wf quotedif 'name: CI
jobs:
  a:
    runs-on: x
    steps:
      - run: echo a
  c:
    "if": github.event_name == '"'pull_request'"'
    runs-on: x
    steps:
      - run: echo c
  ci-complete:
    if: always()
    needs:
      - a
      - c
    steps:
      - run: echo'
cc_expect "a double-quoted if key is seen as a conditional job" 1 quotedif "conditional job 'c'"
cc_wf quotedif1 "$(sed "s/\"if\"/'if'/" "${cc_dir}/quotedif.yml")"
cc_expect "a single-quoted if key is seen as a conditional job" 1 quotedif1 "conditional job 'c'"

cc_wf badprop 'name: CI
jobs:
  a:
    runs-on: x
    ? if
    : x
  ci-complete:
    if: always()
    needs:
      - a
    steps:
      - run: echo'
cc_expect "an unsupported job property line is cannot-inspect" 2 badprop "cannot interpret"

# 許容は run の本文の判定式だけ。env のブロックスカラー・heredoc の jq は数えない。
envblock_tail='  ci-complete:
    if: always()
    needs:
      - a
      - c
    env:
      X: |
        jq '"'"'(.key == "c" and .value.result == "skipped")'"'"'
    steps:
      - run: jq -e '"'"'to_entries | map(select((.value.result == "success") | not)) | length == 0 | length == 0'"'"''
cc_wf envblock 'name: CI
jobs:
  a:
    runs-on: x
    steps:
      - run: echo a
  c:
    if: github.event_name == '"'pull_request'"'
    runs-on: x
    steps:
      - run: echo c
'"${envblock_tail}"
cc_expect "a jq allowance in an env block scalar is cannot-inspect" 2 envblock "cannot interpret"

cc_wf heredoc 'name: CI
jobs:
  a:
    runs-on: x
    steps:
      - run: echo a
  c:
    if: github.event_name == '"'pull_request'"'
    runs-on: x
    steps:
      - run: echo c
  ci-complete:
    if: always()
    needs:
      - a
      - c
    steps:
      - run: |
          cat <<EOF
          jq '"'"'(.key == "c" and .value.result == "skipped")'"'"'
          EOF
          jq -e '"'"'to_entries | map(select((.value.result == "success") | not)) | length == 0 | length == 0'"'"''
cc_expect "a heredoc in the ci-complete run is cannot-inspect" 2 heredoc "cannot interpret"

cc_wf quotedok 'name: CI
jobs:
  a:
    runs-on: x
    steps:
      - run: echo a
  c:
    "if": github.event_name == '"'pull_request'"'
    runs-on: x
    steps:
      - run: echo c
  ci-complete:
    "if": always()
    "needs":
      - a
      - c
    steps:
      - run: |
          jq -e '"'"'to_entries | map(select((.value.result == "success" or (.key == "c" and .value.result == "skipped")) | not)) | length == 0'"'"''
cc_expect "quoted keys with a matching allowance in a run block pass" 0 quotedok "all covered"

# 引用符の中の jq（echo の文字列）は実行されないため、許容として数えない（検査不能）。
cc_wf quotedjq "${cond_head}
  ci-complete:
    if: always()
    needs:
      - a
      - b
      - c
    steps:
      - run: |
          echo \"example | jq '(.key == \\\"c\\\" and .value.result == \\\"skipped\\\")'\"
          jq -e 'to_entries | map(select((.value.result == \"success\") | not)) | length == 0'"
cc_expect "a jq inside a quoted echo string is not a command (cannot-inspect)" 2 quotedjq "cannot interpret"

# 否定された許容の対は許容として登録しない（検査不能）。
cc_wf negated "${cond_head}
  ci-complete:
    if: always()
    needs:
      - a
      - b
      - c
    steps:
      - run: |
          jq -e 'to_entries | map(select((.value.result == \"success\" or ((.key == \"c\" and .value.result == \"skipped\") | not)) | not)) | length == 0'"
cc_expect "a negated allowance is cannot-inspect" 2 negated "cannot interpret"

# success 以外を拒否する集約が無い（echo だけ）は違反。
cc_wf noagg "${base_head}
  ci-complete:
    if: always()
    needs:
      - a
      - b
    steps:
      - run: echo done"
cc_expect "a ci-complete without an aggregation filter fails" 1 noagg "no recognised aggregation"

# jq に -e / --exit-status が無いと false が失敗にならない（違反）。--arg の値の -e は数えない。
cc_wf noexit "${base_head}
  ci-complete:
    if: always()
    needs:
      - a
      - b
    steps:
      - run: jq 'to_entries | map(select((.value.result == \"success\") | not)) | length == 0'"
cc_expect "a jq without -e fails" 1 noexit "must use -e"
cc_wf longexit "${base_head}
  ci-complete:
    if: always()
    needs:
      - a
      - b
    steps:
      - run: jq --arg ev x --exit-status 'to_entries | map(select((.value.result == \"success\") | not)) | length == 0'"
cc_expect "a jq with --exit-status after --arg passes" 0 longexit "all covered"
cc_wf argvale "${base_head}
  ci-complete:
    if: always()
    needs:
      - a
      - b
    steps:
      - run: jq --arg ev -e 'to_entries | map(select((.value.result == \"success\") | not)) | length == 0'"
cc_expect "a -e that is an --arg value is not the exit-status flag" 1 argvale "must use -e"

# 集約ステップが必ず実行されること（false になりうる if・continue-on-error は検査不能）。
cc_step_head="${base_head}
  ci-complete:
    if: always()
    needs:
      - a
      - b
    steps:"
cc_jq="jq -e 'to_entries | map(select((.value.result == \"success\") | not)) | length == 0'"
cc_wf stepiffalse "${cc_step_head}
      - if: \${{ false }}
        run: ${cc_jq}"
cc_expect "a step-level if that can be false is cannot-inspect" 2 stepiffalse "cannot interpret"
cc_wf stepifalways "${cc_step_head}
      - if: always()
        run: ${cc_jq}"
cc_expect "a step-level if: always() passes" 0 stepifalways "all covered"
cc_wf coetrue "${cc_step_head}
      - continue-on-error: true
        run: ${cc_jq}"
cc_expect "a step continue-on-error: true is cannot-inspect" 2 coetrue "cannot interpret"
cc_wf coejob "${base_head}
  ci-complete:
    if: always()
    continue-on-error: true
    needs:
      - a
      - b
    steps:
      - run: ${cc_jq}"
cc_expect "a job continue-on-error: true is cannot-inspect" 2 coejob "cannot interpret"
cc_wf coefalse "${cc_step_head}
      - continue-on-error: false
        run: ${cc_jq}"
cc_expect "continue-on-error: false passes" 0 coefalse "all covered"

# 複数行の引用文字列の中の jq は実行コマンドではない（引用状態を持ち越せないため検査不能）。
cc_wf multiline "${cc_step_head}
      - run: |
          echo \"
          jq -e 'to_entries | map(select((.value.result == \\\"success\\\") | not)) | length == 0'
          \"
          true"
cc_expect "a jq inside a multi-line quoted string is cannot-inspect" 2 multiline "cannot interpret"

# jq の失敗の無視・入力の差し替えは検査不能（2）。入力の変数が toJSON(needs) でなければ違反（1）。
cc_raw_head="${base_head}
  ci-complete:
    if: always()
    env:
      RESULTS: \${{ toJSON(needs) }}
    needs:
      - a
      - b
    steps:"
cc_raw_f="'to_entries | map(select((.value.result == \"success\") | not)) | length == 0'"
cc_wf_raw rawok "${cc_raw_head}
      - run: echo \"\${RESULTS}\" | jq -e ${cc_raw_f} > /dev/null"
cc_expect "echo-pipe form with > /dev/null passes" 0 rawok "all covered"
cc_wf_raw ortrue "${cc_raw_head}
      - run: echo \"\${RESULTS}\" | jq -e ${cc_raw_f} || true"
cc_expect "jq followed by || true is cannot-inspect" 2 ortrue "cannot interpret"
cc_wf_raw bg "${cc_raw_head}
      - run: echo \"\${RESULTS}\" | jq -e ${cc_raw_f} &"
cc_expect "jq followed by & is cannot-inspect" 2 bg "cannot interpret"
cc_wf_raw semi "${cc_raw_head}
      - run: echo \"\${RESULTS}\" | jq -e ${cc_raw_f} ; true"
cc_expect "jq followed by ; is cannot-inspect" 2 semi "cannot interpret"
cc_wf_raw emptyin "${cc_raw_head}
      - run: echo '{}' | jq -e ${cc_raw_f}"
cc_expect "echo '{}' as the jq input is cannot-inspect" 2 emptyin "cannot interpret"
cc_wf_raw noinput "${cc_raw_head}
      - run: jq -e ${cc_raw_f}"
cc_expect "a jq without the echo input is cannot-inspect" 2 noinput "cannot interpret"
cc_wf_raw badenv "${base_head}
  ci-complete:
    if: always()
    env:
      RESULTS: '{}'
    needs:
      - a
      - b
    steps:
      - run: echo \"\${RESULTS}\" | jq -e ${cc_raw_f}"
cc_expect "an input variable that is not toJSON(needs) fails" 1 badenv "is not an env of toJSON(needs)"

cc_rc=0
"${HOOK_BASH}" "${cc}" "${cc_dir}/ok.yml" extra > /dev/null 2>&1 < /dev/null || cc_rc=$?
if [ "${cc_rc}" -eq 2 ]; then
  pass "ci-needs: two arguments is a usage error (2)"
else
  fail "ci-needs: two arguments is a usage error (2)" "got ${cc_rc}"
fi
cc_rc=0
"${HOOK_BASH}" "${cc}" --off > /dev/null 2>&1 < /dev/null || cc_rc=$?
if [ "${cc_rc}" -eq 2 ]; then
  pass "ci-needs: an option-like argument is a usage error (2)"
else
  fail "ci-needs: an option-like argument is a usage error (2)" "got ${cc_rc}"
fi

finish "part 14"
