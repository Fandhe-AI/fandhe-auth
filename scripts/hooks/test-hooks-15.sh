#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 15（TASK-6 10/10・#57）。check-ci-complete.sh を使い捨ての workflow で実際に流す。
# 入口は test-hooks.sh（`make test-hooks`・CI の test-hooks ジョブ）。bash・awk・sort・comm・grep・cut・head だけで動く（bash 3.2 互換）。
# 陽性（合格）・陰性（漏れ・余り・許容の不一致＝1）・検査不能（2）の期待を固定する。期待は緩めない（AUDB-6）。
#
# 構造: check-ci-complete.sh は ci-complete のジョブ全体を正規形（canon）と照合し、一致しないものは 2 にする（許可リスト方式）。
# 試験の fixture は repo の ci.yml の ci-complete をそのまま取り出して作る（canon と ci.yml のずれを「ci.yml が通る」で検出する）。
# 負例は fixture の一部を外す・足す変異（m_* 関数）で作り、変異が 2 になることを確かめる。
# shellcheck disable=SC2016,SC1003 # fixture と sed の式に ${{ }} や末尾の \ を単一引用符で書く（展開しない）
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

cc="${HOOKS_DIR}/../check-ci-complete.sh"
cc_real="${HOOKS_DIR}/../../.github/workflows/ci.yml"
cc_dir="${work_dir}/cc"
mkdir -p "${cc_dir}"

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

# 本文をそのまま書く（ci-complete の無い負例・読めない形の負例用）
cc_wf_raw() {
  printf '%s\n' "$2" > "${cc_dir}/$1.yml"
}

# repo の ci.yml の ci-complete のジョブを取り出し、needs の項目を @NEEDS@ の 1 行にした雛形。
cc_tpl="$(awk '
  /^  ci-complete:[ \t]*$/ { on = 1 }
  on && /^  [A-Za-z0-9_-]+:/ && !/^  ci-complete:/ { on = 0 }
  on {
    if ($0 ~ /^    needs:$/) { print; print "      - @NEEDS@"; inn = 1; next }
    if (inn && $0 ~ /^      - /) next
    inn = 0
    print
  }' "${cc_real}")"
if [ -z "${cc_tpl}" ] || [[ "${cc_tpl}" != *"@NEEDS@"* ]]; then
  fail "ci-needs: the ci-complete job can be extracted from ci.yml" "template is empty"
  finish "part 15"
  exit 0
fi

# cc_block <ids>: 雛形の needs を ids（空白区切り）にした ci-complete のジョブ
cc_block() {
  printf '%s\n' "${cc_tpl}" | IDS="$1" awk '
    /@NEEDS@/ { n = split(ENVIRON["IDS"], a, " "); for (i = 1; i <= n; i++) print "      - " a[i]; next }
    { print }'
}

# 変異（標準入力の fixture を直して標準出力へ）
m_sub() { sed -e "$1"; }
m_del() { sed -e "/$1/d"; }
m_before() { RE="$1" TXT="$2" awk '$0 ~ ENVIRON["RE"] && !d { print ENVIRON["TXT"]; d = 1 } { print }'; }
m_after() { RE="$1" TXT="$2" awk '{ print } $0 ~ ENVIRON["RE"] && !d { print ENVIRON["TXT"]; d = 1 }'; }
m_append() { TXT="$1" awk '{ print } END { print ENVIRON["TXT"] }'; }
# m_all_indent: 全行のインデントを 2 倍にする（ジョブのインデント幅が違う fixture）
m_all_indent() { awk '{ match($0, /^ */); printf "%s%s\n", substr($0, 1, RLENGTH) substr($0, 1, RLENGTH), substr($0, RLENGTH + 1) }'; }

IFS= read -r -d '' cc_jobs_default << 'EOF' || true
name: CI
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
      - run: echo b
  pr-title:
    if: github.event_name == 'pull_request'
    runs-on: x
    steps:
      - run: echo p
  test-hooks-macos:
    if: github.event_name == 'pull_request'
    runs-on: x
    steps:
      - run: echo m
  test-hooks-bash32:
    if: github.event_name == 'pull_request'
    runs-on: x
    steps:
      - run: echo n
EOF
cc_jobs_default="${cc_jobs_default%$'\n'}"
cc_ids_ok="a b pr-title test-hooks-macos test-hooks-bash32"

# cc_make <fixture 名> <needs の ID（空白区切り）> [変異の関数 引数...]: CC_JOBS（既定は cc_jobs_default）+ ci-complete の雛形 + 変異
cc_make() {
  local name="$1" ids="$2"
  shift 2
  { printf '%s\n' "${CC_JOBS:-${cc_jobs_default}}"; cc_block "${ids}"; } > "${cc_dir}/${name}.raw"
  if [ "$#" -gt 0 ]; then
    "$@" < "${cc_dir}/${name}.raw" > "${cc_dir}/${name}.yml"
  else
    cp "${cc_dir}/${name}.raw" "${cc_dir}/${name}.yml"
  fi
}
# cc_mut <名前> <期待の終了コード> <ケース名> <変異の関数 引数...>: 正規の fixture を変異させて流す
cc_mut() {
  local name="$1" want="$2" label="$3"
  shift 3
  cc_make "${name}" "${cc_ids_ok}" "$@"
  cc_expect "${label}" "${want}" "${name}" "$([ "${want}" -eq 2 ] && echo "cannot interpret" || true)"
}

# ---- 陽性 ----
cc_expect "the repository ci.yml passes" 0 "${cc_real}" "all covered"
cc_make ok "${cc_ids_ok}"
cc_expect "a canonical ci-complete passes" 0 ok "all covered"

# 正規化: 行末の空白・空行・run の外のコメント行・needs の行の末尾のコメント・ジョブ ID の行末のコメントは結果を変えない。
cc_make norm "${cc_ids_ok}" m_sub 's/^      - a$/      - a # first/'
cc_expect "a trailing comment on a needs entry passes" 0 norm "all covered"
cc_make norm2 "${cc_ids_ok}" m_after '^      - a$' '      # a comment in the list'
cc_expect "a comment line inside the needs list passes" 0 norm2 "all covered"
cc_make norm3 "${cc_ids_ok}" m_sub 's/^    if: always()$/    if: always()   /'
cc_expect "trailing whitespace passes" 0 norm3 "all covered"
cc_make norm4 "${cc_ids_ok}" m_before '^    steps:$' ''
cc_expect "a blank line passes" 0 norm4 "all covered"
cc_make norm5 "${cc_ids_ok}" m_before '^    steps:$' '    # a comment line'
cc_expect "a comment line outside the run passes" 0 norm5 "all covered"
cc_make norm6 "${cc_ids_ok}" m_sub 's/^  ci-complete:$/  ci-complete: # the aggregate/'
cc_expect "a trailing comment on the job id passes" 0 norm6 "all covered"
cc_make norm7 "${cc_ids_ok}" m_sub 's/^  b:$/  b: # trailing comment/'
cc_expect "a trailing comment on another job id passes" 0 norm7 "all covered"
cc_make norm8 "${cc_ids_ok}" m_sub 's/^      - run: echo a$/      - if: always()\
        run: echo a/'
cc_expect "a step-level if in another job passes" 0 norm8 "all covered"

# ---- 陰性（違反＝1）: needs・許容の対 ----
cc_make missing "a pr-title test-hooks-macos test-hooks-bash32"
cc_expect "a job missing from needs fails and is named" 1 missing "job 'b' is not in ci-complete needs"
cc_make extra "${cc_ids_ok} ghost"
cc_expect "a needs entry without a job fails" 1 extra "needs 'ghost' but no such job"
cc_make dup "${cc_ids_ok} b"
cc_expect "a duplicated needs entry fails" 1 dup "more than once"

CC_JOBS="${cc_jobs_default}
  c:
    if: github.event_name == 'pull_request'
    runs-on: x
    steps:
      - run: echo c" cc_make condnoallow "${cc_ids_ok} c"
cc_expect "a conditional job without a skipped allowance fails" 1 condnoallow "conditional job 'c'"

CC_JOBS="${cc_jobs_default}
  c:
    \"if\": github.event_name == 'pull_request'
    runs-on: x
    steps:
      - run: echo c" cc_make quotedif "${cc_ids_ok} c"
cc_expect "a double-quoted if key is seen as a conditional job" 1 quotedif "conditional job 'c'"

CC_JOBS="${cc_jobs_default}
  c:
    'if': github.event_name == 'pull_request'
    runs-on: x
    steps:
      - run: echo c" cc_make quotedif1 "${cc_ids_ok} c"
cc_expect "a single-quoted if key is seen as a conditional job" 1 quotedif1 "conditional job 'c'"

CC_JOBS="${cc_jobs_default}
  c:
      if: github.event_name == 'pull_request'
      runs-on: x
      steps:
        - run: echo c" cc_make indent2x6 "${cc_ids_ok} c"
cc_expect "2-space job ids with 6-space properties still see the job-level if" 1 indent2x6 "conditional job 'c'"

# 許容のあるジョブの if が無い（skipped の素通し）
CC_JOBS="$(printf '%s\n' "${cc_jobs_default}" | awk '/^  pr-title:$/ { skip = 1 } skip && /^    if:/ { skip = 0; next } { print }')" cc_make allowuncond "${cc_ids_ok}"
cc_expect "an allowance for a job without a job-level if fails" 1 allowuncond "allows skipped for 'pr-title'"

# ---- 検査不能（2）: 構造 ----
cc_wf_raw nocomplete "${cc_jobs_default}"
cc_expect "a missing ci-complete fails" 1 nocomplete "ci-complete job is missing"
cc_wf_raw nojobs 'name: CI
on:
  push:'
cc_expect "a workflow without jobs is cannot-inspect" 2 nojobs
cc_expect "a missing file is cannot-inspect" 2 "${cc_dir}/does-not-exist.yml"

cc_mut noalways 2 "a missing job-level always() is cannot-inspect (was 1 before the canonical form)" m_del '^    if: always()$'
cc_mut ifcond 2 "a job-level if that can be false is cannot-inspect" m_sub 's/^    if: always()$/    if: github.ref == "refs\/heads\/main"/'
cc_mut ifexpr 2 "a job-level if written as \${{ always() }} is cannot-inspect (not canonical)" m_sub 's/^    if: always()$/    if: ${{ always() }}/'
cc_mut flowneeds 2 "flow-form needs is cannot-inspect (was 0 before the canonical form)" m_sub 's/^    needs:$/    needs: [a, b, pr-title, test-hooks-macos, test-hooks-bash32]/;/^      - [a-z0-9-]*$/d'
cc_make badneeds "${cc_ids_ok}" m_sub 's/^    needs:$/    needs: ${{ fromJSON(x) }}/;/^      - [a-z0-9-]*$/d'
cc_expect "an uninterpretable needs form is cannot-inspect" 2 badneeds "cannot interpret"
cc_mut needsindent 2 "needs entries at different indents are cannot-inspect" m_sub 's/^      - b$/        - b/'

CC_JOBS="${cc_jobs_default}
  a:
    runs-on: x" cc_make dupjob "${cc_ids_ok}"
cc_expect "a duplicated job id is cannot-inspect" 2 dupjob "cannot interpret"
CC_JOBS="${cc_jobs_default}
  \"new-job\":
    runs-on: x" cc_make quotedjob "${cc_ids_ok}"
cc_expect "a quoted job id is cannot-inspect" 2 quotedjob "cannot interpret"
CC_JOBS="${cc_jobs_default}
  new-job: &job
    runs-on: x" cc_make anchorjob "${cc_ids_ok}"
cc_expect "an anchored job definition is cannot-inspect" 2 anchorjob "cannot interpret"
CC_JOBS="${cc_jobs_default}
  c:
    runs-on: x
    <<: *job" cc_make badprop "${cc_ids_ok} c"
cc_expect "an unsupported job property line is cannot-inspect" 2 badprop "cannot interpret"
cc_make indent4 "${cc_ids_ok}" m_all_indent
cc_expect "a 4-space job indent is cannot-inspect (was 0 before the canonical form)" 2 indent4 "cannot interpret"
cc_tab="$(printf '\t')"
cc_make tabbed "${cc_ids_ok}" m_sub "s/^    runs-on: ubuntu-latest\$/    runs-on:${cc_tab}ubuntu-latest/"
cc_expect "a tab inside a ci-complete line is cannot-inspect" 2 tabbed "cannot interpret"
cc_make tabtrail "${cc_ids_ok}" m_sub "s/^    if: always()\$/&${cc_tab}/"
cc_expect "a trailing tab in ci-complete is cannot-inspect (not normalized away)" 2 tabtrail "cannot interpret"

# ---- 検査不能（2）: ワークフローの最上位 ----
cc_make topdefaults "${cc_ids_ok}" m_before '^jobs:$' 'defaults:
  run:
    shell: sh'
cc_expect "a top-level defaults is cannot-inspect" 2 topdefaults "unsupported top-level key"
cc_make topenv "${cc_ids_ok}" m_before '^jobs:$' 'env:
  BASH_ENV: x'
cc_expect "a top-level env with BASH_ENV is cannot-inspect" 2 topenv "unsupported top-level env entry"
cc_make topenvok "${cc_ids_ok}" m_before '^jobs:$' 'env:
  TOOL_VERSION: "1.2.3"
  TOOL_SHA256: "abcdef"'
cc_expect "a top-level env of *_VERSION and *_SHA256 passes" 0 topenvok "all covered"
cc_make topdup "${cc_ids_ok}" m_before '^jobs:$' 'name: again'
cc_expect "a duplicated top-level key is cannot-inspect" 2 topdup "duplicate top-level key"
cc_make topjobs2 "${cc_ids_ok}" m_append 'jobs:
  ci-complete:
    runs-on: x'
cc_expect "a second jobs key is cannot-inspect" 2 topjobs2 "duplicate top-level key"

# ---- 検査不能（2）: Codex の P1・Bugbot の指摘の形 ----
# P1（223 行）: run 全体の制御で集約を迂回する
cc_mut p1exit 2 "P1: exit 0 before the aggregation is cannot-inspect" m_before 'echo "[$][{]RESULTS' '          exit 0'
cc_mut p1exitafter 2 "P1: a trailing exit 0 is cannot-inspect" m_append '          exit 0'
cc_mut p1return 2 "P1: a leading true || exit is cannot-inspect" m_before 'echo "[$][{]RESULTS' '          true && exit'
# P1（222 行）/ Bugbot 中（283 行）: 入力の再代入・env の重複
cc_mut p1reassign 2 "P1: RESULTS reassigned before the jq is cannot-inspect" m_before 'echo "[$][{]RESULTS' "          RESULTS='{}'"
cc_mut p1reassign2 2 "P1: export RESULTS reassigned is cannot-inspect" m_before 'echo "[$][{]RESULTS' "          export RESULTS='{}'"
cc_mut bbdupenv 2 "Bugbot: a duplicate RESULTS env key is cannot-inspect" m_after '^          RESULTS:' "          RESULTS: '{}'"
cc_mut bbenvother 2 "Bugbot: RESULTS bound to something other than toJSON(needs) is cannot-inspect (was 1)" m_sub 's/RESULTS: ${{ toJSON(needs) }}/RESULTS: ${{ toJSON(github) }}/'
cc_mut bbenvlit 2 "Bugbot: RESULTS bound to a literal is cannot-inspect" m_sub "s/RESULTS: \${{ toJSON(needs) }}/RESULTS: '{}'/"
cc_mut bbnoenv 2 "Bugbot: a missing RESULTS env is cannot-inspect" m_del '^          RESULTS:'
cc_mut bbevent 2 "an EVENT_NAME env that is changed is cannot-inspect" m_sub 's/EVENT_NAME: ${{ github.event_name }}/EVENT_NAME: push/'
cc_mut bbbase 2 "a BASE_REF env that is changed is cannot-inspect" m_sub 's/BASE_REF: ${{ github.base_ref }}/BASE_REF: main/'
cc_mut bbextraenv 2 "an extra env key is cannot-inspect" m_after '^          BASE_REF:' '          BASH_ENV: /dev/null'
# P1（221 行）: フィルタを実行せず終わる jq のオプション
cc_mut p1version 2 "P1: jq -e --version is cannot-inspect" m_sub 's/jq -e --arg ev/jq -e --version --arg ev/'
cc_mut p1help 2 "P1: jq --help is cannot-inspect" m_sub 's/jq -e --arg ev/jq -e --help --arg ev/'
cc_mut p1nofilter 2 "P1: jq -n (null input) is cannot-inspect" m_sub 's/jq -e --arg ev/jq -n -e --arg ev/'
cc_mut p1longe 2 "P1: --exit-status in place of -e is cannot-inspect (was 0)" m_sub 's/jq -e --arg ev/jq --exit-status --arg ev/'
cc_mut p1noe 2 "P1: a jq without -e is cannot-inspect (was 1)" m_sub 's/jq -e --arg ev/jq --arg ev/'
cc_mut p1arge 2 "P1: a -e that is an --arg value is cannot-inspect (was 1)" m_sub 's/jq -e --arg ev "${EVENT_NAME}"/jq --arg ev -e --arg e2 "${EVENT_NAME}"/'
# 入力・後続の構文
cc_mut ortrue 2 "jq followed by || true is cannot-inspect" m_sub "s/^\\(  *| length == 0'\\) > \\/dev\\/null\$/\\1 > \\/dev\\/null || true/"
cc_mut bg 2 "jq run in the background is cannot-inspect" m_sub "s/^\\(  *| length == 0'\\) > \\/dev\\/null\$/\\1 > \\/dev\\/null \\&/"
cc_mut semi 2 "jq followed by ; true is cannot-inspect" m_sub "s/^\\(  *| length == 0'\\) > \\/dev\\/null\$/\\1 > \\/dev\\/null; true/"
cc_mut emptyin 2 "echo '{}' as the jq input is cannot-inspect" m_sub "s/echo \"\${RESULTS}\" | jq/echo '{}' | jq/"
cc_mut noinput 2 "a jq without the echo input is cannot-inspect" m_sub 's/echo "${RESULTS}" | jq/jq/'
cc_mut stdout 2 "the jq output sent elsewhere is cannot-inspect" m_sub "s/^\\(  *| length == 0'\\) > \\/dev\\/null\$/\\1 > \\/tmp\\/x/"
# 追加の行・ステップ・キー
cc_mut heredoc 2 "a heredoc in the ci-complete run is cannot-inspect" m_before 'echo "[$][{]RESULTS' '          cat <<EOF2
          EOF2'
cc_mut echoallow 2 "an extra echo line in the run is cannot-inspect" m_before 'echo "[$][{]RESULTS' "          echo '(.key == \"pr-title\" and .value.result == \"skipped\")'"
cc_mut jqcomment 2 "a jq comment line ending in a backslash inside the filter is cannot-inspect" m_after '^ *[(][.]check[.]outputs' '            # x \'
cc_mut runcomment 2 "a comment line in the run body is cannot-inspect" m_before 'echo "[$][{]RESULTS' '          # comment'
cc_mut filtersuccess 2 "a filter that also accepts failure is cannot-inspect" m_sub 's/or (.key == "pr-title" and .value.result == "skipped" and $ev != "pull_request")/or (.key == "pr-title" and .value.result == "failure")/'
cc_mut filterall 2 "a skipped allowance for all jobs is cannot-inspect" m_sub 's/^\( *\)\.value\.result == "success"$/\1.value.result == "success" or .value.result == "skipped"/'
cc_mut negated 2 "a negated allowance is cannot-inspect" m_sub 's/or (.key == "pr-title" and/or (.key != "pr-title" and/'
cc_mut notnot 2 "a filter without the final | not is cannot-inspect" m_sub 's/^\( *\)) | not))$/\1))/'
cc_mut lenzero 2 "a filter with length == 1 is cannot-inspect" m_sub "s/| length == 0'/| length == 1'/"
cc_mut extrastep 2 "a second step is cannot-inspect" m_append '      - run: true'
cc_mut stepif 2 "a step-level if is cannot-inspect (was 0 for always())" m_after '^      - name:' '        if: always()'
cc_mut stepiffalse 2 "a step-level if that can be false is cannot-inspect" m_after '^      - name:' '        if: false'
cc_mut stepcoe 2 "a step continue-on-error: true is cannot-inspect" m_after '^      - name:' '        continue-on-error: true'
cc_mut stepcoefalse 2 "a step continue-on-error: false is cannot-inspect (was 0)" m_after '^      - name:' '        continue-on-error: false'
cc_mut jobcoe 2 "a job continue-on-error: true is cannot-inspect" m_after '^    timeout-minutes:' '    continue-on-error: true'
cc_mut stepshell 2 "a step shell: key is cannot-inspect" m_after '^        run: [|]$' '        shell: sh'
cc_mut steptimeout 2 "a step timeout-minutes is cannot-inspect" m_after '^      - name:' '        timeout-minutes: 1'
cc_mut jobdefaults 2 "a job-level defaults is cannot-inspect" m_after '^    timeout-minutes:' '    defaults:
      run:
        shell: sh'
cc_mut jobenv 2 "a job-level env is cannot-inspect" m_after '^    timeout-minutes:' '    env:
      BASH_ENV: x'
cc_mut jobcontainer 2 "a job-level container is cannot-inspect" m_after '^    timeout-minutes:' '    container: x'
cc_mut jobstrategy 2 "a job-level strategy is cannot-inspect" m_after '^    timeout-minutes:' '    strategy:
      matrix:
        x: [1]'
cc_mut jobperm 2 "a changed permissions is cannot-inspect" m_sub 's/^    permissions: {}$/    permissions: write-all/'
cc_mut anchor 2 "a YAML anchor in ci-complete is cannot-inspect" m_sub 's/^    permissions: {}$/    permissions: \&p {}/'
cc_mut quotedkey 2 "a quoted key in ci-complete is cannot-inspect" m_sub 's/^    if: always()$/    "if": always()/'
cc_mut runfolded 2 "a folded run (>) is cannot-inspect" m_sub 's/^        run: |$/        run: >/'
cc_mut runflow 2 "an inline run is cannot-inspect" m_sub "s/^        run: |\$/        run: echo ok/"
cc_mut stepname 2 "a changed step name is cannot-inspect" m_sub 's/^      - name: .*$/      - name: x/'

# ---- 必要なコマンドが無いときは 2（Bugbot 低: 違反の 1 にしない）----
tools_dir="${cc_dir}/bin"
mkdir -p "${tools_dir}"
cc_tools="bash dirname basename cat awk sort comm uniq grep cut head"
for tool in ${cc_tools}; do
  tool_path="$(command -v "${tool}" 2> /dev/null || true)"
  if [ -n "${tool_path}" ]; then ln -sf "${tool_path}" "${tools_dir}/${tool}"; fi
done
cc_notool() {
  local missing="$1" rc=0 out dir="${cc_dir}/bin-${1:-all}"
  mkdir -p "${dir}"
  for tool in ${cc_tools}; do
    if [ "${tool}" != "${missing}" ] && [ -e "${tools_dir}/${tool}" ]; then ln -sf "$(readlink "${tools_dir}/${tool}")" "${dir}/${tool}"; fi
  done
  out="$(PATH="${dir}" "${HOOK_BASH}" "${cc}" "${cc_dir}/ok.yml" 2>&1 < /dev/null)" || rc=$?
  echo "${rc}:${out}"
}
res="$(cc_notool "")"
if [ "${res%%:*}" = "0" ]; then
  pass "ci-needs: with a minimal PATH of the needed tools the check passes (baseline for the missing-tool cases)"
else
  fail "ci-needs: with a minimal PATH of the needed tools the check passes (baseline)" "${res}"
fi
for missing in awk sort comm uniq grep cut head; do
  res="$(cc_notool "${missing}")"
  if [ "${res%%:*}" = "2" ] && [[ "${res}" == *"required command not found"* ]]; then
    pass "ci-needs: a missing ${missing} is cannot-inspect (2), not a violation"
  else
    fail "ci-needs: a missing ${missing} is cannot-inspect (2)" "${res}"
  fi
done

# ---- 引数 ----
rc=0
"${HOOK_BASH}" "${cc}" -x > /dev/null 2>&1 < /dev/null || rc=$?
if [ "${rc}" -eq 2 ]; then pass "ci-needs: an option-like argument is a usage error (2)"; else fail "ci-needs: an option-like argument is a usage error (2)" "rc=${rc}"; fi
rc=0
"${HOOK_BASH}" "${cc}" a b > /dev/null 2>&1 < /dev/null || rc=$?
if [ "${rc}" -eq 2 ]; then pass "ci-needs: two arguments are a usage error (2)"; else fail "ci-needs: two arguments are a usage error (2)" "rc=${rc}"; fi

finish "part 15"
