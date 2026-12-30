#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 16（TASK-6 10/10・#57）。check-ci-complete.sh を使い捨ての workflow で実際に流す。
# 入口は test-hooks.sh（`make test-hooks`・CI の test-hooks ジョブ）。bash・awk・sort・comm・uniq・grep・cut・head・tr・wc・od・dirname・basename が要る（script 本体が使う道具。試験の準備は sed・cp・ln・chmod・mkdir・mkfifo・printf 等も使う。bash 3.2 互換）。
# 陽性（合格）・陰性（漏れ・余り・許容の不一致＝1）・検査不能（2）の期待を固定する。期待は緩めない（AUDB-6）。
#
# 構造: check-ci-complete.sh は ci-complete のジョブ全体を正規形（canon）と照合し、一致しないものは 2 にする（許可リスト方式）。
# 試験の fixture は repo の ci.yml の ci-complete をそのまま取り出して作る（canon と ci.yml のずれを「ci.yml が通る」で検出する）。
# 負例は fixture の一部を外す・足す変異（m_* 関数）で作り、変異が 2 になることを確かめる。
# pr-title.yml の照合は、repo の pr-title.yml を同じ m_* で変異させて ok.yml と同じディレクトリに置いて流す（cc_pt。変異が効いたかを cmp で確かめる）。
# shellcheck disable=SC2016,SC1003 # fixture と sed の式に ${{ }} や末尾の \ を単一引用符で書く（展開しない）
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

cc="${HOOKS_DIR}/../check-ci-complete.sh"
cc_real="${HOOKS_DIR}/../../.github/workflows/ci.yml"
cc_dir="${work_dir}/cc"
mkdir -p "${cc_dir}"
# check-ci-complete.sh は検査する ci.yml と同じディレクトリの pr-title.yml も照合する（無ければ 2）。fixture の置き場に repo のものを置く。
cp "${HOOKS_DIR}/../../.github/workflows/pr-title.yml" "${cc_dir}/pr-title.yml"

# cc_expect <ケース名> <期待の終了コード> <fixture 名または絶対パス> [期待する出力の断片]
cc_expect() {
  local label="$1" want="$2" target="$3" frag="${4:-}" rc=0 out path
  case "${target}" in
    /*) path="${target}" ;;
    *)
      # check-ci-complete.sh は同じディレクトリの別の workflow ファイル（*.yml・*.yaml）も読む（#6241 の 4 番目）。fixture は ci-complete を持つため、
      # 兄弟の fixture が同名ジョブに見えないよう、fixture ごとの専用のディレクトリ（pr-title.yml 付き）に置いて流す。fixture が無い名前（読めないファイルの試験）はそのまま渡す。
      path="${cc_dir}/${target}.yml"
      if [ -f "${path}" ]; then
        mkdir -p "${cc_dir}/iso/${target}"
        cp "${path}" "${cc_dir}/iso/${target}/${target}.yml"
        cp "${cc_dir}/pr-title.yml" "${cc_dir}/iso/${target}/pr-title.yml"
        path="${cc_dir}/iso/${target}/${target}.yml"
      fi
      ;;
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
  finish "part 16"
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

# m_in <ジョブ ID> <正規表現> <置換する行>: 指定のジョブの中の最初の一致する行を置き換える
m_in() { JOB="$1" RE="$2" TXT="$3" awk '/^  [A-Za-z0-9_-]+:/ { on = ($0 ~ ("^  " ENVIRON["JOB"] ":")) } on && !d && $0 ~ ENVIRON["RE"] { print ENVIRON["TXT"]; d = 1; next } { print }'; }
IFS= read -r -d '' cc_jobs_default << 'EOF' || true
name: CI
on:
  push:
permissions:
  contents: read
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: echo a
  b:
    runs-on: ubuntu-latest
    steps:
      - run: echo b
  test-hooks-macos:
    if: github.event_name == 'pull_request'
    runs-on: macos-latest
    steps:
      - run: echo m
  test-hooks-bash32:
    if: github.event_name == 'pull_request'
    runs-on: macos-latest
    steps:
      - run: echo n
  scheduled-liveness:
    if: github.event_name == 'push'
    runs-on: ubuntu-latest
    steps:
      - run: echo s
  check:
    runs-on: ubuntu-latest
    outputs:
      macos: ${{ steps.changes.outputs.macos }}
    steps:
      - name: Detect hook-related changes
        id: changes
        env:
          EVENT_NAME: ${{ github.event_name }}
          BASE_REF: ${{ github.base_ref }}
          PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}
        run: scripts/ci-changes.sh >> "${GITHUB_OUTPUT}"
EOF
cc_jobs_default="${cc_jobs_default%$'\n'}"
cc_ids_ok="a b check test-hooks-macos test-hooks-bash32 scheduled-liveness"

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
# cc_mut <名前> <期待の終了コード> <ケース名> <変異の関数 引数...>: 正規の fixture を変異させて流す。
# 期待する標準エラーの断片は環境変数 CC_FRAG（`CC_FRAG=... cc_mut ...`）で原因ごとに指定する（既定は 2 のとき "ci-complete differs from the accepted form"。
# ci-complete 以外の原因を狙う変異は必ず CC_FRAG で固定する）。
# cc_checkjob <fixture のパス>: check ジョブの行（ci-complete 向けの変異が check の fixture に当たって (c) の 2 で偶然通るのを防ぐ照合用）
cc_checkjob() {
  awk '/^  check:/ { on = 1; print; next } on && /^  [A-Za-z0-9_-]+:/ { on = 0 } on { print }' "$1"
}
cc_mut() {
  local name="$1" want="$2" label="$3" frag=""
  shift 3
  cc_make "${name}" "${cc_ids_ok}" "$@"
  # cc_mut の変異は check ジョブに触れない（触れるものは cc_make と cc_expect で書く）。触れると (c) の 2 と区別がつかず、変異の意図が試験されない。
  if [ "$(cc_checkjob "${cc_dir}/${name}.yml")" != "$(cc_checkjob "${cc_dir}/ok.yml")" ]; then
    fail "ci-needs: ${label}" "the mutation touched the check job (use cc_make and cc_expect for check-job mutations)"
    return 0
  fi
  # 2 を期待する変異の既定の断片は、ci-complete の正規形との不一致（変異は ci-complete に当たるものが大半）。それ以外の原因を狙う変異は CC_FRAG で必ず固定する。
  if [ "${want}" -eq 2 ]; then frag="${CC_FRAG:-ci-complete differs from the accepted form}"; fi
  cc_expect "${label}" "${want}" "${name}" "${frag}"
}

# ---- 陽性 ----
cc_expect "the repository ci.yml passes" 0 "${cc_real}" "all covered"
cc_make ok "${cc_ids_ok}"
cc_expect "a canonical ci-complete passes" 0 ok "all covered"
# ok.yml を直接流す試験（引数の形・道具の欠落・偽の od 等）用の専用ディレクトリ（兄弟の fixture を読ませない。cc_expect が作る iso/ok と同じ）
cc_ok="${cc_dir}/iso/ok/ok.yml"

# 正規化: 行末の空白・空行・run の外のコメント行・needs の行の末尾のコメント・ジョブ ID の行末のコメントは結果を変えない。
cc_make norm "${cc_ids_ok}" m_sub 's/^      - a$/      - a # first/'
cc_expect "a trailing comment on a needs entry passes" 0 norm "all covered"
cc_make norm2 "${cc_ids_ok}" m_after '^      - a$' '      # a comment in the list'
cc_expect "a comment line inside the needs list passes" 0 norm2 "all covered"
cc_make norm3 "${cc_ids_ok}" m_sub 's/^    if: always()$/    if: always()   /'
cc_expect "trailing whitespace passes" 0 norm3 "all covered"
# #6246: norm4・norm5 の変異が ci-complete の中だけに入ったかを確かめる（目印が別のジョブに当たると ci-complete の正規化を試せないまま 0 で通るため）。
# cc_split <fixture のパス> <出力の接頭辞>: ci-complete の行より前を <接頭辞>.pre、以降を <接頭辞>.cc に分ける（どちらも空でもファイルは作る）。
cc_split() {
  : >> "$2.pre"
  : >> "$2.cc"
  awk -v p="$2" '/^  ci-complete:/ { on = 1 } { print > (on ? p ".cc" : p ".pre") }' "$1"
}
# cc_cc_only <fixture 名>: .raw と .yml が ci-complete より前で一致し、以降で違うときだけ 0（cmp -s で比べ、末尾の空行も見逃さない）。
cc_cc_only() {
  cc_split "${cc_dir}/$1.raw" "${cc_dir}/$1.r"
  cc_split "${cc_dir}/$1.yml" "${cc_dir}/$1.y"
  cmp -s "${cc_dir}/$1.r.pre" "${cc_dir}/$1.y.pre" && ! cmp -s "${cc_dir}/$1.r.cc" "${cc_dir}/$1.y.cc"
}
# cc_norm <名前> <ケース名> <変異の関数 引数...>: 変異が ci-complete の中だけに当たらなければ失敗とし、当たったときだけ 0 を期待して流す。
cc_norm() {
  local name="$1" label="$2"
  shift 2
  cc_make "${name}" "${cc_ids_ok}" "$@"
  if ! cc_cc_only "${name}"; then
    fail "ci-needs: ${label}" "the mutation did not land only in ci-complete"
    return 0
  fi
  cc_expect "${label}" 0 "${name}" "all covered"
}
cc_norm norm4 "a blank line in ci-complete passes" m_before '^    needs:$' ''
cc_norm norm5 "a comment line in ci-complete outside the run passes" m_before '^    needs:$' '    # a comment line'
# 自己検査: 目印が ci-complete の外（別のジョブ・一致なし・ジョブ ID の前）に当たる変異は cc_cc_only が拒むこと。
cc_make normg1 "${cc_ids_ok}" m_before '^    steps:$' ''
if cc_cc_only normg1; then fail "ci-needs: a mutation landing in another job is rejected" "cc_cc_only accepted it"; else pass "ci-needs: a mutation landing in another job is rejected"; fi
cc_make normg2 "${cc_ids_ok}" m_before '^    nosuch:$' ''
if cc_cc_only normg2; then fail "ci-needs: a mutation with no match is rejected" "cc_cc_only accepted it"; else pass "ci-needs: a mutation with no match is rejected"; fi
cc_make normg3 "${cc_ids_ok}" m_before '^  ci-complete:$' ''
if cc_cc_only normg3; then fail "ci-needs: a mutation before the ci-complete job id is rejected" "cc_cc_only accepted it"; else pass "ci-needs: a mutation before the ci-complete job id is rejected"; fi
cc_make norm6 "${cc_ids_ok}" m_sub 's/^  ci-complete:$/  ci-complete: # the aggregate/'
cc_expect "a trailing comment on the job id passes" 0 norm6 "all covered"
cc_make norm7 "${cc_ids_ok}" m_sub 's/^  b:$/  b: # trailing comment/'
cc_expect "a trailing comment on another job id passes" 0 norm7 "all covered"
cc_make norm8 "${cc_ids_ok}" m_sub 's/^      - run: echo a$/      - if: always()\
        run: echo a/'
cc_expect "a step-level if in another job that is not in the accepted list is cannot-inspect" 2 norm8 "step-level if"

# ---- scheduled-liveness の例外（#7724）: 読み取りの permissions の 1 行と step の env の GH_TOKEN を、このジョブに限って認める ----
cc_sl_perm='    runs-on: ubuntu-latest
    permissions: { actions: read, contents: read }'
cc_make slperm "${cc_ids_ok}" m_in scheduled-liveness '^    runs-on:' "${cc_sl_perm}"
cc_expect "the read permissions of scheduled-liveness pass" 0 slperm "all covered"
cc_make slwrite "${cc_ids_ok}" m_in scheduled-liveness '^    runs-on:' "${cc_sl_perm/actions: read/actions: write}"
cc_expect "a write permission on scheduled-liveness is cannot-inspect" 2 slwrite "unsupported job permissions"
cc_make slmore "${cc_ids_ok}" m_in scheduled-liveness '^    runs-on:' "${cc_sl_perm/contents: read/contents: read, issues: write}"
cc_expect "an added permission on scheduled-liveness is cannot-inspect" 2 slmore "unsupported job permissions"
cc_make slother "${cc_ids_ok}" m_in a '^    runs-on:' "${cc_sl_perm}"
cc_expect "the same permissions on another job are cannot-inspect" 2 slother "unsupported job permissions"
cc_sl_env='      - env:
          GH_TOKEN: ${{ github.token }}
        run: echo'
cc_make sltoken "${cc_ids_ok}" m_in scheduled-liveness '^      - run:' "${cc_sl_env} s"
cc_expect "GH_TOKEN in a scheduled-liveness step passes" 0 sltoken "all covered"
cc_make sltoken2 "${cc_ids_ok}" m_in a '^      - run:' "${cc_sl_env} a"
cc_expect "GH_TOKEN in another job's step is cannot-inspect" 2 sltoken2 "step env name"
cc_make slnoif "${cc_ids_ok}" m_del "^    if: github.event_name == 'push'$"
cc_expect "scheduled-liveness without its job-level if fails" 1 slnoif "allows skipped for 'scheduled-liveness'"
cc_make slneeds "a b check test-hooks-macos test-hooks-bash32"
cc_expect "scheduled-liveness missing from needs fails" 1 slneeds "job 'scheduled-liveness' is not in ci-complete needs"
cc_mut slallow 2 "removing the scheduled-liveness allowance is cannot-inspect" m_sub 's/ or [.]key == "scheduled-liveness"//'

# ---- 陰性（違反＝1）: needs・許容の対 ----
cc_make missing "a check test-hooks-macos test-hooks-bash32"
cc_expect "a job missing from needs fails and is named" 1 missing "job 'b' is not in ci-complete needs"
cc_make extra "${cc_ids_ok} ghost"
cc_expect "a needs entry without a job fails" 1 extra "needs 'ghost' but no such job"
cc_make dup "${cc_ids_ok} b"
cc_expect "a duplicated needs entry fails" 1 dup "more than once"

CC_JOBS="${cc_jobs_default}
  c:
    if: github.event_name == 'pull_request'
    runs-on: ubuntu-latest
    steps:
      - run: echo c" cc_make condnoallow "${cc_ids_ok} c"
cc_expect "a conditional job without a skipped allowance fails" 1 condnoallow "conditional job 'c'"

CC_JOBS="${cc_jobs_default}
  c:
    \"if\": github.event_name == 'pull_request'
    runs-on: ubuntu-latest
    steps:
      - run: echo c" cc_make quotedif "${cc_ids_ok} c"
cc_expect "a double-quoted if key is seen as a conditional job" 1 quotedif "conditional job 'c'"

CC_JOBS="${cc_jobs_default}
  c:
    'if': github.event_name == 'pull_request'
    runs-on: ubuntu-latest
    steps:
      - run: echo c" cc_make quotedif1 "${cc_ids_ok} c"
cc_expect "a single-quoted if key is seen as a conditional job" 1 quotedif1 "conditional job 'c'"

CC_JOBS="${cc_jobs_default}
  c:
      if: github.event_name == 'pull_request'
      runs-on: ubuntu-latest
      steps:
        - run: echo c" cc_make indent2x6 "${cc_ids_ok} c"
cc_expect "2-space job ids with 6-space properties still see the job-level if" 1 indent2x6 "conditional job 'c'"

# 許容のあるジョブの if が無い（skipped の素通し）
CC_JOBS="$(printf '%s\n' "${cc_jobs_default}" | awk '/^  test-hooks-macos:$/ { skip = 1 } skip && /^    if:/ { skip = 0; next } { print }')" cc_make allowuncond "${cc_ids_ok}"
cc_expect "an allowance for a job without a job-level if fails" 1 allowuncond "allows skipped for 'test-hooks-macos'"

# ---- 検査不能（2）: jobs の後の列 0 の行（隠れたジョブ）----
# jobs の中で複数行のスカラー・フロー形式を開き、列 0 の継続行で閉じると、YAML は後ろのジョブを jobs に残すが、
# 最上位のキーと読むと jobs の読みが止まって後ろのジョブが見えなくなる。jobs は最後の最上位のキーに限り、後ろの列 0 の行は 2 にする。
# 外す最上位のキー（name・permissions・concurrency）ごとに、閉じ方の 3 形（二重引用符・単一引用符・フロー形式）を流す。
cc_hidden_hdr() {
  # $1 = 外す最上位のキー。ほかのキーは持つ雛形（cc_jobs_default は concurrency を持たないため足す）。
  local k
  for k in name on permissions concurrency; do
    [ "${k}" = "$1" ] && continue
    case "${k}" in
      name) echo "name: CI" ;;
      on) printf 'on:\n  push:\n' ;;
      permissions) printf 'permissions:\n  contents: read\n' ;;
      concurrency) printf 'concurrency:\n  group: g\n' ;;
    esac
  done
}
cc_hidden_body='jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: echo a'
for cc_k in name permissions concurrency; do
  for cc_shape in dq sq flow; do
    case "${cc_shape}" in
      dq) cc_open="    x: \"y"; cc_close="${cc_k}: z\"" ;;
      sq) cc_open="    x: 'y"; cc_close="${cc_k}: z'" ;;
      flow) cc_open="    x: {A: b,"; cc_close="${cc_k}: z}" ;;
    esac
    CC_JOBS="$(cc_hidden_hdr "${cc_k}")
${cc_hidden_body}
${cc_open}
${cc_close}
  b:
    runs-on: ubuntu-latest
    steps:
      - run: echo b
  test-hooks-macos:
    if: github.event_name == 'pull_request'
    runs-on: macos-latest
    steps:
      - run: echo m
  test-hooks-bash32:
    if: github.event_name == 'pull_request'
    runs-on: macos-latest
    steps:
      - run: echo n" cc_make "hidden-${cc_k}-${cc_shape}" "${cc_ids_ok}"
    cc_expect "a column-0 ${cc_k} line closing a ${cc_shape} scalar inside jobs is cannot-inspect" 2 "hidden-${cc_k}-${cc_shape}" "unclosed"
  done
done
# 陽性対照: jobs の後の列 0 のコメントだけなら結果を変えない。
cc_make jobstail "${cc_ids_ok}" m_append '# a trailing column-0 comment after jobs'
cc_expect "a column-0 comment after jobs passes" 0 jobstail "all covered"
# jobs の後の最上位のキー（コメント以外の列 0 の行）は 2。
cc_make jobstail2 "${cc_ids_ok}" m_append 'permissions: {}'
cc_expect "a top-level key after jobs is cannot-inspect" 2 jobstail2 "top-level line after jobs"
# if のキーの大文字小文字（name・continue-on-error と同じく小文字にして見る）。
CC_JOBS="${cc_jobs_default}
  c:
    If: github.event_name == 'pull_request'
    runs-on: ubuntu-latest
    steps:
      - run: echo c" cc_make upperif "${cc_ids_ok} c"
cc_expect "an upper-case If key is seen as a conditional job" 1 upperif "conditional job 'c'"

# ---- 検査不能（2）: 複数行の引用符の文字列・フロー形式（awk と YAML の読みのずれ）----
# 引用符の文字列が複数行にわたると、継続行がジョブ ID・キー・コメントに見える（偽のジョブ ID で実ジョブの continue-on-error を隠す・
# 継続行の `#"` が閉じ引用符になり偽の ci-complete の行が別のジョブのキーになる）。値が引用符・括弧で始まり同じ行で閉じない行は、すべて 2 にする。
CC_FRAG="unclosed quoted scalar" cc_mut lineq1 2 "a double-quoted value that does not close on its line is cannot-inspect" m_after '^  a:$' '    concurrency: "g'
# v8: 継続行がジョブ ID と同じ幅の偽の ID（実ジョブの大文字小文字違い）で、後ろの実ジョブの continue-on-error が隠れる。
CC_JOBS="${cc_jobs_default}
  x:
    concurrency: \"g
  B:
      z: y\"
    continue-on-error: true
  c:
    runs-on: ubuntu-latest" cc_make fakeid "${cc_ids_ok} x c"
cc_expect "a fake job id inside a multi-line string (case variant of a real job) is cannot-inspect" 2 fakeid "unclosed quoted scalar"
# v4: 文字列の中の `    #"` は YAML では閉じ引用符。偽の ci-complete の行が別のジョブのキーになる。
CC_JOBS="${cc_jobs_default}
  evil:
    concurrency: \"g
    #\"
    runs-on: ubuntu-latest" cc_make fakehash "${cc_ids_ok} evil"
cc_expect "a closing quote on a comment-looking continuation line is cannot-inspect" 2 fakehash "unclosed quoted scalar"
# v1: 最上位の単一引用符が次の行の `jobs: #'` で閉じる（列 0）。
cc_wf_raw v1 "name: CI
on:
  push:
concurrency: 'x
jobs: #'
  a:
    runs-on: ubuntu-latest"
cc_expect "a top-level single-quoted value closed on the next line is cannot-inspect" 2 v1 "unclosed quoted scalar"
CC_FRAG='unclosed quoted scalar' cc_mut lineq2 2 "a single-quoted value that does not close on its line is cannot-inspect" m_after '^  a:$' "    concurrency: 'g"
CC_FRAG='unclosed or unsupported flow value' cc_mut lineq3 2 "an unclosed flow sequence is cannot-inspect" m_after '^  a:$' '    needs: [x,'
CC_FRAG='unclosed or unsupported flow value' cc_mut lineq4 2 "an unclosed flow mapping is cannot-inspect" m_after '^  a:$' '    env: {A: b,'
CC_FRAG='unsupported text after quoted scalar' cc_mut lineq5 2 "text after a closed quoted value is cannot-inspect" m_after '^  a:$' '    concurrency: "g" x'
CC_FRAG='unclosed or unsupported flow value' cc_mut lineq6 2 "a quoted item in a flow value is cannot-inspect" m_after '^  a:$' '    needs: ["x"]'
CC_FRAG='unclosed quoted scalar' cc_mut lineq7 2 "an unclosed quoted list item is cannot-inspect" m_after '^  a:$' '    needs:
      - "x'
CC_FRAG='unsupported anchor or tag' cc_mut lineq8 2 "an anchor before a value is cannot-inspect" m_after '^  a:$' '    concurrency: &x "g'
CC_FRAG='unsupported block scalar header' cc_mut lineq9 2 "a malformed block scalar header is cannot-inspect" m_after '^  a:$' '    concurrency: |x'
# ジョブ ID・needs の項目の重複は大文字小文字を区別しない。
CC_JOBS="${cc_jobs_default}
  lint:
    runs-on: ubuntu-latest
  LINT:
    runs-on: ubuntu-latest" cc_make dupcase "${cc_ids_ok} lint LINT"
cc_expect "job ids that differ only in case are cannot-inspect" 2 dupcase "duplicate job id"
cc_make dupneeds "${cc_ids_ok} B"
cc_expect "needs entries that differ only in case are flagged as duplicates" 1 dupneeds "more than once"
# 陽性対照: ブロックスカラーの中の引用符・# ・ジョブ ID 風の行・[ は検査の対象外。
CC_JOBS="${cc_jobs_default}
  blk:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo \"unclosed
          echo 'unclosed
          # not a comment of yaml but part of the block
          BLK2:
            x: [a,
          #\"
      - run: >-
          \"folded {
      - run: |2 # trailing comment on the header
            \"indented [
      - run: |+
          'keep" cc_make blkok "${cc_ids_ok} blk"
cc_expect "quotes, hashes, id-like lines and brackets inside block scalars pass" 0 blkok "all covered"
# 陽性対照: 同じ行で閉じる引用符・フロー形式の値。
CC_JOBS="${cc_jobs_default}
  closed:
    name: \"closed job\"
    runs-on: ubuntu-latest
    needs: [a, b] # trailing comment
    steps:
      - run: echo a
      - run: [a, b]
      - run: \"it's\"
      - run: 'say \"hi\"'
      - run: \"esc \\\" quote\"
      - run: 'it''s'
      - name: \"x\" # c" cc_make closedok "${cc_ids_ok} closed"
cc_expect "quoted and flow values that close on their line pass" 0 closedok "all covered"

# 最上位の run-name（main の取り込みで ci.yml に入った。表示名だけでシェルにも判定にも関わらない）。
cc_mut runname 0 "a top-level run-name passes" m_after '^name: CI$' 'run-name: ${{ github.event_name }}'
cc_expect "a valid top-level run-name passes" 0 runname "all covered"
CC_FRAG='unsupported top-level key' cc_mut runnamecase 2 "a differently cased Run-Name key is cannot-inspect" m_after '^name: CI$' 'Run-Name: x'
cc_expect "a Run-Name key is rejected by name" 2 runnamecase "unsupported top-level key"
CC_FRAG='unsupported top-level key' cc_mut runnameus 2 "a run_name key is cannot-inspect" m_after '^name: CI$' 'run_name: x'
cc_expect "a run_name key is rejected by name" 2 runnameus "unsupported top-level key"
CC_FRAG='duplicate top-level key' cc_mut runnamedup 2 "a duplicated run-name is cannot-inspect" m_after '^name: CI$' 'run-name: a
run-name: b'
cc_expect "a duplicated run-name is rejected by name" 2 runnamedup "duplicate top-level key"
# 回帰: main の取り込みで消えた pr-title の許容の 1 行を jq に戻した形は正規形から外れる。
cc_mut oldprtitle 2 "the old pr-title allowance line put back in the jq filter is cannot-inspect" m_before '^ *or [(][(][.]key == "test-hooks-macos"' '              or (.key == "pr-title" and .value.result == "skipped" and $ev != "pull_request")'
cc_expect "the old pr-title allowance is rejected as a differing canonical form" 2 oldprtitle "ci-complete differs from the accepted form"

# ---- 検査不能（2）: 構造 ----
cc_wf_raw nocomplete "${cc_jobs_default}"
cc_expect "a missing ci-complete fails" 1 nocomplete "ci-complete job is missing"
cc_wf_raw nojobs 'name: CI
on:
  push:
permissions:
  contents: read'
cc_expect "a workflow without jobs is cannot-inspect" 2 nojobs "no jobs section"
cc_expect "a missing file is cannot-inspect" 2 "${cc_dir}/does-not-exist.yml" "workflow file is not readable"

cc_mut noalways 2 "a missing job-level always() is cannot-inspect (was 1 before the canonical form)" m_del '^    if: always()$'
cc_mut ifcond 2 "a job-level if that can be false is cannot-inspect" m_sub 's/^    if: always()$/    if: github.ref == "refs\/heads\/main"/'
cc_mut ifexpr 2 "a job-level if written as \${{ always() }} is cannot-inspect (not canonical)" m_sub 's/^    if: always()$/    if: ${{ always() }}/'
cc_mut flowneeds 2 "flow-form needs is cannot-inspect (was 0 before the canonical form)" m_sub 's/^    needs:$/    needs: [a, b, test-hooks-macos, test-hooks-bash32]/;/^      - [a-z0-9-]*$/d'
cc_make badneeds "${cc_ids_ok}" m_sub 's/^    needs:$/    needs: ${{ fromJSON(x) }}/;/^      - [a-z0-9-]*$/d'
cc_expect "an uninterpretable needs form is cannot-inspect" 2 badneeds "ci-complete differs from the accepted form"
CC_FRAG='bad needs entry' cc_mut needsindent 2 "needs entries at different indents are cannot-inspect" m_sub 's/^      - b$/        - b/'

CC_JOBS="${cc_jobs_default}
  a:
    runs-on: ubuntu-latest" cc_make dupjob "${cc_ids_ok}"
cc_expect "a duplicated job id is cannot-inspect" 2 dupjob "duplicate job id"
CC_JOBS="${cc_jobs_default}
  \"new-job\":
    runs-on: ubuntu-latest" cc_make quotedjob "${cc_ids_ok}"
cc_expect "a quoted job id is cannot-inspect" 2 quotedjob "unsupported job key line"
CC_JOBS="${cc_jobs_default}
  new-job: &job
    runs-on: ubuntu-latest" cc_make anchorjob "${cc_ids_ok}"
cc_expect "an anchored job definition is cannot-inspect" 2 anchorjob "unsupported anchor or tag"
CC_JOBS="${cc_jobs_default}
  c:
    runs-on: ubuntu-latest
    <<: *job" cc_make badprop "${cc_ids_ok} c"
cc_expect "an unsupported job property line is cannot-inspect" 2 badprop "unsupported job property line"
m_cc_indent() { awk '/^  [A-Za-z0-9_-]+:/ { on = ($0 ~ /^  ci-complete:/); print; next } on { match($0, /^ */); printf "%s%s\n", substr($0, 1, RLENGTH) substr($0, 1, RLENGTH), substr($0, RLENGTH + 1); next } { print }'; }
cc_make ccindent2x "${cc_ids_ok}" m_cc_indent
cc_expect "a ci-complete body with doubled relative indentation differs from the accepted form" 2 ccindent2x "ci-complete differs from the accepted form"
# ファイル全体のインデントを 2 倍にした形。`- ` の幅は変わらないため、step のキーが項目の列より深くなり、最初の原因は steps の列の崩れ（ジョブ ID の位置ではない）。
cc_make indent4all "${cc_ids_ok}" m_all_indent
cc_expect "a workflow with every indentation doubled is cannot-inspect (step keys deeper than the item column)" 2 indent4all "continuation line after a plain step value"
cc_tab="$(printf '\t')"
cc_make tabbed "${cc_ids_ok}" m_in ci-complete '^    runs-on:' "    runs-on:${cc_tab}gha-light-public"
cc_expect "a tab inside a ci-complete line is cannot-inspect" 2 tabbed "tab in ci-complete"
cc_make tabtrail "${cc_ids_ok}" m_sub "s/^    if: always()\$/&${cc_tab}/"
cc_expect "a trailing tab in ci-complete is cannot-inspect (not normalized away)" 2 tabtrail "tab in ci-complete"
CC_FRAG="tab in ci-complete" cc_mut tabrun 2 "a TAB inside a comment line within the ci-complete run block is cannot-inspect" m_after '^ *to_entries$' "          # a${cc_tab}b"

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
    runs-on: ubuntu-latest'
cc_expect "a second jobs key is cannot-inspect" 2 topjobs2 "top-level line after jobs"

# ---- 検査不能（2）: Codex の P1・レビュー指摘の形 ----
# P1（223 行）: run 全体の制御で集約を迂回する
cc_mut p1exit 2 "P1: exit 0 before the aggregation is cannot-inspect" m_before 'echo "[$][{]RESULTS' '          exit 0'
cc_mut p1exitafter 2 "P1: a trailing exit 0 is cannot-inspect" m_append '          exit 0'
cc_mut p1return 2 "P1: a leading true || exit is cannot-inspect" m_before 'echo "[$][{]RESULTS' '          true && exit'
# P1（222 行）/ レビュー指摘 中（283 行）: 入力の再代入・env の重複
cc_mut p1reassign 2 "P1: RESULTS reassigned before the jq is cannot-inspect" m_before 'echo "[$][{]RESULTS' "          RESULTS='{}'"
cc_mut p1reassign2 2 "P1: export RESULTS reassigned is cannot-inspect" m_before 'echo "[$][{]RESULTS' "          export RESULTS='{}'"
cc_mut bbdupenv 2 "review: a duplicate RESULTS env key is cannot-inspect" m_after '^          RESULTS:' "          RESULTS: '{}'"
cc_mut bbenvother 2 "review: RESULTS bound to something other than toJSON(needs) is cannot-inspect (was 1)" m_sub 's/RESULTS: ${{ toJSON(needs) }}/RESULTS: ${{ toJSON(github) }}/'
cc_mut bbenvlit 2 "review: RESULTS bound to a literal is cannot-inspect" m_sub "s/RESULTS: \${{ toJSON(needs) }}/RESULTS: '{}'/"
cc_mut bbnoenv 2 "review: a missing RESULTS env is cannot-inspect" m_del '^          RESULTS:'
cc_mut bbevent 2 "an EVENT_NAME env that is changed is cannot-inspect" m_sub '/^  ci-complete:/,$ s/EVENT_NAME: ${{ github.event_name }}/EVENT_NAME: push/'
# 注: check ジョブの fixture が先に現れるため、ci-complete への変異は ci-complete だけにある行（RESULTS・ステップ名）を目印にする
cc_mut bbextraenv 2 "an extra env key is cannot-inspect" m_after '^          RESULTS:' '          BASH_ENV: /dev/null'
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
cc_mut echoallow 2 "an extra echo line in the run is cannot-inspect" m_before 'echo "[$][{]RESULTS' "          echo '(.key == \"test-hooks-macos\" and .value.result == \"skipped\")'"
cc_mut jqcomment 2 "a jq comment line ending in a backslash inside the filter is cannot-inspect" m_after '^ *to_entries$' '            # x \'
cc_mut runcomment 2 "a comment line in the run body is cannot-inspect" m_before 'echo "[$][{]RESULTS' '          # comment'
cc_mut filtersuccess 2 "a filter that also accepts failure is cannot-inspect" m_sub 's/and $ev == "pull_request")$/and $ev == "pull_request") or .value.result == "failure"/'
cc_mut filterall 2 "a skipped allowance for all jobs is cannot-inspect" m_sub 's/^\( *\)\.value\.result == "success"$/\1.value.result == "success" or .value.result == "skipped"/'
cc_mut negated 2 "a negated allowance is cannot-inspect" m_sub 's/or ((.key == "test-hooks-macos" or/or ((.key != "test-hooks-macos" or/'
cc_mut notnot 2 "a filter without the final | not is cannot-inspect" m_sub 's/^\( *\)) | not))$/\1))/'
cc_mut lenzero 2 "a filter with length == 1 is cannot-inspect" m_sub "s/| length == 0'/| length == 1'/"
cc_mut extrastep 2 "a second step is cannot-inspect" m_append '      - run: true'
cc_mut stepif 2 "a step-level if is cannot-inspect (was 0 for always())" m_after '^      - name: 全ジョブ結果の検証' '        if: always()'
cc_mut stepiffalse 2 "a step-level if that can be false is cannot-inspect" m_after '^      - name: 全ジョブ結果の検証' '        if: false'
cc_mut stepcoe 2 "a step continue-on-error: true is cannot-inspect" m_after '^      - name: 全ジョブ結果の検証' '        continue-on-error: true'
cc_mut stepcoefalse 2 "a step continue-on-error: false is cannot-inspect (was 0)" m_after '^      - name: 全ジョブ結果の検証' '        continue-on-error: false'
cc_mut jobcoe 2 "a job continue-on-error: true is cannot-inspect" m_after '^    timeout-minutes:' '    continue-on-error: true'
cc_mut stepshell 2 "a step shell: key is cannot-inspect" m_after '^        run: [|]$' '        shell: sh'
cc_mut steptimeout 2 "a step timeout-minutes is cannot-inspect" m_after '^      - name: 全ジョブ結果の検証' '        timeout-minutes: 1'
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
CC_FRAG='unsupported anchor or tag' cc_mut anchor 2 "a YAML anchor in ci-complete is cannot-inspect" m_sub 's/^    permissions: {}$/    permissions: \&p {}/'
cc_mut quotedkey 2 "a quoted key in ci-complete is cannot-inspect" m_sub 's/^    if: always()$/    "if": always()/'
cc_mut runfolded 2 "a folded run (>) is cannot-inspect" m_sub 's/^        run: |$/        run: >/'
cc_mut runflow 2 "an inline run is cannot-inspect" m_sub "s/^        run: |\$/        run: echo ok/"
cc_mut stepname 2 "a changed step name is cannot-inspect" m_sub '/^  ci-complete:/,$ s/^      - name: .*$/      - name: x/'

# ---- 検査不能（2）: 改行の読みのずれ（awk は LF だけで行を分ける。YAML は CR・NEL・LS・PS も改行と読む）----
# 文字は $'...' で作る（このファイルに生の制御文字を書かない）。位置は 4 つ: jobs のコメント行・ジョブ ID の行末のコメント・
# ci-complete の中のコメント行・ci-complete の run の中のコメント行。
for cn in cr nel ls ps bom c0 del ff vt; do
  case "${cn}" in
    cr) ch=$'\r' ;;
    nel) ch=$'\302\205' ;;
    ls) ch=$'\342\200\250' ;;
    ps) ch=$'\342\200\251' ;;
    bom) ch=$'\357\273\277' ;;
    c0) ch=$'\001' ;;
    del) ch=$'\177' ;;
    ff) ch=$'\f' ;;
    vt) ch=$'\v' ;;
  esac
  CC_FRAG="control character or line separator" cc_mut "nl-${cn}-jobs" 2 "${cn} inside a comment line under jobs is cannot-inspect" m_after '^jobs:$' "  # c${ch}x"
  CC_FRAG="control character or line separator" cc_mut "nl-${cn}-jobid" 2 "${cn} inside a trailing comment of a job id is cannot-inspect" m_sub "s/^  b:\$/  b: # c${ch}x/"
  CC_FRAG="control character or line separator" cc_mut "nl-${cn}-cc" 2 "${cn} inside a comment line of ci-complete is cannot-inspect" m_before '^    steps:$' "    # c${ch}x"
  CC_FRAG="control character or line separator" cc_mut "nl-${cn}-run" 2 "${cn} inside a comment line in the ci-complete run is cannot-inspect" m_after '^ *to_entries$' "            # c${ch}x"
done
cc_make nl-nul "${cc_ids_ok}"
printf '# a\000b\n' >> "${cc_dir}/nl-nul.yml"
cc_expect "a NUL byte is cannot-inspect" 2 nl-nul "control character or line separator"
cc_make nl-tab-ok "${cc_ids_ok}" m_after '^jobs:$' "  # c${cc_tab}x"
cc_expect "a TAB inside a comment line passes" 0 nl-tab-ok "all covered"
cc_make nl-utf8-ok "${cc_ids_ok}" m_after '^jobs:$' '  # 日本語のコメント'
cc_expect "a UTF-8 comment passes" 0 nl-utf8-ok "all covered"

# ---- 検査不能（2）: 他のジョブの name が ci-complete と同名（同名の check run で required を迂回する）----
cc_name() { # <名前> <期待> <ケース名> <b に足す行（改行可）> [期待する断片（2 のとき必須）]
  cc_make "$1" "${cc_ids_ok}" m_after '^  b:$' "$4"
  if [ "$2" -eq 0 ]; then cc_expect "$3" 0 "$1" "all covered"; else cc_expect "$3" "$2" "$1" "${5:?fragment required}"; fi
}
cc_col="job name collides"
cc_unsup="unsupported job name"
cc_name nm1 2 "another job named ci-complete is cannot-inspect" '    name: ci-complete' "${cc_col}"
cc_name nm2 2 "another job named \"ci-complete\" is cannot-inspect" '    name: "ci-complete"' "${cc_col}"
cc_name nm3 2 "another job named 'ci-complete' is cannot-inspect" "    name: 'ci-complete'" "${cc_col}"
cc_name nm4 2 "a name with a trailing comment is cannot-inspect" '    name: ci-complete # x' "${cc_col}"
cc_name nm5 2 "a quoted name with a trailing comment is cannot-inspect" '    name: "ci-complete" # x' "${cc_col}"
cc_name nm6 2 "a name in another case is cannot-inspect" '    name: CI-Complete' "${cc_col}"
# 引用符なしの ~ と null（大文字小文字を問わない）の name は、ci.yml の中のジョブでも解けない形として 2
cc_name nl_c1 2 "an unquoted name: ~ in another job is cannot-inspect" '    name: ~' "unsupported job name"
cc_name nl_c2 2 "an unquoted name: null in another job is cannot-inspect" '    name: null' "unsupported job name"
cc_name nl_c3 2 "an unquoted name: NULL with a comment in another job is cannot-inspect" '    name: NULL # x' "unsupported job name"
cc_name nl_c4 0 "a quoted name: \"~\" in another job is a string and passes" '    name: "~"' "all covered"
cc_name nm7 2 "a quoted name key is cannot-inspect" '    "name": ci-complete' "${cc_col}"
cc_name nm8 2 "an escape inside a double-quoted name is cannot-inspect" '    name: "ci\x2dcomplete"' "${cc_unsup}"
cc_name nm9 2 "a block scalar name is cannot-inspect" '    name: |-' "${cc_unsup}"
cc_name nm10 2 "an empty name is cannot-inspect" '    name:' "${cc_unsup}"
cc_name nm11 2 "an anchored name is cannot-inspect" '    name: &n ci-complete' "unsupported anchor or tag"
cc_name nm12 2 "a tagged name is cannot-inspect" '    name: !!str ci-complete' "unsupported anchor or tag"
cc_name nm13 0 "a different quoted name passes" '    name: "Commit title (Conventional Commits)"'
# ci.yml の中の別のジョブが pr-title.yml のジョブと同じ check 名を出す形（#6241 の 4 番目。ci-complete と同名の形は上の nm1〜nm6 と idcase が見る）
cc_pcol="has the same check name as the PR title check"
cc_name nm26 2 "another job in ci.yml with the PR title check name is cannot-inspect" '    name: "PR title (Conventional Commits)"' "${cc_pcol}"
cc_name nm27 2 "the PR title check name in another case is cannot-inspect" '    name: pr TITLE (conventional commits)' "${cc_pcol}"
cc_name nm28 2 "the PR title check name with extra spaces is cannot-inspect" "    name: 'PR  title   (Conventional Commits)'" "${cc_pcol}"
cc_name nm29 2 "the PR title check name with a trailing comment is cannot-inspect" '    name: PR title (Conventional Commits) # x' "${cc_pcol}"
cc_name nm30 0 "a name that only starts with the PR title check name passes" '    name: PR title (Conventional Commits) extra'
cc_name nm14 0 "a name that only starts with ci-complete passes" '    name: ci-complete-x'
cc_name nm15 2 "an expression name is cannot-inspect" '    name: ${{ matrix.x }}' "${cc_unsup}"
cc_name nm16 2 "a name built from a matrix value is cannot-inspect" '    name: build (${{ matrix.os }})' "${cc_unsup}"
cc_name nm17 2 "a name with an expression in a trailing comment is cannot-inspect" '    name: "x" # ${{ y }}' "${cc_unsup}"
cc_name nm18 2 "a comment-only name value is cannot-inspect" '    name: # c' "${cc_unsup}"
cc_name nm19 2 "a comment-only name followed by a deeper ci-complete line is cannot-inspect" '    name: # c
        ci-complete' "${cc_unsup}"
cc_name nm20 2 "a hash-start name value is cannot-inspect" '    name: #ci-complete' "${cc_unsup}"
cc_name nm21 2 "a plain name continued on a deeper line is cannot-inspect" '    name: foo
        ci-complete' "${cc_unsup}"
cc_name nm22 0 "a deeper comment line after the name is not a continuation and passes" '    name: foo
        # a comment
    timeout-minutes: 3'
cc_name nm23 2 "a job key NAME in another case is seen as name" '    NAME: ci-complete' "${cc_col}"
cc_name nm24 2 "a quoted Name key is seen as name" '    "Name": '"'ci-complete'" "${cc_col}"
cc_name nm25 2 "a Name key in another case with an expression is cannot-inspect" '    Name: ${{ matrix.x }}' "${cc_unsup}"
# ジョブ単位の continue-on-error（値・式を問わず 2）。ステップ単位は下の「ステップ・ジョブ単位の continue-on-error・defaults・shell・if」の節で 2 にする。
cc_coe="job-level continue-on-error"
cc_name coe1 2 "a job-level continue-on-error: true in another job is cannot-inspect" '    continue-on-error: true' "${cc_coe}"
cc_name coe2 2 "a job-level continue-on-error: false in another job is cannot-inspect" '    continue-on-error: false' "${cc_coe}"
cc_name coe3 2 "a job-level continue-on-error with an expression is cannot-inspect" '    continue-on-error: ${{ matrix.x }}' "${cc_coe}"
cc_name coe4 2 "a quoted continue-on-error key is cannot-inspect" '    "continue-on-error": true' "${cc_coe}"
cc_name coe5 2 "a continue-on-error key in another case is cannot-inspect" '    Continue-On-Error: true' "${cc_coe}"
cc_make coe6 "${cc_ids_ok}" m_after '^      - run: echo a$' '        continue-on-error: true'
cc_expect "a step-level continue-on-error in another job is cannot-inspect" 2 coe6 "step-level continue-on-error"
CC_JOBS="${cc_jobs_default}
  CI-Complete:
    runs-on: ubuntu-latest" cc_make idcase "${cc_ids_ok}"
cc_expect "a job id that differs from ci-complete only in case is cannot-inspect" 2 idcase "job id collides"
CC_JOBS="${cc_jobs_default}
  Ci-complete:
    runs-on: ubuntu-latest" cc_make idcase2 "${cc_ids_ok} Ci-complete"
cc_expect "a mixed-case ci-complete job id with needs is cannot-inspect" 2 idcase2 "job id collides"

# ---- check の outputs.macos の定義と changes のステップ（(c)）----
# 定義を書き換えると macOS の 2 ジョブの skipped が常に許容されるため、正規形との不一致は 2（TASK-6・#6241）。
cc_co="check job outputs differ"
cc_cs="check job changes step differs"
cc_one="exactly one step with 'id: changes'"
cc_make co_comment "${cc_ids_ok}" m_sub 's/^\(      macos: .*\)$/\1 # trailing comment/'
cc_expect "a trailing comment on the outputs.macos line passes" 0 co_comment "all covered"
cc_make co_comment2 "${cc_ids_ok}" m_before '^        id: changes$' '        # a comment line in the step'
cc_expect "a comment line inside the changes step passes" 0 co_comment2 "all covered"
cc_make co_lit1 "${cc_ids_ok}" m_sub 's/^      macos: .*$/      macos: "false"/'
cc_expect "outputs.macos defined as the literal \"false\" is cannot-inspect" 2 co_lit1 "${cc_co}"
cc_make co_lit2 "${cc_ids_ok}" m_sub 's/^      macos: .*$/      macos: false/'
cc_expect "outputs.macos defined as a bare false is cannot-inspect" 2 co_lit2 "${cc_co}"
cc_make co_ref "${cc_ids_ok}" m_sub 's/steps[.]changes[.]outputs/steps.other.outputs/'
cc_expect "outputs.macos referring to another step id is cannot-inspect" 2 co_ref "${cc_co}"
cc_make co_extra "${cc_ids_ok}" m_after '^      macos: ' '      other: x'
cc_expect "an extra outputs key is cannot-inspect" 2 co_extra "${cc_co}"
cc_make co_flow "${cc_ids_ok}" m_sub 's/^    outputs:$/    outputs: {macos: x}/'
cc_expect "a flow-style outputs is cannot-inspect" 2 co_flow "${cc_co}"
cc_make co_none "${cc_ids_ok}" m_del '^    outputs:$/,/^      macos:'
cc_expect "a check job without outputs is cannot-inspect" 2 co_none "${cc_co}"
cc_make cs_id "${cc_ids_ok}" m_sub 's/^        id: changes$/        id: other/'
cc_expect "renaming the changes step id is cannot-inspect" 2 cs_id "${cc_one}"
cc_make cs_idq "${cc_ids_ok}" m_sub 's/^        id: changes$/        id: "changes"/'
cc_expect "a quoted changes step id is cannot-inspect" 2 cs_idq "unsupported check step id"
cc_make cs_dup "${cc_ids_ok}" m_after '^        id: changes$' '        id: changes'
cc_expect "two id: changes lines in one step is cannot-inspect" 2 cs_dup "duplicate step key"
cc_make cs_dup2 "${cc_ids_ok}" m_after '^        run: scripts/ci-changes.sh' '      - id: changes
        run: echo x'
cc_expect "two steps with id: changes is cannot-inspect" 2 cs_dup2 "${cc_one}"
cc_make cs_run "${cc_ids_ok}" m_sub 's|run: scripts/ci-changes.sh|run: true; scripts/ci-changes.sh|'
cc_expect "rewriting the run of the changes step is cannot-inspect" 2 cs_run "${cc_cs}"
cc_make cs_if "${cc_ids_ok}" m_after '^        id: changes$' '        if: false'
cc_expect "adding an if to the changes step is cannot-inspect" 2 cs_if "${cc_cs}"
cc_make cs_env "${cc_ids_ok}" m_after '^          BASE_REF: ' '          BASH_ENV: x'
cc_expect "adding an env entry that is not in the accepted list to the changes step is cannot-inspect" 2 cs_env "not in the accepted list"
cc_make cs_env2 "${cc_ids_ok}" m_after '^          BASE_REF: ' '          HEAD_SHA: x'
cc_expect "adding an accepted env name to the changes step differs from the accepted form" 2 cs_env2 "${cc_cs}"
cc_make cs_block "${cc_ids_ok}" m_sub 's|^        run: scripts/ci-changes.sh.*$|        run: \|\
          scripts/ci-changes.sh >> "${GITHUB_OUTPUT}"|'
cc_expect "a block scalar run in the changes step is cannot-inspect" 2 cs_block "${cc_cs}"
# 行の走査で見える範囲に限る（`id: changes` の数・outputs・steps のキー・steps の項目の形）。見えない形・別のキーの形は 2。
cc_ik="unsupported check"
cc_make ck_key1 "${cc_ids_ok}" m_sub 's/^    outputs:$/    "outputs":/'
cc_expect "a quoted outputs key is cannot-inspect" 2 ck_key1 "${cc_ik} job key form"
cc_make ck_key2 "${cc_ids_ok}" m_sub 's/^    outputs:$/    Outputs:/'
cc_expect "a differently cased Outputs key is cannot-inspect" 2 ck_key2 "${cc_ik} job key form"
cc_make ck_key3 "${cc_ids_ok}" m_sub 's/^    outputs:$/    outputs :/'
cc_expect "an outputs key with a space before the colon is cannot-inspect" 2 ck_key3 "${cc_ik} job key form"
m_chk() { RE="$1" TXT="$2" awk '/^  [A-Za-z0-9_-]+:/ { on = ($0 ~ /^  check:/) } on && $0 ~ ENVIRON["RE"] { print ENVIRON["TXT"]; next } { print }'; }
cc_make ck_key4 "${cc_ids_ok}" m_chk '^    steps:$' "    'steps':"
cc_expect "a single-quoted steps key is cannot-inspect" 2 ck_key4 "${cc_ik} job key form"
cc_make ck_key5 "${cc_ids_ok}" m_chk '^    steps:$' '    STEPS:'
cc_expect "a differently cased STEPS key is cannot-inspect" 2 ck_key5 "${cc_ik} job key form"
cc_make ck_item1 "${cc_ids_ok}" m_after '^        run: scripts/ci-changes.sh' '      -
        id: changes'
cc_expect "a dash-only step item is cannot-inspect" 2 ck_item1 "${cc_ik} step item"
cc_make ck_item2 "${cc_ids_ok}" m_after '^        run: scripts/ci-changes.sh' '      - {id: changes}'
cc_expect "a flow-mapping step item is cannot-inspect" 2 ck_item2 "${cc_ik} step item"
cc_make ck_item3 "${cc_ids_ok}" m_after '^        run: scripts/ci-changes.sh' '      - *x'
cc_expect "an alias step item is cannot-inspect" 2 ck_item3 "${cc_ik} step item"
cc_make ck_item4 "${cc_ids_ok}" m_after '^        run: scripts/ci-changes.sh' '      - &x
        id: changes'
cc_expect "an anchored step item is cannot-inspect" 2 ck_item4 "unsupported anchor or tag"
cc_make ck_item5 "${cc_ids_ok}" m_after '^        run: scripts/ci-changes.sh' '      - !!map
        id: changes'
cc_expect "a tagged step item is cannot-inspect" 2 ck_item5 "unsupported anchor or tag"
cc_make ck_id1 "${cc_ids_ok}" m_after '^        run: scripts/ci-changes.sh' '      - id: "changes"
        run: echo x'
cc_expect "another step with a quoted id changes is cannot-inspect" 2 ck_id1 "unsupported check step id"
cc_make ck_id2 "${cc_ids_ok}" m_after '^        run: scripts/ci-changes.sh' '      - id: Changes
        run: echo x'
cc_expect "another step with a differently cased id Changes is cannot-inspect" 2 ck_id2 "${cc_one}"
cc_make ck_id3 "${cc_ids_ok}" m_after '^        run: scripts/ci-changes.sh' '      - "id": changes
        run: echo x'
cc_expect "another step with a quoted id key is cannot-inspect" 2 ck_id3 "unsupported check step item"
cc_make ck_id4 "${cc_ids_ok}" m_after '^        run: scripts/ci-changes.sh' '      - Id: changes
        run: echo x'
cc_expect "another step with a differently cased Id key is cannot-inspect" 2 ck_id4 "${cc_one}"
# steps の項目は素の `key:` の形だけを認める許可リスト方式。外れる形は id が見えないため 2（監査の指摘の形を含む）。
cc_odd=" " # 奇数幅のインデントの行（editorconfig の 2 の倍数の規則に当たらないよう、行頭の外で足す）
cc_si="unsupported check step item"
cc_sid="unsupported check step id"
cc_ck() { # <名前> <ケース名> <期待する断片> <changes のステップの後に足す行（改行可）>
  cc_make "$1" "${cc_ids_ok}" m_after '^        run: scripts/ci-changes.sh' "$4"
  cc_expect "$2" 2 "$1" "$3"
}
cc_ck al_a1 "a comment with a quote after the dash is cannot-inspect" "${cc_si}" "      - # it's a comment
${cc_odd}        id: changes"
cc_ck al_a2 "a comment after the dash is cannot-inspect" "${cc_si}" "      - # a comment
${cc_odd}        id: changes"
cc_ck al_b1 "an id whose value is on the next line is cannot-inspect" "${cc_sid}" "      - id:
          changes"
cc_ck al_b2 "an id with an alias value is cannot-inspect" "${cc_sid}" '      - id: *alias'
cc_ck al_b3 "an id with an escaped double-quoted value is cannot-inspect" "${cc_sid}" '      - id: "\x63hanges"'
cc_ck al_b4 "a double-quoted key with an escape is cannot-inspect" "${cc_si}" '      - "i\x64": changes'
cc_ck al_c1 "a merge key after the dash is cannot-inspect" "${cc_si}" '      - <<: *a'
cc_ck al_c2 "a merge key in the key column is cannot-inspect" "${cc_si}" '      - name: x
        <<: *a'
cc_ck al_d1 "a flow sequence item is cannot-inspect" "${cc_si}" '      - [id, changes]'
cc_ck al_d2 "a complex key item is cannot-inspect" "unsupported complex key" '      - ? id
        : changes'
cc_ck al_d3 "a literal block scalar item is cannot-inspect" "${cc_si}" '      - |
        id: changes'
cc_ck al_d4 "a folded block scalar item is cannot-inspect" "${cc_si}" '      - >
        id: changes'
cc_ck al_d5 "a nested sequence item is cannot-inspect" "${cc_si}" '      - - id: changes'
cc_ck al_d6 "an anchor followed by id: changes is cannot-inspect" "${cc_si}" '      - &x id: changes'
cc_ck al_d7 "a quoted key in the key column is cannot-inspect" "${cc_si}" '      - name: x
        "id": changes'
cc_ck al_d8 "a tab after the dash is cannot-inspect" "tab in check job" "      -${cc_tab}id: changes"
cc_ck al_d9 "a line between the dash and the key column is cannot-inspect" "${cc_si}" "      - name: x
${cc_odd}      id: changes"
cc_ck al_e1 "an id: changes without a space after the colon is cannot-inspect" "${cc_si}" '      - id:changes'
cc_fw=$'\343\200\200' # 全角の空白（U+3000）。ファイルに生で書かず、バイトで組み立てる
cc_ck al_e2 "a full-width space after the colon is cannot-inspect" "${cc_si}" "      - id:${cc_fw}changes"
cc_ck al_e3 "a full-width space at the end of the id value is cannot-inspect" "${cc_sid}" "      - id: changes${cc_fw}"
cc_ck al_e4 "a full-width space at the start of the line is cannot-inspect" "top-level line" "${cc_fw}      - id: changes"
cc_ck al_e5 "a full-width space after the indent is cannot-inspect" "${cc_si}" "      ${cc_fw}- id: changes"
cc_ck al_e6 "an id value with a stray quote is cannot-inspect" "${cc_sid}" "      - id: changes'"
cc_ck al_e7 "an id: changes with a trailing comment in a second step is cannot-inspect" "${cc_one}" '      - id: changes # x'
cc_make al_e8 "${cc_ids_ok}" m_sub 's/^        id: changes$/        id: changes # x/'
cc_expect "an id: changes with a trailing comment in the canonical step passes" 0 al_e8 "all covered"
cc_make al_e9 "${cc_ids_ok}" m_before '^      - name: Detect hook-related changes$' '      # a comment line between steps'
cc_expect "a comment line between steps passes" 0 al_e9 "all covered"
cc_make ck_id5 "${cc_ids_ok}" m_after '^        run: scripts/ci-changes.sh' '      - id: changes-other
        run: echo x'
cc_expect "another step with a different id that starts with changes passes" 0 ck_id5 "all covered"
CC_JOBS="$(printf '%s\n' "${cc_jobs_default}" | awk '/^  check:/ { skip = 1; next } skip && /^  [A-Za-z0-9_-]+:/ { skip = 0 } !skip { print }')" cc_make nocheck "a b test-hooks-macos test-hooks-bash32"
cc_expect "a workflow without the check job is cannot-inspect" 2 nocheck "${cc_one}"

# ---- ステップ・ジョブ単位の continue-on-error・defaults・shell・if（#6241 の 2 番目）----
# ci-complete 以外の全ジョブの steps を読む。continue-on-error・shell・defaults は値によらず 2、`if:` は（ジョブ ID・step の name・式）の許可リストだけを認める
# （許可リストは script の allow_if。cache の保存の 2 step）。steps の項目・キーの列は素の `key:` の形だけを認め、引用符付き・フロー形式・アンカー・別名は 2。
# 既存の違反と不能の分け方（ジョブ単位の continue-on-error は 2）に合わせ、すべて 2（検査不能）にする。
m_first() { RE="$1" TXT="$2" awk '!d && $0 ~ ENVIRON["RE"] { print ENVIRON["TXT"]; d = 1; next } { print }'; }
cc_if="github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache.outputs.cache-hit != 'true'"
cc_stk="step-level"
cc_if_f="$(printf '%s' "${cc_if}" | sed "s/true'\$/false'/")"
cc_sti="unsupported step item"
cc_up() { printf '%s' "$1" | tr '[:lower:]' '[:upper:]'; }
cc_stl() { # <ID> <キー> <値> <通常の形の断片>: 非 check ジョブ a の step にキーを足す 6 つの形
  local id="$1" k="$2" v="$3" frag="$4" ku
  ku="$(cc_up "${k}")"
  CC_FRAG="${frag}" cc_mut "${id}_p" 2 "a step-level ${k} in another job is cannot-inspect" m_after '^      - run: echo a$' "        ${k}: ${v}"
  cc_expect "the fragment for a plain step-level ${k}" 2 "${id}_p" "${frag}"
  CC_FRAG="${frag}" cc_mut "${id}_u" 2 "an upper-case ${ku} step key in another job is cannot-inspect" m_after '^      - run: echo a$' "        ${ku}: ${v}"
  cc_expect "the fragment for an upper-case step-level ${ku}" 2 "${id}_u" "${frag}"
  CC_FRAG="${cc_sti}" cc_mut "${id}_q" 2 "a double-quoted \"${k}\" step key is cannot-inspect" m_after '^      - run: echo a$' "        \"${k}\": ${v}"
  cc_expect "the fragment for a quoted step-level ${k}" 2 "${id}_q" "${cc_sti}"
  CC_FRAG="${cc_sti}" cc_mut "${id}_f" 2 "a flow-style step with ${k} is cannot-inspect" m_after '^      - run: echo a$' "      - {name: x, ${k}: ${v}}"
  cc_expect "the fragment for a flow-style step-level ${k}" 2 "${id}_f" "${cc_sti}"
  CC_FRAG="${cc_sti}" cc_mut "${id}_a" 2 "an anchored key ${k} in a step is cannot-inspect" m_after '^      - run: echo a$' "      - &x ${k}: ${v}"
  cc_expect "the fragment for an anchored step-level ${k}" 2 "${id}_a" "${cc_sti}"
  CC_FRAG="${frag}" cc_mut "${id}_i" 2 "a step-level ${k} as the first key of an item is cannot-inspect" m_after '^      - run: echo a$' "      - ${k}: ${v}"
  cc_expect "the fragment for an item-leading step-level ${k}" 2 "${id}_i" "${frag}"
  # check ジョブの step（`id: changes` の step とは別の step を足す）でも同じ
  cc_make "${id}_c" "${cc_ids_ok}" m_after '^        run: scripts/ci-changes.sh' "      - ${k}: ${v}"
  cc_expect "a step-level ${k} in the check job is cannot-inspect" 2 "${id}_c" "${frag}"
}
cc_stl st_coe continue-on-error true "${cc_stk} continue-on-error"
cc_stl st_coe_f continue-on-error false "${cc_stk} continue-on-error"
cc_stl st_sh shell bash "${cc_stk} shell"
cc_stl st_df defaults '{}' "${cc_stk} defaults"
cc_stl st_wd working-directory 'x/' "${cc_stk} working-directory"
cc_stl st_if if "always()" "step-level if"
# ジョブ単位のキー名の許可リスト（job_ok。今の ci.yml の ci-complete 以外のジョブが使う 8 つ。outputs は check のジョブだけ）と、runs-on・permissions の値の照合。
cc_jk() { # <ID> <ケース名> <ジョブ a に足す行（改行可）>
  CC_FRAG="unsupported job key name" cc_mut "$1" 2 "$2" m_after '^  a:$' "$3"
  cc_expect "the fragment for: $2" 2 "$1" "unsupported job key name"
}
cc_jk jk_1 "a job-level services is cannot-inspect" "    services:
      db:
        image: x"
cc_jk jk_2 "a job-level container is cannot-inspect" "    container: x"
cc_jk jk_3 "a job-level strategy is cannot-inspect" "    strategy:
      matrix:
        os: [a]"
cc_jk jk_4 "a job-level env is cannot-inspect" "    env:
      A: b"
cc_jk jk_5 "an unknown job-level key is cannot-inspect" "    foo: x"
cc_jk jk_6 "a job-level concurrency is cannot-inspect" "    concurrency: x"
cc_jk jk_7 "a differently cased Services key is cannot-inspect" "    Services: {}"
cc_jk jk_8 "a quoted services key is cannot-inspect" '    "services": {}'
cc_jk jk_9 "an outputs key in a job other than check is cannot-inspect" "    outputs:
      x: y"
cc_make jk_c "${cc_ids_ok}" m_after '^  check:$' '    services: {}'
cc_expect "a job-level services in the check job is cannot-inspect" 2 jk_c "unsupported job key name"
cc_mut jk_ok 0 "needs, timeout-minutes and permissions keys in another job pass" m_after '^  a:$' '    timeout-minutes: 5
    permissions: {}'
cc_make runs_a "${cc_ids_ok}" m_in test-hooks-bash32 '^    runs-on:' '    runs-on: ubuntu-latest'
cc_expect "test-hooks-bash32 on ubuntu-latest is cannot-inspect" 2 runs_a "unsupported runs-on"
cc_make runs_b "${cc_ids_ok}" m_in check '^    runs-on:' '    runs-on: macos-latest'
cc_expect "check on macos-latest is cannot-inspect" 2 runs_b "unsupported runs-on"
cc_make runs_c "${cc_ids_ok}" m_in a '^    runs-on:' '    runs-on: self-hosted'
cc_expect "an unlisted job on a self-hosted runner is cannot-inspect" 2 runs_c "unsupported runs-on"
cc_make runs_d "${cc_ids_ok}" m_in check '^    runs-on:' '    runs-on: [ubuntu-latest]'
cc_expect "a flow-style runs-on is cannot-inspect" 2 runs_d "unsupported runs-on"
cc_make runs_e "${cc_ids_ok}" m_in check '^    runs-on:' '    runs-on: ${{ matrix.os }}'
cc_expect "an expression runs-on is cannot-inspect" 2 runs_e "unsupported runs-on"
cc_make runs_f "${cc_ids_ok}" m_in check '^    runs-on:' '    runs-on: "ubuntu-latest"'
cc_expect "a quoted runs-on value is cannot-inspect" 2 runs_f "unsupported runs-on"
cc_make runs_g "${cc_ids_ok}" m_in check '^    runs-on:' '    runs-on:
      ubuntu-latest'
cc_expect "a runs-on whose value is on the next line is cannot-inspect" 2 runs_g "unsupported runs-on"
cc_make runs_h "${cc_ids_ok}" m_in check '^    runs-on:' '    runs-on: ubuntu-latest
      - self-hosted'
cc_expect "a runs-on value followed by a deeper line is cannot-inspect" 2 runs_h "unsupported job property value"
cc_make runs_i "${cc_ids_ok}" m_in check '^    runs-on:' '    runs-on: ubuntu-latest # a comment'
cc_expect "a runs-on value with a trailing comment passes" 0 runs_i "all covered"
cc_make runs_j "${cc_ids_ok}" m_in a '^    runs-on:' '    "runs-on": self-hosted'
cc_expect "a quoted runs-on key with a self-hosted value is cannot-inspect" 2 runs_j "unsupported runs-on"
cc_make perm_a "${cc_ids_ok}" m_after '^  a:$' '    permissions:
      checks: write'
cc_expect "a job-level permissions block is cannot-inspect" 2 perm_a "unsupported job permissions"
cc_make perm_b "${cc_ids_ok}" m_after '^  a:$' '    permissions: write-all'
cc_expect "a job-level permissions write-all is cannot-inspect" 2 perm_b "unsupported job permissions"
cc_make perm_c "${cc_ids_ok}" m_after '^  a:$' '    permissions: {} # none'
cc_expect "a job-level permissions {} with a trailing comment passes" 0 perm_c "all covered"
# 最上位の permissions は必須（基底の fixture は実物と同じ `contents: read` を持つ）。置き換え・削除は m_perm（TXT が空なら削除）。
m_perm() { TXT="$1" awk '/^permissions:/ { if (ENVIRON["TXT"] != "") print ENVIRON["TXT"]; skip = 1; next } skip && /^[ ]/ { next } { skip = 0; print }'; }
cc_make perm_d "${cc_ids_ok}" m_perm 'permissions:
  contents: read'
cc_expect "a top-level permissions contents: read passes" 0 perm_d "all covered"
cc_make perm_e "${cc_ids_ok}" m_perm 'permissions:
  contents: write'
cc_expect "a top-level permissions contents: write is cannot-inspect" 2 perm_e "top-level permissions"
cc_make perm_f "${cc_ids_ok}" m_perm 'permissions:
  contents: read
  checks: write'
cc_expect "a top-level permissions with an extra entry is cannot-inspect" 2 perm_f "top-level permissions"
cc_make perm_g "${cc_ids_ok}" m_perm 'permissions: write-all'
cc_expect "a top-level permissions write-all is cannot-inspect" 2 perm_g "top-level value"
cc_make perm_h "${cc_ids_ok}" m_perm 'permissions:'
cc_expect "a top-level permissions without entries is cannot-inspect" 2 perm_h "top-level permissions"
cc_make perm_i "${cc_ids_ok}" m_perm 'permissions:
  contents: read
  contents: read'
cc_expect "a top-level permissions with a duplicated entry is cannot-inspect" 2 perm_i "top-level permissions"
cc_make perm_j "${cc_ids_ok}" m_perm ''
cc_expect "a workflow without a top-level permissions is cannot-inspect" 2 perm_j "top-level permissions"
cc_make perm_k "${cc_ids_ok}" m_perm 'permissions: {}'
cc_expect "a top-level permissions {} is cannot-inspect" 2 perm_k "top-level value"
# runs-on: ID を変えたジョブ・足したジョブは ubuntu-latest だけ（needs は canon で @NEEDS@ に畳まれて固定されない）。値は ^[a-z0-9-]+$ の 1 語。
# test-hooks-bash32 のジョブ ID を bash32x に変える変異（ci-complete の jq の許可の ID は変えない）。runs は runs-on を ubuntu-latest に、noif は job 単位の if も消す。
m_rename() { awk '$0 == "  test-hooks-bash32:" { print "  bash32x:"; next } { print }'; }
m_rename_runs() { awk '/^  [A-Za-z0-9_-]+:/ { on = ($0 == "  test-hooks-bash32:") } on && /^    runs-on:/ { print "    runs-on: ubuntu-latest"; next } $0 == "  test-hooks-bash32:" { print "  bash32x:"; next } { print }'; }
m_rename_runs_noif() { awk '/^  [A-Za-z0-9_-]+:/ { on = ($0 == "  test-hooks-bash32:") } on && /^    if:/ { next } on && /^    runs-on:/ { print "    runs-on: ubuntu-latest"; next } $0 == "  test-hooks-bash32:" { print "  bash32x:"; next } { print }'; }
cc_make rn_a "${cc_ids_ok//test-hooks-bash32/bash32x}" m_rename
cc_expect "a renamed test-hooks-bash32 (bash32x) on macos-latest with the job-level if kept is cannot-inspect" 2 rn_a "unsupported runs-on"
cc_make rn_b "${cc_ids_ok//test-hooks-bash32/bash32x}" m_rename_runs
cc_expect "a renamed test-hooks-bash32 (bash32x) on ubuntu-latest with the job-level if kept is a violation (rc 1: no skipped allowance for bash32x)" 1 rn_b "conditional job 'bash32x'"
cc_make rn_c "${cc_ids_ok//test-hooks-bash32/bash32x}" m_rename_runs_noif
cc_expect "a renamed test-hooks-bash32 (bash32x) on ubuntu-latest with the job-level if removed is a violation (rc 1: an allowance for a job without an if)" 1 rn_c "allows skipped for 'test-hooks-bash32'"
cc_make rn_d "${cc_ids_ok} newjob" m_append '  newjob:
    runs-on: macos-latest
    steps:
      - run: echo n'
cc_expect "a new job on macos-latest is cannot-inspect" 2 rn_d "unsupported runs-on"
cc_make rn_e "${cc_ids_ok} newjob" m_append '  newjob:
    runs-on: ubuntu-latest
    steps:
      - run: echo n'
cc_expect "a new job on ubuntu-latest passes" 0 rn_e "all covered"
cc_make rn_f "${cc_ids_ok}" m_in check '^    runs-on:' '    runs-on: ubuntu-latest test-hooks|ubuntu-latest'
cc_expect "a runs-on value with spaces that spans two allowlist entries is cannot-inspect" 2 rn_f "unsupported runs-on"
# 軽量の job（secret-scan・ci-complete・pr-title）は単独の gha-light-public だけ（check は shellcheck が軽量ランナーのメモリ上限で落ちるため ubuntu-latest のまま）（Fandhe-AI/actions の docs/runner-policy.md §3。.claude/rules/github-actions.md の例外 3）。
# ubuntu-latest・self-hosted・配列・他のセルフホストのラベルは 2。許可リストに無いジョブ・他の既知のジョブは gha-light-public にできない。
cc_make lp_a "${cc_ids_ok}" m_in check '^    runs-on:' '    runs-on: gha-light-public'
cc_expect "check on gha-light-public is cannot-inspect (pinned to ubuntu-latest)" 2 lp_a "unsupported runs-on"
cc_make lp_b "${cc_ids_ok}" m_in check '^    runs-on:' '    runs-on: self-hosted'
cc_expect "check on self-hosted is cannot-inspect" 2 lp_b "unsupported runs-on"
cc_make lp_c "${cc_ids_ok}" m_in check '^    runs-on:' '    runs-on: [self-hosted, gha-light-public]'
cc_expect "check on [self-hosted, gha-light-public] is cannot-inspect" 2 lp_c "unsupported runs-on"
cc_make lp_d "${cc_ids_ok}" m_in check '^    runs-on:' '    runs-on: gha-light'
cc_expect "check on another self-hosted label (gha-light) is cannot-inspect" 2 lp_d "unsupported runs-on"
cc_make lp_e "${cc_ids_ok}" m_in a '^    runs-on:' '    runs-on: gha-light-public'
cc_expect "an unlisted job on gha-light-public is cannot-inspect" 2 lp_e "unsupported runs-on"
cc_make lp_f "${cc_ids_ok}" m_in test-hooks-macos '^    runs-on:' '    runs-on: gha-light-public'
cc_expect "test-hooks-macos on gha-light-public is cannot-inspect" 2 lp_f "unsupported runs-on"
cc_make lp_g "${cc_ids_ok} newjob" m_append '  newjob:
    runs-on: gha-light-public
    steps:
      - run: echo n'
cc_expect "a new job on gha-light-public is cannot-inspect" 2 lp_g "unsupported runs-on"
cc_make lp_pt "${cc_ids_ok} pr-title" m_append '  pr-title:
    runs-on: gha-light-public
    steps:
      - run: echo p'
cc_expect "a pr-title job in ci.yml on gha-light-public is cannot-inspect (only pr-title.yml is pinned by canon_p)" 2 lp_pt "unsupported runs-on"
cc_make lp_h "${cc_ids_ok} secret-scan" m_append '  secret-scan:
    runs-on: gha-light-public
    steps:
      - run: echo s'
cc_expect "secret-scan on gha-light-public passes" 0 lp_h "all covered"
cc_make lp_i "${cc_ids_ok} secret-scan" m_append '  secret-scan:
    runs-on: ubuntu-latest
    steps:
      - run: echo s'
cc_expect "secret-scan back on ubuntu-latest is cannot-inspect" 2 lp_i "unsupported runs-on"
cc_make lp_j "${cc_ids_ok} secret-scan" m_append '  secret-scan:
    runs-on: [self-hosted, gha-light-public]
    steps:
      - run: echo s'
cc_expect "secret-scan on [self-hosted, gha-light-public] is cannot-inspect" 2 lp_j "unsupported runs-on"
cc_make lp_k "${cc_ids_ok}" m_in ci-complete '^    runs-on:' '    runs-on: ubuntu-latest'
cc_expect "ci-complete back on ubuntu-latest is cannot-inspect" 2 lp_k "ci-complete differs from the accepted form"
cc_make lp_l "${cc_ids_ok}" m_in ci-complete '^    runs-on:' '    runs-on: [self-hosted, gha-light-public]'
cc_expect "ci-complete on [self-hosted, gha-light-public] is cannot-inspect" 2 lp_l "ci-complete differs from the accepted form"
cc_make lp_m "${cc_ids_ok}" m_in ci-complete '^    runs-on:' '    runs-on: self-hosted'
cc_expect "ci-complete on self-hosted is cannot-inspect" 2 lp_m "ci-complete differs from the accepted form"
# 他のファイルへ処理を移す uses（2）。`名前@sha` の 3 組の完全一致は通る。
CC_FRAG='unsupported step uses' cc_mut us_l 2 "a local action uses in another job is cannot-inspect" m_after '^      - run: echo a$' '      - uses: ./.github/actions/x'
cc_expect "the fragment for a local action uses" 2 us_l "unsupported step uses"
CC_FRAG='unsupported step uses' cc_mut us_d 2 "a docker uses in another job is cannot-inspect" m_after '^      - run: echo a$' '      - uses: docker://alpine:3'
cc_expect "the fragment for a docker uses" 2 us_d "unsupported step uses"
CC_FRAG='unsupported step uses' cc_mut us_q 2 "a quoted uses value is cannot-inspect" m_after '^      - run: echo a$' '      - uses: "actions/checkout@v7"'
cc_expect "the fragment for a quoted uses" 2 us_q "unsupported step uses"
CC_FRAG='job-level uses' cc_mut us_e1 2 "a job-level quoted uses key is cannot-inspect" m_after '^  a:$' '    "uses": ./x.yml'
cc_expect "the fragment for a quoted job-level uses" 2 us_e1 "job-level uses"
CC_FRAG='job-level uses' cc_mut us_e2 2 "a job-level upper-case USES key is cannot-inspect" m_after '^  a:$' '    USES: ./x.yml'
cc_expect "the fragment for an upper-case job-level USES" 2 us_e2 "job-level uses"
CC_FRAG='unsupported step uses' cc_mut us_e3 2 "an empty step uses is cannot-inspect" m_after '^      - run: echo a$' '      - uses:'
cc_expect "the fragment for an empty step uses" 2 us_e3 "unsupported step uses"
CC_FRAG='unsupported step uses' cc_mut us_e4 2 "a step uses whose value is on the next line is cannot-inspect" m_after '^      - run: echo a$' '      - uses:
          actions/checkout@v7'
cc_expect "the fragment for a step uses on the next line" 2 us_e4 "unsupported step uses"
CC_FRAG='unsupported step uses' cc_mut us_e5 2 "a step uses with an expression is cannot-inspect" m_after '^      - run: echo a$' '      - uses: ${{ matrix.action }}'
cc_expect "the fragment for an expression step uses" 2 us_e5 "unsupported step uses"
CC_FRAG='unsupported step uses' cc_mut us_e6 2 "an external uses with a quote in the trailing comment is cannot-inspect (safe-side false positive)" m_after '^      - run: echo a$' "      - uses: actions/checkout@v7 # it's"
cc_expect "the fragment for a quoted trailing comment on uses" 2 us_e6 "unsupported step uses"
# uses の許可リスト（uses_ok の `名前@sha` の 3 組の完全一致）。path 付きの action・タグ・ブランチ・短い sha・大文字の sha・別の sha・許可リストに無い名前は 2。
cc_sha="3d3c42e5aac5ba805825da76410c181273ba90b1"
cc_sha2="55cc8345863c7cc4c66a329aec7e433d2d1c52a9"
cc_ul() { # <ID> <ケース名> <uses の値>
  CC_FRAG="unsupported step uses" cc_mut "$1" 2 "$2" m_after '^      - run: echo a$' "      - uses: $3"
  cc_expect "the fragment for: $2" 2 "$1" "unsupported step uses"
}
cc_ul ul_1 "a uses pointing at a composite action with a path in some repository is cannot-inspect" "owner/repo/.github/actions/x@${cc_sha}"
cc_ul ul_2 "a uses of an accepted action name with a tag ref is cannot-inspect" "actions/checkout@v7"
cc_ul ul_3 "a uses of an accepted action name with a branch ref is cannot-inspect" "actions/checkout@main"
cc_ul ul_4 "a uses of an accepted action name with a short sha is cannot-inspect" "actions/checkout@3d3c42e"
cc_ul ul_5 "a uses of an accepted action name with an upper-case sha is cannot-inspect" "actions/checkout@3D3C42E5AAC5BA805825DA76410C181273BA90B1"
cc_ul ul_6 "a uses of an action name that is not in the accepted list is cannot-inspect" "actions/upload-artifact@${cc_sha}"
cc_ul ul_7 "a uses of an accepted name with an extra path is cannot-inspect" "actions/cache/restore/sub@${cc_sha}"
cc_ul ul_8 "a uses with a 41-digit sha is cannot-inspect" "actions/checkout@${cc_sha}0"
cc_ul ul_10 "an accepted action name with another 40-digit sha is cannot-inspect" "actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
cc_ul ul_11 "an accepted cache name with the sha of the checkout is cannot-inspect" "actions/cache/restore@${cc_sha}"
cc_ul ul_12 "the checkout name with the sha of the cache is cannot-inspect" "actions/checkout@${cc_sha2}"
CC_FRAG='unsupported step uses' cc_mut ul_9 2 "two uses keys in one step are cannot-inspect" m_after '^      - run: echo a$' "      - uses: actions/checkout@${cc_sha}
        uses: actions/checkout@${cc_sha}"
cc_expect "the fragment for two uses keys" 2 ul_9 "unsupported step uses"
# with: の（action 名:入力キー）の許可リスト（with_ok。今の ci.yml にある組）。値は照合しない。
cc_wi() { # <ID> <ケース名> <期待> <断片> <step の行（8 空白のインデントのキーの行。改行可）>
  cc_make "$1" "${cc_ids_ok}" m_after '^      - run: echo a$' "      - name: w
$5"
  cc_expect "$2" "$3" "$1" "$4"
}
cc_wi wi_ok1 "an accepted checkout with persist-credentials and fetch-depth passes" 0 "all covered" "        uses: actions/checkout@${cc_sha}
        with:
          persist-credentials: false
          fetch-depth: 2"
cc_wi wi_ok2 "an accepted cache restore with block scalar values passes" 0 "all covered" "        uses: actions/cache/restore@${cc_sha2}
        with:
          path: |
            ~/.cargo/registry/index/
            target/
          key: k-\${{ hashFiles('Cargo.lock') }}
          restore-keys: |
            k-
            j-"
cc_wi wi_ok3 "a with before the uses of an accepted action passes" 0 "all covered" "        with:
          key: x
        uses: actions/cache/save@${cc_sha2}"
cc_wi wi_x1 "a checkout with a ref input is cannot-inspect" 2 "not in the accepted list" "        uses: actions/checkout@${cc_sha}
        with:
          ref: x"
cc_wi wi_x2 "a checkout with a repository input is cannot-inspect" 2 "not in the accepted list" "        uses: actions/checkout@${cc_sha}
        with:
          repository: x"
cc_wi wi_x3 "a checkout with a path input is cannot-inspect (the pair is not accepted)" 2 "not in the accepted list" "        uses: actions/checkout@${cc_sha}
        with:
          path: x"
cc_wi wi_x4 "a cache save with a restore-keys input is cannot-inspect (the pair is not accepted)" 2 "not in the accepted list" "        uses: actions/cache/save@${cc_sha2}
        with:
          restore-keys: x"
cc_wi wi_x5 "a with without a uses is cannot-inspect" 2 "not in the accepted list" "        with:
          path: x"
cc_wi wi_x6 "a quoted input key in a with is cannot-inspect" 2 "unsupported step with" "        uses: actions/checkout@${cc_sha}
        with:
          \"ref\": x"
cc_wi wi_x7 "a flow-style with is cannot-inspect" 2 "unsupported step with" "        uses: actions/checkout@${cc_sha}
        with: {ref: x}"
cc_wi wi_x8 "an anchored with is cannot-inspect" 2 "unsupported anchor or tag" "        uses: actions/checkout@${cc_sha}
        with: &w
          ref: x"
cc_wi wi_x9 "a merge key in a with is cannot-inspect" 2 "unsupported step with" "        uses: actions/checkout@${cc_sha}
        with:
          <<: *w"
cc_wi wi_x10 "a duplicated input in a with is cannot-inspect" 2 "duplicate step with input" "        uses: actions/checkout@${cc_sha}
        with:
          fetch-depth: 1
          fetch-depth: 2"
cc_wi wi_x11 "a plain value with a deeper continuation line in a with is cannot-inspect" 2 "unsupported step with" "        uses: actions/checkout@${cc_sha}
        with:
          fetch-depth: 1
            ref: x"
cc_wi wi_x12 "a block scalar with value on the with key is cannot-inspect" 2 "unsupported step with" "        uses: actions/checkout@${cc_sha}
        with: |
          ref: x"
cc_wi wi_x13 "an upper-case input key in a with is cannot-inspect" 2 "not in the accepted list" "        uses: actions/checkout@${cc_sha}
        with:
          Ref: x"
cc_wi wi_x14 "two with keys in one step are cannot-inspect" 2 "duplicate step with" "        uses: actions/checkout@${cc_sha}
        with:
          fetch-depth: 1
        with:
          ref: x"
cc_wi wi_x15 "an input key after a block scalar value is still checked" 2 "not in the accepted list" "        uses: actions/cache/restore@${cc_sha2}
        with:
          path: |
            target/
          ref: x"
cc_wi wi_x16 "an input less indented than the first input of a with is cannot-inspect" 2 "unsupported step with" "        uses: actions/checkout@${cc_sha}
        with:
          fetch-depth: 1
${cc_odd}        persist-credentials: false"
# step のキー名は env・id・if・name・run・uses・with の 7 つだけ（step_ok）。それ以外は 2。
CC_FRAG='unsupported step key' cc_mut sk_1 2 "an unknown step key foo is cannot-inspect" m_after '^      - run: echo a$' '        foo: x'
cc_expect "the fragment for an unknown step key" 2 sk_1 "unsupported step key"
CC_FRAG='unsupported step key' cc_mut sk_2 2 "a step-level timeout-minutes is cannot-inspect" m_after '^      - run: echo a$' '        timeout-minutes: 5'
cc_expect "the fragment for a step-level timeout-minutes" 2 sk_2 "unsupported step key"
cc_make sk_3 "${cc_ids_ok}" m_after '^        run: scripts/ci-changes.sh' '      - name: t
        timeout-minutes: 5
        run: echo t'
cc_expect "a step-level timeout-minutes in the check job is cannot-inspect" 2 sk_3 "unsupported step key"
# 通らない with を、次の step・ジョブのプロパティの行・ファイルの最後（END）・with が uses より前の形・`With:` に置く。
cc_make wf_1 "${cc_ids_ok}" m_after '^      - run: echo a$' "      - uses: actions/checkout@${cc_sha}
        with:
          ref: x
      - run: echo next"
cc_expect "a bad with followed by another step is cannot-inspect" 2 wf_1 "not in the accepted list"
cc_make wf_2 "${cc_ids_ok}" m_after '^      - run: echo a$' "      - uses: actions/checkout@${cc_sha}
        with:
          ref: x
    timeout-minutes: 5"
cc_expect "a bad with followed by a job property line is cannot-inspect" 2 wf_2 "not in the accepted list"
cc_make wf_3 "${cc_ids_ok} z" m_append "  z:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@${cc_sha}
        with:
          ref: x"
cc_expect "a bad with in the last step of the last job in the file is cannot-inspect" 2 wf_3 "not in the accepted list"
cc_wi wf_4 "a bad input in a with that comes before the uses is cannot-inspect" 2 "not in the accepted list" "        with:
          ref: x
        uses: actions/checkout@${cc_sha}"
cc_wi wf_5 "a bad input under a With key is cannot-inspect" 2 "not in the accepted list" "        uses: actions/checkout@${cc_sha}
        With:
          ref: x"
cc_make wi_c "${cc_ids_ok}" m_after '^        run: scripts/ci-changes.sh' "      - uses: actions/checkout@${cc_sha}
        with:
          ref: x"
cc_expect "a checkout with a ref input in the check job is cannot-inspect" 2 wi_c "not in the accepted list"
CC_FRAG='unsupported step uses' cc_mut us_u 2 "a differently cased Uses key with a local action is cannot-inspect" m_after '^      - run: echo a$' '      - Uses: ./x'
cc_expect "the fragment for a Uses key" 2 us_u "unsupported step uses"
CC_FRAG='unsupported step uses' cc_mut us_dd 2 "a parent-directory uses is cannot-inspect" m_after '^      - run: echo a$' '      - uses: ../x@v1'
cc_expect "the fragment for a parent-directory uses" 2 us_dd "unsupported step uses"
CC_FRAG='job-level uses' cc_mut us_j 2 "a job-level uses (reusable workflow) is cannot-inspect" m_after '^  a:$' '    uses: ./.github/workflows/x.yml'
cc_expect "the fragment for a job-level uses" 2 us_j "job-level uses"
cc_make us_c "${cc_ids_ok}" m_after '^        run: scripts/ci-changes.sh' '      - uses: ./x'
cc_expect "a local action uses in the check job is cannot-inspect" 2 us_c "unsupported step uses"
cc_make us_ok "${cc_ids_ok}" m_after '^      - run: echo a$' '      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1'
cc_expect "an external action uses with a trailing comment passes" 0 us_ok "all covered"
cc_make us_ok2 "${cc_ids_ok}" m_after '^      - run: echo a$' '      - uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9'
cc_expect "an external action with a path passes" 0 us_ok2 "all covered"
# steps の中のタブ（check のジョブと同じく 2）。
CC_FRAG='tab in steps' cc_mut tb_1 2 "a tab after the dash of a step in another job is cannot-inspect" m_after '^      - run: echo a$' "      -${cc_tab}name: x"
cc_expect "the fragment for a tab after the dash" 2 tb_1 "tab in steps"
CC_FRAG='tab in steps' cc_mut tb_2 2 "a tab after the colon of a step key is cannot-inspect" m_after '^      - run: echo a$' "        name:${cc_tab}x"
cc_expect "the fragment for a tab after the colon" 2 tb_2 "tab in steps"
# ステップ単位の env: のキー名は許可リスト（script の env_ok）で照合し、値は照合しない。
cc_ev() { # <ID> <ケース名> <期待> <断片> <step の env の本文（12 空白のインデントの行。改行可）>
  cc_make "$1" "${cc_ids_ok}" m_after '^      - run: echo a$' "      - name: e
        env:
$5
        run: echo e"
  cc_expect "$2" "$3" "$1" "$4"
}
cc_ev ev_ok1 "a step env with accepted names and any values passes" 0 "all covered" '          EVENT_NAME: ${{ github.event_name }}
          GIT_TERMINAL_PROMPT: "0"
          WORKSPACE: anything # a comment'
cc_ev ev_ok2 "an empty step env passes" 0 "all covered" '          # only a comment'
cc_make ev_end "${cc_ids_ok}" m_after '^      - run: echo a$' '      - name: e
        env:'
cc_expect "an empty step env at the end of a job does not leak into the next job" 0 ev_end "all covered"
CC_FRAG='unsupported step env' cc_mut ev_y2 2 "an env with a fromJSON expression is cannot-inspect" m_after '^      - run: echo a$' '      - env: ${{ fromJSON(needs.x.outputs.y) }}'
cc_expect "the fragment for a fromJSON step env" 2 ev_y2 "unsupported step env"
CC_FRAG='unsupported step env' cc_mut ev_y3 2 "an env with a literal block scalar is cannot-inspect" m_after '^      - run: echo a$' '      - env: |
          A: b'
cc_expect "the fragment for a literal block env" 2 ev_y3 "unsupported step env"
CC_FRAG='unsupported step env' cc_mut ev_y4 2 "an env with a folded block scalar is cannot-inspect" m_after '^      - run: echo a$' '      - env: >
          A: b'
cc_expect "the fragment for a folded block env" 2 ev_y4 "unsupported step env"
cc_ev ev_y5 "RESULTS is not in the accepted env names" 2 "not in the accepted list" '          RESULTS: x'
cc_ev ev_x1 "BASH_ENV in a step env is cannot-inspect" 2 "not in the accepted list" '          BASH_ENV: ./x.sh'
cc_ev ev_x2 "MAKEFLAGS in a step env is cannot-inspect" 2 "not in the accepted list" '          MAKEFLAGS: -i'
cc_ev ev_x3 "a lower-case key in a step env is cannot-inspect" 2 "unsupported step env" '          bash_env: x'
cc_ev ev_x4 "a quoted key in a step env is cannot-inspect" 2 "unsupported step env" '          "BASH_ENV": x'
cc_ev ev_x5 "a merge key in a step env is cannot-inspect" 2 "unsupported step env" '          <<: *x'
cc_ev ev_x6 "a duplicated accepted key in a step env is cannot-inspect" 2 "duplicate step env name" '          BASE_REF: a
          BASE_REF: b'
cc_ev ev_x7 "a value with a deeper continuation line in a step env is cannot-inspect" 2 "unsupported step env" '          BASE_REF: a
            BASH_ENV: x'
cc_ev ev_x8 "a block scalar value in a step env is cannot-inspect" 2 "unsupported step env" '          BASE_REF: |
            x'
cc_ev ev_x9 "a nested map in a step env is cannot-inspect" 2 "unsupported step env" '          BASE_REF:
            A: b'
cc_ev ev_x10 "an entry at a different indentation in a step env is cannot-inspect" 2 "unsupported step env" "          BASE_REF: a
${cc_odd}          EVENT_NAME: b"
cc_ev ev_x11 "an alias-like key in a step env is cannot-inspect" 2 "unsupported step env" '          *x : y'
cc_ev ev_x12 "an accepted name with a leading-digit-like bad name is cannot-inspect" 2 "unsupported step env" '          1BASE: x'
CC_FRAG='unsupported step env' cc_mut ev_f 2 "a flow-style step env is cannot-inspect" m_after '^      - run: echo a$' '      - env: {BASH_ENV: x}'
cc_expect "the fragment for a flow-style step env" 2 ev_f "unsupported step env"
CC_FRAG='unsupported anchor or tag' cc_mut ev_an 2 "an anchored step env is cannot-inspect" m_after '^      - run: echo a$' '      - env: &e
          A: b'
cc_expect "the fragment for an anchored step env" 2 ev_an "unsupported anchor or tag"
CC_FRAG='unsupported step env' cc_mut ev_al 2 "an alias step env is cannot-inspect" m_after '^      - run: echo a$' '      - env: *e'
cc_expect "the fragment for an alias step env" 2 ev_al "unsupported step env"
CC_FRAG='step env name is not in the accepted list' cc_mut ev_up 2 "a differently cased Env key with a bad name is cannot-inspect" m_after '^      - run: echo a$' '      - Env:
          BASH_ENV: x'
cc_expect "the fragment for an Env key" 2 ev_up "not in the accepted list"
cc_make ev_c "${cc_ids_ok}" m_after '^        run: scripts/ci-changes.sh' '      - name: e
        env:
          BASH_ENV: x
        run: echo e'
cc_expect "a bad step env name in the check job is cannot-inspect" 2 ev_c "not in the accepted list"
cc_make ev_n "${cc_ids_ok}" m_after '^      - run: echo a$' '      - name: e
        env:
          EVENT_NAME: a
        shell: bash
        run: echo e'
cc_expect "a key after a step env is still checked" 2 ev_n "step-level shell"
cc_mut ev_cc 2 "an extra step env entry in ci-complete is cannot-inspect" m_after '^ +RESULTS:' '          BASH_ENV: x'
cc_expect "an extra env entry in the ci-complete step differs from the accepted form" 2 ev_cc "ci-complete differs from the accepted form"
# ジョブ単位の defaults（値・形によらず 2）。トップレベルの defaults は最上位のキーの許可リストで 2。
cc_make jd_p "${cc_ids_ok}" m_after '^  a:$' '    defaults:
      run:
        shell: bash'
cc_expect "a job-level defaults in another job is cannot-inspect" 2 jd_p "job-level defaults"
cc_make jd_f "${cc_ids_ok}" m_after '^  a:$' '    defaults: {run: {shell: bash}}'
cc_expect "a flow-style job-level defaults is cannot-inspect" 2 jd_f "job-level defaults"
cc_make jd_q "${cc_ids_ok}" m_after '^  a:$' '    "defaults": {}'
cc_expect "a quoted job-level defaults key is cannot-inspect" 2 jd_q "job-level defaults"
cc_make jd_u "${cc_ids_ok}" m_after '^  a:$' '    Defaults: {}'
cc_expect "a differently cased job-level Defaults key is cannot-inspect" 2 jd_u "job-level defaults"
cc_make jd_c "${cc_ids_ok}" m_after '^  check:$' '    defaults:
      run:
        shell: bash'
cc_expect "a job-level defaults in the check job is cannot-inspect" 2 jd_c "job-level defaults"
cc_mut jd_cc 2 "a job-level defaults in ci-complete is cannot-inspect" m_after '^    if: always[(][)]$' '    defaults:
      run:
        shell: bash'
cc_expect "a job-level defaults in ci-complete differs from the accepted form" 2 jd_cc "ci-complete differs from the accepted form"
CC_FRAG='unsupported top-level key' cc_mut jd_top 2 "a top-level defaults is cannot-inspect" m_after '^name: CI$' 'defaults:
  run:
    shell: bash'
cc_expect "a top-level defaults is an unsupported top-level key" 2 jd_top "unsupported top-level key"
CC_FRAG='unsupported top-level key' cc_mut jd_topq 2 "a top-level defaults with a working-directory is cannot-inspect" m_after '^name: CI$' 'defaults:
  run:
    working-directory: /tmp'
cc_expect "a top-level defaults with a working-directory is an unsupported top-level key" 2 jd_topq "unsupported top-level key"
# ci-complete の step に足すと canon との不一致で 2。
for k in "continue-on-error: true" "shell: bash" "if: always()" "defaults: {}"; do
  kid="cck_${k%%:*}"
  cc_mut "${kid}" 2 "adding ${k%%:*} to the ci-complete step is cannot-inspect" m_after '^      - name: 全ジョブ結果の検証$' "        ${k}"
  cc_expect "adding ${k%%:*} to the ci-complete step differs from the accepted form" 2 "${kid}" "ci-complete differs from the accepted form"
done
# steps のキー自体を隠す形（steps ごと走査から外れるため 2）。
CC_FRAG='unsupported steps form' cc_mut hs_q 2 "a quoted steps key in another job is cannot-inspect" m_first '^    steps:$' '    "steps":'
cc_expect "the fragment for a quoted steps key" 2 hs_q "unsupported steps form"
CC_FRAG='unsupported steps form' cc_mut hs_u 2 "a differently cased Steps key in another job is cannot-inspect" m_first '^    steps:$' '    Steps:'
cc_expect "the fragment for a Steps key" 2 hs_u "unsupported steps form"
CC_FRAG='unsupported steps form' cc_mut hs_f 2 "a flow-style steps in another job is cannot-inspect" m_first '^    steps:$' '    steps: [{shell: bash, run: x}]'
cc_expect "the fragment for a flow-style steps" 2 hs_f "unsupported steps form"
CC_FRAG='unsupported steps form' cc_mut hs_al 2 "an alias steps in another job is cannot-inspect" m_first '^    steps:$' '    steps: *x'
cc_expect "the fragment for an alias steps" 2 hs_al "unsupported steps form"
CC_FRAG='unsupported steps form' cc_mut hs_sp 2 "a steps key with a space before the colon is cannot-inspect" m_first '^    steps:$' '    steps :'
cc_expect "the fragment for a spaced steps key" 2 hs_sp "unsupported steps form"
# ci-complete より後ろ（ファイルの最後）のジョブの最後の step の if も数える。
cc_make if_end "${cc_ids_ok} z" m_append '  z:
    runs-on: ubuntu-latest
    steps:
      - name: n
        if: always()'
cc_expect "an if in the last step of the last job in the file is cannot-inspect" 2 if_end "not in the accepted list"
# `if:` の許可リスト: 許可済みの組（build-test の cache の保存の 2 step と保存前の掃除の 1 step）は通り、他は 2。
cc_bt() { # <ID> <ケース名> <期待> <断片> <steps の本文（6 空白のインデントの行）>
  CC_JOBS="${cc_jobs_default}
  build-test:
    runs-on: ubuntu-latest
    steps:
$5" cc_make "$1" "${cc_ids_ok} build-test"
  cc_expect "$2" "$3" "$1" "$4"
}
# if を許す step は、name・式に加えて中身（run・uses・with の値まで）も正規形と完全一致で照合する（今の ci.yml の 3 種類だけ）。
cc_swap() { OLD="$1" NEW="$2" awk '{ i = index($0, ENVIRON["OLD"]); if (i) $0 = substr($0, 1, i - 1) ENVIRON["NEW"] substr($0, i + length(ENVIRON["OLD"])) } 1'; }
cc_save="      - name: Save cargo cache
        if: ${cc_if}
        uses: actions/cache/save@${cc_sha2}
        with:
          path: |
            ~/.cargo/registry/index/
            ~/.cargo/registry/cache/
            ~/.cargo/git/db/
            target/
          key: \${{ steps.cache.outputs.cache-primary-key }}"
cc_rm="      - name: Remove target/tmp before cache save
        if: ${cc_if}
        run: rm -rf target/tmp"
cc_bt if_ok1 "the accepted cache-save and remove steps in build-test pass" 0 "all covered" "${cc_save}
${cc_rm}"
cc_bt if_ok2 "an if before the name of an accepted step passes" 0 "all covered" "      - if: ${cc_if}
        name: Remove target/tmp before cache save
        run: rm -rf target/tmp"
cc_bt if_ok3 "a comment line between the keys of an accepted step passes" 0 "all covered" "      - name: Remove target/tmp before cache save
        # a comment line between keys
        if: ${cc_if}
        run: rm -rf target/tmp"
cc_bt if_ok4 "the accepted save step with its keys in another order passes" 0 "all covered" "      - uses: actions/cache/save@${cc_sha2}
        with:
          key: \${{ steps.cache.outputs.cache-primary-key }}
          path: |
            ~/.cargo/registry/index/
            ~/.cargo/registry/cache/
            ~/.cargo/git/db/
            target/
        name: Save cargo cache
        if: ${cc_if}"
# 署名（step の中身）の陰性。断片は固定する。
cc_sg="not in the accepted list"
cc_bt sg_1 "a make test step with an accepted name and if is cannot-inspect (the step content is not accepted)" 2 "${cc_sg}" "      - name: Save cargo cache
        if: ${cc_if}
        run: make test"
cc_bt sg_2 "the remove step with another run is cannot-inspect" 2 "${cc_sg}" "      - name: Remove target/tmp before cache save
        if: ${cc_if}
        run: rm -rf target/tmp2"
cc_bt sg_3 "the remove step with a block scalar run is cannot-inspect" 2 "${cc_sg}" "      - name: Remove target/tmp before cache save
        if: ${cc_if}
        run: |
          rm -rf target/tmp"
cc_bt sg_4 "the remove step with an extra env is cannot-inspect" 2 "${cc_sg}" "      - name: Remove target/tmp before cache save
        if: ${cc_if}
        env:
          WORKSPACE: x
        run: rm -rf target/tmp"
cc_bt sg_5 "the save step with an added run is cannot-inspect" 2 "${cc_sg}" "${cc_save}
        run: echo x"
cc_bt sg_6 "the save step with uses changed to cache/restore is cannot-inspect" 2 "${cc_sg}" "$(printf '%s\n' "${cc_save}" | sed 's|actions/cache/save@|actions/cache/restore@|')"
cc_bt sg_7 "the save step with another key value is cannot-inspect" 2 "${cc_sg}" "$(printf '%s\n' "${cc_save}" | sed 's|cache-primary-key|other-key|')"
cc_bt sg_8 "the save step with an extra path line is cannot-inspect" 2 "${cc_sg}" "$(printf '%s\n' "${cc_save}" | sed 's|^            target/$|            target/\
            ../x/|')"
cc_bt sg_9 "the save step with an added with input is cannot-inspect" 2 "${cc_sg}" "$(printf '%s\n' "${cc_save}")
          restore-keys: x"
cc_bt sg_10 "the save step with an id is cannot-inspect" 2 "${cc_sg}" "${cc_save}
        id: x"
cc_bt sg_11 "the save step with an env is cannot-inspect" 2 "${cc_sg}" "${cc_save}
        env:
          WORKSPACE: x"
cc_bt sg_12 "an accepted if on a step with a run in place of uses and with is cannot-inspect" 2 "${cc_sg}" "      - name: Save cargo cache
        if: ${cc_if}
        run: rm -rf target/tmp"
cc_bt sg_14 "the remove step with two run keys is cannot-inspect" 2 "duplicate step key" "      - name: Remove target/tmp before cache save
        if: ${cc_if}
        run: make test
        run: rm -rf target/tmp"
# build-test の保存前の workspace の掃除（利用者の決定。2026-12-28）。build-test だけで、run は 1 字も変えられない。
cc_clean="      - name: Clean workspace build outputs before cache save
        if: ${cc_if}
        run: cargo clean --workspace --locked --target-dir target"
cc_bt if_ok5 "the accepted workspace clean step in build-test passes" 0 "all covered" "${cc_clean}
${cc_save}
${cc_rm}"
cc_bt sg_15 "the workspace clean step without --workspace is cannot-inspect" 2 "${cc_sg}" "$(printf '%s\n' "${cc_clean}" | cc_swap "--workspace " "")"
CC_JOBS="${cc_jobs_default}
  lint:
    runs-on: ubuntu-latest
    steps:
${cc_clean}" cc_make sg_16 "${cc_ids_ok} lint"
cc_expect "the workspace clean step outside build-test is cannot-inspect" 2 sg_16 "${cc_sg}"
# 素の run・uses・id の値の後の継続行（YAML は値に畳む）は 2。継続行は `;` か英字で始める（`&`・`!` は別の検査で 2 になるため）。
cc_cont="continuation line after a plain step value"
cc_bt ct_1 "the remove step with a continuation line after its run is cannot-inspect" 2 "${cc_cont}" "      - name: Remove target/tmp before cache save
        if: ${cc_if}
        run: rm -rf target/tmp
          ; make test"
cc_bt ct_2 "an ordinary step with a continuation line after its run is cannot-inspect" 2 "${cc_cont}" "      - name: ordinary
        run: make test
          ; echo more"
cc_bt ct_3 "a continuation line after a uses value is cannot-inspect" 2 "${cc_cont}" "      - uses: actions/checkout@${cc_sha}
          more"
cc_bt ct_4 "a continuation line after an id value is cannot-inspect" 2 "${cc_cont}" "      - id: x
          more
        run: echo x"
cc_make ct_5 "${cc_ids_ok}" m_after '^        run: scripts/ci-changes.sh' '          ; echo more'
cc_expect "a continuation line after the run of the changes step is cannot-inspect" 2 ct_5 "${cc_cont}"
cc_bt ct_6 "a block scalar run followed by its body passes (the body is not a continuation)" 0 "all covered" "      - name: ordinary
        run: |
          make test
          echo more"
cc_bt ct_7 "two id keys in one step are cannot-inspect" 2 "duplicate step key" "      - id: x
        id: y
        run: echo x"
cc_bt ct_8 "a semicolon in a path line of the save step is cannot-inspect" 2 "separator" "$(printf '%s\n' "${cc_save}" | cc_swap "            target/" "            target/;x")"
cc_bt ct_9 "a semicolon in the key value of the save step is cannot-inspect" 2 "separator" "$(printf '%s\n' "${cc_save}" | cc_swap "cache-primary-key }}" "cache-primary-key }};x")"
cc_bt ct_11 "a semicolon in the run value of the remove step is cannot-inspect" 2 "separator" "      - name: Remove target/tmp before cache save
        if: ${cc_if}
        run: rm -rf target/tmp; make test"
cc_bt ct_12 "a blank line between a plain run and a deeper line is cannot-inspect" 2 "${cc_cont}" "      - name: ordinary
        run: make test

          ; echo more"
cc_bt ct_13 "a comment line between a plain run and a deeper line is cannot-inspect" 2 "${cc_cont}" "      - name: ordinary
        run: make test
        # note
          ; echo more"
cc_bt ct_14 "a deeper line after a double-quoted run value is cannot-inspect" 2 "${cc_cont}" "      - name: ordinary
        run: \"make test\"
          ; echo more"
cc_bt ct_15 "a caret in the run value of the remove step is cannot-inspect" 2 "separator" "      - name: Remove target/tmp before cache save
        if: ${cc_if}
        run: rm -rf target/tmp^x"
cc_bt ct_16 "a caret in the name of the remove step is cannot-inspect" 2 "separator" "      - name: Remove target/tmp before cache save^x
        if: ${cc_if}
        run: rm -rf target/tmp"
cc_bt ct_17 "a caret in the key value of the save step is cannot-inspect (the signature differs)" 2 "not in the accepted list" "$(printf '%s\n' "${cc_save}" | cc_swap "cache-primary-key }}" "cache-primary-key }}^x")"
cc_bt ct_10 "an env value deeper line is cannot-inspect" 2 "unsupported step env" "      - name: e
        env:
          BASE_REF: a
            more
        run: echo e"
# ---- build-test の step の env: debuginfo と incremental の 3 つは、名前と値の組を build-test に限って認める（D-2026-12-30-4 の (3)(a)） ----
cc_bl_dev='          CARGO_PROFILE_DEV_DEBUG: line-tables-only'
cc_bl_test='          CARGO_PROFILE_TEST_DEBUG: line-tables-only'
cc_bl_inc='          CARGO_INCREMENTAL: "0"'
cc_bl() { # <ID> <ケース名> <期待> <断片> <build-test の step の env の本文（10 空白のインデントの行）>
  cc_bt "$1" "$2" "$3" "$4" "      - name: e
        env:
$5
        run: echo e"
}
cc_bl bl_ok "the three build-lightening env entries in build-test pass" 0 "all covered" "${cc_bl_dev}
${cc_bl_test}
${cc_bl_inc}"
# 別のジョブでは、正しい値でも認めない。
cc_ev bl_j1 "CARGO_PROFILE_DEV_DEBUG outside build-test is cannot-inspect" 2 "not in the accepted list" "${cc_bl_dev}"
cc_ev bl_j2 "CARGO_PROFILE_TEST_DEBUG outside build-test is cannot-inspect" 2 "not in the accepted list" "${cc_bl_test}"
cc_ev bl_j3 "CARGO_INCREMENTAL outside build-test is cannot-inspect" 2 "not in the accepted list" "${cc_bl_inc}"
# 名前が build-test で始まる別のジョブ（ジョブ名の前方一致に弱めた検査を落とす）。
CC_JOBS="${cc_jobs_default}
  build-test-2:
    runs-on: ubuntu-latest
    steps:
      - name: e
        env:
${cc_bl_inc}
        run: echo e" cc_make bl_j4 "${cc_ids_ok} build-test-2"
cc_expect "CARGO_INCREMENTAL in a job whose name starts with build-test is cannot-inspect" 2 bl_j4 "not in the accepted list"
# 似た別の名前。
cc_bl bl_n1 "the release profile debug env is cannot-inspect" 2 "not in the accepted list" '          CARGO_PROFILE_RELEASE_DEBUG: line-tables-only'
cc_bl bl_n2 "a longer env name than the accepted one is cannot-inspect" 2 "not in the accepted list" '          CARGO_PROFILE_DEV_DEBUG_ASSERTIONS: "0"'
cc_bl bl_n3 "another test profile env is cannot-inspect" 2 "not in the accepted list" '          CARGO_PROFILE_TEST_OPT_LEVEL: "1"'
cc_bl bl_n4 "CARGO_BUILD_INCREMENTAL is cannot-inspect" 2 "not in the accepted list" '          CARGO_BUILD_INCREMENTAL: "0"'
cc_bl bl_n5 "RUSTFLAGS in build-test is cannot-inspect" 2 "not in the accepted list" '          RUSTFLAGS: -Awarnings'
# 別の値・別の書き方。
cc_bl bl_v1 "another DEV_DEBUG value is cannot-inspect" 2 "step env value" '          CARGO_PROFILE_DEV_DEBUG: full'
cc_bl bl_v2 "another TEST_DEBUG value is cannot-inspect" 2 "step env value" '          CARGO_PROFILE_TEST_DEBUG: "0"'
cc_bl bl_v3 "CARGO_INCREMENTAL enabled is cannot-inspect" 2 "step env value" '          CARGO_INCREMENTAL: "1"'
cc_bl bl_v4 "an unquoted CARGO_INCREMENTAL is cannot-inspect" 2 "step env value" '          CARGO_INCREMENTAL: 0'
cc_bl bl_v5 "an expression value is cannot-inspect" 2 "step env value" '          CARGO_PROFILE_DEV_DEBUG: ${{ github.head_ref }}'
cc_bl bl_v6 "an empty value is cannot-inspect" 2 "step env value" '          CARGO_PROFILE_DEV_DEBUG:'
cc_bl bl_v7 "a value with extra text is cannot-inspect" 2 "step env value" '          CARGO_PROFILE_DEV_DEBUG: line-tables-only x'
cc_bl bl_d1 "a duplicated build-lightening env is cannot-inspect" 2 "duplicate step env name" "${cc_bl_inc}
${cc_bl_inc}"
cc_bt sg_13 "the save step with a path block with a caret line is cannot-inspect" 2 "unsupported step with" "$(printf '%s\n' "${cc_save}" | sed 's|^            target/$|            ta^rget/|')"
cc_bt if_x1 "an accepted pair used twice in one job is cannot-inspect" 2 "not in the accepted list" "${cc_save}
${cc_save}"
cc_bt if_x2 "an accepted name with a one-character-different expression is cannot-inspect (the body is canonical)" 2 "not in the accepted list" "$(printf '%s\n' "${cc_save}" | cc_swap "${cc_if}" "${cc_if_f}")"
cc_bt if_x3 "an accepted expression wrapped in an expression is cannot-inspect (the body is canonical)" 2 "not in the accepted list" "$(printf '%s\n' "${cc_save}" | cc_swap "if: ${cc_if}" "if: \${{ ${cc_if} }}")"
cc_bt if_x4 "an accepted expression in double quotes is cannot-inspect (the body is canonical)" 2 "not in the accepted list" "$(printf '%s\n' "${cc_save}" | cc_swap "if: ${cc_if}" "if: \"${cc_if}\"")"
cc_bt if_x5 "an accepted expression with a trailing comment is cannot-inspect (the body is canonical)" 2 "not in the accepted list" "$(printf '%s\n' "${cc_save}" | cc_swap "if: ${cc_if}" "if: ${cc_if} # x")"
cc_bt if_x6 "an if with a continuation line is cannot-inspect" 2 "continuation line" "      - name: Save cargo cache
        if: ${cc_if}
          || true
        run: echo s"
cc_bt if_x7 "a name with a continuation line is cannot-inspect" 2 "continuation line" "      - name: Save cargo
          cache
        if: ${cc_if}
        run: echo s"
cc_bt if_x8 "an if without a name is cannot-inspect" 2 "without a plain name" "      - if: ${cc_if}
        run: echo s"
cc_bt if_x9 "two ifs in one step are cannot-inspect" 2 "duplicate step-level if" "      - name: Save cargo cache
        if: ${cc_if}
        if: ${cc_if}
        run: echo s"
cc_bt if_x10 "a different step name with an accepted expression is cannot-inspect (the body is canonical)" 2 "not in the accepted list" "$(printf '%s\n' "${cc_save}" | cc_swap "name: Save cargo cache" "name: Save the cargo cache")"
CC_JOBS="${cc_jobs_default}
  deps-audit:
    runs-on: ubuntu-latest
    steps:
${cc_save}" cc_make if_x12 "${cc_ids_ok} deps-audit"
cc_expect "the accepted pair in an unlisted job (deps-audit) is cannot-inspect" 2 if_x12 "not in the accepted list"
cc_bt if_x13 "a block scalar if is cannot-inspect" 2 "continuation line" "      - name: Save cargo cache
        if: |
          ${cc_if}
        run: echo s"
cc_bt if_x14 "a quoted name with an accepted expression is cannot-inspect (the body is canonical)" 2 "not in the accepted list" "$(printf '%s\n' "${cc_save}" | cc_swap "name: Save cargo cache" "name: \"Save cargo cache\"")"
cc_bt if_x15 "a differently cased If key is cannot-inspect" 2 "not in the accepted list" "      - name: other
        If: always()
        run: echo s"

# ---- 検査不能（2）: run のブロックスカラーの中の浅いコメント行（YAML の構文エラー）----
CC_FRAG='comment line inside the run block scalar' cc_mut shallow8 2 "a comment at the run key indent inside the run block is cannot-inspect" m_after '^ *to_entries$' '        # c'
CC_FRAG='comment line inside the run block scalar' cc_mut shallow2 2 "a 2-space comment inside the run block is cannot-inspect" m_after '^ *to_entries$' '  # c'
CC_FRAG='comment line inside the run block scalar' cc_mut shallow0 2 "a column-0 comment inside the run block is cannot-inspect" m_after '^ *to_entries$' '# c'
cc_make shallowend "${cc_ids_ok}" m_append '        # after the run'
cc_expect "a shallow comment after the run block ends passes" 0 shallowend "all covered"
cc_make shallowend2 "${cc_ids_ok}" m_append '  # after the job'
cc_expect "a shallow comment after the last job passes" 0 shallowend2 "all covered"
# ブロックスカラー（run 以外のジョブ）の中の浅い # 行の後に深い行が続く形は 2。浅い行が続く形は 0
CC_JOBS="${cc_jobs_default}
  bsh:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo a
      # shallow
          env: [a,
      - run: echo b" cc_make bsh1 "${cc_ids_ok} bsh"
cc_expect "a shallow comment in a block scalar followed by a deeper unclosed value is cannot-inspect" 2 bsh1 "line deeper than the block key after a shallow comment"
CC_JOBS="${cc_jobs_default}
  bsh:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo a
        # at the key column
          \"unclosed
      - run: echo b" cc_make bsh2 "${cc_ids_ok} bsh"
cc_expect "a comment at the key column in a block scalar followed by a deeper quote is cannot-inspect" 2 bsh2 "line deeper than the block key after a shallow comment"
CC_JOBS="${cc_jobs_default}
  bsh:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo a
      # shallow
      - run: echo b" cc_make bsh3 "${cc_ids_ok} bsh"
cc_expect "a shallow comment in a block scalar followed by a shallow line passes" 0 bsh3 "all covered"
# 継続行の形（今の挙動の固定）: 閉じた引用符・括弧の継続行は（下の範囲で）0、引用符・括弧で始まり閉じない継続行と閉じた後に文字が続く継続行は 2。
# 非 check ジョブのジョブ単位のキー（timeout-minutes）の後の深い継続行で、ci.yml 側の値の検査（共有部）を確かめる。
# 閉じた継続行は、値を照合しない位置（例: 別のファイル、ci.yml のジョブ単位の needs・if・timeout-minutes、最上位の run-name・on・concurrency の下）の後では 0 になる。0 は「値を見ないので通る」の意味で、安全の意味ではない。
# ci.yml の steps の中の run・uses・id・name・if の値の後の継続行（引用符付きの値の後を含む）と、runs-on・permissions・ジョブの name の後の継続行は 2 になる。
# 「閉じない」継続行は素の値の続きとして YAML では正しい形で、この検査が引用符・括弧の始まりと読んで 2 にする形。
cc_cont() { # <名前> <期待> <ケース名> <断片> <継続行>
  CC_JOBS="${cc_jobs_default}
  cont:
    runs-on: ubuntu-latest
    timeout-minutes: 5
$5
    steps:
      - run: echo a
      - run: echo b" cc_make "$1" "${cc_ids_ok} cont"
  cc_expect "$3" "$2" "$1" "$4"
}
cc_cont cont1 0 "a closed double-quoted continuation line passes" "all covered" '          "def"'
cc_cont cont2 0 "a closed bracket continuation line passes" "all covered" '          [def]'
cc_cont cont3 2 "an unclosed double-quoted continuation line is cannot-inspect" "unclosed quoted scalar" '          "def'
cc_cont cont4 2 "an unclosed bracket continuation line is cannot-inspect" "unclosed or unsupported flow value" '          [def'
cc_cont cont5 2 "text after a closed quoted continuation line is cannot-inspect" "unsupported text after quoted scalar" '          "def" x'
cc_cont cont6 2 "text after a closed bracket continuation line is cannot-inspect" "unsupported text after flow value" '          [def] x'

# ---- 検査不能（2）: 生き残った変異の穴埋め ----
cc_make topanchor "${cc_ids_ok}" m_sub 's/^jobs:$/jobs: \&a/'
cc_expect "an anchored jobs key is cannot-inspect" 2 topanchor "unsupported anchor or tag"
CC_JOBS="${cc_jobs_default}
  ${cc_tab}c:
    runs-on: ubuntu-latest" cc_make jobtab "${cc_ids_ok}"
cc_expect "a job id line with a tab after the indent is cannot-inspect (not a job)" 2 jobtab "unsupported job key line"
CC_JOBS="${cc_jobs_default}"$'\n'" x: 1" cc_make shallowjob "${cc_ids_ok}"
cc_expect "a line indented less than the job ids is cannot-inspect" 2 shallowjob "unsupported job key line"
CC_FRAG='bad needs entry' cc_mut quotedneeds 2 "a quoted needs entry is cannot-inspect (not a violation)" m_sub 's/^      - a$/      - "a"/'
cc_expect "a quoted needs entry names the cause" 2 quotedneeds "bad needs entry"
cc_mut quotedcomment 2 "a quoted line with a trailing comment is not normalized" m_sub "s/^    if: always()\$/    if: always() # it's/"

# ---- 相対パスの引数: `name=value` 形のファイル名を awk の代入と読まない ----
mkdir -p "${cc_dir}/iso/fail0"
cp "${cc_dir}/ok.yml" "${cc_dir}/iso/fail0/fail=0"
cp "${cc_dir}/pr-title.yml" "${cc_dir}/iso/fail0/pr-title.yml"
rc=0
out="$(cd "${cc_dir}/iso/fail0" && "${HOOK_BASH}" "${cc}" fail=0 2>&1 < /dev/null)" || rc=$?
if [ "${rc}" -eq 0 ] && [[ "${out}" == *"all covered"* ]]; then
  pass "ci-needs: a relative file named fail=0 is read as a file"
else
  fail "ci-needs: a relative file named fail=0 is read as a file" "rc=${rc}: ${out}"
fi

# ---- 必要なコマンドが無いときは 2（レビュー指摘 低: 違反の 1 にしない）----
tools_dir="${cc_dir}/bin"
mkdir -p "${tools_dir}"
cc_tools="bash dirname basename cat awk sort comm uniq grep cut head tr wc od rm"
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
  out="$(PATH="${dir}" "${HOOK_BASH}" "${cc}" "${cc_ok}" 2>&1 < /dev/null)" || rc=$?
  echo "${rc}:${out}"
}
res="$(cc_notool "")"
if [ "${res%%:*}" = "0" ]; then
  pass "ci-needs: with a minimal PATH of the needed tools the check passes (baseline for the missing-tool cases)"
else
  fail "ci-needs: with a minimal PATH of the needed tools the check passes (baseline)" "${res}"
fi
# dirname は lib.sh を読む前の DIR の計算で使うため、script が require_cmd の前に自分で確かめて 2 にする（以前は終了コード 1・command not found だった）
for missing in dirname awk sort comm uniq grep cut head tr wc od basename; do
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

# ---- pr-title.yml の照合（#6241 の 3 番目。ファイル全体を正規形と照合し、一致しなければ 2） ----
# cc_pt <ケース名> <期待の終了コード> <断片> <変異の関数 引数...>: repo の pr-title.yml を m_*（上の関数。BSD sed で通らない \n を使わず awk の行の差し込みで作る）で変異させ、
# ok.yml と同じディレクトリに置いて流す。変異がファイルを変えなかった場合は試験の誤りとして失敗にする（期待が 0 の空白・コメントの変異も同じ）。
cc_pt() {
  local name="$1" want="$2" frag="$3" d="${cc_dir}/pt-$1"
  shift 3
  mkdir -p "${d}"
  cp "${cc_dir}/ok.yml" "${d}/ci.yml"
  "$@" < "${cc_dir}/pr-title.yml" > "${d}/pr-title.yml"
  if cmp -s "${d}/pr-title.yml" "${cc_dir}/pr-title.yml"; then
    fail "ci-needs: pr-title.yml: ${name}" "the mutation did not change pr-title.yml"
    return 0
  fi
  cc_expect "pr-title.yml: ${name}" "${want}" "${d}/ci.yml" "${frag}"
}
cc_ptf="pr-title.yml differs from the accepted form"
cc_expect "pr-title.yml: the repository pr-title.yml passes next to ok.yml" 0 ok "all covered"
cc_pt trailing-ws 0 "all covered" m_sub 's/^permissions: {}$/permissions: {}   /'
cc_pt comment-line 0 "all covered" m_after '^name: PR title$' '# an added comment line'
cc_pt blank-line 0 "all covered" m_before '^jobs:$' ''
cc_pt job-if 2 "${cc_ptf}" m_before '^    name: "PR title' "    if: github.event_name == 'push'"
cc_pt job-if-false 2 "${cc_ptf}" m_before '^    runs-on: gha-light-public$' '    if: false'
# pr-title は単独の gha-light-public だけ（ubuntu-latest・self-hosted・配列・他のラベルは 2）
cc_pt runs-on-hosted 2 "${cc_ptf}" m_sub 's/^    runs-on: gha-light-public$/    runs-on: ubuntu-latest/'
cc_pt runs-on-self-hosted 2 "${cc_ptf}" m_sub 's/^    runs-on: gha-light-public$/    runs-on: self-hosted/'
cc_pt runs-on-array 2 "${cc_ptf}" m_sub 's/^    runs-on: gha-light-public$/    runs-on: [self-hosted, gha-light-public]/'
cc_pt runs-on-other-label 2 "${cc_ptf}" m_sub 's/^    runs-on: gha-light-public$/    runs-on: gha-light/'
cc_pt job-name 2 "${cc_ptf}" m_sub 's/"PR title (Conventional Commits)"/"PR title"/'
cc_pt job-id 2 "${cc_ptf}" m_sub 's/^  pr-title:$/  pr-title-x:/'
cc_pt job-continue-on-error 2 "${cc_ptf}" m_after '^    timeout-minutes: 5$' '    continue-on-error: true'
cc_pt step-continue-on-error 2 "${cc_ptf}" m_after '^      - name: Validate PR title$' '        continue-on-error: true'
cc_pt step-if 2 "${cc_ptf}" m_after '^      - name: Validate PR title$' '        if: false'
cc_pt step-if-edited 2 "${cc_ptf}" m_after '^      - name: Validate PR title$' "        if: github.event.action != 'edited'"
cc_pt step-shell 2 "${cc_ptf}" m_after '^      - name: Validate PR title$' '        shell: bash {0}'
# step を丸ごと消す（name から最後まで。検査の step がファイルから無くなる）
m_cut_from() { sed -e "/$1/,\$d"; }
cc_pt step-deleted 2 "${cc_ptf}" m_cut_from '^      - name: Validate PR title$'
# 検査の step は残して run の本文の 1 行だけを消す
cc_pt step-run-line-deleted 2 "${cc_ptf}" m_del '^          bash scripts.hooks.commit-msg-check.sh'
cc_pt step-run-or-true 2 "${cc_ptf}" m_sub 's/^\(          bash scripts\/hooks\/commit-msg-check.sh .*\)$/\1 || true/'
cc_pt step-run-commented-out 2 "${cc_ptf}" m_sub 's/^          bash scripts\/hooks\/commit-msg-check.sh/          # bash scripts\/hooks\/commit-msg-check.sh/'
cc_pt checkout-moved 2 "${cc_ptf}" m_sub 's/@3d3c42e5aac5ba805825da76410c181273ba90b1/@v7/'
cc_pt script-path 2 "${cc_ptf}" m_sub 's#bash scripts/hooks/commit-msg-check.sh#bash ./commit-msg-check.sh#'
cc_pt trigger-types 2 "${cc_ptf}" m_sub 's/types: \[opened, synchronize, reopened, edited\]/types: [opened]/'
cc_pt top-level-defaults 2 "${cc_ptf}" m_after '^permissions: ' 'defaults:
  run:
    shell: bash {0}'
cc_pt top-level-env 2 "${cc_ptf}" m_after '^permissions: ' 'env:
  BASH_ENV: x'
# 2 つ目のジョブを足す（ジョブの追加は required の登録と同時に人が決める）
cc_pt extra-job 2 "${cc_ptf}" m_append '  other:
    runs-on: ubuntu-latest
    steps:
      - run: "true"'
# コメントのように見える行が run のブロックスカラーの中にあるときは、落とさず本文として比べる（本文に足した行は 2）
cc_pt run-block-comment-added 2 "${cc_ptf}" m_after '^          set -euo pipefail$' '          # not-a-yaml-comment'
# pr-title.yml が無い・ディレクトリ・制御文字を含む形は 2
d="${cc_dir}/pt-missing"
mkdir -p "${d}"
cp "${cc_dir}/ok.yml" "${d}/ci.yml"
cc_expect "pr-title.yml: a missing pr-title.yml is cannot-inspect" 2 "${d}/ci.yml" "pr-title.yml is not readable"
d="${cc_dir}/pt-dir"
mkdir -p "${d}/pr-title.yml"
cp "${cc_dir}/ok.yml" "${d}/ci.yml"
cc_expect "pr-title.yml: a directory in place of pr-title.yml is cannot-inspect" 2 "${d}/ci.yml" "pr-title.yml is not readable"
d="${cc_dir}/pt-cr"
mkdir -p "${d}"
cp "${cc_dir}/ok.yml" "${d}/ci.yml"
{ cat "${cc_dir}/pr-title.yml"; printf '# a comment with a CR\r\n'; } > "${d}/pr-title.yml"
cc_expect "pr-title.yml: a CR in pr-title.yml is cannot-inspect" 2 "${d}/ci.yml" "control character or line separator"

# ブロックの中の浅い `#` 行（run: と同じ字下げ）。直後に本文が続く形は 2（規則が無いと、コメントを落として残りが正規形と一致し 0 になる）
cc_pt run-block-shallow-comment 2 "${cc_ptf}" m_after '^          set -euo pipefail$' '        # x'
cc_pt run-block-shallow-comment-top 2 "${cc_ptf}" m_after '^          set -euo pipefail$' '# x'
# run のブロックの後、step の間に置いた浅いコメントは今までどおり落として 0
cc_pt comment-between-steps 0 "all covered" m_before '^      - name: Checkout$' '        # a comment between steps'
cc_pt comment-between-steps-top 0 "all covered" m_before '^      - name: Checkout$' '# a comment between steps'
# run 以外のブロックスカラーの見出しは、見出しの行そのものが正規形と一致しないため 2（見出しをキーによらずブロックと読む規則は、本文の中の # 行を落とさないため）
cc_pt other-block-scalar-header 2 "${cc_ptf}" m_after '^      - name: Validate PR title$' '        description: |'
cc_pt other-block-scalar-header-fold 2 "${cc_ptf}" m_after '^      - name: Validate PR title$' '        description: >-'

# シンボリックリンクの ci.yml は 2（pr-title.yml と同じ。ファイルでない判定より前）
d="${cc_dir}/ci-symlink"
mkdir -p "${d}"
ln -s "${cc_dir}/ok.yml" "${d}/ci.yml"
cp "${cc_dir}/pr-title.yml" "${d}/pr-title.yml"
cc_expect "ci.yml: a symbolic link ci.yml is cannot-inspect" 2 "${d}/ci.yml" "workflow file is a symbolic link"

# シンボリックリンクの pr-title.yml は 2（ファイルでない判定より前）
d="${cc_dir}/pt-symlink"
mkdir -p "${d}"
cp "${cc_dir}/ok.yml" "${d}/ci.yml"
ln -s "${cc_dir}/pr-title.yml" "${d}/pr-title.yml"
cc_expect "pr-title.yml: a symbolic link pr-title.yml is cannot-inspect" 2 "${d}/ci.yml" "pr-title.yml is a symbolic link"

# 制御文字・行区切り・BOM。pr-title.yml 側（ci.yml 側は上の「ci-complete」の節が見る）。生のバイトはこのファイルに書かず printf の 8 進で作る
# cc_ptbytes <ケース名> <期待> <断片> <printf の書式>: repo の pr-title.yml の末尾にコメント行（書式の出力を含む）を足して流す
cc_ptbytes() {
  local name="$1" want="$2" frag="$3" fmt="$4" d="${cc_dir}/ptb-$1"
  mkdir -p "${d}"
  cp "${cc_dir}/ok.yml" "${d}/ci.yml"
  # shellcheck disable=SC2059 # 書式の 8 進のエスケープ（\NNN）を printf に解釈させるため、変数を書式にする（呼び出し側は固定の文字列だけ）
  { cat "${cc_dir}/pr-title.yml"; printf "${fmt}"; } > "${d}/pr-title.yml"
  cc_expect "pr-title.yml: ${name}" "${want}" "${d}/ci.yml" "${frag}"
}
cc_ccbytes() {
  local name="$1" want="$2" frag="$3" fmt="$4" d="${cc_dir}/ccb-$1"
  mkdir -p "${d}"
  cp "${cc_dir}/pr-title.yml" "${d}/pr-title.yml"
  # shellcheck disable=SC2059 # 同上
  { cat "${cc_dir}/ok.yml"; printf "${fmt}"; } > "${d}/ci.yml"
  cc_expect "ci.yml: ${name}" "${want}" "${d}/ci.yml" "${frag}"
}
cc_ctl="control character or line separator"
cc_u8="invalid UTF-8"
cc_ptbytes nul 2 "${cc_ctl}" '# a\000b\n'
cc_ptbytes bom 2 "${cc_ctl}" '# a\357\273\277b\n'
cc_ptbytes nel 2 "${cc_ctl}" '# a\302\205b\n'
cc_ptbytes ls 2 "${cc_ctl}" '# a\342\200\250b\n'
cc_ptbytes ps 2 "${cc_ctl}" '# a\342\200\251b\n'
# 有効な UTF-8 の多バイト文字（日本語）は 0（検査が日本語のコメントを弾かない）
cc_ptbytes valid-utf8 0 "all covered" '# \346\227\245\346\234\254\350\252\236\n'
cc_ccbytes valid-utf8 0 "all covered" '# \346\227\245\346\234\254\350\252\236\n'
# 作業ツリーの変換（.gitattributes の working-tree-encoding=ISO-8859-1 等）で、UTF-8 の NEL が単独の 0x85 になる形。上の NEL のバイト列の走査に当たらず、
# 不正な UTF-8 として 2 になる（コメント行の中に置いた 0x85。この規則が無いと 0 になる）。ほかの不正な形（単独の継続バイト・末尾で切れた先行バイト・0xFF・overlong・サロゲート・範囲超え）も 2
cc_ptbytes lone-0x85 2 "${cc_u8}" '# a\205b\n'
cc_ccbytes lone-0x85 2 "${cc_u8}" '# a\205b\n'
cc_ptbytes lone-0x85-hides-line 2 "${cc_u8}" '# a\205  continue-on-error: true\n'
cc_ccbytes lone-0x85-hides-line 2 "${cc_u8}" '# a\205  continue-on-error: true\n'
cc_ptbytes truncated-lead 2 "${cc_u8}" '# a\302'
cc_ccbytes truncated-lead 2 "${cc_u8}" '# a\302'
cc_ptbytes byte-0xff 2 "${cc_u8}" '# a\377b\n'
cc_ccbytes byte-0xff 2 "${cc_u8}" '# a\377b\n'
cc_ptbytes overlong 2 "${cc_u8}" '# a\300\200b\n'
cc_ccbytes overlong 2 "${cc_u8}" '# a\300\200b\n'
cc_ptbytes surrogate 2 "${cc_u8}" '# a\355\240\200b\n'
cc_ccbytes surrogate 2 "${cc_u8}" '# a\355\240\200b\n'
cc_ptbytes surrogate-bf 2 "${cc_u8}" '# a\355\277\277b\n'
cc_ccbytes surrogate-bf 2 "${cc_u8}" '# a\355\277\277b\n'
cc_ptbytes overlong-c1 2 "${cc_u8}" '# a\301\277b\n'
cc_ccbytes overlong-c1 2 "${cc_u8}" '# a\301\277b\n'
cc_ptbytes overlong-3byte 2 "${cc_u8}" '# a\340\237\277b\n'
cc_ccbytes overlong-3byte 2 "${cc_u8}" '# a\340\237\277b\n'
cc_ptbytes overlong-4byte 2 "${cc_u8}" '# a\360\217\277\277b\n'
cc_ccbytes overlong-4byte 2 "${cc_u8}" '# a\360\217\277\277b\n'
cc_ptbytes above-10ffff 2 "${cc_u8}" '# a\364\220\200\200b\n'
cc_ccbytes above-10ffff 2 "${cc_u8}" '# a\364\220\200\200b\n'
cc_ptbytes lead-f5 2 "${cc_u8}" '# a\365\200\200\200b\n'
cc_ccbytes lead-f5 2 "${cc_u8}" '# a\365\200\200\200b\n'
cc_ptbytes truncated-3byte-at-eof 2 "${cc_u8}" '# a\346\227'
cc_ccbytes truncated-3byte-at-eof 2 "${cc_u8}" '# a\346\227'
cc_ptbytes truncated-4byte-at-eof 2 "${cc_u8}" '# a\360\237\230'
cc_ccbytes truncated-4byte-at-eof 2 "${cc_u8}" '# a\360\237\230'
cc_ptbytes truncated-lead-then-ascii 2 "${cc_u8}" '# a\346\227b\n'
cc_ccbytes truncated-lead-then-ascii 2 "${cc_u8}" '# a\346\227b\n'
cc_ptbytes lone-continuation 2 "${cc_u8}" '# a\200b\n'
cc_ccbytes lone-continuation 2 "${cc_u8}" '# a\200b\n'
# 有効な境界（U+0080・U+07FF・U+0800・U+D7FF・U+E000・U+FFFF・U+10000・U+10FFFF）は 0
cc_ptbytes valid-bounds 0 "all covered" '# \302\200 \337\277 \340\240\200 \355\237\277 \356\200\200 \357\277\277 \360\220\200\200 \364\217\277\277\n'
cc_ccbytes valid-bounds 0 "all covered" '# \302\200 \337\277 \340\240\200 \355\237\277 \356\200\200 \357\277\277 \360\220\200\200 \364\217\277\277\n'
# 末尾（LF なし）で終わる多バイト文字は 0
cc_ptbytes valid-multibyte-at-eof 0 "all covered" '# \346\227\245'
cc_ccbytes valid-multibyte-at-eof 0 "all covered" '# \346\227\245'

# 行末の無い pr-title.yml（最後の行の LF が無い）の今の挙動: 0（awk は最後の行も 1 行として読み、正規化の後の比較で差が出ない）
d="${cc_dir}/pt-no-eol"
mkdir -p "${d}"
cp "${cc_dir}/ok.yml" "${d}/ci.yml"
printf '%s' "$(cat "${cc_dir}/pr-title.yml")" > "${d}/pr-title.yml"
cc_expect "pr-title.yml: a pr-title.yml without a final newline passes (current behavior)" 0 "${d}/ci.yml" "all covered"

# od の失敗は 2（pipefail の取り違えの回帰。偽の od を PATH の先頭に置く）。od が無い場合は上の「必要なコマンドが無いとき」の節が見る
# cc_fakeod <ディレクトリ名> <ケース名> <偽の od の本体>: 偽の od を使って ok.yml を流し、2 と "invalid UTF-8" を期待する
cc_fakeod() {
  local id="$1" name="$2" body="$3" d="${cc_dir}/fake-od-$1" rc=0 out
  mkdir -p "${d}/bin"
  printf '#!/bin/sh\n%s\n' "${body}" > "${d}/bin/od"
  chmod +x "${d}/bin/od"
  out="$(PATH="${d}/bin:${PATH}" "${HOOK_BASH}" "${cc}" "${cc_ok}" 2>&1 < /dev/null)" || rc=$?
  if [ "${rc}" -eq 2 ] && [[ "${out}" == *"${cc_u8}"* ]]; then
    pass "ci-needs: ${name} is cannot-inspect (2)"
  else
    fail "ci-needs: ${name} is cannot-inspect (2)" "rc=${rc}: ${out}"
  fi
}
cc_fakeod od0 "an od that fails without output" 'exit 1'
# 正しい出力（ASCII の数）を出した後に失敗する od（パイプの途中の失敗を、awk の OK で取り違えない）
cc_fakeod od1 "an od that prints valid bytes and then fails" 'echo " 35  32"; exit 3'
# 何も出さずに 0 で終わる od（バイトが 1 つも読めない出力は合格にしない）
cc_fakeod od2 "an od that prints nothing and exits 0" 'exit 0'
cc_fakeod od3 "an od that prints a non-numeric byte" 'echo " 35 zz"; exit 0'
cc_fakeod od4 "an od that prints a number above 255" 'echo " 35 256"; exit 0'

# ---- 別の workflow ファイルの同名ジョブ（#6241 の 4 番目）----
# 守る名前は ci-complete と、pr-title.yml のジョブの check 名。同じディレクトリの ci.yml・pr-title.yml 以外の *.yml・*.yaml を読み、
# check 名（name の値、無ければジョブ ID。大文字小文字・空白の連なりを畳む）が守る名前と同じなら 2。照合できない形（式・strategy・読めない構造等）も 2。
# cc_oth <名前> <期待> <ケース名> <断片> <ファイル名> <本文>: ok.yml と pr-title.yml のあるディレクトリに別のファイルを足して流す
cc_oth() {
  local name="$1" want="$2" label="$3" frag="$4" fname="$5" body="$6" d="${cc_dir}/oth-$1"
  mkdir -p "${d}"
  cp "${cc_dir}/ok.yml" "${d}/ci.yml"
  cp "${cc_dir}/pr-title.yml" "${d}/pr-title.yml"
  printf '%s\n' "${body}" > "${d}/${fname}"
  cc_expect "another workflow file: ${label}" "${want}" "${d}/ci.yml" "${frag}"
}
# ow <jobs の中身>: 最小の workflow の本文
ow() { printf '%s\n' 'name: Other' 'on:' '  push:' 'permissions: {}' 'jobs:' "$1"; }
cc_ocol="has the same check name as a required check"
cc_ounsup="in another workflow file"

# 陽性
cc_oth p1 0 "an unrelated job passes" "all covered" other.yml "$(ow '  other:
    name: Other check
    runs-on: ubuntu-latest
    steps:
      - run: echo x')"
cc_oth p2 0 "ci-complete in a comment passes" "all covered" other.yml "$(ow '  # name: ci-complete
  other:
    name: Other # name: ci-complete
    runs-on: ubuntu-latest')"
cc_oth p3 0 "a step named ci-complete is not a check name and passes" "all covered" other.yml "$(ow '  other:
    runs-on: ubuntu-latest
    steps:
      - name: ci-complete
        run: |
          name: ci-complete
      - run: echo x
        env:
          name: ci-complete')"
cc_oth p4 0 "a step list at the same indent as the property keys passes" "all covered" other.yml "$(ow '  other:
    runs-on: ubuntu-latest
    steps:
    - name: ci-complete
      run: echo x')"
cc_oth p6 0 "a reusable workflow job (job-level uses) passes" "all covered" other.yml "$(ow '  codex:
    uses: Example-Org/actions/.github/workflows/x.yml@latest
    permissions:
      contents: read
    with:
      name: ci-complete')"
cc_oth p7 0 "a block-scalar if with ci-complete text passes" "all covered" other.yml "$(ow '  other:
    if: >-
      name == '"'ci-complete'"'
    runs-on: ubuntu-latest')"
cc_oth p8 0 "a job named like ci-complete with a suffix passes" "all covered" other.yml "$(ow '  other:
    name: "ci-complete (x)"')"
cc_oth p9 0 "a file that is not yml or yaml is ignored" "all covered" other.md "$(ow '  ci-complete:
    runs-on: ubuntu-latest')"
cc_oth p10 0 "a job id pr-title without a name passes" "all covered" other.yml "$(ow '  pr-title:
    runs-on: ubuntu-latest')"
cc_oth p11 0 "a UTF-8 comment passes" "all covered" other.yml "$(ow '  other:
    # 日本語のコメント
    name: Other')"
# サブディレクトリは読まない（ディレクトリ名が .yml でも）
d="${cc_dir}/oth-subdir"
mkdir -p "${d}/sub.yml"
cp "${cc_dir}/ok.yml" "${d}/ci.yml"
cp "${cc_dir}/pr-title.yml" "${d}/pr-title.yml"
ow '  ci-complete:
    runs-on: ubuntu-latest' > "${d}/sub.yml/x.yml"
cc_expect "another workflow file: a directory named *.yml is not read" 0 "${d}/ci.yml" "all covered"

# 陰性: ci-complete と同名
cc_oth n1 2 "name: ci-complete" "${cc_ocol}" other.yml "$(ow '  other:
    name: ci-complete
    runs-on: ubuntu-latest')"
cc_oth n2 2 "a job id ci-complete without a name" "${cc_ocol}" other.yml "$(ow '  ci-complete:
    runs-on: ubuntu-latest')"
cc_oth n3 2 "a double-quoted name" "${cc_ocol}" other.yml "$(ow '  other:
    name: "ci-complete"')"
cc_oth n4 2 "a single-quoted name with a trailing comment" "${cc_ocol}" other.yml "$(ow "  other:
    name: 'ci-complete' # x")"
cc_oth n5 2 "a name in another case" "${cc_ocol}" other.yml "$(ow '  other:
    name: CI-Complete')"
cc_oth n6 2 "a job id in another case" "${cc_ocol}" other.yml "$(ow '  CI-COMPLETE:
    runs-on: ubuntu-latest')"
cc_oth n7 2 "a name with surrounding spaces inside the quotes is still the same after trimming" "${cc_ocol}" other.yml "$(ow '  other:
    name: "  ci-complete  "')"
cc_oth n8 2 "a quoted Name key" "${cc_ocol}" other.yml "$(ow '  other:
    "Name": ci-complete')"
cc_oth n9 2 "a Name key in another case" "${cc_ocol}" other.yml "$(ow '  other:
    NAME: ci-complete')"
cc_oth n10 2 "a name key with a space before the colon" "${cc_ocol}" other.yml "$(ow '  other:
    name : ci-complete')"
cc_oth n11 2 "a reusable workflow job named ci-complete" "${cc_ocol}" other.yml "$(ow '  codex:
    name: ci-complete
    uses: Example-Org/actions/.github/workflows/x.yml@latest')"
cc_oth n12 2 "the second job collides" "${cc_ocol}" other.yml "$(ow '  first:
    name: First
  second:
    name: ci-complete')"
cc_oth n13 2 "the collision after a block scalar with deeper lines" "${cc_ocol}" other.yml "$(ow '  first:
    if: >-
      a == b
    name: ci-complete')"
# 陰性: pr-title.yml のジョブの check 名と同名
cc_oth n20 2 "the PR title check name" "${cc_ocol}" other.yml "$(ow '  other:
    name: "PR title (Conventional Commits)"')"
cc_oth n21 2 "the PR title check name in another case" "${cc_ocol}" other.yml "$(ow '  other:
    name: PR TITLE (CONVENTIONAL COMMITS)')"
cc_oth n22 2 "the PR title check name with extra spaces" "${cc_ocol}" other.yml "$(ow "  other:
    name: 'PR  title (Conventional   Commits)'")"
cc_oth n23 2 "the PR title check name with a trailing comment" "${cc_ocol}" other.yml "$(ow '  other:
    name: PR title (Conventional Commits) # x')"
# 陰性: ジョブ ID が守る名前なら、name の値によらず 2（以前は name が別の値なら 0 としていたが、締める向きに直した）
cc_oth n30 2 "a job id ci-complete with a different name is also cannot-inspect" "${cc_ocol}" other.yml "$(ow '  ci-complete:
    name: Other check
    runs-on: ubuntu-latest')"
cc_oth n31 2 "a job id ci-complete with a quoted different name" "${cc_ocol}" other.yml "$(ow '  ci-complete:
    name: "Other check"')"
# 陰性: null の name（引用符なしの ~ と大文字小文字違いの null。ID が守る名前でなくても解けない形として 2）
cc_oth nl1 2 "a job id ci-complete with name: ~" "unsupported job name ${cc_ounsup}" other.yml "$(ow '  ci-complete:
    name: ~')"
cc_oth nl2 2 "a job id ci-complete with name: null" "unsupported job name ${cc_ounsup}" other.yml "$(ow '  ci-complete:
    name: null')"
cc_oth nl3 2 "a job id ci-complete with name: Null" "unsupported job name ${cc_ounsup}" other.yml "$(ow '  ci-complete:
    name: Null')"
cc_oth nl4 2 "a job id ci-complete with name: NULL" "unsupported job name ${cc_ounsup}" other.yml "$(ow '  ci-complete:
    name: NULL')"
cc_oth nl5 2 "an unrelated job with name: ~ is not resolvable" "unsupported job name ${cc_ounsup}" other.yml "$(ow '  other:
    name: ~')"
cc_oth nl6 2 "an unrelated job with name: null and a comment" "unsupported job name ${cc_ounsup}" other.yml "$(ow '  other:
    name: null # x')"
cc_oth nl7 2 "an unrelated job with name: NULL" "unsupported job name ${cc_ounsup}" other.yml "$(ow '  other:
    name: NULL')"
cc_oth nl8 0 "a quoted \"null\" name is a string and passes" "all covered" other.yml "$(ow '  other:
    name: "null"')"
cc_oth nl9 0 "a name that only starts with null passes" "all covered" other.yml "$(ow '  other:
    name: nullable')"
# 陰性: name 以外のキーの値を閉じずに置き、次の行の name を本物のジョブから隠す（監査の再現の 5 形）。深い行も検査する
cc_oth op1 2 "a flow value that is not closed hides a name on the next line" "unclosed or unsupported flow value ${cc_ounsup}" other.yml "$(ow '  ci-complete:
    env: {A: b,
    name: benign}
    runs-on: ubuntu-latest')"
cc_oth op2 2 "a quoted value inside an unclosed flow value fakes a job id" "unclosed or unsupported flow value ${cc_ounsup}" other.yml "$(ow '  real:
    env: {A: "x
  decoy:
    y: z"}
    name: ci-complete
    runs-on: ubuntu-latest')"
cc_oth op3 2 "a double-quoted value that is not closed hides a name" "unclosed quoted scalar ${cc_ounsup}" other.yml "$(ow '  ci-complete:
    concurrency: "a
    name: benign"
    runs-on: ubuntu-latest')"
cc_oth op4 2 "a double-quoted value that is not closed fakes a job id" "unclosed quoted scalar ${cc_ounsup}" other.yml "$(ow '  real:
    concurrency: "x
  decoy:
    y: z"
    name: ci-complete
    runs-on: ubuntu-latest')"
cc_oth op5 2 "a deep double-quoted value that is not closed fakes a job id (PR title name)" "unclosed quoted scalar ${cc_ounsup}" other.yml "$(ow '  real:
    env:
      A: "x
  decoy:
    y: z"
    name: "PR title (Conventional Commits)"
    runs-on: ubuntu-latest')"
cc_oth op6 2 "a single-quoted value that is not closed on a deep line" "unclosed quoted scalar ${cc_ounsup}" other.yml "$(ow "  real:
    env:
      A: 'x
  decoy:
    y: z'
    name: x")"
cc_oth op7 2 "a flow sequence that is not closed on a deep line" "unclosed or unsupported flow value ${cc_ounsup}" other.yml "$(ow '  real:
    with:
      list: [a,
    name: x]')"
cc_oth op8 2 "text after a closed quoted value on a deep line" "unsupported text after quoted scalar ${cc_ounsup}" other.yml "$(ow '  real:
    env:
      A: "x" y
    name: x')"
cc_oth op9 2 "text after a closed flow value on a deep line" "unsupported text after flow value ${cc_ounsup}" other.yml "$(ow '  real:
    env:
      A: {b: c} d
    name: x')"
# 陽性: 閉じた引用符・フロー形式・ブロックスカラーの中身は読み飛ばさず誤検出もしない
cc_oth op10 0 "closed quoted and flow values and block scalars pass" "all covered" other.yml "$(ow '  real:
    env: {A: b, C: d}
    concurrency: "a"
    steps:
      - run: |
          echo "unclosed
          x: {a
        with: {k: v} # c
      - name: ok')"
# 閉じていても中に引用符を含むフロー値は 2（今の挙動を固定する。誤検出の側で、一覧は script の冒頭・記録・規約にある）
cc_oth op11 2 "a closed flow value with a quote inside is cannot-inspect" "unclosed or unsupported flow value ${cc_ounsup}" other.yml "$(ow '  other:
    env:
      branches: ["main"]
    name: x')"
# ブロックスカラーの中の浅い # 行の後に深い行が続く形は 2（浅い行でブロックが閉じ、深い行が値の検査から外れるのを防ぐ）
cc_oth bs1 2 "a shallow comment in a block scalar followed by a deeper unclosed value" "line deeper than the block key after a shallow comment ${cc_ounsup}" other.yml "$(ow '  other:
    steps:
      - run: |
          echo a
      # shallow
          env: [a,
    name: x')"
cc_oth bs2 2 "a comment at the key column in a block scalar followed by a deeper line" "line deeper than the block key after a shallow comment ${cc_ounsup}" other.yml "$(ow '  other:
    steps:
      - run: |
          echo a
        # at the key column
          deeper
    name: x')"
cc_oth bs3 0 "a shallow comment in a block scalar followed by a shallow line passes" "all covered" other.yml "$(ow '  other:
    steps:
      - run: |
          echo a
      # shallow
      - run: echo b
    name: x')"
# 継続行の形（今の挙動の固定。ci.yml 側の cont1〜cont6 と同じ形）: 閉じた継続行は 0、閉じない継続行と閉じた後に文字が続く継続行は 2
ocont() { # <名前> <期待> <ケース名> <断片> <継続行>
  cc_oth "$1" "$2" "$3" "$4" other.yml "$(ow "  other:
    foo: abc
$5
    name: x")"
}
ocont oc1 0 "a closed double-quoted continuation line passes" "all covered" '        "def"'
ocont oc2 0 "a closed bracket continuation line passes" "all covered" '        [def]'
ocont oc3 2 "an unclosed double-quoted continuation line is cannot-inspect" "unclosed quoted scalar ${cc_ounsup}" '        "def'
ocont oc4 2 "an unclosed bracket continuation line is cannot-inspect" "unclosed or unsupported flow value ${cc_ounsup}" '        [def'
ocont oc5 2 "text after a closed quoted continuation line is cannot-inspect" "unsupported text after quoted scalar ${cc_ounsup}" '        "def" x'
ocont oc6 2 "text after a closed bracket continuation line is cannot-inspect" "unsupported text after flow value ${cc_ounsup}" '        [def] x'
# 陰性: strategy。matrix の値が name に付くと（例: name: PR title に matrix の値 Conventional Commits）守る名前と完全に一致しうるため 2
cc_oth st1 2 "a strategy whose matrix value completes the PR title check name" "job-level strategy ${cc_ounsup}" other.yml "$(ow '  other:
    name: PR title
    strategy:
      matrix:
        kind: [Conventional Commits]')"

# SHELLOPTS=noglob（glob が展開されない）でも一覧は ci.yml 自身を見る。同名ジョブは 2、無関係なら 0（set +f と自己確認）
cc_noglob() { # <名前> <期待> <ケース名> <断片> <別のファイルの本文>
  local name="$1" want="$2" label="$3" frag="$4" body="$5" d="${cc_dir}/ng-$1" rc=0 out
  mkdir -p "${d}"
  cp "${cc_dir}/ok.yml" "${d}/ci.yml"
  cp "${cc_dir}/pr-title.yml" "${d}/pr-title.yml"
  printf '%s\n' "${body}" > "${d}/other.yml"
  out="$(env SHELLOPTS=noglob "${HOOK_BASH}" "${cc}" "${d}/ci.yml" 2>&1 < /dev/null)" || rc=$?
  if [ "${rc}" -eq "${want}" ] && [[ "${out}" == *"${frag}"* ]]; then
    pass "ci-needs: SHELLOPTS=noglob: ${label}"
  else
    fail "ci-needs: SHELLOPTS=noglob: ${label}" "want rc=${want} frag='${frag}', got rc=${rc}: ${out}"
  fi
}
cc_noglob ng1 2 "a same-name job in another file is still found" "${cc_ocol}" "$(ow '  other:
    name: ci-complete')"
cc_noglob ng2 0 "an unrelated other file passes (the glob is re-enabled)" "all covered" "$(ow '  other:
    name: Other check')"
# BASHOPTS=failglob（一致しない glob で止まる）・nullglob・GLOBIGNORE='*'（全部の一致を外す）が環境にあっても、同名ジョブは 2（別のファイルを見たことの確認の文言で比べる）。
# 注: bash 3.2 には BASHOPTS の経路が無い（bash の NEWS では 4.1 で追加）。BASH_ENV の経路は残る（環境を制御される形は範囲外。冒頭の shopt -u は多層防御）。このため eg1・eg2 は bash 3.2 のジョブ（test-hooks-bash32）では直しの有無によらず通り、何も確かめない。
# eg4 の GLOBIGNORE の側を bash 3.2 で確かめられるか（3.2 が環境から GLOBIGNORE を取り込むか）は未確認。
# BASHOPTS の経路を確かめるのは、bash 4.1 以上で流すジョブ。ubuntu-latest の test-hooks と、ci.yml のコメントでは Homebrew の bash で流す test-hooks-macos（試験は実行した bash を HOOK_BASH として使う。後者は実機のログでは未確認）。
# どちらの bash の版も ci.yml の runs-on からは言えない。
cc_envglob() { # <名前> <期待> <ケース名> <断片> <別のファイルの本文> <環境の代入>...
  local name="$1" want="$2" label="$3" frag="$4" body="$5" d="${cc_dir}/eg-$1" rc=0 out
  shift 5
  mkdir -p "${d}"
  cp "${cc_dir}/ok.yml" "${d}/ci.yml"
  cp "${cc_dir}/pr-title.yml" "${d}/pr-title.yml"
  printf '%s\n' "${body}" > "${d}/other.yml"
  out="$(env "$@" "${HOOK_BASH}" "${cc}" "${d}/ci.yml" 2>&1 < /dev/null)" || rc=$?
  if [ "${rc}" -eq "${want}" ] && [[ "${out}" == *"${frag}"* ]]; then
    pass "ci-needs: glob environment: ${label}"
  else
    fail "ci-needs: glob environment: ${label}" "want rc=${want} frag='${frag}', got rc=${rc}: ${out}"
  fi
}
cc_envglob eg1 2 "BASHOPTS=failglob still finds a same-name job" "${cc_ocol}" "$(ow '  other:
    name: ci-complete')" BASHOPTS=failglob
cc_envglob eg2 2 "BASHOPTS=nullglob:failglob still finds a same-name job" "${cc_ocol}" "$(ow '  other:
    name: ci-complete')" BASHOPTS=nullglob:failglob
cc_envglob eg3 2 "GLOBIGNORE=* still finds a same-name job" "${cc_ocol}" "$(ow '  other:
    name: ci-complete')" "GLOBIGNORE=*"
# GLOBIGNORE は、手元の bash 5.3 では環境の値だけでは効かず（起動時に取り込んでも変数の効果が入らない）、代入された時点で効く。
# そのため BASH_ENV の中の代入（起動時に実行される）でも試す。こちらは unset GLOBIGNORE を外すと落ちる。
cc_gi_env="${cc_dir}/globignore.env"
printf '%s\n' "GLOBIGNORE='*'" > "${cc_gi_env}"
cc_envglob eg5 2 "GLOBIGNORE=* assigned at startup still finds a same-name job" "${cc_ocol}" "$(ow '  other:
    name: ci-complete')" "BASH_ENV=${cc_gi_env}"
cc_envglob eg6 0 "GLOBIGNORE=* assigned at startup with an unrelated file passes" "all covered" "$(ow '  other:
    name: Other check')" "BASH_ENV=${cc_gi_env}"
cc_envglob eg4 0 "BASHOPTS=failglob and GLOBIGNORE=* with an unrelated file pass" "all covered" "$(ow '  other:
    name: Other check')" BASHOPTS=failglob "GLOBIGNORE=*"
# 陰性: ファイルの拡張子・名前
cc_oth e1 2 "the .yaml extension" "${cc_ocol}" other.yaml "$(ow '  other:
    name: ci-complete')"
cc_oth e2 2 "the .YML extension" "${cc_ocol}" OTHER.YML "$(ow '  other:
    name: ci-complete')"
cc_oth e3 2 "a file name starting with a dot" "${cc_ocol}" .hidden.yml "$(ow '  other:
    name: ci-complete')"
cc_oth e4 2 "a file name with a space is not shown in the message" "(name not shown)" "a b.yml" "$(ow '  other:
    name: ci-complete')"
cc_oth e5 2 "a file name that is safe is shown" "required check: other.yml" other.yml "$(ow '  other:
    name: ci-complete')"
# 陰性: 照合できない形
cc_oth u1 2 "a name with an expression" "${cc_ounsup}" other.yml "$(ow '  other:
    name: ${{ matrix.x }}')"
cc_oth u2 2 "a quoted name with an expression" "${cc_ounsup}" other.yml "$(ow '  other:
    name: "x ${{ inputs.n }}"')"
cc_oth u3 2 "a strategy" "job-level strategy ${cc_ounsup}" other.yml "$(ow '  other:
    strategy:
      matrix:
        os: [a, b]
    name: Other')"
cc_oth u4 2 "a strategy key in another case" "job-level strategy ${cc_ounsup}" other.yml "$(ow '  other:
    Strategy:
      matrix: {}')"
cc_oth u5 2 "an empty name" "unsupported job name ${cc_ounsup}" other.yml "$(ow '  other:
    name:')"
cc_oth u6 2 "a comment-only name" "unsupported job name ${cc_ounsup}" other.yml "$(ow '  other:
    name: # c')"
cc_oth u7 2 "a block-scalar name" "unsupported job name ${cc_ounsup}" other.yml "$(ow '  other:
    name: |-
      ci-complete')"
cc_oth u8 2 "an anchored name" "unsupported anchor or tag ${cc_ounsup}" other.yml "$(ow '  other:
    name: &n ci-complete')"
cc_oth u9 2 "an alias name" "unsupported job name ${cc_ounsup}" other.yml "$(ow '  other:
    name: *n')"
cc_oth u10 2 "a flow name" "unsupported job name ${cc_ounsup}" other.yml "$(ow '  other:
    name: [ci-complete]')"
cc_oth u11 2 "a plain name continued on a deeper line" "unsupported job name ${cc_ounsup}" other.yml "$(ow '  other:
    name: ci
      -complete')"
cc_oth u12 2 "a double-quoted name with a backslash" "unsupported job name ${cc_ounsup}" other.yml "$(ow '  other:
    name: "ci\x2dcomplete"')"
cc_oth u13 2 "text after a quoted name" "unsupported text after quoted scalar ${cc_ounsup}" other.yml "$(ow '  other:
    name: "ci-complete" x')"
cc_oth u14 2 "a duplicate name" "duplicate job name ${cc_ounsup}" other.yml "$(ow '  other:
    name: A
    name: B')"
cc_oth u15 2 "a quoted job id" "unsupported job key line ${cc_ounsup}" other.yml "$(ow '  "ci-complete":
    runs-on: ubuntu-latest')"
cc_oth u16 2 "a job in flow style" "unsupported job key line ${cc_ounsup}" other.yml "$(ow '  other: {name: ci-complete}')"
cc_oth u17 2 "a merge key in the job" "unsupported job property line ${cc_ounsup}" other.yml "$(ow '  other:
    <<: *base')"
cc_oth u18 2 "a quoted property key with a flow value is read, but an unquoted odd key is not" "unsupported complex key ${cc_ounsup}" other.yml "$(ow '  other:
    ? name
    : ci-complete')"
cc_oth u19 2 "a job property at a shallower indent than the first one" "unsupported job property line ${cc_ounsup}" other.yml "$(ow '  other:
      runs-on: ubuntu-latest
    name: ci-complete')"
cc_oth u20 2 "a tab in the jobs section" "tab in jobs ${cc_ounsup}" other.yml "$(ow "  other:
${cc_tab}name: x")"
cc_oth u21 2 "a job id at a shallower indent than the first job" "unsupported job key line ${cc_ounsup}" other.yml "$(printf '%s\n' 'name: Other' 'on: push' 'jobs:' '    a:' '      name: x' '  ci-complete:' '    name: y')"
cc_oth u22 2 "a top-level line after jobs" "top-level line after jobs ${cc_ounsup}" other.yml "$(ow '  other:
    name: x
env:
  A: b')"
cc_oth u23 2 "a column-0 continuation line after jobs" "unclosed quoted scalar ${cc_ounsup}" other.yml "$(ow '  other:
    description: "a
b"
  ci-complete:
    name: y')"
cc_oth u24 2 "no jobs section" "no jobs section ${cc_ounsup}" other.yml "$(printf '%s\n' 'name: Other' 'on: push')"
cc_oth u25 2 "an empty jobs section" "no jobs ${cc_ounsup}" other.yml "$(printf '%s\n' 'name: Other' 'on: push' 'jobs:')"
cc_oth u26 2 "jobs in flow style" "unsupported jobs value ${cc_ounsup}" other.yml "$(printf '%s\n' 'name: Other' 'on: push' 'jobs: {ci-complete: {}}')"
cc_oth u27 2 "a quoted jobs key" "unsupported top-level line ${cc_ounsup}" other.yml "$(printf '%s\n' 'name: Other' 'on: push' '"jobs":' '  ci-complete: {}')"
cc_oth u28 2 "a document separator" "unsupported top-level line ${cc_ounsup}" other.yml "$(printf '%s\n' '---' 'name: Other' 'jobs:' '  other:' '    name: x')"
cc_oth u29 2 "a quoted multi-line scalar before jobs that fakes a top-level line" "unclosed quoted scalar ${cc_ounsup}" other.yml "$(printf '%s\n' 'name: "Other' 'x"' 'jobs:' '  other:' '    name: x')"
cc_oth u30 2 "a second jobs key" "top-level line after jobs ${cc_ounsup}" other.yml "$(ow '  other:
    name: x
jobs:
  ci-complete: {}')"
# 陰性: ファイルの読み（scan_file）
d="${cc_dir}/oth-symlink"
mkdir -p "${d}"
cp "${cc_dir}/ok.yml" "${d}/ci.yml"
cp "${cc_dir}/pr-title.yml" "${d}/pr-title.yml"
ow '  other:
    name: Other' > "${d}/real.txt"
ln -s "${d}/real.txt" "${d}/other.yml"
cc_expect "another workflow file: a symbolic link is cannot-inspect" 2 "${d}/ci.yml" "another workflow file is a symbolic link"
d="${cc_dir}/oth-dangling"
mkdir -p "${d}"
cp "${cc_dir}/ok.yml" "${d}/ci.yml"
cp "${cc_dir}/pr-title.yml" "${d}/pr-title.yml"
ln -s "${d}/does-not-exist" "${d}/other.yml"
cc_expect "another workflow file: a dangling symbolic link is cannot-inspect" 2 "${d}/ci.yml" "another workflow file is a symbolic link"
# ファイルでもディレクトリでもないもの（FIFO）は読めないものとして 2（読もうとして固まらない。ファイルの判定が先）
d="${cc_dir}/oth-fifo"
mkdir -p "${d}"
cp "${cc_dir}/ok.yml" "${d}/ci.yml"
cp "${cc_dir}/pr-title.yml" "${d}/pr-title.yml"
mkfifo "${d}/other.yml"
cc_expect "another workflow file: a FIFO is cannot-inspect" 2 "${d}/ci.yml" "another workflow file is not readable"
cc_othbytes() { # <名前> <期待> <断片> <printf の書式>: 別のファイルの末尾にコメント行（書式の出力を含む）を足す
  local name="$1" want="$2" frag="$3" fmt="$4" d="${cc_dir}/othb-$1"
  mkdir -p "${d}"
  cp "${cc_dir}/ok.yml" "${d}/ci.yml"
  cp "${cc_dir}/pr-title.yml" "${d}/pr-title.yml"
  # shellcheck disable=SC2059 # 書式の 8 進のエスケープ（\NNN）を printf に解釈させるため、変数を書式にする（呼び出し側は固定の文字列だけ）
  { ow '  other:
    name: Other'; printf "${fmt}"; } > "${d}/other.yml"
  cc_expect "another workflow file: ${name}" "${want}" "${d}/ci.yml" "${frag}"
}
cc_othbytes cr 2 "${cc_ctl}" '# a\rb\n'
cc_othbytes nul 2 "${cc_ctl}" '# a\000b\n'
cc_othbytes nel 2 "${cc_ctl}" '# a\302\205b\n'
cc_othbytes lone-0x85 2 "${cc_u8}" '# a\205  name: ci-complete\n'
cc_othbytes valid-utf8 0 "all covered" '# \346\227\245\n'
# 別のファイルがあっても pr-title.yml の照合は先に効く（pr-title.yml の変異は 2 のまま）
d="${cc_dir}/oth-with-ptmut"
mkdir -p "${d}"
cp "${cc_dir}/ok.yml" "${d}/ci.yml"
m_sub 's/^    timeout-minutes: 5$/    timeout-minutes: 6/' < "${cc_dir}/pr-title.yml" > "${d}/pr-title.yml"
ow '  other:
    name: Other' > "${d}/other.yml"
cc_expect "another workflow file: a plain other file does not hide a pr-title.yml change" 2 "${d}/ci.yml" "${cc_ptf}"
# pr-title.yml 自身の中で、ジョブの check 名を ci-complete に変える形・同名の別ジョブを足す形（canon_p の全体照合が 2 にする）
cc_pt name-ci-complete 2 "${cc_ptf}" m_sub 's/"PR title (Conventional Commits)"/ci-complete/'
cc_pt extra-job-ci-complete 2 "${cc_ptf}" m_append '  ci-complete:
    runs-on: ubuntu-latest'
cc_pt extra-job-pr-title-name 2 "${cc_ptf}" m_append '  dup:
    name: "PR title (Conventional Commits)"
    runs-on: ubuntu-latest'


# ---- #7537: E・M の行の後に長い出力が続いても見落とさない ----
# 実物の awk の読みは E・M を最後の行に出すため、入力の工夫では長い後続を作れない。PATH の先頭の偽の awk が、実物の出力に E か M の行があるときだけ、後ろに約 2 MiB の行を足す。
# パイプで grep -q に流すと書き手が Broken pipe になり、一致が「なし」に化ける。
cc_bp="${cc_dir}/bp"
mkdir -p "${cc_bp}/bin"
cc_real_awk="$(command -v awk)"
cat > "${cc_bp}/bin/awk" <<FAKE
#!/bin/sh
o="${cc_bp}/o.\$\$"
trap 'rm -f "\$o"' EXIT
trap 'exit 1' INT TERM HUP PIPE
rc=0
"${cc_real_awk}" "\$@" > "\$o" || rc=\$?
cat "\$o"
if grep -q -e '^E ' -e '^M\$' "\$o"; then
  "${cc_real_awk}" 'BEGIN { for (i = 0; i < 40000; i++) print "Z 000000000000000000000000000000000000000000000000" }'
fi
exit \$rc
FAKE
chmod +x "${cc_bp}/bin/awk"
# cc_bp_expect <ケース名> <期待の終了コード> <ci.yml のパス> <期待する出力の断片>
cc_bp_expect() {
  local rc=0 out
  out="$(PATH="${cc_bp}/bin:${PATH}" "${HOOK_BASH}" "${cc}" "$3" 2>&1 < /dev/null)" || rc=$?
  if [ "${rc}" -eq "$2" ] && [[ "${out}" == *"$4"* ]]; then
    pass "ci-needs: $1"
  else
    fail "ci-needs: $1" "want rc=$2 frag='$4', got rc=${rc}: ${out:0:400}"
  fi
}
d="${cc_bp}/missing"
mkdir -p "${d}"
cp "${cc_dir}/pr-title.yml" "${d}/pr-title.yml"
awk '/^  ci-complete:/ { exit } { print }' "${cc_dir}/ok.yml" > "${d}/ci.yml"
cc_bp_expect "an early 'ci-complete is missing' line followed by long output is seen" 1 "${d}/ci.yml" "violation: ci-complete job is missing"
d="${cc_bp}/unsup"
mkdir -p "${d}"
cp "${cc_dir}/pr-title.yml" "${d}/pr-title.yml"
printf 'jobs:\n\tx:\n' > "${d}/ci.yml"
cc_bp_expect "an early parse error line followed by long output is seen" 2 "${d}/ci.yml" "cannot interpret the workflow file (unsupported job key line"
d="${cc_bp}/other"
mkdir -p "${d}"
cp "${cc_dir}/pr-title.yml" "${d}/pr-title.yml"
cp "${cc_dir}/ok.yml" "${d}/ci.yml"
printf 'jobs:\n  other:\n    strategy:\n      matrix: {}\n' > "${d}/other.yml"
cc_bp_expect "an early parse error line of another workflow file followed by long output is seen" 2 "${d}/ci.yml" "job-level strategy in another workflow file"

finish "part 16"
