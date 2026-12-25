#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 31（#7505）。入口 test-hooks.sh の part の並列実行の回帰テスト。
# 入口は test-hooks.sh（`make test-hooks`・CI の test-hooks ジョブ）。単体でも実行できる。
# 入口の本物を work_dir へ複写し、parts と solo_parts の行だけを差し替えて、小さな偽の part を流す（本物の part は呼ばない）。
# 最小の準備は test-hooks-core.sh が持つ。part の間で状態は引き継がない。
# shellcheck disable=SC2016 # 単引用符の中の変数は、偽の part の本文として fixture の中で展開させる（ファイル全体）
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

cd "${work_dir}"

th_n=0
th_dir=""
th_rc=0
th_out=""
# th_fixture <parts> <solo_parts>: 新しい fixture を作る。part の本文は th_part で足す。
th_fixture() {
  th_n=$((th_n + 1))
  th_dir="${work_dir}/entry-${th_n}"
  mkdir -p "${th_dir}/scripts/hooks" "${th_dir}/tmp" "${th_dir}/state"
  cp "${HOOKS_DIR}/../lib.sh" "${th_dir}/scripts/lib.sh"
  sed -e "s/^parts=\".*\"\$/parts=\"$1\"/" -e "s/^solo_parts=\".*\"\$/solo_parts=\"$2\"/" \
    "${HOOKS_DIR}/test-hooks.sh" > "${th_dir}/scripts/hooks/test-hooks.sh"
  if ! grep -qxF "parts=\"$1\"" "${th_dir}/scripts/hooks/test-hooks.sh" \
    || ! grep -qxF "solo_parts=\"$2\"" "${th_dir}/scripts/hooks/test-hooks.sh"; then
    echo "test-hooks: cannot rewrite the parts lines of the entry" >&2
    exit 1
  fi
}
# th_part <番号> <本文>: 偽の part を作る。本文の中の ST は fixture の状態の置き場。
th_part() {
  {
    echo 'set -euo pipefail'
    printf 'ST=%q\n' "${th_dir}/state"
    printf '%s\n' "$2"
  } > "${th_dir}/scripts/hooks/test-hooks-$1.sh"
}
th_ok='echo "1 0" >> "${TEST_HOOKS_COUNTS_FILE}"'
# th_run <並列数（- は未設定）>: 入口を流し、終了コードを th_rc、出力を th_out に入れる。
th_run() {
  local jobs=(env "TEST_HOOKS_JOBS=$1")
  if [ "$1" = "-" ]; then
    jobs=(env -u TEST_HOOKS_JOBS)
  fi
  th_rc=0
  TMPDIR="${th_dir}/tmp" "${jobs[@]}" "${HOOK_BASH}" "${th_dir}/scripts/hooks/test-hooks.sh" > "${th_dir}/out" 2>&1 || th_rc=$?
  th_out="$(cat "${th_dir}/out")"
}
# th_tmp_empty: 入口の TMPDIR に何も残っていないこと
th_tmp_empty() { [ -z "$(ls -A "${th_dir}/tmp")" ]; }
# 偽の part の中で pid を開始時刻と一緒に控える関数。
th_note='note() { echo "$1 $(ps -p "$1" -o lstart= 2> /dev/null)" >> "${ST}/pids"; }'
th_squeeze() { sed -e 's/  */ /g' -e 's/^ //' -e 's/ $//'; }
# th_reap_left: 控えた pid のうち残っているものを th_left、控えた数を th_count に入れる。
# KILL は、開始時刻を取り直して空でなく記録と一致するときだけ送る（番号が再利用されうる。確かめられなければ偽物の眠りが終わるのに任せる）。
th_reap_left() {
  local p start now i
  th_left=""
  th_count=0
  [ -e "${th_dir}/state/pids" ] || return 0
  while read -r p start; do
    th_count=$((th_count + 1))
    i=0
    while kill -0 "${p}" 2> /dev/null && [ "${i}" -lt 30 ]; do
      sleep 0.1
      i=$((i + 1))
    done
    if kill -0 "${p}" 2> /dev/null; then
      th_left="${th_left} ${p}"
      now="$(ps -p "${p}" -o lstart= 2> /dev/null | th_squeeze)" || now=""
      if [ -n "${now}" ] && [ "${now}" = "$(printf '%s\n' "${start}" | th_squeeze)" ]; then
        kill -9 "${p}" 2> /dev/null || true
      fi
    fi
  done < "${th_dir}/state/pids"
}
# th_check <説明> <期待の終了コード> <期待の出力の全体>
th_check() {
  if [ "${th_rc}" -eq "$2" ] && [ "${th_out}" = "$3" ] && th_tmp_empty; then
    pass "test-hooks entry: $1"
  else
    fail "test-hooks entry: $1" "expected exit $2, got ${th_rc}" "temp left: $(ls -A "${th_dir}/tmp")" "want: $3" "got: ${th_out}"
  fi
}

# ---- 並列に進み、終わる順が逆でも番号の順に混ざらず出る。part 1 は part 2 が終わった印を待つ（直列なら約 10 秒で失敗の行を出す）
th_wait_2='i=0; while [ ! -e "${ST}/done2" ] && [ "${i}" -lt 100 ]; do sleep 0.1; i=$((i + 1)); done; [ -e "${ST}/done2" ] || echo "part 2 did not run at the same time"'
th_fixture "1 2 3" ""
th_part 1 "echo p1-start; ${th_wait_2}; echo p1-err >&2; printf p1-no-newline; ${th_ok}"
th_part 2 "echo p2-a; ${th_ok}; echo p2-b; : > \"\${ST}/done2\""
th_part 3 "echo p3; ${th_ok}"
th_run 2
th_check "parts run in parallel and their output comes out in part order, not mixed" 0 "p1-start
p1-err
p1-no-newline
p2-a
p2-b
p3
# passed: 3, failed: 0"

# ---- 並列数 1 は番号の順に 1 本ずつ（solo の part があっても順は変えない）。未設定でも通る
th_seq='echo "s$N" >> "${ST}/log"; sleep 0.2; echo "e$N" >> "${ST}/log"; echo "p$N"'
th_fixture "1 2 3" "2"
for th_i in 1 2 3; do
  th_part "${th_i}" "N=${th_i}; ${th_seq}; ${th_ok}"
done
th_run 1
th_log="$(tr '\n' ' ' < "${th_dir}/state/log")"
if [ "${th_rc}" -eq 0 ] && [ "${th_log}" = "s1 e1 s2 e2 s3 e3 " ]; then
  pass "test-hooks entry: TEST_HOOKS_JOBS=1 runs one part at a time in part order"
else
  fail "test-hooks entry: TEST_HOOKS_JOBS=1 runs one part at a time in part order" "exit ${th_rc}, log: ${th_log}" "output: ${th_out}"
fi
th_run -
th_check "an unset TEST_HOOKS_JOBS decides the number of jobs itself" 0 "p1
p2
p3
# passed: 3, failed: 0"

# ---- 単独の part は、ほかの part と重ならない
th_alone='mkdir "${ST}/run.$N"; sleep 0.3; for f in "${ST}"/run.*; do if [ "${f}" != "${ST}/run.$N" ]; then if [ "$N" = 2 ] || [ "${f}" = "${ST}/run.2" ]; then : > "${ST}/overlap"; fi; fi; done; sleep 0.1; rmdir "${ST}/run.$N"'
th_fixture "1 2 3 4" "2"
for th_i in 1 2 3 4; do
  th_part "${th_i}" "N=${th_i}; ${th_alone}; ${th_ok}"
done
th_run 4
if [ "${th_rc}" -eq 0 ] && [ ! -e "${th_dir}/state/overlap" ]; then
  pass "test-hooks entry: a solo part does not overlap with any other part"
else
  fail "test-hooks entry: a solo part does not overlap with any other part" "exit ${th_rc}" "output: ${th_out}"
fi

# ---- 不正な並列数は、part を 1 つも起動せず 2
th_fixture "1" ""
th_part 1 ": > \"\${ST}/ran\"; ${th_ok}"
for th_v in "" 0 17 -1 08 " 2" 2x abc; do
  th_run "${th_v}"
  if [ "${th_rc}" -eq 2 ] && [ "${th_out}" = "test-hooks: TEST_HOOKS_JOBS must be an integer from 1 to 16" ] && [ ! -e "${th_dir}/state/ran" ] && th_tmp_empty; then
    pass "test-hooks entry: TEST_HOOKS_JOBS='${th_v}' is rejected"
  else
    fail "test-hooks entry: TEST_HOOKS_JOBS='${th_v}' is rejected" "exit ${th_rc}" "output: ${th_out}"
  fi
done

# ---- 失敗の検知（並列と直列の両方）
for th_j in 1 4; do
  # 計数を報告せずに終わる（早期の 0 終了・強制停止・壊れた行・2 行）
  th_fixture "1 2 3 4 5" ""
  th_part 1 "${th_ok}"
  th_part 2 "exit 0"
  th_part 3 'kill -9 $$'
  th_part 4 'echo "1 x" >> "${TEST_HOOKS_COUNTS_FILE}"'
  th_part 5 "${th_ok}; ${th_ok}"
  th_run "${th_j}"
  # 強制停止の part では、シェルがジョブの停止の文を出すことがあるため、入口の行だけを比べる
  th_out="$(grep -E '^(not ok|# passed)' "${th_dir}/out" || true)"
  th_check "a part that ends without reporting its counts is a failure (jobs ${th_j})" 1 "not ok - test-hooks: part 2 ended without reporting its counts (exit 0)
not ok - test-hooks: part 3 ended without reporting its counts (exit 137)
not ok - test-hooks: part 4 ended without reporting its counts (exit 0)
not ok - test-hooks: part 5 ended without reporting its counts (exit 0)
# passed: 1, failed: 4"

  # 算術に渡せない語（区切りの文字・8 進と読まれる 0・負の数・桁あふれ）は、入口を落とさず 1 件の失敗にする
  th_fixture "1 2 3 4 5 6" ""
  th_part 1 "${th_ok}"
  th_i=2
  for th_line in "1 0 0:" "1:2 0" "08 0" "-1 0" "1000000000 0"; do
    th_part "${th_i}" "echo '${th_line}' >> \"\${TEST_HOOKS_COUNTS_FILE}\""
    th_i=$((th_i + 1))
  done
  th_run "${th_j}"
  th_check "malformed counts are a failure and do not stop the entry (jobs ${th_j})" 1 "not ok - test-hooks: part 2 ended without reporting its counts (exit 0)
not ok - test-hooks: part 3 ended without reporting its counts (exit 0)
not ok - test-hooks: part 4 ended without reporting its counts (exit 0)
not ok - test-hooks: part 5 ended without reporting its counts (exit 0)
not ok - test-hooks: part 6 ended without reporting its counts (exit 0)
# passed: 1, failed: 5"

  # 計数の後に非 0。失敗を報告済みなら足さない
  th_fixture "1 2" ""
  th_part 1 "${th_ok}; exit 3"
  th_part 2 'echo "1 2" >> "${TEST_HOOKS_COUNTS_FILE}"; exit 1'
  th_run "${th_j}"
  th_check "a non-zero exit after reporting no failures is a failure (jobs ${th_j})" 1 "not ok - test-hooks: part 1 exited 3 after reporting no failures
# passed: 2, failed: 3"
done

# ---- 起動の間の入口の stderr（start.N）は、起動できなかった part と中断のときだけ出る。part は ${TMPDIR%/*}/start.N へ書き足して見立てる
th_mark='echo "start-$N" >> "${TMPDIR%/*}/start.$N"; echo "p$N"'
th_fixture "1 2 3 4" ""
th_part 1 "N=1; ${th_mark}; ${th_ok}"
th_part 2 "N=2; ${th_mark}; echo '0 1' >> \"\${TEST_HOOKS_COUNTS_FILE}\"; exit 1"
th_part 3 "N=3; ${th_mark}; ${th_ok}; exit 3"
th_part 4 "N=4; ${th_mark}"
th_run 4
th_check "what the entry printed while starting a part is not shown for a part that did start, even if it failed" 1 "p1
p2
p3
not ok - test-hooks: part 3 exited 3 after reporting no failures
p4
not ok - test-hooks: part 4 ended without reporting its counts (exit 0)
# passed: 2, failed: 3"

# part 2 の出力先をふさいで、子のリダイレクトを失敗させる。入口は出力を読めず途中終了するが、シェルの誤りの行は残る
th_fixture "1 2" ""
th_part 1 'mkdir "${TMPDIR%/*}/out.2"; '"${th_ok}"
th_part 2 ": > \"\${ST}/ran\"; ${th_ok}"
th_run 1
if [ "${th_rc}" -eq 1 ] && grep -q '/scripts/hooks/test-hooks\.sh: line [0-9]*: .*/out\.2: ' "${th_dir}/out" \
  && [ ! -e "${th_dir}/state/ran" ] && th_tmp_empty; then
  pass "test-hooks entry: the error of a part that could not be started is shown"
else
  fail "test-hooks entry: the error of a part that could not be started is shown" "exit ${th_rc}" "output: ${th_out}"
fi

# 中断のときは、報告の前の part の start.N が出る（1 本ずつなので、part 2 が動く時点で part 1 は報告済み）
th_fixture "1 2" ""
th_part 1 "N=1; ${th_mark}; ${th_ok}"
th_part 2 'N=2; '"${th_mark}"'; : > "${ST}/ready"; sleep 60 & wait'
set -m
TMPDIR="${th_dir}/tmp" TEST_HOOKS_JOBS=1 "${HOOK_BASH}" "${th_dir}/scripts/hooks/test-hooks.sh" > "${th_dir}/out" 2>&1 &
th_pid=$!
set +m
th_i=0
while [ ! -e "${th_dir}/state/ready" ] && [ "${th_i}" -lt 300 ]; do
  sleep 0.1
  th_i=$((th_i + 1))
done
kill -TERM "${th_pid}" 2> /dev/null || true
th_i=0
while kill -0 "${th_pid}" 2> /dev/null && [ "${th_i}" -lt 400 ]; do
  sleep 0.1
  th_i=$((th_i + 1))
done
if kill -0 "${th_pid}" 2> /dev/null; then
  kill -9 -- "-${th_pid}" 2> /dev/null || true
  kill -9 "${th_pid}" 2> /dev/null || true
fi
th_rc=0
wait "${th_pid}" || th_rc=$?
if [ "${th_rc}" -eq 143 ] && grep -qx 'start-2' "${th_dir}/out" && ! grep -qx 'start-1' "${th_dir}/out" && th_tmp_empty; then
  pass "test-hooks entry: what was printed while starting a part is shown when interrupted"
else
  fail "test-hooks entry: what was printed while starting a part is shown when interrupted" "exit ${th_rc}" "output: $(cat "${th_dir}/out")"
fi

# 起動の最中（stderr が start.N を向く間）の中断でも interrupted の行が出る。複写した入口の set を差し替え、起動の中で自分に TERM を送る
th_fixture "1" ""
th_part 1 "${th_ok}"
th_entry="${th_dir}/scripts/hooks/test-hooks.sh"
awk '$0 == "on_signal() {" { print "set() { builtin set \"$@\"; if [ \"$1\" = +m ]; then kill -TERM $$; fi; }" } { print }' \
  "${th_entry}" > "${th_entry}.new"
mv "${th_entry}.new" "${th_entry}"
th_run 1
if [ "${th_rc}" -eq 143 ] && grep -q 'test-hooks: interrupted; stopping the running parts' "${th_dir}/out" && th_tmp_empty; then
  pass "test-hooks entry: an interrupt while starting a part still shows the interrupted line"
else
  fail "test-hooks entry: an interrupt while starting a part still shows the interrupted line" "exit ${th_rc}" "output: ${th_out}"
fi
# 同じ入口で、後始末の表示が終わり、一時領域を消すことを見る。
# th_run_bounded <bash の引数...>: th_entry を SIGPIPE を既定に戻して流し、標準出力は fd 3 へ出す。終わらない不具合で
# 領域を埋めないよう、ファイルの大きさ（ulimit -f）と時間（約 30 秒）の上限を置き、超えたら止める（終了コードが 143 でなくなる）
th_run_bounded() {
  local pid i=0
  set -m
  (
    ulimit -f 2048
    TMPDIR="${th_dir}/tmp" TEST_HOOKS_JOBS=1 exec python3 -I -c 'import os, signal, sys
signal.signal(signal.SIGPIPE, signal.SIG_DFL)
signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
os.execvp(sys.argv[1], sys.argv[1:])' "${HOOK_BASH}" ${@+"$@"} "${th_entry}"
  ) >&3 2> "${th_dir}/err" &
  pid=$!
  set +m
  while kill -0 "${pid}" 2> /dev/null && [ "${i}" -lt 300 ]; do
    sleep 0.1
    i=$((i + 1))
  done
  if kill -0 "${pid}" 2> /dev/null; then
    kill -9 -- "-${pid}" 2> /dev/null || true
    kill -9 "${pid}" 2> /dev/null || true
  fi
  th_rc=0
  wait "${pid}" || th_rc=$?
}
# th_cleanup_check <説明>
th_cleanup_check() {
  if [ "${th_rc}" -eq 143 ] && th_tmp_empty; then
    pass "test-hooks entry: $1"
  else
    fail "test-hooks entry: $1" "exit ${th_rc}" "temp left: $(ls -A "${th_dir}/tmp")" "stderr (tail): $(tail -n 5 "${th_dir}/err")"
  fi
}
if command -v python3 > /dev/null 2>&1; then
  # 読み手の無い FIFO（閉じたパイプ）へ向ける
  mkfifo "${th_dir}/pipe"
  exec 4<> "${th_dir}/pipe"
  exec 3> "${th_dir}/pipe"
  exec 4>&-
  th_run_bounded
  exec 3>&-
  th_cleanup_check "the temp files are removed even if the output pipe is closed"
  # 後始末の表示の間に shell が stderr へ書く（trace）
  exec 3> "${th_dir}/out"
  th_run_bounded -x
  exec 3>&-
  th_cleanup_check "cleanup finishes even if the shell writes to stderr while it shows a start file"
elif [ -n "${CI:-}" ] || [ -n "${GITHUB_ACTIONS:-}" ]; then
  fail "test-hooks entry: cleanup with a closed output pipe" "missing prerequisite: python3 (required in CI)"
else
  echo "ok - test-hooks entry: cleanup with a closed output pipe # SKIP python3 is not available (not counted as a pass)"
fi

# ---- parts の一覧と実在するファイルの不一致
th_mismatch() { # <説明> <parts> <作る part の番号> <期待の出力>
  th_fixture "$2" ""
  local n
  for n in $3; do
    th_part "${n}" ": > \"\${ST}/ran\"; ${th_ok}"
  done
  th_run 4
  if [ -e "${th_dir}/state/ran" ]; then
    th_out="a part ran: ${th_out}"
  fi
  th_check "$1" 1 "$4"
}
th_mismatch "a part file that is not listed is a failure" "1" "1 2" "test-hooks: parts lists 1 part(s) but 2 test-hooks-<N>.sh file(s) exist"
th_mismatch "a listed part without a file is a failure" "1 2" "1" "test-hooks: part 2 listed in parts does not exist"
th_mismatch "a part listed twice is a failure" "1 1" "1 2" "test-hooks: part 1 is listed more than once in parts"

# ---- 中断（TERM・INT・HUP）で、子の part・孫・一時ファイルを残さない
# 偽の part: 自分・背景の子・独自のプロセスグループの孫の pid を書き、一時ディレクトリを EXIT トラップで消す形で待つ。
# part 2 の孫は TERM を無視する（猶予の後の KILL まで届くこと。TERM の回だけ）。
th_hang='t="$(mktemp -d "${TMPDIR}/own.XXXXXX")"; printf "%s\n" "${t}" > "${ST}/tmp$N"; trap "rm -rf \"\${t}\"; : > \"\${ST}/cleaned$N\"" EXIT
if [ "$N" = 2 ] && [ -e "${ST}/stubborn" ]; then "${BASH}" -c "trap \"\" TERM; exec sleep 60" & else sleep 60 & fi
note "$!"
set -m; sleep 60 & note "$!"; set +m
note "$$"; echo "partial-$N"; : > "${ST}/ready$N"; wait'
for th_sig in TERM INT HUP; do
  case "${th_sig}" in
    TERM) th_want=143 ;;
    INT) th_want=130 ;;
    HUP) th_want=129 ;;
  esac
  # 起動の時点で無視されている信号は trap できない（nohup の下の HUP 等）。part 11 と同じく、CI では失敗、ローカルでは skip。
  set -m
  "${HOOK_BASH}" -c "trap 'exit 7' ${th_sig}; kill -${th_sig} \$\$; exit 0" > /dev/null 2>&1 &
  th_probe=$!
  set +m
  th_probe_rc=0
  wait "${th_probe}" || th_probe_rc=$?
  if [ "${th_probe_rc}" -ne 7 ]; then
    if [ -n "${CI:-}" ] || [ -n "${GITHUB_ACTIONS:-}" ]; then
      fail "test-hooks entry: ${th_sig} stops the parts" "missing prerequisite: ${th_sig} cannot be trapped in this shell (required in CI)"
    else
      echo "ok - test-hooks entry: ${th_sig} stops the parts # SKIP ${th_sig} cannot be trapped in this shell (not counted as a pass)"
    fi
    continue
  fi
  th_fixture "1 2 3" ""
  for th_i in 1 2; do
    th_part "${th_i}" "${th_note}; N=${th_i}; ${th_hang}"
  done
  th_part 3 ": > \"\${ST}/ran3\"; ${th_ok}"
  if [ "${th_sig}" = TERM ]; then
    : > "${th_dir}/state/stubborn"
  fi
  set -m
  TMPDIR="${th_dir}/tmp" TEST_HOOKS_JOBS=2 "${HOOK_BASH}" "${th_dir}/scripts/hooks/test-hooks.sh" > "${th_dir}/out" 2>&1 &
  th_pid=$!
  set +m
  th_i=0
  while { [ ! -e "${th_dir}/state/ready1" ] || [ ! -e "${th_dir}/state/ready2" ]; } && [ "${th_i}" -lt 300 ]; do
    sleep 0.1
    th_i=$((th_i + 1))
  done
  th_ready=0
  if [ -e "${th_dir}/state/ready1" ] && [ -e "${th_dir}/state/ready2" ]; then
    th_ready=1
  fi
  # INT は端末の Ctrl-C と同じくグループへ、TERM・HUP は入口の pid だけへ送る
  if [ "${th_sig}" = INT ]; then
    kill -INT -- "-${th_pid}" 2> /dev/null || true
  else
    kill -"${th_sig}" "${th_pid}" 2> /dev/null || true
  fi
  th_i=0
  while kill -0 "${th_pid}" 2> /dev/null && [ "${th_i}" -lt 400 ]; do
    sleep 0.1
    th_i=$((th_i + 1))
  done
  if kill -0 "${th_pid}" 2> /dev/null; then
    kill -9 -- "-${th_pid}" 2> /dev/null || true
  fi
  th_rc=0
  wait "${th_pid}" || th_rc=$?
  th_reap_left
  # 中断の前に part が書いた出力は、消す前に番号の順に出る
  th_partial="$(grep '^partial-' "${th_dir}/out" | tr '\n' ' ' || true)"
  if [ "${th_ready}" -eq 1 ] && [ "${th_partial}" = "partial-1 partial-2 " ] && [ "${th_rc}" -eq "${th_want}" ] && [ "${th_count}" -eq 6 ] && [ -z "${th_left}" ] \
    && [ -e "${th_dir}/state/cleaned1" ] && [ -e "${th_dir}/state/cleaned2" ] && [ ! -e "${th_dir}/state/ran3" ] && th_tmp_empty; then
    pass "test-hooks entry: ${th_sig} stops the parts and their children, runs their cleanup and leaves no temp files (exit ${th_want})"
  else
    fail "test-hooks entry: ${th_sig} stops the parts and their children, runs their cleanup and leaves no temp files (exit ${th_want})" \
      "ready ${th_ready}, exit ${th_rc}, pids ${th_count}, still running:${th_left:- none}" \
      "temp left: $(ls -A "${th_dir}/tmp")" "output: $(cat "${th_dir}/out")"
  fi
done

# ---- 入口が set -e で途中終了しても、実行中の part を残さない（part 2 が、part 3 の一時領域の名前を先にふさいで入口の mkdir を失敗させる）
# 2 回目は、入口の一時領域に jobs という名前のディレクトリもふさぐ（停止の対象の一覧が一時ファイルの書き込みに依存しないこと）。
for th_block in "" 'mkdir "${TMPDIR%/*}/jobs"; '; do
  th_name="an early exit of the entry stops the running parts"
  if [ -n "${th_block}" ]; then
    th_name="${th_name} even when a temp file cannot be written"
  fi
  th_fixture "1 2 3" ""
  th_part 1 "${th_note}"'; sleep 60 & note "$!"; note "$$"; : > "${ST}/ready1"; wait'
  th_part 2 'i=0; while [ ! -e "${ST}/ready1" ] && [ "${i}" -lt 300 ]; do sleep 0.1; i=$((i + 1)); done; '"${th_block}"'mkdir "${TMPDIR%/*}/tmp.3"; echo "1 0" >> "${TEST_HOOKS_COUNTS_FILE}"'
  th_part 3 ": > \"\${ST}/ran3\"; ${th_ok}"
  th_run 2
  th_reap_left
  if [ "${th_rc}" -ne 0 ] && [ "${th_count}" -eq 2 ] && [ -z "${th_left}" ] && [ ! -e "${th_dir}/state/ran3" ] && th_tmp_empty; then
    pass "test-hooks entry: ${th_name}"
  else
    fail "test-hooks entry: ${th_name}" "exit ${th_rc}, pids ${th_count}, still running:${th_left:- none}" "temp left: $(ls -A "${th_dir}/tmp")" "output: ${th_out}"
  fi
done

# ---- 入口の関数を取り出して流す（番号の再利用は実際には起こせないため、kill 等を差し替えて見立てる）
# th_func <関数名>: 入口の本物から関数の定義を取り出す。
th_func() {
  awk -v head="$1() {" 'index($0, head) == 1 { on = 1 } on { print } on && $0 == "}" { exit }' "${HOOKS_DIR}/test-hooks.sh"
}
# th_harness <行...>: 前置きを付けて流し、th_rc と th_out に入れる。
th_harness() {
  printf '%s\n' 'set -euo pipefail' "$@" > "${work_dir}/harness.sh"
  th_rc=0
  th_out="$("${HOOK_BASH}" "${work_dir}/harness.sh" 2>&1)" || th_rc=$?
}

# グループ 200 は一度空になり、後で同じ番号が「生きている」に戻る。最後の KILL の対象に入らないこと
th_kp="$(th_func kill_parts)"
th_harness 'roots="" ticks=0' \
  'live_jobs() { roots="100 200"; }' \
  'members() { :; }' \
  'signal_parts() { echo "signal $1:$(printf " %s" $2)"; }' \
  'sleep() { ticks=$((ticks + 1)); [ "${ticks}" -le 200 ] || exit 3; }' \
  'kill() { case "$*" in "-0 -- -200") [ "${ticks}" -gt 5 ] ;; *) return 0 ;; esac; }' \
  "${th_kp}" 'kill_parts'
if [ -n "${th_kp}" ] && [ "${th_rc}" -eq 0 ] && [ "${th_out}" = "signal TERM: 100 200
signal KILL: 100" ]; then
  pass "test-hooks entry: a process group that became empty is never signalled again"
else
  fail "test-hooks entry: a process group that became empty is never signalled again" "exit ${th_rc}" "output: ${th_out}"
fi

# kill -0 が常に成功しても（番号の再利用）、終わった子を回収して終了コードを控える
th_lj="$(th_func live_jobs)"
th_wo="$(th_func wait_one)"
th_harness 'ticks=0 part_rc=() next_report=0 running_count=1' 'ordered=(1)' \
  'report_part() { :; }' \
  'kill() { return 0; }' \
  'sleep() { ticks=$((ticks + 1)); [ "${ticks}" -le 50 ] || exit 3; command sleep "$@"; }' \
  "${th_lj}" "${th_wo}" \
  '(exit 7) &' 'running=" $!:1"' 'wait_one' \
  'echo "rc=${part_rc[1]} count=${running_count} running=[${running}]"'
if [ -n "${th_lj}" ] && [ -n "${th_wo}" ] && [ "${th_rc}" -eq 0 ] && [ "${th_out}" = "rc=7 count=0 running=[]" ]; then
  pass "test-hooks entry: a finished part is collected even if its pid number looks alive"
else
  fail "test-hooks entry: a finished part is collected even if its pid number looks alive" "exit ${th_rc}" "output: ${th_out}"
fi

# 起動の間の入口の stderr は start.N に入る（set を差し替えて、起動の中で 1 行出させる）
th_sp="$(th_func start_part)"
mkdir "${work_dir}/launch"
: > "${work_dir}/launch/test-hooks-1.sh"
th_harness "counts_dir=$(printf '%q' "${work_dir}/launch") HOOKS_DIR=$(printf '%q' "${work_dir}/launch") running='' running_count=0" \
  'set() { echo from-launch >&2; builtin set "$@"; }' \
  "${th_sp}" 'start_part 1' 'wait'
# 本物の起動を流すので、bash 3.2 の setpgid の警告も start.1 に入りうる（分けて書かれ、行の途中に挟まることもある）。出現の数だけを数える
th_started="$(cat "${work_dir}/launch/start.1" 2> /dev/null || true)"
th_lines="$(grep -o 'from-launch' "${work_dir}/launch/start.1" 2> /dev/null | wc -l | tr -d ' ' || true)"
if [ -n "${th_sp}" ] && [ "${th_rc}" -eq 0 ] && [ -z "${th_out}" ] && [ "${th_lines}" = 2 ]; then
  pass "test-hooks entry: the stderr of the entry while starting a part goes to its start file"
else
  fail "test-hooks entry: the stderr of the entry while starting a part goes to its start file" "exit ${th_rc}" "output: ${th_out}" "start file: ${th_started}"
fi

finish "part 31"
