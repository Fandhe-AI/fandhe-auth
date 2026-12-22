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

  # 計数の後に非 0。失敗を報告済みなら足さない
  th_fixture "1 2" ""
  th_part 1 "${th_ok}; exit 3"
  th_part 2 'echo "1 2" >> "${TEST_HOOKS_COUNTS_FILE}"; exit 1'
  th_run "${th_j}"
  th_check "a non-zero exit after reporting no failures is a failure (jobs ${th_j})" 1 "not ok - test-hooks: part 1 exited 3 after reporting no failures
# passed: 2, failed: 3"
done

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
echo "$!" >> "${ST}/pids"
set -m; sleep 60 & echo "$!" >> "${ST}/pids"; set +m
echo "$$" >> "${ST}/pids"; echo "partial-$N"; : > "${ST}/ready$N"; wait'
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
    th_part "${th_i}" "N=${th_i}; ${th_hang}"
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
  th_left=""
  th_count=0
  if [ -e "${th_dir}/state/pids" ]; then
    while read -r th_p; do
      th_count=$((th_count + 1))
      th_i=0
      while kill -0 "${th_p}" 2> /dev/null && [ "${th_i}" -lt 30 ]; do
        sleep 0.1
        th_i=$((th_i + 1))
      done
      if kill -0 "${th_p}" 2> /dev/null; then
        th_left="${th_left} ${th_p}"
        kill -9 "${th_p}" 2> /dev/null || true
      fi
    done < "${th_dir}/state/pids"
  fi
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
th_fixture "1 2 3" ""
th_part 1 'sleep 60 & echo "$!" >> "${ST}/pids"; echo "$$" >> "${ST}/pids"; : > "${ST}/ready1"; wait'
th_part 2 'i=0; while [ ! -e "${ST}/ready1" ] && [ "${i}" -lt 300 ]; do sleep 0.1; i=$((i + 1)); done; mkdir "${TMPDIR%/*}/tmp.3"; echo "1 0" >> "${TEST_HOOKS_COUNTS_FILE}"'
th_part 3 ": > \"\${ST}/ran3\"; ${th_ok}"
th_run 2
th_left=""
th_count=0
if [ -e "${th_dir}/state/pids" ]; then
  while read -r th_p; do
    th_count=$((th_count + 1))
    th_i=0
    while kill -0 "${th_p}" 2> /dev/null && [ "${th_i}" -lt 30 ]; do
      sleep 0.1
      th_i=$((th_i + 1))
    done
    if kill -0 "${th_p}" 2> /dev/null; then
      th_left="${th_left} ${th_p}"
      kill -9 "${th_p}" 2> /dev/null || true
    fi
  done < "${th_dir}/state/pids"
fi
if [ "${th_rc}" -ne 0 ] && [ "${th_count}" -eq 2 ] && [ -z "${th_left}" ] && [ ! -e "${th_dir}/state/ran3" ] && th_tmp_empty; then
  pass "test-hooks entry: an early exit of the entry stops the running parts"
else
  fail "test-hooks entry: an early exit of the entry stops the running parts" "exit ${th_rc}, pids ${th_count}, still running:${th_left:- none}" "temp left: $(ls -A "${th_dir}/tmp")" "output: ${th_out}"
fi

finish "part 31"
