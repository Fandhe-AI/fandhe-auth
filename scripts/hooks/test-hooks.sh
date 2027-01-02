#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テスト（CI の test-hooks ジョブ・`make test-hooks`）。
#
# 一時ディレクトリに使い捨ての git リポジトリを作り、secret-scan.sh の検出・許可ケースと
# commit-msg-check.sh の OK / NG ケースを実際のスクリプトで検証する。
# 基本の外部依存は bash と git（part 16 の ci-needs は awk・sort・comm・uniq・grep・cut・head・tr・wc・od・dirname・basename も使う。test-hooks.sh 自身は mktemp・rm・mkdir・chmod・cat・wc・tail・sleep も使い、getconf・ps・awk は無くても動く）。part 13（ci-timing）と part 15（pr-base-check）と part 37（scheduled-liveness）と part 40（ci-test-group）は jq も要り、無ければ CI では失敗、ローカルでは skip する。msrv・install-msrv の節は cargo・jq・tomllib を持つ python3（3.11 以上）も要し、
# 前提が足りなければ CI（CI か GITHUB_ACTIONS が設定されている）では失敗、ローカルでは skip する。
# 出力先が閉じた後始末の試験（part 31）は python3 を要し、前提の扱いは同じ。
# secret-scan の /dev/tcp 風のパスの試験（part 8 の T10）も python3 と bash の /dev/tcp のリダイレクトを要し、前提の扱いは同じ（CI では失敗、ローカルでは skip）。
# ルートは権限（chmod 000 等）を迂回するため、その権限に頼る試験（part 3・part 8 の T4・T7・T18 と check-safe-html.sh の S403）は、CI では失敗、ローカルでは理由を出して skip する（#6175）。
# 中断の試験（part 11。shellcheck-staged）の HUP の回は、HUP を trap できるシェルを前提とし、無ければ CI では失敗、ローカルでは skip する。
# vendored（check-openssl-vendored.sh）の節と test-paths の節（part 23）と core-calls の節（part 24）と secret-expose の節（part 32）と set-cookie の節（part 34）と console-iso の節（part 35）と pid-exits の節（part 39。結線の試験を除く）と provider-api の節（part 41）は tomllib を持つ python3（3.11 以上）を要し、前提が無ければ CI では失敗、ローカルでは skip する。
# crate-deps の節（part 7）と check-lib-deps の節（part 12）と check-non-exhaustive の節（part 21。clippy も要る）と check-db-deps の節（part 22）と check-sign-deps の節（part 36）と check-plugin-sdk の節（part 38）は cargo が要り、無ければ CI では失敗、ローカルでは TAP の `# SKIP`（合格に数えない）。part 12 の secret-deps の試験は python3 も要る（扱いは同じ）。フックではなく CI で実行する（.claude/rules/git-hooks.md）。
#
# 回帰ケースは過去に見つかった fail-open の不具合クラスに対応する:
#   (a) 検査エラーを「一致なし」と同一視する
#   (b) 非 UTF-8 の内容でロケール依存の照合が一致しなくなる
#   (c) hunk 内の `++ b/...` で始まる追加行を `+++ b/` ヘッダと誤認する
#   (d) 利用者の git 設定（色・外部 diff・textconv・prefix）で diff の出力形式が変わる
#   (e) git の失敗がパイプ・here-string に隠れる
#
# フックは本スクリプトを実行している bash（${BASH}）で起動する。macOS 標準の bash 3.2 での
# 互換性は `/bin/bash scripts/hooks/test-hooks.sh` で確認できる（本スクリプトも 3.2 互換で書く）。
#
#
# 本ファイルは入口で、試験の本体は part（test-hooks-1.sh 〜 test-hooks-N.sh）と共有部（test-hooks-core.sh・test-hooks-lib.sh・test-hooks-sc-lib.sh）に分けてある。
# 検査（shellcheck）の時間を縮めるため、バッチに分けて並列に流せる大きさに分けてある（lefthook の pre-commit の時間予算。
# .claude/rules/git-hooks.md。TASK-6）。part は別の bash として起動し、計数を合算する。
# part は並列に流し、出力は part ごとに受けて番号の順に出す（#7505）。並列数は CPU の数（上限 8。取れなければ 2）で決め、
# TEST_HOOKS_JOBS（1〜16 の整数。1 は番号の順に 1 本ずつ）で変えられる。それ以外の値は終了コード 2。
# part の間で状態（変数・関数・cwd）は引き継がない。part を足したら下の parts にも足す。
#
# 検出させる例示値はすべて実行時に組み立て、本ファイル自体のコミットが secret-scan に
# 検知されないようにする（実体は test-hooks-lib.sh）。
set -euo pipefail
# 相対パスの cd が CDPATH に左右されない（CDPATH=. で cd が移動先を標準出力へ出し DIR が 2 行になる）ように、DIR の解決より前に外す（#6173）。
unset CDPATH
HOOKS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib.sh
source "${HOOKS_DIR}/../lib.sh"

reject_args "$(basename "$0")" "$@"

parts="1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41"

# parts が実在する part のファイル（test-hooks-<数字>.sh）と一致しなければ失敗にする（足した part の起動漏れ・消した part の素通りを防ぐ）
part_files=0
for part_file in "${HOOKS_DIR}"/test-hooks-[0-9]*.sh; do
  if [ -e "${part_file}" ]; then
    part_files=$((part_files + 1))
  fi
done
parts_listed=0
seen_parts=" "
for part in ${parts}; do
  # 同じ番号を 2 回書いても件数が合ってしまうため、重複は拒否する
  case "${seen_parts}" in
    *" ${part} "*)
      echo "test-hooks: part ${part} is listed more than once in parts" >&2
      exit 1
      ;;
  esac
  seen_parts="${seen_parts}${part} "
  parts_listed=$((parts_listed + 1))
  if [ ! -e "${HOOKS_DIR}/test-hooks-${part}.sh" ]; then
    echo "test-hooks: part ${part} listed in parts does not exist" >&2
    exit 1
  fi
done
if [ "${parts_listed}" -ne "${part_files}" ]; then
  echo "test-hooks: parts lists ${parts_listed} part(s) but ${part_files} test-hooks-<N>.sh file(s) exist" >&2
  exit 1
fi

# 並列のときに、ほかの part と重ねず単独で流す part（先に 1 本ずつ流す）。
# 10: 偽の shellcheck の障壁が約 10 秒で打ち切り、同時に進んだ数を見る。起動が遅れると誤って落ちる。
# 11: 中断（TERM・HUP）の試験。固定の眠り（0.3〜0.5 秒）での同期、秒数の上限、ps の観測があり、負荷で不安定になる。
# 31: 固定の眠りでの待ちと中断の信号の試験があり、同じ基準に当たる。
solo_parts="10 11 31"

jobs_cap=8
if [ -n "${TEST_HOOKS_JOBS+set}" ]; then
  case "${TEST_HOOKS_JOBS}" in
    [1-9] | 1[0-6]) max_jobs="${TEST_HOOKS_JOBS}" ;;
    *)
      echo "test-hooks: TEST_HOOKS_JOBS must be an integer from 1 to 16" >&2
      exit 2
      ;;
  esac
else
  # getconf _NPROCESSORS_ONLN は Linux と macOS の両方にある。取れない・数でないときは小さい値にする。
  ncpu="$(getconf _NPROCESSORS_ONLN 2> /dev/null)" || ncpu=""
  case "${ncpu}" in
    '' | *[!0-9]* | 0*) max_jobs=2 ;;
    [1-9]) max_jobs="${ncpu}" ;;
    *) max_jobs="${jobs_cap}" ;;
  esac
  if [ "${max_jobs}" -gt "${jobs_cap}" ]; then
    max_jobs="${jobs_cap}"
  fi
fi
if [ "${max_jobs}" -eq 1 ]; then
  solo_parts=""
fi

# part ごとの計数（counts.N）・出力（out.N）・一時領域（tmp.N）を置く。相対の TMPDIR でも part が cd した後に届くよう、絶対パスにする。
counts_dir="$(mktemp -d "${TMPDIR:-/tmp}/test-hooks-counts.XXXXXX")"
# 終了の後始末。set -e の途中終了でも、実行中の part を止めてから一時領域を消す（中断の後に重ねて呼んでも、止める対象が無いだけ）。
# start.N（part の起動の間の入口の stderr）は、消す前に次の 2 つの場合だけ出す。
# - out.N が普通のファイルでない part: fork かリダイレクトの失敗で、原因は start.N にしかない。
#   out.N があれば part は起動できていて、合否は out.N・計数・終了コードで決まる。start.N に入りうるのは起動の警告・fork の再試行の文・
#   bash -x の trace 等なので、失敗した part でも出さない（全出力の比較が揺れる）。
# - 中断したときの、報告の前の part: 起動の最中の中断では interrupted の行が start.N に入る。
# stderr が start.N を向いたまま後始末に入ることがあるので stdout へ出す。表示には fork を使わない（組み込みだけで読む）。
# 出力先のパイプが閉じていても一時領域を消すよう、PIPE も無視する。書けなければ表示をやめる。
# 表示の間の stderr は捨てる。start.N を向いたままだと、誤りの文や trace が読んでいるファイル自身に足されて終わらない。
interrupted=""
cleanup() {
  local part i=0 line=""
  trap '' INT TERM HUP PIPE
  kill_parts || true
  chmod -R u+rwx "${counts_dir}" 2> /dev/null || true
  for part in ${parts}; do
    if [ ! -f "${counts_dir}/out.${part}" ] || { [ -n "${interrupted}" ] && [ "${i}" -ge "${next_report}" ]; }; then
      if [ -s "${counts_dir}/start.${part}" ]; then
        while IFS= read -r line || [ -n "${line}" ]; do
          printf '%s\n' "${line}" || break
        done 2> /dev/null < "${counts_dir}/start.${part}" || true
      fi
    fi
    i=$((i + 1))
  done
  rm -rf "${counts_dir}"
}
trap cleanup EXIT
counts_dir="$(cd "${counts_dir}" && pwd)"

# members <プロセスグループの並び>: そのグループに属するプロセスと、その子孫を「pid:pgid」で 1 行ずつ出す。
# 読む側は for で回す（here-string は一時ファイルを書けないと中身を飛ばす）。
members() {
  ps -A -o pid= -o ppid= -o pgid= 2> /dev/null | awk -v groups="$1" -v self="$$" '
    BEGIN { n = split(groups, a, " "); for (i = 1; i <= n; i++) group[a[i]] = 1 }
    { parent[$1] = $2; pgid[$1] = $3; if ($3 in group) want[$1] = 1 }
    END {
      do {
        changed = 0
        for (p in parent) if (!(p in want) && (parent[p] in want)) { want[p] = 1; changed = 1 }
      } while (changed)
      for (p in want) if (p != self) print p ":" pgid[p]
    }'
}

# signal_parts <信号> <実行中の part の pid> <members の出力>: part 本体を先に、残りを後に、1 プロセスに 1 回だけ送る。
# ps が使えず members の出力が空のときは、part のプロセスグループ宛てに送る。停止中のプロセスは CONT が無いと TERM を処理できない。
signal_parts() {
  local sig="$1" roots="$2" list="$3" pid entry
  if [ -z "${list}" ]; then
    for pid in ${roots}; do
      kill -"${sig}" -- "-${pid}" 2> /dev/null || true
      kill -CONT -- "-${pid}" 2> /dev/null || true
    done
    return 0
  fi
  for pid in ${roots}; do
    kill -"${sig}" "${pid}" 2> /dev/null || true
    kill -CONT "${pid}" 2> /dev/null || true
  done
  for entry in ${list}; do
    pid="${entry%%:*}"
    case " ${roots} " in
      *" ${pid} "*) continue ;;
    esac
    kill -"${sig}" "${pid}" 2> /dev/null || true
    kill -CONT "${pid}" 2> /dev/null || true
  done
}

# live_jobs: 実行中・停止中のジョブ（part のプロセスグループの先頭）の pid を roots に空白区切りで入れる。
# 終わったジョブの pid は、番号が再利用されうるため含めない。一時ファイルは使わない（書けないと「対象なし」になる）。
live_jobs() {
  local nl=$'\n'
  roots="$(jobs -pr; jobs -ps)" || roots=""
  roots="${roots//${nl}/ }"
}

# 起動した part（背景ジョブ）とその子孫を止める。TERM で part の EXIT トラップに後始末をさせ、残れば KILL する。
# 独自のプロセスグループを作る孫（part 8 の set -m 等）は、ps の親子関係で辿り、そのグループも控える。
# 後の確認と KILL は ps を取り直し、控えたグループに今も属するプロセスとその子孫だけを対象にする（控えた pid へは送らない）。
# 一度空になったグループは外して戻さない（番号が再利用されうる）。
kill_parts() {
  local roots="" list groups keep entry pid waited=0
  live_jobs
  [ -n "${roots// /}" ] || return 0
  list="$(members "${roots}")" || list=""
  groups="${roots}"
  for entry in ${list}; do
    groups="${groups} ${entry##*:}"
  done
  signal_parts TERM "${roots}" "${list}"
  while :; do
    sleep 0.1
    waited=$((waited + 1))
    list="$(members "${groups}")" || list=""
    keep=""
    for pid in ${groups}; do
      if kill -0 -- "-${pid}" 2> /dev/null; then
        keep="${keep} ${pid}"
        continue
      fi
      for entry in ${list}; do
        if [ "${entry##*:}" = "${pid}" ]; then
          keep="${keep} ${pid}"
          break
        fi
      done
    done
    groups="${keep}"
    [ -n "${list}${groups}" ] || return 0
    [ "${waited}" -lt 100 ] || break
  done
  live_jobs
  if [ -n "${list}" ]; then
    signal_parts KILL "${roots}" "${list}"
  else
    signal_parts KILL "${groups}" ""
  fi
}

# print_output <part>: part の出力を出す。改行で終わらない出力の後ろに、次の行が連結されないようにする。
print_output() {
  local out="${counts_dir}/out.$1"
  cat "${out}"
  if [ -s "${out}" ] && [ -n "$(tail -c 1 "${out}")" ]; then
    echo
  fi
}

# part_rc[<part>]: 終わった part の終了コード。running: 実行中の「pid:part」の並び。
part_rc=()
running=""
running_count=0
ordered=()
for part in ${parts}; do
  ordered+=("${part}")
done
next_report=0
reported=0
passed=0
failed=0
crashed=0
exit_mismatch=0

on_signal() {
  local i
  trap '' INT TERM HUP
  interrupted=1
  echo "test-hooks: interrupted; stopping the running parts" >&2
  kill_parts || true
  # まだ出していない出力（終わって順番待ちの part と、止めた part の途中まで）を、消す前に番号の順に出す
  i="${next_report}"
  while [ "${i}" -lt "${#ordered[@]}" ]; do
    if [ -e "${counts_dir}/out.${ordered[${i}]}" ]; then
      print_output "${ordered[${i}]}" || true
    fi
    i=$((i + 1))
  done
  exit "$1"
}
trap 'on_signal 130' INT
trap 'on_signal 143' TERM
trap 'on_signal 129' HUP

# start_part <part>: part を背景で起動する。set -m で独立したプロセスグループにする
# （中断のときにグループごと止められる。また、ジョブ制御なしの背景では INT が無視された状態で始まる）。
# fork した子は、自分のリダイレクトを当てる前の警告（macOS の bash 3.2 の setpgid 等）を入口の stderr へ出すため、起動の間は start.N で受ける。
# 先に start.N を作るのは、まとまりのリダイレクトの失敗では set -e が効かない bash があるため。
start_part() {
  mkdir "${counts_dir}/tmp.$1"
  : > "${counts_dir}/counts.$1"
  : > "${counts_dir}/start.$1"
  {
    set -m
    TEST_HOOKS_COUNTS_FILE="${counts_dir}/counts.$1" TMPDIR="${counts_dir}/tmp.$1" \
      "${BASH}" "${HOOKS_DIR}/test-hooks-$1.sh" < /dev/null > "${counts_dir}/out.$1" 2>&1 &
    running="${running} $!:$1"
    set +m
    running_count=$((running_count + 1))
  } 2> "${counts_dir}/start.$1"
}

# is_count <語>: 算術に渡せる件数（9 桁以下の数字。先頭の余分な 0 は 8 進と読まれるので不可）。
is_count() {
  case "$1" in '' | *[!0-9]* | 0?*) return 1 ;; esac
  [ "${#1}" -le 9 ]
}

# report_part <part>: 終わった part の出力を出し、計数を合算する。計数のファイルは、ちょうど 1 行の「passed failed」でなければならない。
report_part() {
  local part="$1" rc="${part_rc[$1]}" file="${counts_dir}/counts.$1"
  local lines part_passed="" part_failed="" rest=""
  print_output "${part}"
  lines="$(wc -l < "${file}")"
  if [ "${lines}" -eq 1 ]; then
    read -r part_passed part_failed rest < "${file}" || true
  fi
  if is_count "${part_passed}" && is_count "${part_failed}" && [ -z "${rest}" ]; then
    passed=$((passed + part_passed))
    failed=$((failed + part_failed))
    # 計数のあとに非 0 で終わった part。失敗を報告した part（finish が 1 で終わる）は計数に入っているので足さず、
    # 失敗 0 を報告したのに非 0 で終わったときだけ、計数と終了コードの不一致を 1 件の失敗として足す。
    if [ "${rc}" -ne 0 ] && [ "${part_failed}" = "0" ]; then
      echo "not ok - test-hooks: part ${part} exited ${rc} after reporting no failures"
      exit_mismatch=$((exit_mismatch + 1))
    fi
  else
    echo "not ok - test-hooks: part ${part} ended without reporting its counts (exit ${rc})"
    crashed=$((crashed + 1))
  fi
  reported=$((reported + 1))
}

# wait_one: どれかの part が終わるまで待ち、終了コードを控える。番号の順に、出せるところまで出力する（wait -n は bash 3.2 に無い）。
# 生死はジョブ表で決める（kill -0 は再利用された番号を生きていると読む）。一覧が取れないと全て「終わった」側になるが、
# 続く wait が本当の終わりまで待つので、終了コードは正しい。
wait_one() {
  local entry pid part rc still roots finished=0
  while [ "${finished}" -eq 0 ]; do
    still=""
    live_jobs
    for entry in ${running}; do
      pid="${entry%%:*}"
      part="${entry##*:}"
      if case " ${roots} " in *" ${pid} "*) true ;; *) false ;; esac; then
        still="${still} ${entry}"
      else
        rc=0
        wait "${pid}" || rc=$?
        part_rc[part]="${rc}"
        running_count=$((running_count - 1))
        finished=1
      fi
    done
    running="${still}"
    [ "${finished}" -eq 1 ] || sleep 0.1
  done
  while [ "${next_report}" -lt "${#ordered[@]}" ]; do
    part="${ordered[${next_report}]}"
    [ -n "${part_rc[${part}]:-}" ] || break
    report_part "${part}"
    next_report=$((next_report + 1))
  done
}

for part in ${parts}; do
  case " ${solo_parts} " in
    *" ${part} "*) ;;
    *) continue ;;
  esac
  start_part "${part}"
  while [ "${running_count}" -gt 0 ]; do
    wait_one
  done
done
for part in ${parts}; do
  case " ${solo_parts} " in
    *" ${part} "*) continue ;;
  esac
  while [ "${running_count}" -ge "${max_jobs}" ]; do
    wait_one
  done
  start_part "${part}"
done
while [ "${running_count}" -gt 0 ]; do
  wait_one
done

# 出力していない part が残れば（起動していない・終了を取れていない）失敗にする
if [ "${reported}" -ne "${parts_listed}" ]; then
  echo "not ok - test-hooks: reported ${reported} of ${parts_listed} part(s)"
  crashed=$((crashed + 1))
fi

# 計数を報告せずに終わった part・計数のあとに非 0 で終わった part は、それぞれ 1 件の失敗として足す（not ok の行は上で出した）
failed=$((failed + crashed + exit_mismatch))

echo "# passed: ${passed}, failed: ${failed}"
if [ "${failed}" -ne 0 ]; then
  exit 1
fi
