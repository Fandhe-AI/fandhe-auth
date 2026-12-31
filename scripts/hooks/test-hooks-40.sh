#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 40。scripts/ci-test-group.sh（CI の試験の 2 分割と「ちょうど 1 回」の照合。#8313）を
# 作った一覧と記録・偽の cargo で流し（ビルドしない）、ci.yml の ci-complete が 2 つ目の試験のジョブの失敗・打ち切り・skip・needs の欠けで落ちることを見る。
# 入口は test-hooks.sh（`make test-hooks`・CI の test-hooks ジョブ）。jq が要る。無ければ CI（CI か GITHUB_ACTIONS が設定）では失敗、ローカルでは TAP の `# SKIP`（合格に数えない）。
# 期待は緩めない（AUDB-6）。偽の cargo のため、実際の cargo の出力の形は示さない（形が変われば照合は不一致で落ちる）。
# shellcheck disable=SC2016 # 単引用符の中の変数は偽の道具の本文と yml の文字列で、展開させない
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

if ! command -v jq > /dev/null 2>&1; then
  if [ -n "${CI:-}" ] || [ -n "${GITHUB_ACTIONS:-}" ]; then
    fail "ci-test-group: jq is required in CI" "missing prerequisite"
  else
    echo "ok - ci-test-group # SKIP jq not found (not counted as a pass)"
  fi
  finish "part 40"
  exit 0
fi

tg="${HOOKS_DIR}/../ci-test-group.sh"
tg_dir="${work_dir}/tg"
mkdir -p "${tg_dir}/bin"

# ---- 一覧の fixture: 名指しの 8 名（plugin_contract は 2 package）と、名指しでない単体・統合・doctest ----
tg_heavy="mutation outbound_contract outbound_stalled_contract plugin_contract prod_build_scan session_renewal_tokens_fake session_token_store session_token_store_processes"
tg_tests() { # <名前>... : test の target の並び（JSON の断片）
  local n sep=""
  for n in "$@"; do
    printf '%s{"name":"%s","kind":["test"],"test":true,"doctest":false}' "${sep}" "${n}"
    sep=","
  done
}
tg_lib='{"name":"a","kind":["lib"],"test":true,"doctest":true}'
tg_meta() { # <ファイル名> <a の追加の target の JSON> [b の target の JSON]
  # shellcheck disable=SC2086 # tg_heavy は空白区切りの名前の並び
  printf '{"packages":[{"name":"a","targets":[%s,%s,%s]},{"name":"b","targets":[%s]}]}\n' \
    "${tg_lib}" "$(tg_tests ${tg_heavy})" "$2" "${3:-$(tg_tests plugin_contract)}" > "${tg_dir}/$1"
}
tg_meta ok.json "$(tg_tests newly_added)"

# tg_log <行の並び（"lib a a" / "test b x" / "doc - a"）>: cargo の記録の形にする
tg_log() {
  local kind pkg name
  while read -r kind pkg name; do
    case "${kind}" in
      lib) printf '     Running unittests src/lib.rs (target/debug/build/%s/00aa/out/%s-00aa)\n' "${pkg}" "${name}" ;;
      test) printf '     Running tests/%s.rs (target/debug/build/%s/00aa/out/%s-00aa)\n' "${name}" "${pkg}" "${name}" ;;
      doc) printf '   Doc-tests %s\n' "${name}" ;;
    esac
    printf '\nrunning 1 test\ntest t ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n\n'
  done
}

tg_run() { # <ケース名> <期待の終了コード> <期待する出力の断片> <引数>...
  local label="$1" want="$2" frag="$3" rc=0 out
  shift 3
  out="$("${HOOK_BASH}" "${tg}" "$@" 2>&1 < /dev/null)" || rc=$?
  if [ "${rc}" -eq "${want}" ] && { [ -z "${frag}" ] || [[ "${out}" == *"${frag}"* ]]; }; then
    pass "ci-test-group: ${label}"
  else
    fail "ci-test-group: ${label}" "want rc=${want} frag='${frag}', got rc=${rc}: ${out}"
  fi
}

# ---- 分け方 ----
g1="$("${HOOK_BASH}" "${tg}" plan 1 "${tg_dir}/ok.json")" || g1="plan failed"
g2="$("${HOOK_BASH}" "${tg}" plan 2 "${tg_dir}/ok.json")" || g2="plan failed"
g1_want="$(printf 'doc - a\nlib a a\ntest a newly_added')"
if [ "${g1}" = "${g1_want}" ]; then pass "ci-test-group: an unlisted new target and the doctests go to group 1"; else fail "ci-test-group: an unlisted new target and the doctests go to group 1" "${g1}"; fi
if [ "$(printf '%s\n' "${g2}" | grep -c '^test ')" -eq 9 ] && [ "$(printf '%s\n' "${g2}" | wc -l | tr -d ' ')" -eq 9 ]; then
  pass "ci-test-group: group 2 has the listed names from every package and nothing else"
else
  fail "ci-test-group: group 2 has the listed names from every package and nothing else" "${g2}"
fi

# ---- 照合: 正しい記録と、壊した記録 ----
printf '%s\n' "${g1}" | tg_log > "${tg_dir}/g1.log"
printf '%s\n' "${g2}" | tg_log > "${tg_dir}/g2.log"
tg_run "the log of group 1 passes" 0 "group 1 ran 3 targets exactly once" verify 1 "${tg_dir}/ok.json" "${tg_dir}/g1.log"
tg_run "the log of group 2 passes" 0 "group 2 ran 9 targets exactly once" verify 2 "${tg_dir}/ok.json" "${tg_dir}/g2.log"

printf '%s\n' "${g2}" | sed '/^test a mutation$/d' | tg_log > "${tg_dir}/bad.log"
tg_run "a missing target fails" 1 "did not run: test a mutation" verify 2 "${tg_dir}/ok.json" "${tg_dir}/bad.log"
printf '%s\ntest a mutation\n' "${g1}" | tg_log > "${tg_dir}/bad.log"
tg_run "a target of the other group (in both groups) fails" 1 "ran unexpectedly or twice: test a mutation" verify 1 "${tg_dir}/ok.json" "${tg_dir}/bad.log"
printf '%s\ntest a newly_added\n' "${g2}" | tg_log > "${tg_dir}/bad.log"
tg_run "a group 1 target run by group 2 fails" 1 "ran unexpectedly or twice: test a newly_added" verify 2 "${tg_dir}/ok.json" "${tg_dir}/bad.log"
printf '%s\ntest b plugin_contract\n' "${g2}" | tg_log > "${tg_dir}/bad.log"
tg_run "a target run twice fails" 1 "ran unexpectedly or twice: test b plugin_contract" verify 2 "${tg_dir}/ok.json" "${tg_dir}/bad.log"
printf '%s\n' "${g1}" | sed '/^doc /d' | tg_log > "${tg_dir}/bad.log"
tg_run "missing doctests fail" 1 "did not run: doc - a" verify 1 "${tg_dir}/ok.json" "${tg_dir}/bad.log"
printf '%s\ndoc - a\n' "${g2}" | tg_log > "${tg_dir}/bad.log"
tg_run "doctests in group 2 fail" 1 "ran unexpectedly or twice: doc - a" verify 2 "${tg_dir}/ok.json" "${tg_dir}/bad.log"
sed 's/^test result: ok\. /test result: FAILED. /' "${tg_dir}/g1.log" > "${tg_dir}/bad.log"
tg_run "a failed result fails" 1 "no successful test result" verify 1 "${tg_dir}/ok.json" "${tg_dir}/bad.log"
grep -v '^test result:' "${tg_dir}/g1.log" > "${tg_dir}/bad.log"
tg_run "a section without a result line fails" 1 "no successful test result" verify 1 "${tg_dir}/ok.json" "${tg_dir}/bad.log"
sed 's|target/debug/build/a/00aa/out/|target/debug/deps/|' "${tg_dir}/g1.log" > "${tg_dir}/bad.log"
tg_run "an unknown Running line shape fails" 1 "did not run" verify 1 "${tg_dir}/ok.json" "${tg_dir}/bad.log"
: > "${tg_dir}/bad.log"
tg_run "an empty log fails" 1 "did not run" verify 1 "${tg_dir}/ok.json" "${tg_dir}/bad.log"

# ---- 一覧の誤りは検査不能 ----
printf '{"packages":[{"name":"a","targets":[%s,%s]}]}\n' "${tg_lib}" "$(tg_tests newly_added)" > "${tg_dir}/nonamed.json"
tg_run "a listed name without a target is rejected" 2 "no test target is named mutation" plan 1 "${tg_dir}/nonamed.json"
tg_meta bin.json '{"name":"x","kind":["bin"],"test":true,"doctest":false}'
tg_run "a bin target is rejected" 2 "cannot split" plan 1 "${tg_dir}/bin.json"
tg_meta example.json '{"name":"x","kind":["example"],"test":false,"doctest":false}'
tg_run "an example target is rejected" 2 "cannot split" plan 1 "${tg_dir}/example.json"
tg_meta feat.json '{"name":"x","kind":["test"],"test":true,"doctest":false,"required-features":["f"]}'
tg_run "a target with required-features is rejected" 2 "cannot split" plan 1 "${tg_dir}/feat.json"
tg_meta off.json '{"name":"x","kind":["test"],"test":false,"doctest":false}'
tg_run "a test target with test = false is rejected" 2 "cannot split" plan 1 "${tg_dir}/off.json"
tg_run "an unknown group is a usage error" 2 "usage" plan 3 "${tg_dir}/ok.json"
tg_run "no argument is a usage error" 2 "usage"

# ---- 流す経路（偽の cargo）: 選択の並び・doctest の回数・cargo の失敗の伝わり ----
cat > "${tg_dir}/bin/cargo" << 'FAKE'
#!/bin/bash
if [ "$1" = metadata ]; then cat "${TG_DIR}/${TG_META:-ok.json}"; exit 0; fi
echo "$*" >> "${TG_DIR}/calls"
case " $* " in
  *" --doc "*) cat "${TG_DIR}/doc.log"; exit "${TG_DOC_RC:-${TG_RC:-0}}" ;;
  *) cat "${TG_DIR}/run.log" ;;
esac
exit "${TG_RC:-0}"
FAKE
chmod +x "${tg_dir}/bin/cargo"
tg_fake() { # <組> <cargo の終了コード>。結果は tg_rc・tg_out・calls
  : > "${tg_dir}/calls"
  tg_rc=0
  tg_out="$(PATH="${tg_dir}/bin:${PATH}" TG_DIR="${tg_dir}" TG_RC="$2" "${HOOK_BASH}" "${tg}" "$1" 2>&1 < /dev/null)" || tg_rc=$?
}
printf '%s\n' "${g1}" | sed '/^doc /d' | tg_log > "${tg_dir}/run.log"
printf '%s\n' "${g1}" | grep '^doc ' | tg_log > "${tg_dir}/doc.log"
tg_fake 1 0
tg_calls_want="$(printf 'test --workspace --locked --color never --lib --test newly_added\ntest --workspace --locked --color never --doc')"
if [ "${tg_rc}" -eq 0 ] && [ "$(cat "${tg_dir}/calls")" = "${tg_calls_want}" ]; then
  pass "ci-test-group: group 1 runs --lib, its tests and the doctests once"
else
  fail "ci-test-group: group 1 runs --lib, its tests and the doctests once" "rc=${tg_rc}: ${tg_out}" "$(cat "${tg_dir}/calls")"
fi
tg_fake 1 101
if [ "${tg_rc}" -eq 101 ]; then pass "ci-test-group: a cargo failure is not hidden by tee"; else fail "ci-test-group: a cargo failure is not hidden by tee" "rc=${tg_rc}: ${tg_out}"; fi
TG_DOC_RC=101 tg_fake 1 0
if [ "${tg_rc}" -eq 101 ]; then pass "ci-test-group: a doctest-only failure is not hidden"; else fail "ci-test-group: a doctest-only failure is not hidden" "rc=${tg_rc}: ${tg_out}"; fi
TG_META=bin.json tg_fake 1 0
if [ "${tg_rc}" -eq 2 ] && [ ! -s "${tg_dir}/calls" ]; then pass "ci-test-group: an unsupported target stops before any test runs"; else fail "ci-test-group: an unsupported target stops before any test runs" "rc=${tg_rc}: ${tg_out}"; fi
printf '%s\n' "${g2}" | tg_log > "${tg_dir}/run.log"
tg_fake 2 0
tg_calls_want="test --workspace --locked --color never$(for n in ${tg_heavy}; do printf ' --test %s' "${n}"; done)"
if [ "${tg_rc}" -eq 0 ] && [ "$(cat "${tg_dir}/calls")" = "${tg_calls_want}" ]; then
  pass "ci-test-group: group 2 runs only the listed names, without --lib and --doc"
else
  fail "ci-test-group: group 2 runs only the listed names, without --lib and --doc" "rc=${tg_rc}: ${tg_out}" "$(cat "${tg_dir}/calls")"
fi

# ---- ci.yml: 2 つの試験のジョブと ci-complete ----
tg_ci="${HOOKS_DIR}/../../.github/workflows/ci.yml"
tg_job() { awk -v id="  $1:" '$0 == id { f = 1; next } f && /^  [a-z][a-z0-9-]*:$/ { exit } f' "${tg_ci}"; }
for pair in "build-test 1" "build-test-2 2"; do
  job="${pair% *}"
  if [ "$(tg_job "${job}" | grep -c "^        run: make test-ci-${pair#* }\$")" -eq 1 ]; then
    pass "ci-test-group: ci.yml job ${job} runs make test-ci-${pair#* }"
  else
    fail "ci-test-group: ci.yml job ${job} runs make test-ci-${pair#* }" "step line not found"
  fi
done
tg_keys() { tg_job "$1" | grep 'cargo-build-test-' || true; }
if [ -n "$(tg_keys build-test)" ] && [ "$(tg_keys build-test | grep -v 'cache-primary-key')" = "$(tg_keys build-test-2)" ] &&
  [ "$(tg_job build-test-2 | grep -c 'actions/cache/save')" -eq 0 ]; then
  pass "ci-test-group: build-test-2 restores the same cache key and does not save"
else
  fail "ci-test-group: build-test-2 restores the same cache key and does not save" "$(tg_keys build-test-2)"
fi

tg_jq="$(tg_job ci-complete | awk "/jq -e --arg ev/ { f = 1; next } f && /length == 0'/ { sub(/'.*/, \"\"); print; exit } f")"
tg_complete() { # <ケース名> <期待: pass|fail> <event> <build-test-2 の result>
  local rc=0 got=pass
  jq -n --arg r "$4" '{"build-test": {result: "success"}, "build-test-2": {result: $r}}' | jq -e --arg ev "$3" "${tg_jq}" > /dev/null 2>&1 || rc=$?
  [ "${rc}" -eq 0 ] || got=fail
  if [ -n "${tg_jq}" ] && [ "${got}" = "$2" ] && [ "${rc}" -le 1 ]; then
    pass "ci-test-group: ci-complete $1"
  else
    fail "ci-test-group: ci-complete $1" "want $2, got ${got} (jq rc=${rc})"
  fi
}
for ev in pull_request push; do
  tg_complete "passes when the second test job succeeds (${ev})" pass "${ev}" success
  for r in failure cancelled skipped; do
    tg_complete "fails when the second test job is ${r} (${ev})" fail "${ev}" "${r}"
  done
done

mkdir -p "${tg_dir}/wf"
cp "${HOOKS_DIR}/../../.github/workflows/pr-title.yml" "${tg_dir}/wf/pr-title.yml"
sed '/^      - build-test-2$/d' "${tg_ci}" > "${tg_dir}/wf/ci.yml"
tg_rc=0
tg_out="$("${HOOK_BASH}" "${HOOKS_DIR}/../check-ci-complete.sh" "${tg_dir}/wf/ci.yml" 2>&1 < /dev/null)" || tg_rc=$?
if [ "${tg_rc}" -eq 1 ] && [[ "${tg_out}" == *"build-test-2"* ]]; then
  pass "ci-test-group: removing the second test job from ci-complete needs is a violation"
else
  fail "ci-test-group: removing the second test job from ci-complete needs is a violation" "rc=${tg_rc}: ${tg_out}"
fi

finish "part 40"
