#!/usr/bin/env bash
# CI の試験を 2 組に分けて流し、その組の対象がちょうど 1 回ずつ流れたことを確かめる（#8313）。
# 呼び出し元: `make test-ci-1`（ci.yml の build-test）・`make test-ci-2`（build-test-2）。ローカルの `make test` は分けずに全部を流す。
#
# 分け方:
#   組 2 = GROUP2_TESTS の名前の統合試験（同じ名前は全 package のものが入る）。
#   組 1 = 残りの全部（全 crate の単体試験・名指しでない統合試験・doctest）。足した試験は一覧に足さなくても組 1 に入る。
# 一覧は両ジョブが同じ commit の `cargo metadata` から作るため、2 つの組の和は全体、重なりは空になる（毎回確かめる）。
# 選択は `--workspace` に `--lib`・`--test` を並べる形で、feature の解決は workspace 全体のまま（`-p` で絞らない）。
# 流した後に、cargo の `Running`・`Doc-tests` の行がその組の一覧と 1 対 1 で、各対象に成功の `test result:` があることを見る。
#
# 使い方:
#   ci-test-group.sh <1|2>                                   ビルドして流し、照合する
#   ci-test-group.sh plan <1|2> <metadata.json>              組の一覧だけを出す（試験用）
#   ci-test-group.sh verify <1|2> <metadata.json> <log>      流した記録を一覧と照合する（試験用）
# 終了コード: 0 合格・1 照合の不一致・2 使い方の誤りか検査不能。試験の失敗は cargo の終了コードのまま。
set -euo pipefail
unset CDPATH # 相対パスの cd が CDPATH に左右されないよう DIR の解決より前に外す
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

# 組 2 に名指しする統合試験。時間の釣り合いで選ぶ（根拠は docs/records/ci-test-time.md）。名前の対象が無くなれば失敗する。
GROUP2_TESTS="
mutation
outbound_contract
outbound_stalled_contract
plugin_contract
prod_build_scan
session_renewal_tokens_fake
session_token_store
session_token_store_processes
"

die2() {
  echo "ci-test-group: $1" >&2
  exit 2
}

usage() {
  die2 "usage: ci-test-group.sh <1|2> | plan <1|2> <metadata.json> | verify <1|2> <metadata.json> <log>"
}

check_group() {
  case "$1" in 1 | 2) ;; *) usage ;; esac
}

# all_targets <metadata.json>: `cargo test --workspace` が流す対象を「種類 package 実行ファイル名」で出す。
# 選択の並びで落ちうる形（bin・example・bench・test=false の対象・required-features 等）は、黙って落とさず検査不能にする。
all_targets() {
  local out
  out="$(jq -r '
    .packages[] | .name as $p | .targets[]
    | (.name | gsub("-"; "_")) as $n
    | (.kind | join(",")) as $k
    | if $k == "custom-build" then empty
      elif has("required-features") then "unsupported \($p) \($n)"
      elif $k == "lib" and .test then "lib \($p) \($n)", (if .doctest then "doc - \($n)" else empty end)
      elif $k == "test" and .test and (.name == $n) then "test \($p) \($n)"
      else "unsupported \($p) \($n)"
      end
  ' "$1")" || die2 "cannot read the target list"
  [ -n "${out}" ] || die2 "the target list is empty"
  if printf '%s\n' "${out}" | grep '^unsupported ' >&2; then
    die2 "a target has a shape this script cannot split; update the script"
  fi
  printf '%s\n' "${out}" | LC_ALL=C sort
}

# group_targets <1|2> <一覧>: 一覧のうち組に入る行を出す。
group_targets() {
  # BSD awk（macOS）は -v の値の改行を拒むので、空白に替えてから渡す。
  printf '%s\n' "$2" | awk -v group="$1" -v names="$(printf '%s' "${GROUP2_TESTS}" | tr '\n' ' ')" '
    BEGIN { n = split(names, a, /[ \n]+/); for (i = 1; i <= n; i++) if (a[i] != "") g2[a[i]] = 1 }
    { in2 = ($1 == "test" && ($3 in g2)); if ((group == 2) == in2) print }'
}

# plan <1|2> <metadata.json>: 名指しの実在と、組の和 = 全体・重なり = 空を確かめてから、組の一覧を出す。
plan() {
  local all one two name dup
  all="$(all_targets "$2")" || exit 2
  dup="$(printf '%s\n' "${GROUP2_TESTS}" | grep -v '^$' | LC_ALL=C sort | uniq -d)"
  [ -z "${dup}" ] || die2 "a name is listed twice in GROUP2_TESTS: ${dup}"
  for name in ${GROUP2_TESTS}; do
    printf '%s\n' "${all}" | awk -v n="${name}" '$1 == "test" && $3 == n { f = 1 } END { exit !f }' ||
      die2 "no test target is named ${name} (listed in GROUP2_TESTS)"
  done
  one="$(group_targets 1 "${all}")"
  two="$(group_targets 2 "${all}")"
  [ -n "${one}" ] && [ -n "${two}" ] || die2 "a group is empty"
  [ "$(printf '%s\n%s\n' "${one}" "${two}" | LC_ALL=C sort)" = "${all}" ] || die2 "the two groups do not add up to the target list"
  [ -z "$(LC_ALL=C comm -12 <(printf '%s\n' "${one}") <(printf '%s\n' "${two}"))" ] || die2 "the two groups overlap"
  if [ "$1" = 1 ]; then printf '%s\n' "${one}"; else printf '%s\n' "${two}"; fi
}

# ran_targets <log>: cargo の記録から「結果 種類 package 名」を出す。結果は、その対象の区切りに `test result: ok.` が
# 1 行以上あり FAILED が無ければ ok、そうでなければ ng。子プロセスの結果行は同じ区切りに数える。
# 実行ファイルの path の形（build/<package>/<hash>/out/<名前>-<hash>）は MSRV の cargo のもので、変われば 0 件になり不一致になる。
ran_targets() {
  awk '
    function flush() { if (cur != "") print (ok && !ng ? "ok " : "ng ") cur; cur = ""; ok = 0; ng = 0 }
    /^ +Running .*\/build\/[^\/]+\/[0-9a-f]+\/out\/[A-Za-z0-9_]+-[0-9a-f]+\)$/ {
      flush()
      kind = ($2 == "unittests") ? "lib" : "test"
      n = split($NF, part, "/")
      name = part[n]; sub(/-[0-9a-f]+\)$/, "", name)
      cur = kind " " part[n - 3] " " name
      next
    }
    /^ +Running / { flush(); cur = "unreadable - -"; next }
    /^ +Doc-tests [A-Za-z0-9_]+$/ { flush(); cur = "doc - " $2; next }
    /^test result: ok\. / { ok = 1; next }
    /^test result: / { ng = 1 }
    END { flush() }
  ' "$1"
}

# verify <1|2> <metadata.json> <log>: 流した対象が組の一覧と 1 対 1（欠け・余り・2 回が 0）で、全部が成功していること。
verify() {
  local want ran got missing extra bad
  want="$(plan "$1" "$2")" || exit 2
  [ -r "$3" ] || die2 "cannot read the test log"
  ran="$(ran_targets "$3")" || die2 "cannot parse the test log"
  got="$(printf '%s\n' "${ran}" | sed -n 's/^[a-z]* //p' | LC_ALL=C sort)"
  missing="$(LC_ALL=C comm -23 <(printf '%s\n' "${want}") <(printf '%s\n' "${got}"))"
  extra="$(LC_ALL=C comm -13 <(printf '%s\n' "${want}") <(printf '%s\n' "${got}"))"
  bad="$(printf '%s\n' "${ran}" | sed -n 's/^ng //p')"
  if [ -n "${missing}" ] || [ -n "${extra}" ] || [ -n "${bad}" ]; then
    [ -z "${missing}" ] || printf 'ci-test-group: group %s did not run: %s\n' "$1" "${missing}" >&2
    [ -z "${extra}" ] || printf 'ci-test-group: group %s ran unexpectedly or twice: %s\n' "$1" "${extra}" >&2
    [ -z "${bad}" ] || printf 'ci-test-group: no successful test result for: %s\n' "${bad}" >&2
    exit 1
  fi
  awk -v group="$1" -v targets="$(printf '%s\n' "${want}" | wc -l | tr -d ' ')" '
    /^test result: / { lines++; passed += $4; failed += $6; ignored += $8 }
    END { printf "ci-test-group: group %s ran %d targets exactly once (result lines %d: passed %d, failed %d, ignored %d)\n", group, targets, lines, passed, failed, ignored }' "$3"
}

run_group() {
  local group="$1" tmp want name
  local args=()
  require_cmd cargo
  require_cmd jq
  cd "${ROOT_DIR}"
  tmp="$(mktemp -d "${TMPDIR:-/tmp}/ci-test-group.XXXXXX")" || die2 "cannot create a temporary directory"
  # trap 本文にパスを埋め込まない（TMPDIR 由来の文字がシェルコードとして解釈されるのを避ける）。
  CI_TEST_GROUP_TMP="${tmp}"
  trap 'rm -rf -- "${CI_TEST_GROUP_TMP:-}"' EXIT
  cargo metadata --locked --no-deps --format-version 1 > "${tmp}/metadata.json" || die2 "cargo metadata failed"
  want="$(plan "${group}" "${tmp}/metadata.json")" || exit 2

  if [ "${group}" = 1 ]; then args+=(--lib); fi
  while IFS= read -r name; do
    args+=(--test "${name}")
  done < <(printf '%s\n' "${want}" | awk '$1 == "test" { print $3 }' | LC_ALL=C sort -u)
  # 継承した RUST_TEST_NOCAPTURE で試験の捕捉が外れ、捕まえた出力が CI のログへ出るのを防ぐ。
  unset RUST_TEST_NOCAPTURE
  log "running test group ${group}"
  cargo test --workspace --locked --color never "${args[@]}" 2>&1 | tee "${tmp}/test.log"
  # doctest は他の選択と同じ呼び出しに混ぜられないため、組 1 でだけ 1 回流す。
  if [ "${group}" = 1 ]; then
    cargo test --workspace --locked --color never --doc 2>&1 | tee -a "${tmp}/test.log"
  fi
  verify "${group}" "${tmp}/metadata.json" "${tmp}/test.log"
}

case "${1:-}" in
  1 | 2)
    [ "$#" -eq 1 ] || usage
    run_group "$1"
    ;;
  plan)
    [ "$#" -eq 3 ] || usage
    check_group "$2"
    require_cmd jq
    plan "$2" "$3"
    ;;
  verify)
    [ "$#" -eq 4 ] || usage
    check_group "$2"
    require_cmd jq
    verify "$2" "$3" "$4"
    ;;
  *) usage ;;
esac
