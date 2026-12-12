#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 14。scripts/ci-changes.sh（CI の check ジョブが macOS の hook 試験の
# 2 ジョブを起動するかを決める判定）を、一時 git リポジトリの merge commit で流す（.claude/rules/github-actions.md の例外 1）。
# 入口は test-hooks.sh（`make test-hooks`・CI の test-hooks ジョブ）。依存は bash + git。
# 判定できないときは必ず macos=true（fail-closed）になることを確かめる。期待は緩めない（AUDB-6）。part の間で状態は引き継がない。
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

cc="${HOOKS_DIR}/../ci-changes.sh"
repo="${work_dir}/cc-repo"
git init -q -b main "${repo}"
cd "${repo}"
mkdir -p docs scripts crates/a/b
printf 'a\n' > docs/a.md
printf 'echo a\n' > scripts/a.sh
printf '[package]\n' > crates/a/b/Cargo.toml
git add -A
git commit -q -m base

# pr_merge <ブランチ名> <変更のコマンド>: main から分けたブランチで変更してコミットし、main に戻って --no-ff の merge commit を
# detached HEAD で作る（GitHub の PR の merge ref と同じ形）。cc_head にブランチの先端を入れる。
cc_head=""
pr_merge() {
  local branch="$1"
  shift
  git checkout -q -b "${branch}" main
  "$@"
  git add -A
  git commit -q --allow-empty -m "change ${branch}"
  cc_head="$(git rev-parse HEAD)"
  git checkout -q --detach main
  git merge -q --no-ff --no-edit "${branch}"
}

# cc_expect <名前> <期待の出力> <EVENT_NAME> <BASE_REF> <PR_HEAD_SHA>: 終了コード 0 と出力の完全一致を見る
cc_expect() {
  local name="$1" want="$2" out rc=0
  out="$(EVENT_NAME="$3" BASE_REF="$4" PR_HEAD_SHA="$5" "${HOOK_BASH}" "${cc}" 2>&1)" || rc=$?
  if [ "${rc}" -eq 0 ] && [ "${out}" = "${want}" ]; then
    pass "ci-changes: ${name}"
  else
    fail "ci-changes: ${name}" "expected exit 0 with '${want}', got ${rc}: ${out}"
  fi
}

edit_docs() { printf 'b\n' >> docs/a.md; }
pr_merge docs-only edit_docs
cc_expect "docs only is false" "macos=false" pull_request main "${cc_head}"
cc_expect "push is true" "macos=true" push "" "${cc_head}"
cc_expect "base other than main is true" "macos=true" pull_request develop "${cc_head}"
cc_expect "head mismatch is true" "macos=true" pull_request main "0000000000000000000000000000000000000000"
cc_expect "empty head is true" "macos=true" pull_request main ""
cc_expect "non-hex head is true" "macos=true" pull_request main "HEAD"

edit_script() { printf 'echo b\n' >> scripts/a.sh; }
pr_merge script edit_script
cc_expect "scripts change is true" "macos=true" pull_request main "${cc_head}"

move_script() { git mv scripts/a.sh docs/a.sh; }
pr_merge move move_script
cc_expect "move out of scripts is true (old path)" "macos=true" pull_request main "${cc_head}"

edit_deep_cargo() { printf '[lib]\n' >> crates/a/b/Cargo.toml; }
pr_merge deep-cargo edit_deep_cargo
cc_expect "nested crate Cargo.toml is true" "macos=true" pull_request main "${cc_head}"

# is_hook_path の残りのパターンに 1 件ずつ、そのファイルだけを変えた merge を当てる（scripts/*・crates/*/Cargo.toml は上の件）。
# どの件も当たるパターンは 1 つだけなので、パターンを 1 つ消すと少なくとも 1 件が落ちる。
touch_file() {
  mkdir -p "$(dirname "$1")"
  printf 'x\n' >> "$1"
}
hook_n=0
for hook_file in Makefile lefthook.yml .shellcheckrc .editorconfig .editorconfig-checker.json .github/workflows/ci.yml \
  Cargo.toml Cargo.lock .cargo/config.toml rust-toolchain rust-toolchain.toml skills-lock.json; do
  hook_n=$((hook_n + 1))
  pr_merge "hook-path-${hook_n}" touch_file "${hook_file}"
  cc_expect "${hook_file} only is true" "macos=true" pull_request main "${cc_head}"
done

pr_merge readme-only touch_file README.md
cc_expect "README.md only is false" "macos=false" pull_request main "${cc_head}"

add_readme_and_doc() {
  touch_file README.md
  touch_file docs/b.md
}
pr_merge readme-and-doc add_readme_and_doc
cc_expect "README.md and docs is false" "macos=false" pull_request main "${cc_head}"

add_odd_doc() { printf 'x\n' > "docs/sp ace $(printf '\303\251').md"; }
pr_merge odd-doc add_odd_doc
cc_expect "space and non-ASCII doc path is false" "macos=false" pull_request main "${cc_head}"

add_odd_script() { printf 'x\n' > "scripts/sp ace $(printf '\303\251').sh"; }
pr_merge odd-script add_odd_script
cc_expect "space and non-ASCII scripts path is true" "macos=true" pull_request main "${cc_head}"

no_change() { :; }
pr_merge empty no_change
cc_expect "no changed file is true" "macos=true" pull_request main "${cc_head}"

# merge commit でない HEAD（親が 1 つ）は判定に使わない
git checkout -q --detach docs-only
cc_expect "non-merge HEAD is true" "macos=true" pull_request main "$(git rev-parse HEAD)"

# 親が 3 つの octopus merge は、第 2 親が PR の head でも判定に使わない（変更は docs だけ）
git checkout -q -b octopus-a main
printf 'c\n' >> docs/a.md
git commit -q -am "change octopus-a"
octopus_a="$(git rev-parse HEAD)"
git checkout -q -b octopus-b main
printf 'x\n' > docs/c.md
git add -A
git commit -q -m "change octopus-b"
git checkout -q --detach main
# octopus の戦略は -q でも進捗を出すため捨てる
git merge -q --no-ff --no-edit octopus-a octopus-b > /dev/null
# here-string（bash 5.1 未満、または入力がパイプの容量を超えるときは TMPDIR の一時ファイルを使う）: 中身は 試験用の一時リポジトリの git rev-list --parents -n 1 HEAD の出力（commit ID）で、秘密値を含まない（Claude の読み）。秘密値には当たらない（2026-12-12 の利用者の答え。#6203）。
read -r _ _ octopus_second octopus_third octopus_extra <<< "$(git rev-list --parents -n 1 HEAD)"
if [ "${octopus_second:-}" = "${octopus_a}" ] && [ -n "${octopus_third:-}" ] && [ -z "${octopus_extra:-}" ]; then
  cc_expect "octopus merge (3 parents) is true" "macos=true" pull_request main "${octopus_a}"
else
  fail "ci-changes: octopus merge (3 parents) is true" "could not make a 3-parent merge with octopus-a as the 2nd parent"
fi

# 引数は受け付けない（誤用は 2）
rc=0
EVENT_NAME=pull_request BASE_REF=main PR_HEAD_SHA="${cc_head}" "${HOOK_BASH}" "${cc}" extra > /dev/null 2>&1 || rc=$?
if [ "${rc}" -eq 2 ]; then
  pass "ci-changes: rejects arguments"
else
  fail "ci-changes: rejects arguments" "expected exit 2, got ${rc}"
fi

# 第 1 親の tree のオブジェクトを消し、親の照合までは通って git diff だけが失敗する状態にする（変更は docs だけ）。
# リポジトリを壊すため、この件は最後に置く。
pr_merge broken-parent edit_docs
broken_tree="$(git rev-parse 'HEAD^1^{tree}')"
broken_obj="$(git rev-parse --git-path objects)/${broken_tree:0:2}/${broken_tree:2}"
if [ -f "${broken_obj}" ] && rm -f "${broken_obj}" \
  && git rev-list --parents -n 1 HEAD > /dev/null 2>&1 \
  && ! git diff --name-only HEAD^1 HEAD > /dev/null 2>&1; then
  cc_expect "git diff failure is true" "macos=true" pull_request main "${cc_head}"
else
  fail "ci-changes: git diff failure is true" "could not make only git diff fail (loose object ${broken_obj})"
fi

finish "part 14"
