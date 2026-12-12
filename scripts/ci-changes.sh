#!/usr/bin/env bash
# CI の check ジョブから呼ぶ、フックに関わる変更の判定（.claude/rules/github-actions.md の例外 1。2026-11-30）。
# 2026-11-30 から 2026-12-08 までは macOS の hook 試験の 2 ジョブ（test-hooks-macos・test-hooks-bash32）を起動するかの判定に使っていた。
# 2026-12-08 から 2 ジョブは PR では起動せず main への push で必ず起動するため（利用者の決定）、出力は起動の条件にも ci-complete の許容にも使っていない（判定の仕組みは残す）。
#
# 標準出力に `macos=true` か `macos=false` の 1 行だけを出す（check ジョブの step が GITHUB_OUTPUT へ追記し、job の outputs で渡す）。
# `false` を出すのは、pull_request で base が main、PR の merge commit（HEAD）と第 1 親の差分を取れて 1 件以上あり、
# どれもフックに関わるファイル（下の is_hook_path）に当たらないときだけ。それ以外（取得・判定の失敗・0 件を含む）は `true`（fail-closed）。
# 判定できないときも終了コードは 0 で `macos=true` を出す（check ジョブを落とさず、macOS の 2 ジョブを起動させる）。
#
# 入力（環境変数。ci.yml が github コンテキストから渡す）:
#   EVENT_NAME   github.event_name
#   BASE_REF     github.base_ref（pull_request のときの base のブランチ名）
#   PR_HEAD_SHA  github.event.pull_request.head.sha（merge commit の第 2 親と照合する）
# 前提: pull_request の既定の checkout（PR の merge commit）を fetch-depth: 2 で取っていること。
# 既知の限界: このスクリプトは PR の版が走るため、判定は PR が書き換えられる（規約の例外 1 の既知の限界。手動マージでは main が一覧を取り直す）。
set -euo pipefail
# 相対パスの cd が CDPATH に左右されないように、DIR の解決より前に外す
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"
reject_args "$(basename "$0")" "$@"

# 判定できない経路はすべてここで macos=true にして終える（set -e で途中終了させない。check ジョブを落とさないため）
emit() {
  printf 'macos=%s\n' "$1"
  exit 0
}

# フックに関わるファイル（hook の試験が読むファイル）。パターンを狭めるのは利用者の承認を待つ（規約の例外 1）。
# bash の case の glob では `*` が `/` を越えるため、`scripts/*` は scripts の下の全階層、`crates/*/Cargo.toml` は crates の下の全階層の Cargo.toml に当たる。
is_hook_path() {
  case "$1" in
    scripts/* | Makefile | lefthook.yml | .shellcheckrc | .editorconfig | .editorconfig-checker.json | .github/* | \
      Cargo.toml | Cargo.lock | crates/*/Cargo.toml | .cargo/* | rust-toolchain | rust-toolchain.toml | skills-lock.json)
      return 0
      ;;
  esac
  return 1
}

[ "${EVENT_NAME:-}" = "pull_request" ] || emit true
[ "${BASE_REF:-}" = "main" ] || emit true
case "${PR_HEAD_SHA:-}" in
  "" | *[!0-9a-f]*) emit true ;;
esac

# HEAD が親を 2 つ持つ merge commit で、第 2 親が PR の head であること（古い merge ref・想定外の checkout を判定に使わない）
parents="$(git rev-list --parents -n 1 HEAD 2> /dev/null)" || emit true
# here-string（bash 5.1 未満、または入力がパイプの容量を超えるときは TMPDIR の一時ファイルを使う）: 中身は git rev-list --parents -n 1 HEAD の出力（commit ID）で、秘密値を含まない（Claude の読み）。秘密値には当たらない（2026-12-12 の利用者の答え。#6203）。
read -r _ first second extra <<< "${parents}"
[ -n "${first:-}" ] && [ -n "${second:-}" ] && [ -z "${extra:-}" ] || emit true
[ "${second}" = "${PR_HEAD_SHA}" ] || emit true

list="$(mktemp "${TMPDIR:-/tmp}/ci-changes.XXXXXX")" || emit true
trap 'rm -f "${list}"' EXIT
# --no-renames で移動の旧パスも一覧に入れ、-z で引用符付きのパスを作らない
git diff --no-color --no-ext-diff --no-renames -z --name-only "${first}" HEAD > "${list}" 2> /dev/null || emit true

count=0
while IFS= read -r -d '' path; do
  count=$((count + 1))
  if is_hook_path "${path}"; then
    emit true
  fi
done < "${list}"

[ "${count}" -gt 0 ] || emit true
emit false
