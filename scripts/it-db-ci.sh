#!/usr/bin/env bash
# CI の DB ジョブの入口。DB を使う結合試験のうち、枠の試験（crates/it-harness の db_job_frame。TASK-6 5/10。#52）と
# 関数の実行権限の点検（crates/adapter-pg の function_privilege_pg。AUDB-80。#7753）だけを流す。
# 呼び出し元: `make it-db-ci`・CI の it-db-ci ジョブ。全件の入口は scripts/it-db.sh（手で流す。CI 外）。
# 終了コード: 0 = どちらも 1 件以上が流れて全合格、1 = 失敗・どちらかが一致 0 件・必要な試験名が一覧に無い、2 = 誤用（引数）。
# DB のパスワードは試験プロセスの中で生成し、子プロセスの環境変数にだけ渡す（SECR-6）。ここでは扱わず、
# set -x・docker compose config・docker inspect は使わない（展開した値が出る）。
# docker（compose 付き）・openssl・cargo が無ければ失敗する（黙って飛ばさない。DPOL-30〜32）。
set -euo pipefail
# 相対パスの cd が CDPATH に左右されない（CDPATH=. で cd が移動先を標準出力へ出し DIR が 2 行になる）ように、DIR の解決より前に外す（#6173）。
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

reject_args "$(basename "$0")" "$@"
require_cmd cargo
require_cmd docker
require_cmd openssl
# Compose プラグインが無いと Rust のビルド後に汎用エラーしか出ないため、入口で確かめる
if ! docker compose version >/dev/null 2>&1; then
  echo "error: 'docker compose version' failed (Docker Compose plugin is required)" >&2
  exit 1
fi
cd "${ROOT_DIR}"

# 一致 0 件でも cargo test は 0 で終わるため、先に数えて 0 件なら失敗にする（AUDB-6 の向き）
# 引数は試験の package・test target と、あれば一覧に必ず出る試験名。
run_ignored() {
  local pkg="$1" target="$2" listed rc count name
  shift 2
  listed="$(cargo test -p "${pkg}" --test "${target}" --locked -- --ignored --list)" || {
    echo "error: failed to list DB tests (${target})" >&2
    exit 1
  }
  # grep -c は未一致で 1、計数エラーで 2 以上を返す。未一致（0 件）もエラーも失敗にする
  rc=0
  count="$(printf '%s\n' "${listed}" | grep -c ': test$')" || rc=$?
  if [ "${rc}" -gt 1 ]; then
    echo "error: failed to count DB tests (${target}, grep exit ${rc})" >&2
    exit 1
  fi
  case "${count}" in
    '' | *[!0-9]*)
      echo "error: DB test count is not a number (${target})" >&2
      exit 1
      ;;
  esac
  if [ "${count}" -lt 1 ]; then
    echo "error: no DB test found (${target})" >&2
    exit 1
  fi
  for name in "$@"; do
    if ! grep -qxF -- "${name}: test" <<<"${listed}"; then
      echo "error: required DB test not found (${target}: ${name})" >&2
      exit 1
    fi
  done

  # 試験の失敗は契約どおり 1 に揃える（cargo の 101 等を伝播しない）
  cargo test -p "${pkg}" --test "${target}" --locked -- --ignored || exit 1
}

run_ignored fandhe-auth-it-harness db_job_frame
# 点検の V1・V2・V4（AUDB-80）。試験名を変えたら同じ PR でここも直す。
run_ignored fandhe-auth-adapter-pg function_privilege_pg \
  no_public_execute_after_each_install \
  direct_call_is_denied_without_grant \
  revoke_omissions_are_detected
