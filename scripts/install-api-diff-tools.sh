#!/usr/bin/env bash
# 公開 API の差分検査（make api-diff）の道具を CI で入れる（TASK-717 (3/8)・LIB-8）。呼び出し元: CI の api-diff ジョブ（Make のターゲットは無い）。
# 入れるのは cargo-semver-checks だけ。版と SHA256 を ci.yml の env に宣言し、検証してから導入する（check・deps-audit ジョブと同じ方式。
# .claude/rules/github-actions.md の手順 9）。新しい例外は作らない。
# cargo-public-api と日付固定の nightly は CI に載せない（利用者の決定 2026-12-14）。cargo-public-api の補完はローカルで人が確かめる補助のまま残し、
# CI の入口は API_DIFF_SEMVER_ONLY=1 で semver-checks だけを流す（scripts/check-api-diff.sh）。
# 必要な環境変数: CARGO_SEMVER_CHECKS_VERSION・CARGO_SEMVER_CHECKS_SHA256・RUNNER_TEMP・GITHUB_PATH。
# 終了コード: 0 導入と版の確認が済んだ / 2 誤用・環境の誤り・取得や検証の失敗など、0 以外になる全ての失敗（fail-closed）。
set -Eeuo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

# set -e の失敗（curl・sha256sum・tar 等の終了コードそのもの）を契約の 2 に揃える。
trap 'echo "error: install-api-diff-tools.sh failed (line ${LINENO})" >&2; exit 2' ERR

die2() {
  echo "error: $*" >&2
  exit 2
}

for v in CARGO_SEMVER_CHECKS_VERSION CARGO_SEMVER_CHECKS_SHA256 RUNNER_TEMP GITHUB_PATH; do
  [ -n "${!v:-}" ] || die2 "required environment variable is not set: ${v}"
done
[[ "${CARGO_SEMVER_CHECKS_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die2 "invalid CARGO_SEMVER_CHECKS_VERSION"
[[ "${CARGO_SEMVER_CHECKS_SHA256}" =~ ^[0-9a-f]{64}$ ]] || die2 "invalid CARGO_SEMVER_CHECKS_SHA256"
require_cmd curl || exit 2
require_cmd sha256sum || exit 2
require_cmd tar || exit 2
require_cmd install || exit 2
require_cmd cargo || exit 2

root="${RUNNER_TEMP}/api-diff-tools"
bin_dir="${root}/bin"
work_dir="${root}/work"
mkdir -p "${bin_dir}" "${work_dir}"

# cargo-semver-checks: 版固定 + SHA256 検証済みのプリビルト。URL は env の固定値だけから組み立てる。
archive="cargo-semver-checks-x86_64-unknown-linux-gnu.tar.gz"
curl -fsSL --proto '=https' --proto-redir '=https' --retry 5 --retry-delay 5 --retry-all-errors --retry-max-time 120 \
  --connect-timeout 20 --max-time 120 -o "${work_dir}/${archive}" \
  "https://github.com/obi1kenobi/cargo-semver-checks/releases/download/v${CARGO_SEMVER_CHECKS_VERSION}/${archive}"
# bash 3.2 は、サブシェルの中の失敗で親を止めないことがある。照合の失敗は明示して止める。
(cd "${work_dir}" && echo "${CARGO_SEMVER_CHECKS_SHA256}  ${archive}" | sha256sum -c -) || die2 "checksum mismatch"
tar -xzf "${work_dir}/${archive}" -C "${work_dir}" cargo-semver-checks
install -m 0755 "${work_dir}/cargo-semver-checks" "${bin_dir}/cargo-semver-checks"

echo "${bin_dir}" >>"${GITHUB_PATH}"

# 版の確認（env の宣言と一致しなければ失敗）。
PATH="${bin_dir}:${PATH}"
actual="$(cargo-semver-checks semver-checks --version)"
[ "${actual}" = "cargo-semver-checks ${CARGO_SEMVER_CHECKS_VERSION}" ] || die2 "unexpected cargo-semver-checks version: ${actual}"
echo "${actual}"
