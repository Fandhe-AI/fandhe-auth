#!/usr/bin/env bash
# cargo-deny を CI で入れる（TASK-669 (4/4)・DPOL-18）。呼び出し元: CI の lint ジョブ（`make rsa-absent` が使う）と、
#   install-audit-tools.sh（ci.yml の deps-audit・scheduled.yml の audit。#7550）。Make のターゲットは無い。
# 版と SHA256 は ci.yml の env（CARGO_DENY_VERSION・CARGO_DENY_SHA256）の 1 か所で宣言し、検証してから導入する。新しい例外は作らない。
# 必要な環境変数: CARGO_DENY_VERSION・CARGO_DENY_SHA256・RUNNER_TEMP・GITHUB_PATH。
# 終了コード: 0 導入と版の確認が済んだ / 2 誤用・環境の誤り・取得や検証の失敗など、0 以外になる全ての失敗（fail-closed）。
set -Eeuo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

# set -e の失敗（curl・sha256sum・tar 等の終了コードそのもの）を契約の 2 に揃える。
trap 'echo "error: install-cargo-deny.sh failed (line ${LINENO})" >&2; exit 2' ERR

die2() {
  echo "error: $*" >&2
  exit 2
}

for v in CARGO_DENY_VERSION CARGO_DENY_SHA256 RUNNER_TEMP GITHUB_PATH; do
  [ -n "${!v:-}" ] || die2 "required environment variable is not set: ${v}"
done
[[ "${CARGO_DENY_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die2 "invalid CARGO_DENY_VERSION"
[[ "${CARGO_DENY_SHA256}" =~ ^[0-9a-f]{64}$ ]] || die2 "invalid CARGO_DENY_SHA256"
require_cmd curl || exit 2
require_cmd sha256sum || exit 2
require_cmd tar || exit 2
require_cmd install || exit 2

root="${RUNNER_TEMP}/lint-tools"
bin_dir="${root}/bin"
work_dir="${root}/work"
mkdir -p "${bin_dir}" "${work_dir}"

# 版固定 + SHA256 検証済みのプリビルト。URL は env の固定値だけから組み立てる。
deny_dir="cargo-deny-${CARGO_DENY_VERSION}-x86_64-unknown-linux-musl"
archive="${deny_dir}.tar.gz"
curl -fsSL --proto '=https' --proto-redir '=https' --retry 5 --retry-delay 5 --retry-all-errors --retry-max-time 120 \
  --connect-timeout 20 --max-time 60 -o "${work_dir}/${archive}" \
  "https://github.com/EmbarkStudios/cargo-deny/releases/download/${CARGO_DENY_VERSION}/${archive}"
# bash 3.2 は、サブシェルの中の失敗で親を止めないことがある。照合の失敗は明示して止める。
(cd "${work_dir}" && echo "${CARGO_DENY_SHA256}  ${archive}" | sha256sum -c -) || die2 "checksum mismatch"
tar -xzf "${work_dir}/${archive}" -C "${work_dir}" "${deny_dir}/cargo-deny"
install -m 0755 "${work_dir}/${deny_dir}/cargo-deny" "${bin_dir}/cargo-deny"

echo "${bin_dir}" >>"${GITHUB_PATH}"

# 版の確認（env の宣言と一致しなければ失敗）。
actual="$("${bin_dir}/cargo-deny" --version)"
[ "${actual}" = "cargo-deny ${CARGO_DENY_VERSION}" ] || die2 "unexpected cargo-deny version: ${actual}"
echo "${actual}"
