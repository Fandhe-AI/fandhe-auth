#!/usr/bin/env bash
# 公開 API の差分検査（make api-diff）の道具を CI で入れる（TASK-717 (3/8)・LIB-8）。呼び出し元: CI の api-diff ジョブ（Make のターゲットは無い）。
# 入れるもの: cargo-semver-checks（版 + SHA256 を ci.yml の env に宣言。検証してから導入）、cargo-public-api（リリース資産が無いため
# crates.io から --locked で build。版は env に宣言）、日付で固定した nightly（cargo public-api が `rustup run nightly` で rustdoc json を作るため）。
# 後 2 つは .claude/rules/github-actions.md の手順 9 の例外の拡大に当たり、利用者の承認待ち（記録: docs/records/task-717-versioning.md の 3/8）。
# nightly は動く名前に追従させず、API_DIFF_NIGHTLY_VERSION の日付版を入れ、`rustup run nightly` だけをその版へ読み替える rustup の薄い shim を PATH の先頭に置く。
# 必要な環境変数: CARGO_SEMVER_CHECKS_VERSION・CARGO_SEMVER_CHECKS_SHA256・CARGO_PUBLIC_API_VERSION・API_DIFF_NIGHTLY_VERSION・RUNNER_TEMP・GITHUB_PATH。
# 終了コード: 誤用・環境の誤り・検証の失敗は 2（失敗は fail-closed）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

die2() {
  echo "error: $*" >&2
  exit 2
}

for v in CARGO_SEMVER_CHECKS_VERSION CARGO_SEMVER_CHECKS_SHA256 CARGO_PUBLIC_API_VERSION API_DIFF_NIGHTLY_VERSION RUNNER_TEMP GITHUB_PATH; do
  [ -n "${!v:-}" ] || die2 "required environment variable is not set: ${v}"
done
[[ "${CARGO_SEMVER_CHECKS_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die2 "invalid CARGO_SEMVER_CHECKS_VERSION"
[[ "${CARGO_SEMVER_CHECKS_SHA256}" =~ ^[0-9a-f]{64}$ ]] || die2 "invalid CARGO_SEMVER_CHECKS_SHA256"
[[ "${CARGO_PUBLIC_API_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die2 "invalid CARGO_PUBLIC_API_VERSION"
[[ "${API_DIFF_NIGHTLY_VERSION}" =~ ^nightly-[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || die2 "API_DIFF_NIGHTLY_VERSION must be a dated nightly (nightly-YYYY-MM-DD)"
for v in RUSTUP_DIST_SERVER RUSTUP_UPDATE_ROOT; do
  if [ -n "${!v+x}" ]; then
    die2 "${v} must not be set, even empty (only the official rustup distribution is allowed)"
  fi
done
require_cmd curl || exit 2
require_cmd sha256sum || exit 2
require_cmd tar || exit 2
require_cmd cargo || exit 2
require_cmd rustup || exit 2

root="${RUNNER_TEMP}/api-diff-tools"
bin_dir="${root}/bin"
shim_dir="${root}/shim"
work_dir="${root}/work"
mkdir -p "${bin_dir}" "${shim_dir}" "${work_dir}"

# cargo-semver-checks: 版固定 + SHA256 検証済みのプリビルト。URL は env の固定値だけから組み立てる。
archive="cargo-semver-checks-x86_64-unknown-linux-gnu.tar.gz"
curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors --retry-max-time 120 \
  --connect-timeout 20 --max-time 120 -o "${work_dir}/${archive}" \
  "https://github.com/obi1kenobi/cargo-semver-checks/releases/download/v${CARGO_SEMVER_CHECKS_VERSION}/${archive}"
(cd "${work_dir}" && echo "${CARGO_SEMVER_CHECKS_SHA256}  ${archive}" | sha256sum -c -)
tar -xzf "${work_dir}/${archive}" -C "${work_dir}" cargo-semver-checks
install -m 0755 "${work_dir}/cargo-semver-checks" "${bin_dir}/cargo-semver-checks"

# cargo-public-api: crates.io から --locked で入れる（リリース資産が無い）。
cargo install --locked --version "${CARGO_PUBLIC_API_VERSION}" --root "${root}" cargo-public-api

# nightly: 日付版を minimal で入れ、`rustup run nightly` だけを読み替える shim を置く。
rustup toolchain install "${API_DIFF_NIGHTLY_VERSION}" --profile minimal --no-self-update
real_rustup="$(command -v rustup)"
cat >"${shim_dir}/rustup" <<SHIM
#!/bin/sh
if [ "\$1" = "run" ] && [ "\$2" = "nightly" ]; then
  shift 2
  exec "${real_rustup}" run "${API_DIFF_NIGHTLY_VERSION}" "\$@"
fi
exec "${real_rustup}" "\$@"
SHIM
chmod 0755 "${shim_dir}/rustup"

# GITHUB_PATH は後から書いた行が先に探される。shim を先頭にする。
{
  echo "${bin_dir}"
  echo "${shim_dir}"
} >>"${GITHUB_PATH}"

# 版の確認（env の宣言と一致しなければ失敗）。shim を通した nightly の呼び出しも確かめる。
PATH="${shim_dir}:${bin_dir}:${PATH}"
actual_sc="$(cargo-semver-checks semver-checks --version)"
[ "${actual_sc}" = "cargo-semver-checks ${CARGO_SEMVER_CHECKS_VERSION}" ] || die2 "unexpected cargo-semver-checks version: ${actual_sc}"
actual_pa="$(cargo-public-api public-api --version)"
[ "${actual_pa}" = "cargo-public-api ${CARGO_PUBLIC_API_VERSION}" ] || die2 "unexpected cargo-public-api version: ${actual_pa}"
actual_nightly="$(rustup run nightly rustc --version)"
echo "${actual_sc}"
echo "${actual_pa}"
echo "nightly (pinned ${API_DIFF_NIGHTLY_VERSION}): ${actual_nightly}"
