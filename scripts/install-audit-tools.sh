#!/usr/bin/env bash
# cargo-deny・cargo-audit を依存の監査で入れる。呼び出し元: PR の監査（ci.yml の deps-audit。DPOL-34）と定期の監査（scheduled.yml の audit。TASK-681・DPOL-35）。
# Make のターゲットは無い。
# 版と SHA256 の宣言は ci.yml の最上位の env の 1 か所だけで、ここは同じ checkout の ci.yml から 4 つの値を読む（複製しない）。引数・環境変数では変えられない。
# cargo-deny は install-cargo-deny.sh に任せる。導入の手順はこの 2 本だけに置く（#7550）。
#   2 つの workflow がこのスクリプトを呼び、独自の導入手順を持たないことは scripts/hooks/test-hooks-33.sh が確かめる。
# deps-audit では PR の head の版が動く（範囲と期限は docs/records/deps-audit-trust-shape.md）。
# 必要な環境変数: RUNNER_TEMP・GITHUB_PATH。
# 終了コード: 0 導入と版の確認が済んだ / 2 それ以外の全ての失敗（fail-closed）。
set -Eeuo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

trap 'echo "error: install-audit-tools.sh failed (line ${LINENO})" >&2; exit 2' ERR

die2() {
  echo "error: $*" >&2
  exit 2
}

[ "$#" -eq 0 ] || die2 "usage: install-audit-tools.sh (no arguments)"
for v in RUNNER_TEMP GITHUB_PATH; do
  [ -n "${!v:-}" ] || die2 "required environment variable is not set: ${v}"
done
for c in curl sha256sum tar install sed; do
  require_cmd "${c}" || exit 2
done

ci_yml="${ROOT_DIR}/.github/workflows/ci.yml"
[ -f "${ci_yml}" ] && [ ! -L "${ci_yml}" ] || die2 "ci.yml is missing or not a regular file"

# read_pin <名前> <値の正規表現>: ci.yml の最上位の env の `  NAME: "値"` を読む。ちょうど 1 行で、形が合うことを確かめる。
read_pin() {
  local value
  value="$(sed -n "s/^  $1: \"\\(.*\\)\"\$/\\1/p" "${ci_yml}")" || return 1
  # 0 行（空）と 2 行以上（改行を含む）は正規表現に合わない
  [[ "${value}" =~ ^$2$ ]] || return 1
  printf '%s' "${value}"
}
ver_re='[0-9]+\.[0-9]+\.[0-9]+'
sha_re='[0-9a-f]{64}'
CARGO_DENY_VERSION="$(read_pin CARGO_DENY_VERSION "${ver_re}")" || die2 "cannot read CARGO_DENY_VERSION from ci.yml"
CARGO_DENY_SHA256="$(read_pin CARGO_DENY_SHA256 "${sha_re}")" || die2 "cannot read CARGO_DENY_SHA256 from ci.yml"
CARGO_AUDIT_VERSION="$(read_pin CARGO_AUDIT_VERSION "${ver_re}")" || die2 "cannot read CARGO_AUDIT_VERSION from ci.yml"
CARGO_AUDIT_SHA256="$(read_pin CARGO_AUDIT_SHA256 "${sha_re}")" || die2 "cannot read CARGO_AUDIT_SHA256 from ci.yml"
export CARGO_DENY_VERSION CARGO_DENY_SHA256

"${DIR}/install-cargo-deny.sh"

bin_dir="${RUNNER_TEMP}/deps-tools/bin"
work_dir="${RUNNER_TEMP}/deps-tools/work"
mkdir -p "${bin_dir}" "${work_dir}"
audit_dir="cargo-audit-x86_64-unknown-linux-musl-v${CARGO_AUDIT_VERSION}"
audit_archive="${audit_dir}.tgz"
curl -fsSL --proto '=https' --proto-redir '=https' --retry 5 --retry-delay 5 --retry-all-errors --retry-max-time 120 \
  --connect-timeout 20 --max-time 60 -o "${work_dir}/${audit_archive}" \
  "https://github.com/rustsec/rustsec/releases/download/cargo-audit%2Fv${CARGO_AUDIT_VERSION}/${audit_archive}"
# bash 3.2 は、サブシェルの中の失敗で親を止めないことがある。照合の失敗は明示して止める。
(cd "${work_dir}" && echo "${CARGO_AUDIT_SHA256}  ${audit_archive}" | sha256sum -c -) || die2 "checksum mismatch"
tar -xzf "${work_dir}/${audit_archive}" -C "${work_dir}" "${audit_dir}/cargo-audit"
install -m 0755 "${work_dir}/${audit_dir}/cargo-audit" "${bin_dir}/cargo-audit"
echo "${bin_dir}" >> "${GITHUB_PATH}"

actual="$("${bin_dir}/cargo-audit" audit --version)"
[ "${actual}" = "cargo-audit-audit ${CARGO_AUDIT_VERSION}" ] || die2 "unexpected cargo-audit version"
echo "${actual}"
