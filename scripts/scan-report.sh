#!/usr/bin/env bash
# 試験の後処理の走査（検出力の対照つき）の結果の要約だけを出す入口（TASK-500 5/6）。
# 呼び出し元: `make scan-report`、CI の build-test。専用の #[ignore] の試験（print_checked_scan_report）を `--ignored --exact` で選ぶ。
# 終了コード: 0 = 試験 1 件が合格し、要約の区画が 1 つで形式・exit: 0・対照合格の行がある、1 = 失敗、2 = 誤用（引数）。
# 出すのは固定の語彙と件数だけ（値・針・パス・本文を出さない。SECR-23）。失敗時は捕捉した出力を再掲しない。
# 子の標準エラーは捨て、RUST_TEST_NOCAPTURE の継承を外す。登録簿は専用の TMPDIR に置き、終了時に消す（自分が作ったものだけ）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

reject_args "$(basename "$0")" "$@"
require_cmd cargo
require_cmd awk
require_cmd env
require_cmd mktemp
require_cmd find
cd "${ROOT_DIR}"

work="$(mktemp -d)"
cleanup() {
  find "${work}" -mindepth 1 -delete 2>/dev/null || true
  rmdir "${work}" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

rc=0
out="$(env -u RUST_TEST_NOCAPTURE TMPDIR="${work}" cargo test -p fandhe-auth-load-harness --test trial_run --locked -- --ignored --exact print_checked_scan_report --show-output 2>/dev/null)" || rc=$?
if [ "${rc}" -ne 0 ]; then
  echo "error: scan report test failed (the output is not printed; run the test directly to inspect)" >&2
  exit 1
fi
if ! printf '%s\n' "${out}" | awk '/^test result: ok\. 1 passed; 0 failed; 0 ignored;/ {found = 1} END {exit !found}'; then
  echo "error: expected exactly one passed scan report test (0 ignored)" >&2
  exit 1
fi
# 文字列は crates/load-harness/tests/trial_run.rs の SCAN_BEGIN・SCAN_END と一致させる
begin_line="-----BEGIN SECRET SCAN REPORT-----"
end_line="-----END SECRET SCAN REPORT-----"
count_line() {
  printf '%s\n' "${out}" | awk -v l="$1" '$0 == l {n++} END {print n + 0}'
}
first_line_no() {
  printf '%s\n' "${out}" | awk -v l="$1" '$0 == l && !seen {print NR; seen = 1}'
}
if [ "$(count_line "${begin_line}")" != "1" ] || [ "$(count_line "${end_line}")" != "1" ]; then
  echo "error: expected exactly one scan report block; nothing is printed" >&2
  exit 1
fi
begin_no="$(first_line_no "${begin_line}")"
end_no="$(first_line_no "${end_line}")"
if [ -z "${begin_no}" ] || [ -z "${end_no}" ] || ! [ "${begin_no}" -lt "${end_no}" ]; then
  echo "error: the scan report block is missing or out of order; nothing is printed" >&2
  exit 1
fi
block="$(printf '%s\n' "${out}" | awk -v b="${begin_line}" -v e="${end_line}" '$0 == e {on = 0} on {print} $0 == b {on = 1}')"
has() {
  printf '%s\n' "${block}" | awk -v p="$1" 'index($0, p) == 1 {found = 1} END {exit !found}'
}
is_line() {
  printf '%s\n' "${block}" | awk -v p="$1" '$0 == p {found = 1} END {exit !found}'
}
if [ -z "${block}" ] || ! has "format: fandhe-auth-secret-scan-report/" || ! is_line "exit: 0" || ! has "controls: passed=true "; then
  echo "error: the scan report block is empty, malformed, or not a passing result; nothing is printed" >&2
  exit 1
fi
printf '%s\n' "${block}"
log "the secret scan report is printed above (stub-based; not a confirmation of AAUD-30 or AAUD-31)"
