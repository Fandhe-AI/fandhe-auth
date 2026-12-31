#!/usr/bin/env bash
# 下流を接続する前の受け入れ試験（client の薄い検証部と core の発行経路の 2 組）をまとめて流し、件数だけを出す入口（TASK-371 7/8）。
# 呼び出し元: `make jwt-accept`。CI では専用の step を持たない（同じ試験は `make test` と、CI では `make test-ci-1` で流れる）。
# 終了コード: 0 = 2 組とも合格し必須の試験が全て流れた、1 = 失敗、2 = 誤用（引数）。
# 出すのは固定の形に行全体が一致する件数の行と必須の試験名だけ。失敗時は捕捉した出力を再掲しない（SECR-23）。
# 子の標準エラーは捨て、RUST_TEST_NOCAPTURE の継承を外して libtest の捕捉を保つ。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

reject_args "$(basename "$0")" "$@"
require_cmd cargo
require_cmd rustc
require_cmd git
require_cmd awk
require_cmd env
cd "${ROOT_DIR}"

# 試験を改名・追加するときは、同じ PR でこの一覧と絞り込みも直す
client_tests="
thin_verifier::tests::downstream_negative_run::downstream_run_accepts_none_of_the_listed_inputs
thin_verifier::tests::downstream_negative_run::downstream_run_counts_valid_tokens_as_accepted
thin_verifier::tests::downstream_negative_run::downstream_run_rejects_alg_none_with_empty_signature
thin_verifier::tests::downstream_positive_run::downstream_positive_run_has_no_failures
thin_verifier::tests::downstream_positive_run::downstream_positive_run_counts_rejections_as_failures
"
core_tests="
jws_verify::issued_tokens_acceptance_tests::sign51_issued_tokens_pass_every_core_verify_stage
jws_verify::issued_tokens_acceptance_tests::sign11_verified_access_tokens_have_the_expected_claim_names
jws_verify::issued_tokens_acceptance_tests::sign12_verified_logout_tokens_have_the_expected_claim_names
jws_verify::issued_tokens_acceptance_tests::sign12_verified_id_tokens_have_the_test_built_claim_names
jws_verify::issued_tokens_acceptance_tests::sign51_verify_stages_reject_each_broken_condition
"

fail() {
  echo "error: $1 (the output is not printed; run the suite with cargo test to inspect)" >&2
  exit 1
}

# $1 = 組の名前、残り = cargo test の引数。捕捉した出力を out に、合格件数を passed に入れる
run_suite() {
  local suite="$1" rc=0
  shift
  out="$(env -u RUST_TEST_NOCAPTURE cargo test "$@" --show-output 2>/dev/null)" || rc=$?
  [ "${rc}" -eq 0 ] || fail "${suite} suite failed"
  # 集計行がちょうど 1 つで、合格 1 件以上・失敗 0・無視 0 のときだけ件数を返す
  passed="$(printf '%s\n' "${out}" | awk '
    /^test result: / { n++ }
    /^test result: ok\. [1-9][0-9]* passed; 0 failed; 0 ignored;/ { ok++; p = $4 }
    END { if (n == 1 && ok == 1) print p }')"
  [ -n "${passed}" ] || fail "${suite} suite: expected one passing result line (0 failed, 0 ignored)"
}

# $1 = 組の名前、$2 = 必須の試験名の一覧。out に各試験の ok の行があること
require_tests() {
  local name
  for name in $2; do
    printf '%s\n' "${out}" | awk -v l="test ${name} ... ok" '$0 == l {f = 1} END {exit !f}' ||
      fail "$1 suite: a required test did not run"
  done
}

# 行全体が $1 に一致する行がちょうど 1 つで、total が 1 以上であること
require_summary() {
  printf '%s\n' "${out}" | awk -v re="$1" '
    $0 ~ re { n++; t = $0; sub(/.*total=/, "", t); sub(/ .*/, "", t); total = t + 0 }
    END { exit !(n == 1 && total >= 1) }' || fail "client suite: a count summary line is missing"
}

run_suite client -p fandhe-auth-client --locked --lib -- downstream_
require_tests client "${client_tests}"
require_summary '^cells=[0-9]+ total=[0-9]+ accepted=0$'
require_summary '^positive_run cells=[0-9]+ total=[0-9]+ failed=0$'
client_passed="${passed}"
# 件数の行の許可リスト（行頭から行末まで照合。これ以外の出力は公開しない）
client_counts="$(printf '%s\n' "${out}" | awk '
  /^cells=[0-9]+ total=[0-9]+ accepted=[0-9]+$/ ||
  /^positive cells=[0-9]+ total=[0-9]+$/ ||
  /^positive_run cells=[0-9]+ total=[0-9]+ failed=[0-9]+$/ ||
  /^positive total=[0-9]+ forbidden_names=[0-9]+$/ ||
  /^(empty_signature total=[0-9]+ rejected|valid total=[0-9]+ accepted)=[0-9]+$/ ||
  /^(Id|Access|Logout) (Es256|Rs256) distinct=[0-9]+$/ ||
  /^(Id|Access|Logout) (Es256|Rs256) accepted=[0-9]+ failed=[0-9]+ [{][}]$/ ||
  /^[a-z0-9_]+ total=[0-9]+ accepted=[0-9]+ [{]("[a-z_]+": [0-9]+(, "[a-z_]+": [0-9]+)*)?[}]$/')"

run_suite core -p fandhe-auth-core --locked --lib -- issued_tokens
require_tests core "${core_tests}"
core_passed="${passed}"

commit="$(git rev-parse HEAD)"
tree="clean"
status="$(git status --porcelain)"
[ -z "${status}" ] || tree="dirty"
toolchain="$(rustc -V)"

echo "format: fandhe-auth-jwt-accept/1"
echo "commit: ${commit}"
echo "tree: ${tree}"
echo "toolchain: ${toolchain}"
echo "suite: client passed=${client_passed}"
for name in ${client_tests}; do echo "required: ${name}"; done
printf '%s\n' "${client_counts}"
echo "suite: core passed=${core_passed}"
for name in ${core_tests}; do echo "required: ${name}"; done
log "client uses a stub parser and signer; core covers its own issue path only (not a confirmation of SIGN-48 or SIGN-51)"
