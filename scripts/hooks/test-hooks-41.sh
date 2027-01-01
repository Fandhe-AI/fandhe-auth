#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 41（TASK-779）。OIDC Provider の公開 API の走査を固定する。
# 判定部（provider-api-lib.sh）の自己試験と、入口（check-provider-api.sh）の終了コードの合わせ方を、偽の cargo と偽の子の検査を置いた使い捨ての木で流す。
# 入口は test-hooks.sh。python3（3.11 以上。tomllib）が要る。無ければ CI（CI か GITHUB_ACTIONS が設定）では失敗、ローカルでは TAP の `# SKIP`（合格に数えない）。
# 偽の cargo のため、実際の cargo public-api の出力の形は示さない。期待は緩めない（AUDB-6）。part の間で状態は引き継がない。
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"
# shellcheck source=../lib-api-lib.sh
source "${HOOKS_DIR}/../lib-api-lib.sh"
# shellcheck source=../provider-api-lib.sh
source "${HOOKS_DIR}/../provider-api-lib.sh"

cd "${work_dir}"

if ! command -v python3 > /dev/null 2>&1 || ! python3 -I -c 'import tomllib' > /dev/null 2>&1; then
  if [ -n "${CI:-}" ] || [ -n "${GITHUB_ACTIONS:-}" ]; then
    fail "provider-api: prerequisites (python3 with tomllib) are required in CI" "missing prerequisite"
  else
    echo "ok - provider-api: skipped (python3 with tomllib not found) # SKIP"
  fi
  finish "part 41"
  exit 0
fi

# ---- 判定部の自己試験 ----
mkdir -p "${work_dir}/selftest"
if provider_api_selftest "${work_dir}/selftest"; then
  pass "provider-api: judge self-test"
else
  fail "provider-api: judge self-test" "see the messages above"
fi

# ---- 入口: 使い捨ての木 ----
tree="${work_dir}/tree"
mkdir -p "${tree}/scripts" "${tree}/crates/core" "${tree}/bin"
cp "${HOOKS_DIR}/../check-provider-api.sh" "${HOOKS_DIR}/../lib.sh" "${HOOKS_DIR}/../lib-api-lib.sh" \
  "${HOOKS_DIR}/../provider-api-lib.sh" "${tree}/scripts/"
printf '[package]\nname = "fandhe-auth-core"\n' > "${tree}/crates/core/Cargo.toml"
_pa_classes > "${tree}/scripts/lib-api-classes.txt"
for s in check-core-deps check-test-paths; do
  # shellcheck disable=SC2016 # スタブ内で展開させる
  printf '#!/usr/bin/env bash\n[ "${STUB_TARGET:-}" = "%s" ] && exit "${STUB_RC:-0}"\nexit 0\n' "${s}" > "${tree}/scripts/${s}.sh"
done
# 偽の cargo: 見本の crate（FAKE_ROOT の外の cwd）はソースから一覧を作り、実物は FAKE_LIST を出す。
cat > "${tree}/bin/cargo" <<'EOT'
#!/usr/bin/env bash
[ "${2:-}" = --version ] && { echo "cargo-public-api 0.0.0"; exit 0; }
# FAKE_CARGO_FAIL=sample は見本の crate、=real は実物の一覧の取得だけを失敗させる。
if [ "$(pwd -P)" = "${FAKE_ROOT}" ]; then
  [ "${FAKE_CARGO_FAIL:-}" != real ] || exit 101
  cat "${FAKE_LIST}"
  exit 0
fi
[ "${FAKE_CARGO_FAIL:-}" != sample ] || exit 101
p=fandhe_auth_core::provider
db=""
grep -q 'sqlx::P' src/lib.rs && db=", sqlx::P"
printf '%s\n' "pub mod fandhe_auth_core" "pub mod ${p}" "pub struct ${p}::Cfg" "pub struct ${p}::Req" "pub struct ${p}::Resp" \
  "pub fn ${p}::token(${p}::Req, &${p}::Cfg${db}) -> ${p}::Resp"
# 本物と同じく、doc(hidden) の項目は指定があるときだけ出す。
case "${RUSTDOCFLAGS:-}" in
  *--document-hidden-items*) grep -q 'doc(hidden)' src/lib.rs && echo "pub fn ${p}::token_endpoint()" ;;
esac
exit 0
EOT
printf '#!/usr/bin/env bash\nexit 0\n' > "${tree}/bin/cargo-public-api"
# 偽の awk: FAKE_AWK_RC があるときだけ、実物の一覧（core.txt）の分類で何も出さず FAKE_AWK_RC で終わる。ほかは本物を呼ぶ。
cat > "${tree}/bin/awk" <<EOT
#!/usr/bin/env bash
case "\${FAKE_AWK_RC:+on} \$*" in "on "*/core.txt*) exit "\${FAKE_AWK_RC}" ;; esac
exec "$(command -v awk)" "\$@"
EOT
chmod +x "${tree}/scripts/"*.sh "${tree}/bin/"*
tree_real="$(cd "${tree}" && pwd -P)"

_pa_table > "${tree}/table.active"
_pa_table | sed -e "/^token|/s/.*/token|core|-|-|-|-|pending|#1|OPRV-74/" > "${tree}/table.pending"
_pa_list > "${tree}/list.active"
grep -v '::provider::token(' "${tree}/list.active" > "${tree}/list.pending"
{ cat "${tree}/list.pending"; echo "pub fn fandhe_auth_core::provider::helper() -> u32"; } > "${tree}/list.violation"

# run_case <名前> <期待の終了コード> <出力に含む文字列> <table の種類> <list の種類> [環境変数の代入...]
run_case() {
  local name="$1" want="$2" frag="$3" table="$4" list="$5" out rc=0
  shift 5
  cp "${tree}/table.${table}" "${tree}/scripts/provider-api-entries.txt"
  out="$(env ${@+"$@"} FAKE_ROOT="${tree_real}" FAKE_LIST="${tree}/list.${list}" PATH="${tree}/bin:${PATH}" \
    "${HOOK_BASH}" "${tree}/scripts/check-provider-api.sh" 2>&1 < /dev/null)" || rc=$?
  if [ "${rc}" -eq "${want}" ] && [[ "${out}" == *"${frag}"* ]] && [[ "${out}" != *"${work_dir}"* ]]; then
    pass "provider-api: ${name}"
  else
    fail "provider-api: ${name}" "want rc=${want} frag='${frag}', got rc=${rc}: ${out}"
  fi
}

run_case "one active entry and no violation -> 0" 0 "result: no violation" active active
run_case "a pending entry after exit 0 warns" 0 "entries are pending" active active
run_case "no active entry -> 2" 2 "result: no active entry" pending pending
run_case "a violation with no active entry -> 1" 1 "result: violation" pending violation
run_case "check-core-deps violation -> 1 (S2)" 1 "violations: S1=0 S2=1" active active STUB_TARGET=check-core-deps STUB_RC=1
run_case "check-core-deps cannot inspect -> 2" 2 "result: cannot inspect" active active STUB_TARGET=check-core-deps STUB_RC=2
run_case "check-test-paths violation -> 1 (S5)" 1 "S5=1" active active STUB_TARGET=check-test-paths STUB_RC=1
run_case "check-test-paths cannot inspect -> 2" 2 "result: cannot inspect" active active STUB_TARGET=check-test-paths STUB_RC=2
run_case "cannot inspect outranks a violation" 2 "result: cannot inspect" pending violation STUB_TARGET=check-core-deps STUB_RC=2
run_case "a failing class judge -> 2" 2 "the class judge failed" active active FAKE_AWK_RC=2
run_case "a class judge without records -> 2" 2 "the class judge failed" active active FAKE_AWK_RC=0
run_case "a failing cargo on the sample -> 2" 2 "self-test tool-pass: cargo public-api failed" active active FAKE_CARGO_FAIL=sample
run_case "a failing cargo on core -> 2" 2 "cargo public-api failed for core" active active FAKE_CARGO_FAIL=real

rc=0
PATH="${tree}/bin:${PATH}" "${HOOK_BASH}" "${tree}/scripts/check-provider-api.sh" extra > /dev/null 2>&1 || rc=$?
if [ "${rc}" -eq 2 ]; then pass "provider-api: an argument -> 2"; else fail "provider-api: an argument -> 2" "got ${rc}"; fi

# ---- 本物の対応表の形（一覧は合成なので S6 だけが出て、検査不能の誤りは 0 件） ----
# 件数は固定しない（口の持ち主の PR が行を active にする）。active と pending の和が口の行の数と合うことを見る。
# table_shape <名前> <対応表>
table_shape() {
  local name="$1" table="$2" rows out rc=0
  rows="$(awk -F'|' '!/^#/ && NF == 9 { n++ } END { print n + 0 }' "${table}")"
  out="$(provider_api_judge "${table}" "${tree}/scripts/lib-api-classes.txt" "${tree}/list.pending" "${tree}/crates/core/Cargo.toml")" || rc=$?
  if [ "${rc}" -eq 1 ] && [[ "${out##*$'\n'}" =~ errors=0\ active=([0-9]+)\ pending=([0-9]+)$ ]] &&
    [ "$((BASH_REMATCH[1] + BASH_REMATCH[2]))" -eq "${rows}" ]; then
    pass "provider-api: ${name}"
  else
    fail "provider-api: ${name}" "got rc=${rc} rows=${rows}: ${out##*$'\n'}"
  fi
}
table_shape "the entry table is well-formed" "${HOOKS_DIR}/../provider-api-entries.txt"
sed -e '/^token|/s/.*/token|core|fandhe_auth_core::provider::token|fandhe_auth_core::provider::Req|fandhe_auth_core::provider::Resp||active|#1|OPRV-74/' \
  "${HOOKS_DIR}/../provider-api-entries.txt" > "${tree}/table.activated"
table_shape "the entry table stays well-formed after an entry turns active" "${tree}/table.activated"

finish "part 41"
