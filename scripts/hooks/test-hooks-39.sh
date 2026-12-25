#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 39（TASK-791 3/4・CLM-42）。
# check-principal-exits.sh を使い捨ての git の木で入口から流し、違反が検知されること（負の試験）と検査不能が 2 になることを固定する。
# 発見的な走査で、人のレビュー（TASK-83）の代わりにならず、CLM-42 を確定にしない。
# check.sh からの結線（TASK-791 4/4）も固定する。
# 入口は test-hooks.sh。結線の試験は python3 が要らない。ほかは python3（3.11 以上。tomllib）が要る。前提が無ければ CI では失敗、ローカルでは skip する。part の間で状態は引き継がない。期待は緩めない（AUDB-6）。
# 走査の違反と自己試験の失敗はどちらも終了コード 1 なので、違反の行の完全一致も見る。
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

cd "${work_dir}"

# ---- 結線: check.sh が pid-exits を呼び、その失敗（違反 1・検査不能 2）が check.sh の失敗になる ----
# shellcheck disable=SC2016 # check.sh の行をそのまま（展開せず）探す
if grep -Fxq '"${DIR}/check-principal-exits.sh"' "${HOOKS_DIR}/../check.sh"; then
  pass "check.sh calls check-principal-exits.sh as a bare command line"
else
  fail "check.sh calls check-principal-exits.sh as a bare command line" "line not found in scripts/check.sh"
fi

# make_check_tree <dir>: 本物の check.sh と lib.sh に、他の検査とツールの偽物（全て 0）を足した木を作る。
make_check_tree() {
  local dir="$1" s
  mkdir -p "${dir}/scripts" "${dir}/dev" "${dir}/bin"
  cp "${HOOKS_DIR}/../check.sh" "${HOOKS_DIR}/../lib.sh" "${dir}/scripts/"
  for s in check-crypto-primitives check-ci-complete check-secret-impl check-db-contract check-audit-ids check-db-writes check-test-paths check-core-calls check-storage-api check-sql-embed check-secret-expose check-set-cookie check-console-iso check-principal-exits; do
    # shellcheck disable=SC2016 # スタブ内で展開させるため単引用符のままにする
    printf '#!/usr/bin/env bash\n[ "${STUB_TARGET:-}" = "%s" ] && exit "${STUB_RC:-0}"\nexit 0\n' "${s}" > "${dir}/scripts/${s}.sh"
  done
  for s in editorconfig-checker shellcheck; do
    printf '#!/usr/bin/env bash\nexit 0\n' > "${dir}/bin/${s}"
  done
  chmod +x "${dir}/scripts/"*.sh "${dir}/bin/"*
}

ck="${work_dir}/ck"
make_check_tree "${ck}"
ck_got=0
PATH="${ck}/bin:${PATH}" "${HOOK_BASH}" "${ck}/scripts/check.sh" > /dev/null 2>&1 || ck_got=$?
if [ "${ck_got}" -eq 0 ]; then
  pass "check.sh: all checks exit 0 -> check.sh exit 0 (with pid-exits)"
else
  fail "check.sh: all checks exit 0 -> check.sh exit 0 (with pid-exits)" "got ${ck_got}"
fi
for ck_rc in 1 2; do
  ck_got=0
  PATH="${ck}/bin:${PATH}" STUB_TARGET=check-principal-exits STUB_RC="${ck_rc}" "${HOOK_BASH}" "${ck}/scripts/check.sh" > /dev/null 2>&1 || ck_got=$?
  if [ "${ck_got}" -ne 0 ]; then
    pass "check.sh: check-principal-exits.sh exit ${ck_rc} -> check.sh exit ${ck_got}"
  else
    fail "check.sh: check-principal-exits.sh exit ${ck_rc} -> check.sh exit 0" "check.sh must fail when check-principal-exits.sh fails"
  fi
done

if ! command -v python3 > /dev/null 2>&1 || ! python3 -I -c 'import tomllib' > /dev/null 2>&1; then
  if [ -n "${CI:-}" ] || [ -n "${GITHUB_ACTIONS:-}" ]; then
    fail "pid-exits: prerequisites (python3 with tomllib) are required in CI" "missing prerequisite" ""
  else
    echo "ok - pid-exits: skipped (python3 with tomllib not found)"
  fi
  finish "part 39"
  exit 0
fi

pe="${work_dir}/pe"
core="${pe}/crates/core"
client="${pe}/crates/client"
stub="${pe}/crates/rp-stub"

# pe_reset: 違反も検査不能も無い素の木を作り直す。
pe_reset() {
  local c
  rm -rf "${pe}"
  mkdir -p "${pe}/scripts" "${core}/src/db_contract" "${client}/src" "${stub}/src"
  cp "${HOOKS_DIR}/../lib.sh" "${HOOKS_DIR}/../check-core-calls.sh" "${HOOKS_DIR}/../check-principal-exits.sh" "${pe}/scripts/"
  git -C "${pe}" init -q
  printf '[workspace]\nmembers = ["crates/core", "crates/client", "crates/rp-stub"]\n' > "${pe}/Cargo.toml"
  for c in "${core}" "${client}" "${stub}"; do
    printf '[package]\nname = "x"\n' > "${c}/Cargo.toml"
  done
  printf 'mod db_contract;\nmod auth_event_sink;\nmod probe;\n' > "${core}/src/lib.rs"
  : > "${core}/src/probe.rs"
  printf 'mod principal;\nmod pairwise_id;\n' > "${core}/src/db_contract.rs"
  cat > "${core}/src/db_contract/principal.rs" <<'RS'
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PrincipalId(Vec<u8>);
impl PrincipalId {
    pub fn new(b: Vec<u8>) -> Option<Self> { Some(Self(b)) }
    pub fn as_bytes(&self) -> &[u8] { &self.0 }
}
RS
  cat > "${core}/src/db_contract/pairwise_id.rs" <<'RS'
pub struct PairwiseSub(String);
pub struct PairwiseSid(String);
pub struct ObtainedSub { sub: PairwiseSub }
pub struct ObtainedSid { sid: PairwiseSid }
pub trait PairwiseIdStore {}
RS
  cat > "${core}/src/auth_event_sink.rs" <<'RS'
pub enum AuthEvent { Rejected {} }
pub trait AuthEventSink { fn record(&self, ev: AuthEvent); }
RS
  : > "${client}/src/lib.rs"
  : > "${stub}/src/lib.rs"
}

# pe_expect <名前> <終了コード> <違反の行（無ければ空）> <出力の断片> [引数...]
# 出力は PE_OUT に残す。
pe_expect() {
  local name="$1" want="$2" viol="$3" frag="$4" rc=0 got
  shift 4
  PE_OUT="$("${HOOK_BASH}" "${pe}/scripts/check-principal-exits.sh" "$@" 2>&1 < /dev/null)" || rc=$?
  got="$(printf '%s\n' "${PE_OUT}" | sed -n 's/^\[check-principal-exits\.sh\] \([PSLDVE][0-9] .*\)$/\1/p')"
  if [ "${rc}" -eq "${want}" ] && [ "${got}" = "${viol}" ] && [[ "${PE_OUT}" == *"${frag}"* ]]; then
    pass "pid-exits: ${name}"
  else
    fail "pid-exits: ${name}" "want rc=${want} violations='${viol}' fragment='${frag}', got rc=${rc}: ${PE_OUT}"
  fi
}

# pe_absent <名前> <出力に現れてはいけない文字列...>: 直前の PE_OUT を見る。
pe_absent() {
  local name="$1" word
  shift
  for word in "$@"; do
    if [[ "${PE_OUT}" == *"${word}"* ]]; then
      fail "pid-exits: ${name}" "output must not contain '${word}': ${PE_OUT}"
      return 0
    fi
  done
  pass "pid-exits: ${name}"
}

# pe_leak <名前> <probe.rs の 1 行> <期待する違反の行（場所の後ろ）>: 違反 1 件で終了コード 1。
pe_leak() {
  local rule="${3%% *}" rest="${3#* }"
  pe_reset
  printf '%s\n' "$2" > "${core}/src/probe.rs"
  pe_expect "$1" 1 "${rule} crates/core/src/probe.rs:1 ${rest}" "cannot-inspect=0"
}

pid_leak='pub fn f() -> Option<PrincipalId> { None }'

# ---- 負の試験: 違反は検知される（終了コード 1） ----
pe_leak "N1 public fn returns PrincipalId -> P1" "${pid_leak} // leak-marker" "P1 f (PrincipalId)"
pe_absent "N1 output has no source text and no absolute path" "leak-marker" "${work_dir}"
pe_leak "N2 public field holds PrincipalId -> P2" 'pub struct H { pub p: PrincipalId }' "P2 H.p (PrincipalId)"
pe_leak "N3 Display for PrincipalId -> P3" 'impl fmt::Display for PrincipalId {}' "P3 impl Display for PrincipalId"
pe_leak "N4 public fn returns PairwiseSub -> S1" 'pub fn f() -> PairwiseSub { g() }' "S1 f (PairwiseSub)"
pe_leak "N5 log of PrincipalId -> L1" 'fn f(p: &PrincipalId) { println!("{p:?}"); }' "L1 println! (p)"
pe_leak "N6 log of a value bound by if-let chain -> L1" \
  'fn f(s: &PairwiseSid) { if on() && let Some(v) = Some(s.as_str()) { tracing::info!("{v}"); } }' "L1 info! (v)"
pe_leak "N7 Display for PairwiseSub -> D1" 'impl fmt::Display for PairwiseSub {}' "D1 impl Display for PairwiseSub"
pe_leak "N8 sink trait takes PairwiseSub -> V1" 'trait AuditSink { fn put(&self, s: PairwiseSub); }' \
  "V1 AuditSink::put (PairwiseSub)"
pe_leak "N9 Result error holds PairwiseSid -> E1" 'fn f() -> Result<(), Vec<PairwiseSid>> { g() }' \
  "E1 Result-error (PairwiseSid)"
pe_leak "N12 Display for a PrincipalId wrapper -> P4" \
  'struct W { p: PrincipalId } impl fmt::Display for W {}' "P4 impl Display for W"
pe_leak "N13 derive Serialize on a PrincipalId wrapper -> P4" \
  '#[derive(Serialize)] struct W(PrincipalId);' "P4 derive Serialize for W"
pe_leak "N14 From<PairwiseSub> for String -> S2" 'impl From<PairwiseSub> for String {}' "S2 impl From<PairwiseSub>"
pe_leak "N15 wrapper defined in a fn body -> P4" \
  'fn f() { struct L(PrincipalId); impl Display for L {} }' "P4 impl Display for L"

pe_reset
printf 'pub fn f() -> PrincipalId { g() }\n' > "${client}/src/lib.rs"
pe_expect "N10 violation in another production member -> P1" 1 "P1 crates/client/src/lib.rs:1 f (PrincipalId)" \
  "cannot-inspect=0"
pe_reset
printf 'fn f(p: &PrincipalId) { println!("{p:?}"); }\n' >> "${core}/src/db_contract.rs"
pe_expect "N11 log inside the boundary -> L1" 1 "L1 crates/core/src/db_contract.rs:3 println! (p)" "cannot-inspect=0"

# ---- 陰性対照（終了コード 0） ----
pe_reset
pe_expect "clean tree -> 0" 0 "" "cannot-inspect=0"
printf 'pub fn f() -> PrincipalId { g() }\n' >> "${core}/src/db_contract.rs"
pe_expect "getter inside the boundary -> 0" 0 "" "X1 crates/core/src/db_contract.rs=1"
pe_reset
printf '#[cfg(test)]\nmod t { %s }\n' "${pid_leak}" > "${core}/src/probe.rs"
pe_expect "cfg(test) only -> 0" 0 "" "cannot-inspect=0"
pe_reset
printf '%s\n' "${pid_leak}" > "${stub}/src/lib.rs"
pe_expect "test-only member -> 0" 0 "" "X3 test-only members (informational): P1=1"

# ---- 検査不能（終了コード 2） ----
pe_reset
printf '%s\n' "${pid_leak}" > "${core}/src/probe.rs"
printf 'workspace = "x"\n' > "${pe}/Cargo.toml"
pe_expect "X1 unexpected exception -> 2" 2 "" "error: unexpected "
pe_absent "X1 output has no traceback, FAIL or absolute path" "Traceback" "FAIL:" "${work_dir}"

pe_reset
printf '[[bin]]\nname = "b"\npath = "src/lib.rs"\n' >> "${client}/Cargo.toml"
pe_expect "X2 [[bin]] target -> 2" 2 "" "crates/client/Cargo.toml: bin-target"

pe_reset
printf '%s\n' "${pid_leak}" > "${core}/src/probe.rs"
ln -s lib.rs "${client}/src/link.rs"
pe_expect "X3 violation and symlink -> 2 with the violation shown" 2 \
  "P1 crates/core/src/probe.rs:1 f (PrincipalId)" "crates/client/src/link.rs: symlink"

pe_reset
printf '\377\n' > "${client}/src/lib.rs"
pe_expect "X4 non-UTF-8 source -> 2" 2 "" "crates/client/src/lib.rs: unreadable"

pe_reset
rm "${core}/src/auth_event_sink.rs"
pe_expect "X5 sentinel file removed -> 2" 2 "" "error: P0 sentinel: crates/core/src/auth_event_sink.rs"

pe_reset
pe_expect "X6 argument rejected -> 2" 2 "" "usage:" --bogus

# member の分類は check-crypto-primitives.sh の表と一致させる。
for pe_table in PROD_DIRS TEST_ONLY_DIRS; do
  pe_a="$(grep "^${pe_table}=(" "${HOOKS_DIR}/../check-principal-exits.sh")" || pe_a="missing"
  pe_b="$(grep "^${pe_table}=(" "${HOOKS_DIR}/../check-crypto-primitives.sh")" || pe_b="absent"
  if [ "${pe_a}" = "${pe_b}" ]; then
    pass "pid-exits: ${pe_table} matches check-crypto-primitives.sh"
  else
    fail "pid-exits: ${pe_table} matches check-crypto-primitives.sh" "${pe_a} / ${pe_b}"
  fi
done

finish "part 39"
