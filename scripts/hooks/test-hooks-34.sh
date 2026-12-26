#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 34（TASK-214 5/8・SESS-1）。
# check-set-cookie.sh を使い捨ての git の木で実際に流し、部品の外の組み立てで失敗することと、check.sh への結線を固定する（検出力の対照）。
# 入口は test-hooks.sh。python3（3.11 以上。tomllib）が要る。前提が無ければ CI では失敗、ローカルでは skip する。part の間で状態は引き継がない。期待は緩めない（AUDB-6）。判定は終了コードと出力の断片の両方で行う。
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

cd "${work_dir}"

if ! command -v python3 > /dev/null 2>&1 || ! python3 -I -c 'import tomllib' > /dev/null 2>&1; then
  if [ -n "${CI:-}" ] || [ -n "${GITHUB_ACTIONS:-}" ]; then
    fail "set-cookie: prerequisites (python3 with tomllib) are required in CI" "missing prerequisite" ""
  else
    echo "ok - set-cookie: skipped (python3 with tomllib not found)"
  fi
  finish "part 34"
  exit 0
fi

sc="${work_dir}/sc"
core="${sc}/crates/core"
client="${sc}/crates/client"
mkdir -p "${sc}/scripts" "${core}/src/session_cookie" "${client}/src"
cp "${HOOKS_DIR}/../lib.sh" "${HOOKS_DIR}/../check-core-calls.sh" "${HOOKS_DIR}/../check-set-cookie.sh" "${sc}/scripts/"
printf '[workspace]\nmembers = ["crates/core", "crates/client"]\n' > "${sc}/Cargo.toml"
printf '[package]\nname = "c"\n' > "${core}/Cargo.toml"
printf '[package]\nname = "l"\n' > "${client}/Cargo.toml"
git -C "${sc}" init -q
rp_parent="${client}/src/authorization_start"
rp="${rp_parent}/state_cookie/set_cookie.rs"
mkdir -p "${rp_parent}/state_cookie"
attr="${core}/src/session_cookie.rs"
value="${core}/src/session_cookie/set_cookie_value.rs"

# sc_reset: 部品の外に何も無い素の木に戻す。
sc_reset() {
  printf 'mod session_cookie;\n' > "${core}/src/lib.rs"
  printf 'const ATTRIBUTES: &str = "Path=/; Secure; HttpOnly; SameSite=Lax";\nfn attributes() -> &str { ATTRIBUTES }\nmod set_cookie_value;\n' > "${attr}"
  cat > "${value}" <<'RS'
const CLEAR_SUFFIX: &str = "; Max-Age=0";
pub(crate) struct SetCookieValue(SecretString);
impl S {
    fn build(&self) -> SetCookieValue { self.assemble("v", "") }
    fn clear(&self) -> SetCookieValue { self.assemble("", CLEAR_SUFFIX) }
    fn assemble(&self, v: &str, s: &str) -> SetCookieValue { SetCookieValue(v, self.attributes()) }
}
RS
  client_lib 'pub fn f() {}'
  printf 'mod state_cookie;\n' > "${rp_parent}.rs"
  printf 'mod set_cookie;\n' > "${rp_parent}/state_cookie.rs"
  cat > "${rp}" <<'RS'
const ATTRIBUTES: &str = "; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=";
pub(crate) struct StateSetCookieValue(SecretString);
impl StateSetCookieValue {
    fn issue(n: &N) -> Self { Self::assemble(n, "v") }
    fn clear(n: &N) -> Self { Self::assemble(n, "") }
    fn assemble(n: &N, v: &str) -> Self { Self([n, v, ATTRIBUTES].concat()) }
}
RS
}

# client_lib <1 行目の中身>: client の lib.rs を書く。2 行目で state の Cookie の部品の module を保つ。
client_lib() {
  printf '%s\nmod authorization_start;\n' "$1" > "${client}/src/lib.rs"
}

# sc_expect <名前> <期待の終了状態> <出力の断片> [引数...]
sc_expect() {
  local name="$1" want="$2" frag="$3" rc=0 out
  shift 3
  out="$(cd "${sc}" && "${HOOK_BASH}" scripts/check-set-cookie.sh "$@" 2>&1)" || rc=$?
  if [ "${rc}" -eq "${want}" ] && [[ "${out}" == *"${frag}"* ]]; then
    pass "set-cookie: ${name}"
  else
    fail "set-cookie: ${name}" "expected exit ${want} with '${frag}', got ${rc}: ${out}"
  fi
}

sc_reset
sc_expect "SC0 clean tree -> 0" 0 "ok: Set-Cookie"

client_lib 'pub fn f(h: &mut H) { h.append(("Set-Cookie", "v")); }'
sc_expect "SC1 header name in another crate -> 1" 1 "H1 crates/client/src/lib.rs:1"
sc_reset
printf 'mod session_cookie;\nmod other;\n' > "${core}/src/lib.rs"
printf 'pub fn f() -> &str { "n=v; Path=/; HttpOnly" }\n' > "${core}/src/other.rs"
sc_expect "SC2 attribute string in another module -> 1" 1 "A1 crates/core/src/other.rs:1"
rm "${core}/src/other.rs"
sc_reset
client_lib 'pub fn f() { SetCookie::new("n", "v"); }'
sc_expect "SC3 SetCookie builder -> 1" 1 "H1 crates/client/src/lib.rs:1"

sc_reset
printf 'fn extra(s: &S) { s.assemble("v", ""); }\n' >> "${value}"
sc_expect "SC4 third assemble call inside the boundary -> 1" 1 "C2 crates/core/src/session_cookie/set_cookie_value.rs"
sc_reset
printf 'fn extra() { SetCookieValue(x); }\n' >> "${value}"
sc_expect "SC5 second construction -> 1" 1 "C1 crates/core/src/session_cookie/set_cookie_value.rs"

sc_reset
printf 'mod extra;\n' >> "${value}"
mkdir -p "${core}/src/session_cookie/set_cookie_value"
child="${core}/src/session_cookie/set_cookie_value/extra.rs"
printf 'fn f(a: &A, v: &str) { a.assemble(v, v); }\n' > "${child}"
sc_expect "SC15 assemble call from a child module of the value file -> 1" 1 "C2 crates/core/src/session_cookie/set_cookie_value/extra.rs:1"
printf 'impl SetCookieValue { fn g(x: S) -> Self { Self(x) } }\n' > "${child}"
sc_expect "SC16 Self construction in a child module of the value file -> 1" 1 "C1 crates/core/src/session_cookie/set_cookie_value/extra.rs:1"
rm -r "${core}/src/session_cookie/set_cookie_value"

# 属性のファイルの子 module（値の型ではない側）から、共有の属性を使う 3 つ目の経路。
sc_reset
printf 'mod presented_value;\n' >> "${attr}"
sibling="${core}/src/session_cookie/presented_value.rs"
printf 'impl super::A { fn third(&self, v: &str) -> String { format!("{}={v}; {}", self.name(), self.attributes()) } }\n' > "${sibling}"
sc_expect "SC20 attributes() from a sibling module -> 1" 1 "R2 crates/core/src/session_cookie/presented_value.rs:1"
printf 'fn third() -> String { ["sid=x", super::ATTRIBUTES].join("; ") }\n' > "${sibling}"
sc_expect "SC21 ATTRIBUTES from a sibling module -> 1" 1 "R1 crates/core/src/session_cookie/presented_value.rs:1"
printf 'fn third() -> String { format!("sid=x; {ATTRIBUTES}") }\n' > "${sibling}"
sc_expect "SC22 ATTRIBUTES captured by a format string -> 1" 1 "R1 crates/core/src/session_cookie/presented_value.rs:1"
rm "${sibling}"

sc_reset
printf 'impl SetCookieValue { fn g(x: S) -> Self { Self { 0: x } } }\n' >> "${value}"
sc_expect "SC17 brace construction -> 1" 1 "C1 crates/core/src/session_cookie/set_cookie_value.rs"

sc_reset
client_lib 'pub fn f(v: &str) -> String { format!("sid={v}; Secure") }'
sc_expect "SC18 hand-built value with Secure only -> 1" 1 "A1 crates/client/src/lib.rs:1"
sc_reset
client_lib 'pub const A: &str = "a=b; Partitioned";'
sc_expect "SC19 Partitioned attribute -> 1" 1 "A1 crates/client/src/lib.rs:1"

sc_reset
printf 'fn g() { let _ = SameSite::None; }\n' >> "${attr}"
sc_expect "SC6 SameSite::None inside the boundary -> 1" 1 "N1 crates/core/src/session_cookie.rs"
sc_reset
client_lib 'pub fn f() { let _ = SameSite::None; }'
sc_expect "SC7 SameSite::None outside -> 1" 1 "N1 crates/client/src/lib.rs:1"

sc_reset
client_lib $'#[cfg(test)]\nmod t { const A: &str = "Set-Cookie"; }'
sc_expect "SC8 test-range only -> 0" 0 "H1=1"

sc_reset
printf 'const B: &str = "HttpOnly";\n' >> "${rp}"
sc_expect "SC23 second attribute string in the state cookie part -> 1" 1 "A1 crates/client/src/authorization_start/state_cookie/set_cookie.rs"
sc_reset
printf 'fn extra(n: &N) { StateSetCookieValue::assemble(n, ""); }\n' >> "${rp}"
sc_expect "SC24 third assemble call in the state cookie part -> 1" 1 "C2 crates/client/src/authorization_start/state_cookie/set_cookie.rs"
sc_reset
printf 'mod extra;\n' >> "${rp}"
mkdir -p "${rp%.rs}"
printf 'impl S { fn g(x: T) -> Self { Self(x) } }\n' > "${rp%.rs}/extra.rs"
sc_expect "SC25 Self construction in a child module of the state cookie part -> 1" 1 "C1 crates/client/src/authorization_start/state_cookie/set_cookie/extra.rs:1"
rm -r "${rp%.rs}"
sc_reset
printf 'fn hand(n: &str) -> String { format!("{n}=v; Secure") }\n' >> "${rp_parent}/state_cookie.rs"
sc_expect "SC26 hand-built value in the parent module -> 1" 1 "A1 crates/client/src/authorization_start/state_cookie.rs:2"
sc_reset
# 親の mod も消し、mod の欠けでなく番兵で止まることを確かめる。
sed '/^mod set_cookie;$/d' "${rp_parent}/state_cookie.rs" > "${rp_parent}/state_cookie.rs.tmp"
mv "${rp_parent}/state_cookie.rs.tmp" "${rp_parent}/state_cookie.rs"
rm "${rp}"
sc_expect "SC27 state cookie part removed -> 2 (cannot inspect)" 2 "sentinel: crates/client/src/authorization_start/state_cookie/set_cookie.rs is not in the production range"
sc_reset
sed 's/fn clear/fn wipe/' "${rp}" > "${rp}.tmp"
mv "${rp}.tmp" "${rp}"
sc_expect "SC28 clear renamed in the state cookie part -> 2 (cannot inspect)" 2 "lacks fn clear"

sc_reset
rm "${value}"
sc_expect "SC9 boundary file removed -> 2 (cannot inspect)" 2 "error:"
sc_reset
sed 's/fn clear/fn wipe/' "${value}" > "${value}.tmp"
mv "${value}.tmp" "${value}"
sc_expect "SC10 clear renamed -> 2 (cannot inspect)" 2 "lacks fn clear"

sc_reset
mkdir -p "${sc}/crates/web/src"
printf '[package]\nname = "w"\n' > "${sc}/crates/web/Cargo.toml"
: > "${sc}/crates/web/src/lib.rs"
printf '[workspace]\nmembers = ["crates/core", "crates/client", "crates/web"]\n' > "${sc}/Cargo.toml"
sc_expect "SC11 unclassified member -> 2 (cannot inspect)" 2 "crates/web: member not classified"
rm -r "${sc}/crates/web"
printf '[workspace]\nmembers = ["crates/core", "crates/client"]\n' > "${sc}/Cargo.toml"
ln -s lib.rs "${client}/src/link.rs"
sc_expect "SC12 symlink -> 2 (cannot inspect)" 2 "crates/client/src/link.rs: symlink"
rm "${client}/src/link.rs"
sc_expect "SC13 argument rejected -> 2" 2 "usage:" --bogus

client_lib 'pub fn f() { let _ = ("Set-Cookie", "source-line-marker"); }'
sc_out="$(cd "${sc}" && "${HOOK_BASH}" scripts/check-set-cookie.sh 2>&1)" || true
if [[ "${sc_out}" == *"H1 crates/client"* && "${sc_out}" != *"source-line-marker"* && "${sc_out}" != *"${sc}"* ]]; then
  pass "set-cookie: SC14 output has no source text and no absolute path"
else
  fail "set-cookie: SC14 output has no source text and no absolute path" "${sc_out}"
fi

# member の分類は check-crypto-primitives.sh の表と一致させる。
for sc_table in PROD_DIRS TEST_ONLY_DIRS; do
  sc_a="$(grep "^${sc_table}=(" "${HOOKS_DIR}/../check-set-cookie.sh")" || sc_a="missing"
  sc_b="$(grep "^${sc_table}=(" "${HOOKS_DIR}/../check-crypto-primitives.sh")" || sc_b="absent"
  if [ "${sc_a}" = "${sc_b}" ]; then
    pass "set-cookie: ${sc_table} matches check-crypto-primitives.sh"
  else
    fail "set-cookie: ${sc_table} matches check-crypto-primitives.sh" "${sc_a} / ${sc_b}"
  fi
done

# ---- 結線: check.sh が set-cookie を呼び、その失敗が check.sh の失敗になる ----
# shellcheck disable=SC2016 # check.sh の行をそのまま（展開せず）探す
if grep -Fxq '"${DIR}/check-set-cookie.sh"' "${HOOKS_DIR}/../check.sh"; then
  pass "check.sh calls check-set-cookie.sh as a bare command line"
else
  fail "check.sh calls check-set-cookie.sh as a bare command line" "line not found in scripts/check.sh"
fi
ck="${work_dir}/ck"
mkdir -p "${ck}/scripts" "${ck}/dev" "${ck}/bin"
cp "${HOOKS_DIR}/../check.sh" "${HOOKS_DIR}/../lib.sh" "${ck}/scripts/"
for ck_s in check-crypto-primitives check-ci-complete check-secret-impl check-db-contract check-audit-ids check-db-writes check-test-paths check-core-calls check-storage-api check-sql-embed check-secret-expose check-set-cookie check-console-iso check-principal-exits; do
  # shellcheck disable=SC2016 # スタブ内で展開させるため単引用符のままにする
  printf '#!/usr/bin/env bash\n[ "${STUB_TARGET:-}" = "%s" ] && exit "${STUB_RC:-0}"\nexit 0\n' "${ck_s}" > "${ck}/scripts/${ck_s}.sh"
done
for ck_s in editorconfig-checker shellcheck; do
  printf '#!/usr/bin/env bash\nexit 0\n' > "${ck}/bin/${ck_s}"
done
chmod +x "${ck}/scripts/"*.sh "${ck}/bin/"*
ck_got=0
PATH="${ck}/bin:${PATH}" "${HOOK_BASH}" "${ck}/scripts/check.sh" > /dev/null 2>&1 || ck_got=$?
if [ "${ck_got}" -eq 0 ]; then
  pass "check.sh: all checks exit 0 -> check.sh exit 0"
else
  fail "check.sh: all checks exit 0 -> check.sh exit 0" "got ${ck_got}"
fi
for ck_rc in 1 2; do
  ck_got=0
  PATH="${ck}/bin:${PATH}" STUB_TARGET=check-set-cookie STUB_RC="${ck_rc}" "${HOOK_BASH}" "${ck}/scripts/check.sh" > /dev/null 2>&1 || ck_got=$?
  if [ "${ck_got}" -ne 0 ]; then
    pass "check.sh: check-set-cookie.sh exit ${ck_rc} -> check.sh exit ${ck_got}"
  else
    fail "check.sh: check-set-cookie.sh exit ${ck_rc} -> check.sh exit 0" "check.sh must fail when check-set-cookie.sh fails"
  fi
done

finish "part 34"
