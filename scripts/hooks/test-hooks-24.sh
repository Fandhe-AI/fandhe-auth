#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 24（TASK-659 3/8・#1671・DPOL-1・DPOL-30〜32）。
# check-core-calls.sh の入口を使い捨ての git の木で流し、規則ごとの違反・試験の範囲の除外・検査不能が検知されることを固定する。
# 入口は test-hooks.sh。bash・git・python3（3.11 以上。tomllib）・mktemp・cp が要る。前提が無ければ CI では失敗、ローカルでは skip する。
# 発見的な走査の試験で、人のレビュー（TASK-83）の代わりにならず、DPOL-1 を確定にしない（ACPT-7）。期待は緩めない（AUDB-6）。
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

cc_src="${HOOKS_DIR}/../check-core-calls.sh"
cc_lib="${HOOKS_DIR}/../lib.sh"

# cc_tree <名前>: 番兵（ports.rs の Clock・Rng）を満たす最小の基準の木。
cc_tree() {
  local root="${work_dir}/cc-$1"
  mkdir -p "${root}/scripts" "${root}/crates/core/src" "${root}/crates/secret/src"
  cp "${cc_src}" "${cc_lib}" "${HOOKS_DIR}/../search-llm-deny.txt" "${root}/scripts/"
  printf '[workspace]\nmembers = ["crates/core", "crates/secret"]\n' > "${root}/Cargo.toml"
  printf '[package]\nname = "x-core"\nversion = "0.0.0"\n[dependencies]\npsl = "2"\n' > "${root}/crates/core/Cargo.toml"
  printf '[package]\nname = "x-secret"\nversion = "0.0.0"\n' > "${root}/crates/secret/Cargo.toml"
  printf '%s\n' 'pub fn s() {}' > "${root}/crates/secret/src/lib.rs"
  printf '%s\n' 'mod ports;' 'use std::time::Duration;' 'pub fn a(_d: Duration) {}' > "${root}/crates/core/src/lib.rs"
  printf '%s\n' 'pub trait Clock {}' 'pub trait Rng {}' > "${root}/crates/core/src/ports.rs"
  printf '%s\n' '# macro_rules! の許可表（空）' > "${root}/scripts/check-core-calls-macros.allow"
  printf '%s' "${root}"
}

# cc_add <木> <crate 内の相対パス> <行>...
cc_add() {
  local root="$1" f="$2"
  shift 2
  mkdir -p "$(dirname "${root}/${f}")"
  printf '%s\n' "$@" >> "${root}/${f}"
}

CC_OUT=""
# cc_allow_row <木> <マクロ名> <ケース名> [注記]: 直前の cc_run の出力にある許可表の外の定義の指紋を、その木の許可表の行に足す（人が確かめて足す手順の再現）。
# 指紋が取り出せなければ、行を足さずにケース名つきで fail を出す（part 全体を止めない）。
cc_allow_row() {
  local dig
  dig="$(printf '%s' "${CC_OUT}" | grep -o "macro-rules-not-allowlisted $2 [0-9a-f]\{64\}" | head -1 | awk '{print $3}' || true)"
  if [ -z "${dig}" ]; then
    fail "core-calls: $3: fingerprint of macro $2 not found in the output" "${CC_OUT}"
    return 0
  fi
  printf 'core\tsrc/lib.rs\t%s\t%s%s\n' "$2" "${dig}" "${4:+$'\t'$4}" >> "$1/scripts/check-core-calls-macros.allow"
}
# cc_run <ケース名> <木> <期待の終了コード> [期待する出力の部分文字列]...
cc_run() {
  local label="$1" root="$2" want="$3" rc=0 s ok=1
  shift 3
  git -C "${root}" init -q
  git -C "${root}" add -A
  CC_OUT="$("${HOOK_BASH}" "${root}/scripts/check-core-calls.sh" 2>&1 < /dev/null)" || rc=$?
  [ "${rc}" -eq "${want}" ] || ok=0
  for s in ${@+"$@"}; do
    [[ "${CC_OUT}" == *"${s}"* ]] || ok=0
  done
  if [ "${ok}" -eq 1 ]; then
    pass "core-calls: ${label}"
  else
    fail "core-calls: ${label}" "want rc=${want} ${*:-}, got rc=${rc}: ${CC_OUT}"
  fi
}

# 結線の試験（TASK-659 4/8・#1672。python3 が無くても流す）。check.sh が core-calls を裸の行で呼び、その失敗が check.sh の失敗になる
# shellcheck disable=SC2016 # check.sh の行をそのまま（展開せず）探す
if grep -Fxq '"${DIR}/check-core-calls.sh"' "${HOOKS_DIR}/../check.sh"; then
  pass "check.sh calls check-core-calls.sh as a bare command line"
else
  fail "check.sh calls check-core-calls.sh as a bare command line" "line not found in scripts/check.sh"
fi
ck="${work_dir}/cc-ck"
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
  pass "check.sh: all checks exit 0 -> check.sh exit 0 (with core-calls)"
else
  fail "check.sh: all checks exit 0 -> check.sh exit 0 (with core-calls)" "got ${ck_got}"
fi
for ck_rc in 1 2; do
  ck_got=0
  PATH="${ck}/bin:${PATH}" STUB_TARGET=check-core-calls STUB_RC="${ck_rc}" "${HOOK_BASH}" "${ck}/scripts/check.sh" > /dev/null 2>&1 || ck_got=$?
  if [ "${ck_got}" -ne 0 ]; then
    pass "check.sh: check-core-calls.sh exit ${ck_rc} -> check.sh exit ${ck_got}"
  else
    fail "check.sh: check-core-calls.sh exit ${ck_rc} -> check.sh exit 0" "check.sh must fail when check-core-calls.sh fails"
  fi
done

if ! command -v python3 > /dev/null 2>&1 || ! python3 -I -c 'import tomllib' > /dev/null 2>&1; then
  if [ -n "${CI:-}" ] || [ -n "${GITHUB_ACTIONS:-}" ]; then
    fail "core-calls: prerequisites (python3 with tomllib) are required in CI" "missing prerequisite" ""
  else
    echo "ok - core-calls: skipped (python3 with tomllib not found)"
  fi
  finish "part 24"
  exit 0
fi

t="$(cc_tree p0)"
cc_run "baseline tree passes" "${t}" 0 "core: K1=0 K2=0 K3=0 K4=0 K5=0 K6=0 K7=0" "selftest ok"

# 規則ごとの違反（出力にソースの行の中身・絶対パスが出ないことも確かめる）
cc_viol() { # <ケース名> <名前> <規則=1> <追記する行>
  local tt
  tt="$(cc_tree "$2")"
  cc_add "${tt}" crates/core/src/lib.rs "$4"
  cc_run "$1" "${tt}" 1 "$3" "crates/core/src/lib.rs:"
}
cc_viol "N1 K1 time" n1 "K1=1" 'fn t() { let _ = std::time::SystemTime::now(); } // leak-marker'
if [[ "${CC_OUT}" == *"leak-marker"* ]] || [[ "${CC_OUT}" == *"${work_dir}"* ]]; then
  fail "core-calls: output has no source text or absolute path" "leaked: ${CC_OUT}"
else
  pass "core-calls: output has no source text or absolute path"
fi
cc_viol "N2 K2 hash map" n2 "K2=1" 'use std::collections::HashMap;'
cc_viol "N3 K3 fs" n3 "K3=1" 'use std::fs::File;'
cc_viol "N4 K4 net" n4 "K4=1" 'use std::net::TcpStream;'
cc_viol "N5 K6 unclassified module" n5 "K6=1" 'use std::env;'
t="$(cc_tree n6)"
cc_add "${t}" crates/core/src/ports.rs 'use std::time; fn t() { let _ = time::Instant::now(); }'
cc_run "N6 K1 module alias" "${t}" 1 "K1=1"

t="$(cc_tree n6s)"
cc_add "${t}" crates/core/src/ports.rs 'use std::time as t; use self::t::Instant; fn f() { let _ = Instant::now(); }'
cc_run "N6s K1 self-path alias import" "${t}" 1 "K1=1"

t="$(cc_tree n7)"
printf '[package]\nname = "x-core"\nversion = "0.0.0"\n[dependencies]\nrand = "0.8"\n' > "${t}/crates/core/Cargo.toml"
cc_run "N7 K5 external crate" "${t}" 1 "core: K1=0 K2=0 K3=0 K4=0 K5=1"

# 試験の範囲だけの違反は 0（除外が効く）。直後の項目・any(test, ...)・名前だけの _tests は除かない
t="$(cc_tree e1)"
cc_add "${t}" crates/core/src/lib.rs '#[cfg(test)]' 'mod tests { fn f() { let _ = std::time::Instant::now(); } }' '#[cfg(all(test, unix))]' 'use std::fs::File;' '#[cfg(test)]' 'mod t_tests;'
cc_add "${t}" crates/core/src/t_tests.rs 'use std::env;'
cc_run "E1 test-only code is excluded" "${t}" 0 "test-only=1"
t="$(cc_tree e2)"
cc_add "${t}" crates/core/src/lib.rs '#[cfg(test)]' 'fn x() {}' 'fn v() { let _ = std::time::Instant::now(); }'
cc_run "E2 item after cfg(test) item is scanned" "${t}" 1 "K1=1"
t="$(cc_tree e3)"
cc_add "${t}" crates/core/src/lib.rs '#[cfg(any(test, unix))]' 'use std::fs::File;'
cc_run "E3 cfg(any(test, ..)) is not excluded" "${t}" 1 "K3=1"
t="$(cc_tree e4)"
cc_add "${t}" crates/core/src/lib.rs 'mod foo_tests;'
cc_add "${t}" crates/core/src/foo_tests.rs 'use std::fs::File;'
cc_run "E4 _tests name without cfg(test) is scanned" "${t}" 1 "K3=1"

# 検査不能（検知されないまま合格しない）
t="$(cc_tree c1)"
cc_add "${t}" crates/core/src/orphan.rs 'fn o() {}'
cc_run "C1 file not reachable from lib.rs" "${t}" 2 "unreachable"
t="$(cc_tree c2)"
cc_add "${t}" crates/core/src/lib.rs 'mod missing;'
cc_run "C2 missing mod file" "${t}" 2 "mod-not-found"
t="$(cc_tree c3)"
cc_add "${t}" crates/core/src/lib.rs '#[path = "x.rs"]' 'mod x;'
cc_run "C3 path attribute" "${t}" 2 "path-attribute"
t="$(cc_tree c4)"
printf '%s\n' 'mod ports;' 'fn f() {' > "${t}/crates/core/src/lib.rs"
cc_run "C4 unclosed bracket" "${t}" 2 "unclosed-bracket"
t="$(cc_tree c5)"
printf '%s\n' 'pub trait Clock {}' > "${t}/crates/core/src/ports.rs"
cc_run "C5 missing sentinel" "${t}" 2 "sentinel"
t="$(cc_tree c6)"
printf '[package]\nname = "x-core"\nversion = "0.0.0"\n[dependencies]\nmystery = "1"\n' > "${t}/crates/core/Cargo.toml"
cc_run "C6 unclassified dependency" "${t}" 2 "unclassified-dependency"
t="$(cc_tree c8)"
cc_add "${t}" crates/core/src/lib.rs 'use std::fs::File;' 'mod missing;'
cc_run "C8 violation with scan error is not inspectable" "${t}" 2 "mod-not-found"

# C9 親の std モジュールの取り込みを子が super 経由で呼ぶ形（DPOL-1）
t="$(cc_tree c9)"
cc_add "${t}" crates/core/src/lib.rs 'use std::time;'
cc_add "${t}" crates/core/src/ports.rs 'fn t() { let _ = super::time::Instant::now(); }'
cc_run "C9 std module import in parent with child mods" "${t}" 2 "std-module-import-with-child-mods"
# C10 別名を解いた後の std モジュールの再公開（DPOL-1）
t="$(cc_tree c10)"
cc_add "${t}" crates/core/src/lib.rs 'mod m { use std::time as t; pub use t; }' 'fn f() { let _ = m::t::Instant::now(); }'
cc_run "C10 aliased std module re-export" "${t}" 2 "std-module-reexport"

# C11 山括弧付き完全修飾のファイルアクセス（DPOL-1）。単一の識別子・別名・先頭 ::・特性つきは K3、追えない修飾子は検査不能
t="$(cc_tree c11a)"
cc_add "${t}" crates/core/src/lib.rs 'use std::path::Path;' 'fn f(p: &Path) { let _ = <Path>::metadata(p); }'
cc_run "C11a angle single ident is K3" "${t}" 1 "K3=1" "std::path::Path::metadata"
t="$(cc_tree c11b)"
cc_add "${t}" crates/core/src/lib.rs 'fn f(p: &std::path::Path) { let _ = <::std::path::Path as AsRef<str>>::metadata(p); }'
cc_run "C11b angle leading colons with trait is K3" "${t}" 1 "K3=1"
t="$(cc_tree c11c)"
cc_add "${t}" crates/core/src/lib.rs 'use std::path::Path as P;' 'fn f(p: &P) { let _ = <P>::exists(p); }'
cc_run "C11c angle alias is K3" "${t}" 1 "K3=1"
t="$(cc_tree c11d)"
cc_add "${t}" crates/core/src/lib.rs 'fn f(p: &Foo) { let _ = <Foo>::exists(p); }'
cc_run "C11d angle unresolved qualifier is not inspectable" "${t}" 2 "qualified-path-unresolved"
t="$(cc_tree c11e)"
cc_add "${t}" crates/core/src/lib.rs 'type P = std::path::Path;' 'fn f(p: &P) { let _ = P::metadata(p); }'
cc_run "C11e type alias qualifier is not inspectable" "${t}" 2 "path-fs-qualifier-unresolved"
t="$(cc_tree c11g)"
cc_add "${t}" crates/core/src/lib.rs 'use subtle::Choice as P;' 'fn f(p: &std::path::Path) { type P = std::path::Path; let _ = <P>::metadata(p); }'
cc_run "C11g alias shadowed by a same-name type alias is not inspectable" "${t}" 2 "qualified-path-unresolved"
t="$(cc_tree c11f)"
cc_add "${t}" crates/core/src/lib.rs 'fn f(p: &[u8]) { let _ = <&[u8; 4]>::try_from(p); }'
cc_run "C11f angle without a file function name passes" "${t}" 0 "K3=0"

# C12 マクロ変数を関数名・モジュール名の位置に置く形（DPOL-1）は検査不能
t="$(cc_tree c12a)"
# shellcheck disable=SC2016 # 単引用符の中は Rust のマクロ変数（展開しない）
cc_add "${t}" crates/core/src/lib.rs 'macro_rules! m { ($f:ident) => { std::path::Path::$f(p) } }' 'fn g(p: &std::path::Path) { m!(exists); }'
cc_run "C12a macro variable in function name position" "${t}" 2 "macro-variable-in-path"
t="$(cc_tree c12b)"
# shellcheck disable=SC2016 # 単引用符の中は Rust のマクロ変数（展開しない）
cc_add "${t}" crates/core/src/lib.rs 'macro_rules! m { ($m:ident) => { std::$m::read(p) } }' 'fn g(p: &str) { let _ = m!(fs); }'
cc_run "C12b macro variable in module position" "${t}" 2 "macro-variable-in-path"
t="$(cc_tree c12c)"
# shellcheck disable=SC2016 # 単引用符の中は Rust のマクロ変数（展開しない）
cc_add "${t}" crates/core/src/lib.rs 'use std::path::Path;' 'macro_rules! m { ($f:ident) => { crate::Path::$f(p) } }'
cc_run "C12c macro variable function name behind crate:: alias" "${t}" 2 "macro-variable-in-path"
t="$(cc_tree c12d)"
# shellcheck disable=SC2016 # 単引用符の中は Rust のマクロ変数（展開しない）
cc_add "${t}" crates/core/src/lib.rs 'use std::path::Path;' 'macro_rules! m { ($f:ident) => { <Path as Tr>::$f(p) } }'
cc_run "C12d macro variable function name after angle qualifier" "${t}" 2 "macro-variable-in-path"
t="$(cc_tree c12e)"
# shellcheck disable=SC2016 # 単引用符の中は Rust のマクロ変数（展開しない）
cc_add "${t}" crates/core/src/lib.rs 'macro_rules! m { ($r:ident) => { $r::fs::read(p) } }'
cc_run "C12e macro variable as path root" "${t}" 2 "macro-variable-in-path"
t="$(cc_tree c12f)"
# shellcheck disable=SC2016 # 単引用符の中は Rust のマクロ変数（展開しない）
cc_add "${t}" crates/core/src/lib.rs 'macro_rules! a { ($t:ty) => { let _ = <$t as AmbiguousIfImpl<_>>::some_item; $crate::foo::bar() } }'
cc_run "C12f dollar-crate path and fixed function name behind a macro-variable type: only the allowlist stops it" "${t}" 2 "macro-rules-not-allowlisted a"
if [[ "${CC_OUT}" == *"macro-variable-in-path"* ]]; then
  fail "core-calls: C12f form check does not fire on the allowed shapes" "unexpected macro-variable-in-path: ${CC_OUT}"
else
  pass "core-calls: C12f form check does not fire on the allowed shapes"
fi
cc_allow_row "${t}" a "C12f"
cc_run "C12f allowlisted dollar-crate and fixed-name shapes pass with K3=0" "${t}" 0 "core: K1=0 K2=0 K3=0"
t="$(cc_tree c12g)"
# shellcheck disable=SC2016 # 単引用符の中は Rust のマクロ変数（展開しない）
cc_add "${t}" crates/core/src/lib.rs 'macro_rules! m { ($($s:ident)*) => { std::$($s)*::read(p) } }'
cc_run "C12g macro repetition in module position" "${t}" 2 "macro-variable-in-path"
t="$(cc_tree c12h)"
# shellcheck disable=SC2016 # 単引用符の中は Rust のマクロ変数（展開しない）
cc_add "${t}" crates/core/src/lib.rs 'macro_rules! m { ($($f:ident)*) => { std::path::Path::$($f)*(p) } }'
cc_run "C12h macro repetition in function name position" "${t}" 2 "macro-variable-in-path"
t="$(cc_tree c12i)"
# shellcheck disable=SC2016 # 単引用符の中は Rust のマクロ変数（展開しない）
cc_add "${t}" crates/core/src/lib.rs 'macro_rules! m { ($($s:ident)::*) => { $($s)::*::read(p) } }'
cc_run "C12i macro repetition with a path separator" "${t}" 2 "macro-variable-in-path"
t="$(cc_tree c12j)"
# shellcheck disable=SC2016 # 単引用符の中は Rust のマクロ変数（展開しない）
cc_add "${t}" crates/core/src/lib.rs 'macro_rules! m { ($n:ident) => { $n!("x.rs") } }'
cc_run "C12j macro variable invoked as a macro" "${t}" 2 "macro-variable-in-path"
t="$(cc_tree c12k)"
# shellcheck disable=SC2016 # 単引用符の中は Rust のマクロ変数（展開しない）
cc_add "${t}" crates/core/src/lib.rs 'macro_rules! r { ($($x:expr),*) => { foo($($x),*) }; ($t:ty: $($b:tt)+) => { impl<T: ?Sized + $($b)+> Tr for T {} } }'
cc_run "C12k macro repetition away from path separators: only the allowlist stops it" "${t}" 2 "macro-rules-not-allowlisted r"
if [[ "${CC_OUT}" == *"macro-variable-in-path"* ]]; then
  fail "core-calls: C12k form check does not fire away from path separators" "unexpected macro-variable-in-path: ${CC_OUT}"
else
  pass "core-calls: C12k form check does not fire away from path separators"
fi
cc_allow_row "${t}" r "C12k"
cc_run "C12k allowlisted separator-free repetitions pass with K3=0" "${t}" 0 "core: K1=0 K2=0 K3=0"

# C13 macro_rules! の許可表（マクロの展開は字句の走査では追えないので、定義を許可表で縛る）
# shellcheck disable=SC2016 # 単引用符の中は Rust のマクロ変数（展開しない）
mac_src='macro_rules! m { ($a:ident) => { $a() } }'
t="$(cc_tree c13a)"
# shellcheck disable=SC2016 # 単引用符の中は Rust のマクロ変数（展開しない）
cc_add "${t}" crates/core/src/lib.rs "${mac_src}" 'fn g() {}' 'fn f() { m!(g); }'
cc_run "C13a macro_rules outside the allowlist is not inspectable" "${t}" 2 "macro-rules-not-allowlisted m"
mac_dig="$(printf '%s' "${CC_OUT}" | grep -o 'macro-rules-not-allowlisted m [0-9a-f]\{64\}' | head -1 | awk '{print $3}')"
printf 'core\tsrc/lib.rs\tm\t%s\n' "${mac_dig}" >> "${t}/scripts/check-core-calls-macros.allow"
cc_run "C13b macro_rules exactly as allowlisted passes" "${t}" 0 "core: K1=0"
cc_add "${t}" crates/core/src/lib.rs "${mac_src}"
cc_run "C13c macro_rules count increase is not inspectable" "${t}" 2 "macro-rules-not-allowlisted m"
t2="$(cc_tree c13d)"
printf 'core\tsrc/lib.rs\tm\t%s\n' "${mac_dig}" >> "${t2}/scripts/check-core-calls-macros.allow"
cc_run "C13d allowlist row without a definition is not inspectable" "${t2}" 2 "macro-rules-allowlist-row-missing"
t="$(cc_tree c13e)"
# shellcheck disable=SC2016 # 単引用符の中は Rust のマクロ変数（展開しない）
cc_add "${t}" crates/core/src/lib.rs "${mac_src/\$a()/\$a(1)}" 'fn g() {}'
printf 'core\tsrc/lib.rs\tm\t%s\n' "${mac_dig}" >> "${t}/scripts/check-core-calls-macros.allow"
cc_run "C13e macro_rules body changed after allowlisting is not inspectable" "${t}" 2 "macro-rules-not-allowlisted m"
t="$(cc_tree c13f)"
rm "${t}/scripts/check-core-calls-macros.allow"
cc_run "C13f missing allowlist file is not inspectable" "${t}" 2 "macro-allowlist-missing"
t="$(cc_tree c13g)"
printf 'core\tsrc/lib.rs\tm\tnot-a-digest\n' >> "${t}/scripts/check-core-calls-macros.allow"
cc_run "C13g malformed allowlist row is not inspectable" "${t}" 2 "macro-allowlist-malformed"
t="$(cc_tree c13h)"
# shellcheck disable=SC2016 # 単引用符の中は Rust のマクロ変数（展開しない）
cc_add "${t}" crates/core/src/lib.rs 'macro_rules! m { ($($s:ident)=>*) => { std::$($s)=>*::fs::read(p) } }' 'fn f() { m!(a); }'
cc_run "C13h two-token separator repetition outside the allowlist" "${t}" 2 "macro-rules-not-allowlisted m"
t="$(cc_tree c13i)"
# shellcheck disable=SC2016 # 単引用符の中は Rust のマクロ変数（展開しない）
cc_add "${t}" crates/core/src/lib.rs 'macro_rules! n { ($($a:tt)*) => { $($a)* fs::read(p) } }' 'fn f() { n!(std::); }'
cc_run "C13i path passed by the caller outside the allowlist" "${t}" 2 "macro-rules-not-allowlisted n"
t="$(cc_tree c13j)"
# shellcheck disable=SC2016 # 単引用符の中は Rust のマクロ変数（展開しない）
cc_add "${t}" crates/core/src/lib.rs 'macro_rules! c { ($a:ident, $b:ident) => { ${concat($a, $b)}(p) } }' 'fn f() { c!(a, b); }'
cc_run "C13j metavariable expression outside the allowlist" "${t}" 2 "macro-rules-not-allowlisted c"
t="$(cc_tree c13k)"
cc_add "${t}" crates/core/src/lib.rs 'macro m() {}'
cc_run "C13k decl_macro is not inspectable" "${t}" 2 "macro-decl-form"
t="$(cc_tree c13l)"
cc_add "${t}" crates/core/src/lib.rs '#[cfg_attr(all(), path = "x.rs")]' 'mod x;'
cc_add "${t}" crates/core/src/x.rs 'fn x() {}'
cc_run "C13l path attribute hidden in cfg_attr is not inspectable" "${t}" 2 "cfg-attr-hidden-form"
t="$(cc_tree c13m)"
cc_add "${t}" crates/core/src/lib.rs '#[cfg(test)]' 'mod tests { macro_rules! k { () => {} } }'
cc_run "C13m macro_rules in the test range is not counted" "${t}" 0 "core: K1=0"

# C14 cfg(test) の項目の終わりを決められない形（const { … } など）が、後ろの本番コードを試験の範囲に飲み込まない
t="$(cc_tree c14a)"
cc_add "${t}" crates/core/src/lib.rs 'fn f() {' '    #[cfg(test)] const {}' '    let _ = std::fs::read("x");' '}'
cc_run "C14a cfg(test) const block before a direct call is not inspectable" "${t}" 2 "cfg-test-item-end"
t="$(cc_tree c14b)"
cc_add "${t}" crates/core/src/lib.rs 'fn f() {' '    #[cfg(test)] const {}' '    macro_rules! m { () => { std::fs::read("x") } }' '}'
cc_run "C14b cfg(test) const block before a macro definition is not inspectable" "${t}" 2 "cfg-test-item-end"
t="$(cc_tree c14c)"
cc_add "${t}" crates/core/src/lib.rs '#[cfg(test)]' 'const X: u8 = 1;' '#[cfg(test)]' 'const fn g() {}' 'fn v() { let _ = std::fs::read("x"); }'
cc_run "C14c cfg(test) const item ends at semicolon or braces and the next item is scanned" "${t}" 1 "K3=1"
# 許可表の行の crate 欄は gate の crate 名に限り、名前欄は識別子に限る
t="$(cc_tree c14d)"
printf 'secret\tsrc/lib.rs\tm\t%064d\n' 0 >> "${t}/scripts/check-core-calls-macros.allow"
cc_run "C14d allowlist row for a non-gate crate is not inspectable" "${t}" 2 "macro-allowlist-malformed"
t="$(cc_tree c14e)"
printf 'core\tsrc/lib.rs\tm n\t%064d\n' 0 >> "${t}/scripts/check-core-calls-macros.allow"
cc_run "C14e allowlist row with a non-identifier name is not inspectable" "${t}" 2 "macro-allowlist-malformed"

# C14f〜: 位置・形が許す形（直前が先頭・; { } ]、後ろが項目か let）でない cfg(test) は、後ろの std::fs::read を飲み込まず検査不能
cc_pos() { # <ケース名> <木の名前> <追記する行>...
  local tt label="$1" name="$2"
  shift 2
  tt="$(cc_tree "${name}")"
  cc_add "${tt}" crates/core/src/lib.rs "$@"
  cc_run "${label}" "${tt}" 2 "cfg-test-item-end"
}
cc_pos "C14f cfg(test) on a match arm" c14f 'fn f(x: u8) { match x { 0 => 0, #[cfg(test)] 1 => 0, 2 => { let _ = std::fs::read("x"); 1 } _ => 0 }; }'
cc_pos "C14g cfg(all(test, unix)) on a match arm" c14g 'fn f(x: u8) { match x { 0 => 0, #[cfg(all(test, unix))] 1 => 0, 2 => { let _ = std::fs::read("x"); 1 } _ => 0 }; }'
cc_pos "C14h cfg(test) on a match arm before a macro definition" c14h 'fn f(x: u8) { match x { 0 => 0, #[cfg(test)] 1 => 0, 2 => { macro_rules! m { () => { std::fs::read("x") } } 1 } _ => 0 }; }'
cc_pos "C14i cfg(test) on a struct expression field" c14i 'fn f() { let _ = S { #[cfg(test)] a: 1, b: { std::fs::read("x") } }; }'
cc_pos "C14j cfg(test) on a const generic parameter" c14j 'fn f<#[cfg(test)] const N: usize, T>(x: T) { let _ = std::fs::read("x"); }'
cc_pos "C14k cfg(test) on a type parameter" c14k 'fn f<#[cfg(test)] U, T>(x: T) { let _ = std::fs::read("x"); }'
cc_pos "C14l cfg(test) on a closure argument" c14l 'fn f() { let _ = |#[cfg(test)] _a: u8, _b: u8| { let _ = std::fs::read("x"); }; }'
cc_pos "C14m cfg(test) on an array element" c14m 'fn f() { let _ = [#[cfg(test)] 1, { std::fs::read("x") }, 3]; }'
cc_pos "C14n cfg(test) on an expression statement" c14n 'fn f() { #[cfg(test)] g(); let _ = std::fs::read("x"); }'
cc_pos "C14o cfg(test) before a raw keyword identifier in a match arm" c14o 'pub fn f(x: u8) -> u8 { match x { #[cfg(test)] r#fn if false => 0, 2 => { let _ = std::fs::read("x"); 1 } _ => 0 } }'
cc_pos "C14p cfg(test) before a raw keyword identifier as a struct expression field" c14p '#[derive(Default)] pub struct S { pub r#fn: u8, pub b: u8 }' 'pub fn g() -> u8 { let s = S { #[cfg(test)] r#fn: 1, b: { let _ = std::fs::read("x"); 1 }, ..Default::default() }; s.b }'
cc_pos "C14q cfg(test) before a raw keyword identifier in the second match arm" c14q 'pub fn f(x: u8) -> u8 { match x { 0 => { 0 } #[cfg(test)] r#mod if false => 0, 2 => { let _ = std::fs::read("x"); 1 } _ => 0 } }'

# C15 試験の範囲の走査で追えない形は参考（件数だけ）で合否に入れない。範囲の境界を決められない形は検査不能のまま
t="$(cc_tree c15a)"
cc_add "${t}" crates/core/src/lib.rs 'type P = std::path::Path;' '#[cfg(test)]' 'mod t { fn f(p: &P) { let _ = P::metadata(p); } }'
cc_run "C15a cannot-inspect form inside cfg(test) is informational" "${t}" 0 "core: K1=0 K2=0 K3=0" "test-range cannot-inspect (informational)=1"
t="$(cc_tree c15b)"
cc_add "${t}" crates/core/src/lib.rs 'type P = std::path::Path;' 'fn f(p: &P) { let _ = P::metadata(p); }'
cc_run "C15b the same form in production is not inspectable" "${t}" 2 "path-fs-qualifier-unresolved"
t="$(cc_tree c15c)"
cc_add "${t}" crates/core/src/lib.rs 'type P = std::path::Path;' '#[cfg(test)]' 'mod t { fn f(p: &P) { let _ = P::metadata(p); } }' 'fn g(x: u8) { match x { 0 => { 0 } #[cfg(test)] 1 => 0, _ => 0 }; }'
cc_run "C15c undecidable test-range boundary stays not inspectable" "${t}" 2 "cfg-test-item-end"
# 許可表の注記の欄（5 つ目。理由・追跡先）とコメント行
t="$(cc_tree c15d)"
cc_add "${t}" crates/core/src/lib.rs "${mac_src}" 'fn g() {}' 'fn f() { m!(g); }'
cc_run "C15d macro_rules outside the allowlist (before adding a noted row)" "${t}" 2 "macro-rules-not-allowlisted m"
printf '%s\n' '# 理由と追跡先（コメント行は無視）' >> "${t}/scripts/check-core-calls-macros.allow"
cc_allow_row "${t}" m "C15d" "本番のマクロ。中身は人が確かめる。TASK-659・#7141"
cc_run "C15e allowlist row with a note column passes" "${t}" 0 "core: K1=0"
t="$(cc_tree c15f)"
printf 'core\tsrc/lib.rs\tm\t%064d\tnote\textra\n' 0 >> "${t}/scripts/check-core-calls-macros.allow"
cc_run "C15f allowlist row with six columns is not inspectable" "${t}" 2 "macro-allowlist-malformed"
t="$(cc_tree c15g)"
printf 'core\tsrc/lib.rs\tm\t%064d\t \n' 0 >> "${t}/scripts/check-core-calls-macros.allow"
cc_run "C15g allowlist row with an empty note is not inspectable" "${t}" 2 "macro-allowlist-malformed"

# C16 mod $x;（マクロ変数の名前のモジュール）は、試験専用に分類される経路を作るので検査不能
t="$(cc_tree c16a)"
# shellcheck disable=SC2016 # 単引用符の中は Rust のマクロ変数（展開しない）
cc_add "${t}" crates/core/src/lib.rs 'macro_rules! m { ($n:ident) => { mod $n; } }' 'm!(x);' '#[cfg(test)]' 'mod x;'
cc_add "${t}" crates/core/src/x.rs 'fn f() { let _ = std::fs::read("x"); }'
cc_run "C16a mod with a macro variable name beside cfg(test) mod is not inspectable" "${t}" 2 "mod-macro-variable"
t="$(cc_tree c16b)"
# shellcheck disable=SC2016 # 単引用符の中は Rust のマクロ変数（展開しない）
cc_add "${t}" crates/core/src/lib.rs 'macro_rules! m { ($n:ident) => { mod $n; } }' 'm!(x);' '#[cfg(all(test, any()))]' 'mod x;'
cc_add "${t}" crates/core/src/x.rs 'fn f() { let _ = std::fs::read("x"); }'
cc_run "C16b mod with a macro variable name beside cfg(all(test, any())) mod is not inspectable" "${t}" 2 "mod-macro-variable"
t="$(cc_tree c16c)"
# shellcheck disable=SC2016 # 単引用符の中は Rust のマクロ変数（展開しない）
cc_add "${t}" crates/core/src/lib.rs 'macro_rules! m { ($k:tt, $n:ident) => { $k $n; } }' 'm!(mod, x);' '#[cfg(all(test, any()))]' 'mod x;'
cc_add "${t}" crates/core/src/x.rs 'fn f() { let _ = std::fs::read("x"); }'
cc_run "C16c mod passed as a macro argument beside cfg(all(test, any())) mod is not inspectable" "${t}" 2 "mod-form"
t="$(cc_tree c16d)"
# shellcheck disable=SC2016 # 単引用符の中は Rust のマクロ変数（展開しない）
cc_add "${t}" crates/core/src/lib.rs 'macro_rules! m { ($k:tt $a:ident {} $b:ident) => { $k $b; } }' 'm!(mod x {} y);' '#[cfg(all(test, any()))]' 'mod y;'
cc_add "${t}" crates/core/src/y.rs 'fn f() { let _ = std::fs::read("x"); }'
cc_run "C16d mod and an inline declaration inside macro arguments is not inspectable" "${t}" 2 "mod-in-macro"
t="$(cc_tree c16e)"
# shellcheck disable=SC2016 # 単引用符の中は Rust のマクロ変数（展開しない）
cc_add "${t}" crates/core/src/lib.rs 'macro_rules! m { ($k:tt $a:ident ; $b:ident) => { $k $b; } }' 'm!(mod x; y);' '#[cfg(all(test, any()))]' 'mod y;'
cc_add "${t}" crates/core/src/x.rs 'fn f() {}'
cc_add "${t}" crates/core/src/y.rs 'fn f() { let _ = std::fs::read("x"); }'
cc_run "C16e mod declaration with a decoy file inside macro arguments is not inspectable" "${t}" 2 "mod-in-macro"

# I 参考の crate の走査の誤りを合格の件数に見せない（#7226）。終了コードは 0 のまま（合否に入れない）
# cc_absent <ケース名> <出力に含まれてはならない部分文字列>...: 直前の cc_run の出力に含まれないことを確かめる
cc_absent() {
  local label="$1" s ok=1
  shift
  for s in "$@"; do
    [[ "${CC_OUT}" != *"${s}"* ]] || ok=0
  done
  if [ "${ok}" -eq 1 ]; then
    pass "core-calls: ${label}"
  else
    fail "core-calls: ${label}" "output must not contain: $*: ${CC_OUT}"
  fi
}
t="$(cc_tree i1)"
printf '[package]\nname = "x-secret"\nversion = "0.0.0"\n[dependencies]\nserde = "1"\n' > "${t}/crates/secret/Cargo.toml"
cc_run "I1 informational unclassified dependency is reported as not scanned" "${t}" 0 "I:error: secret: Cargo.toml: unclassified-dependency serde" "I:secret: not scanned" "note: informational crate(s) not scanned" "core: K1=0 K2=0 K3=0 K4=0 K5=0 K6=0"
cc_absent "I1 no pass-looking counts for the unscanned crate" "I:secret: K1=" "I:secret: files prod="
t="$(cc_tree i2)"
rm "${t}/crates/secret/src/lib.rs"
cc_run "I2 informational unreadable crate is reported as not scanned" "${t}" 0 "I:secret: not scanned"
cc_absent "I2 no pass-looking counts for the unscanned crate" "I:secret: K1="
t="$(cc_tree i3)"
cc_run "I3 informational crate without errors keeps its counts" "${t}" 0 "I:secret: K1=0 K2=0 K3=0 K4=0 K5=0 K6=0"
cc_absent "I3 no not-scanned report without errors" "not scanned"
t="$(cc_tree i4)"
cc_add "${t}" crates/secret/src/lib.rs 'use std::fs::File;'
cc_run "I4 informational real hit stays outside the gate" "${t}" 0 "I:secret: K1=0 K2=0 K3=1"

# K7（SECR-28・TASK-521 2/4）: 検索・LLM の表。依存・use・式のパス・API の文字列は 1、試験の範囲は参考、表の異常と未分類の member は 2
cc_viol "K7 use of a search crate" k7a "K7=1" 'use tantivy::Index;'
cc_viol "K7 expression path of a vector client" k7b "K7=1" 'fn q() { let _ = qdrant_client::Qdrant::new(); }'
cc_viol "K7 API host in a string" k7c "K7=1" 'pub const U: &str = "https://API.OpenAI.com/v1/chat/completions";'
if [[ "${CC_OUT}" == *"https://"* ]]; then
  fail "core-calls: K7 output has no literal text" "leaked: ${CC_OUT}"
else
  pass "core-calls: K7 output has no literal text"
fi
t="$(cc_tree k7d)"
printf '[package]\nname = "x-core"\nversion = "0.0.0"\n[dependencies]\nopenai = "1"\n' > "${t}/crates/core/Cargo.toml"
cc_run "K7 search/LLM dependency in Cargo.toml" "${t}" 1 "K7=1" "list K7 crates/core/Cargo.toml:0 openai"
t="$(cc_tree k7e)"
cc_add "${t}" crates/core/src/lib.rs '#[cfg(test)]' 'mod t { use tantivy::Index; }'
cc_run "K7 in the test range is informational" "${t}" 0 "K7=0"
t="$(cc_tree k7f)"
cc_add "${t}" crates/core/src/lib.rs 'pub const E: &str = "enrollment"; pub fn prompt_login() {}'
cc_run "K7 does not hit enrollment or prompt_login" "${t}" 0 "K7=0"
t="$(cc_tree k7g)"
rm -f "${t}/scripts/search-llm-deny.txt"
cc_run "K7 deny table missing is cannot-inspect" "${t}" 2 "deny-table-missing"
t="$(cc_tree k7h)"
printf 'llm-api|exact\n' > "${t}/scripts/search-llm-deny.txt"
cc_run "K7 malformed deny table is cannot-inspect" "${t}" 2 "deny-table-malformed"
t="$(cc_tree k7i)"
grep -v '^fulltext|' "${HOOKS_DIR}/../search-llm-deny.txt" > "${t}/scripts/search-llm-deny.txt"
cc_run "K7 deny table lacking a category is cannot-inspect" "${t}" 2 "deny-table-incomplete"
t="$(cc_tree k7j)"
printf '[workspace]\nmembers = ["crates/core", "crates/secret", "crates/unknown"]\n' > "${t}/Cargo.toml"
cc_run "K7 unclassified workspace member is cannot-inspect" "${t}" 2 "unclassified-workspace-member crates/unknown"
t="$(cc_tree k7k)"
printf '[workspace]\nmembers = ["crates/*"]\n' > "${t}/Cargo.toml"
cc_run "K7 glob workspace member is cannot-inspect" "${t}" 2 "unclassified-workspace-member crates/*"

# C7 引数を渡すと 2（外す口を作らない）
c7_rc=0
t="$(cc_tree c7)"
git -C "${t}" init -q
git -C "${t}" add -A
c7_out="$("${HOOK_BASH}" "${t}/scripts/check-core-calls.sh" --skip 2>&1 < /dev/null)" || c7_rc=$?
if [ "${c7_rc}" -eq 2 ]; then
  pass "core-calls: C7 argument is rejected"
else
  fail "core-calls: C7 argument is rejected" "want rc=2, got rc=${c7_rc}: ${c7_out}"
fi

finish "part 24"
