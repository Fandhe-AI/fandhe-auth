#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 23（TASK-676 2/8〜8/8・#362〜#368・DPOL-28・DPOL-30・DPOL-32）。
# check-test-paths.sh（`make test-paths`）の入口を使い捨ての git の木で流し、規則ごとの違反・検査不能が検知されることを固定する。
# 入口は test-hooks.sh。bash・git・python3（3.11 以上。tomllib）・mktemp・cp が要る。前提が無ければ CI では失敗、ローカルでは skip する。
# 発見的な走査の試験で、人のレビュー（TASK-83）の代わりにならず、DPOL-28・DPOL-30・DPOL-32 を確定にしない（ACPT-7）。
# script は自分の位置から木を決めるため複製して流す。期待は緩めない（AUDB-6）。part の間で状態は引き継がない。
set -euo pipefail
# grep -q を pipe で受けると、先に終わった grep により書き手が SIGPIPE になり、pipefail で「一致なし」に化けるため、プロセス置換で渡す（#7505）。
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

tp_src="${HOOKS_DIR}/../check-test-paths.sh"
tp_lib="${HOOKS_DIR}/../lib.sh"
tp_rules="F1 F2 F3 F4 F5 E1 E2 E3 E4 E5 E6"
tp_prod="core secret db-tests client plugin-oidc backend"
tp_test="rp-stub console-stub it-harness e2e-harness load-harness trial-deps adapter-pg minimal-host third-party-host"

# tp_tree <名前>: 番兵（secret の serde の feature と cfg）を満たす最小の基準の木。script の置き場は ${work_dir}/tp-<名前>/scripts
tp_tree() {
  local root="${work_dir}/tp-$1" d members=""
  mkdir -p "${root}/scripts"
  cp "${tp_src}" "${tp_lib}" "${root}/scripts/"
  for d in ${tp_prod} ${tp_test}; do
    mkdir -p "${root}/crates/${d}/src"
    printf '[package]\nname = "x-%s"\nversion = "0.0.0"\n' "${d}" > "${root}/crates/${d}/Cargo.toml"
    printf '%s\n' 'pub fn a() -> u8 { 0 }' > "${root}/crates/${d}/src/lib.rs"
    members="${members}\"crates/${d}\", "
  done
  printf '[workspace]\nmembers = [%s]\n' "${members%, }" > "${root}/Cargo.toml"
  printf '[package]\nname = "x-secret"\nversion = "0.0.0"\n[dependencies]\nserde = { version = "1", optional = true }\n[features]\nserde = ["dep:serde"]\n' > "${root}/crates/secret/Cargo.toml"
  printf '%s\n' '#[cfg(feature = "serde")]' 'pub fn s() {}' > "${root}/crates/secret/src/lib.rs"
  # E4 の例外の 3 語は実体が要る（無いと検査不能）
  printf '%s\n' 'mod outbound;' >> "${root}/crates/plugin-oidc/src/lib.rs"
  printf '%s\n' 'pub const H: [&str; 3] = ["content-type", "accept", "authorization"];' > "${root}/crates/plugin-oidc/src/outbound.rs"
  printf '%s' "${root}"
}

# tp_run <ケース名> <木> <期待の終了コード> [期待する出力の行]...
tp_run() {
  local label="$1" root="$2" want="$3" rc=0 out line ok=1
  shift 3
  git -C "${root}" init -q
  git -C "${root}" add -A
  out="$("${HOOK_BASH}" "${root}/scripts/check-test-paths.sh" 2>&1 < /dev/null)" || rc=$?
  if [ "${rc}" -ne "${want}" ]; then ok=0; fi
  for line in ${@+"$@"}; do
    if ! grep -qxF -- "${line}" < <(printf '%s\n' "${out}"); then ok=0; fi
  done
  if [ "${ok}" -eq 1 ]; then
    pass "test-paths: ${label}"
  else
    fail "test-paths: ${label}" "want rc=${want} lines='${*:-}', got rc=${rc}: ${out}"
  fi
  TP_LAST_OUT="${out}"
}

# tp_counts <接頭辞> <規則=件数>...: 指定の規則だけ件数を変え、ほかは 0 の行を並べる（接頭辞は空か T:）
tp_counts() {
  local prefix="$1" r spec n
  shift
  for r in ${tp_rules}; do
    n=0
    for spec in ${@+"$@"}; do
      if [ "${spec%%=*}" = "${r}" ]; then n="${spec#*=}"; fi
    done
    printf '%s\n' "[check-test-paths.sh] ${prefix}${r}: ${n}"
  done
}

# tp_viol <ケース名> <木> <規則=件数>...: 終了コード 1・指定の規則の件数・ほかの規則 0・scan errors 0
tp_viol() {
  local label="$1" root="$2" lines=()
  shift 2
  while IFS= read -r l; do lines+=("${l}"); done < <(tp_counts "" ${@+"$@"})
  lines+=("[check-test-paths.sh] scan errors: 0")
  tp_run "${label}" "${root}" 1 "${lines[@]}"
}

# tp_add <木> <crate 内の相対パス> <行>...: 断片を足す
tp_add() {
  local root="$1" f="$2"
  shift 2
  mkdir -p "$(dirname "${root}/${f}")"
  printf '%s\n' "$@" >> "${root}/${f}"
}

TP_LAST_OUT=""
# 結線の試験（8/8・#368。python3 が無くても流す）。check.sh が test-paths を呼び、その失敗が check.sh の失敗になる
# shellcheck disable=SC2016 # check.sh の行をそのまま（展開せず）探す
if grep -Fxq '"${DIR}/check-test-paths.sh"' "${HOOKS_DIR}/../check.sh"; then
  pass "check.sh calls check-test-paths.sh as a bare command line"
else
  fail "check.sh calls check-test-paths.sh as a bare command line" "line not found in scripts/check.sh"
fi
ck="${work_dir}/tp-ck"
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
  pass "check.sh: all checks exit 0 -> check.sh exit 0 (with test-paths)"
else
  fail "check.sh: all checks exit 0 -> check.sh exit 0 (with test-paths)" "got ${ck_got}"
fi
for ck_rc in 1 2; do
  ck_got=0
  PATH="${ck}/bin:${PATH}" STUB_TARGET=check-test-paths STUB_RC="${ck_rc}" "${HOOK_BASH}" "${ck}/scripts/check.sh" > /dev/null 2>&1 || ck_got=$?
  if [ "${ck_got}" -ne 0 ]; then
    pass "check.sh: check-test-paths.sh exit ${ck_rc} -> check.sh exit ${ck_got}"
  else
    fail "check.sh: check-test-paths.sh exit ${ck_rc} -> check.sh exit 0" "check.sh must fail when check-test-paths.sh fails"
  fi
done

if ! command -v python3 > /dev/null 2>&1 || ! python3 -I -c 'import tomllib' > /dev/null 2>&1; then
  if [ -n "${CI:-}" ] || [ -n "${GITHUB_ACTIONS:-}" ]; then
    fail "test-paths: prerequisites (python3 with tomllib) are required in CI" "missing prerequisite" ""
  else
    echo "ok - test-paths: skipped (python3 with tomllib not found)"
  fi
  finish "part 23"
  exit 0
fi

# P0 陽性対照
t="$(tp_tree p0)"
base_lines=()
while IFS= read -r line; do base_lines+=("${line}"); done < <(tp_counts ""; tp_counts "T:"; echo "[check-test-paths.sh] scan errors: 0"; echo "[check-test-paths.sh] list I1 secret serde")
tp_run "baseline tree passes" "${t}" 0 "${base_lines[@]}"

# 複数行の cfg_attr の not(test) は違反にしない
t="$(tp_tree p1)"
tp_add "${t}" crates/core/src/lib.rs '#[cfg_attr(' '    not(test),' '    expect(dead_code, reason = "x")' ')]' 'fn d() {}' '// #[cfg(feature = "test-login")]' 'const S: &str = "#[cfg(feature = \"test-login\")]";'
tp_run "P1 multiline cfg_attr and strings are not violations" "${t}" 0

# N1〜N8 規則ごとの違反（出力にソースの行の中身・絶対パスが出ないことも確かめる）
t="$(tp_tree n1)"
tp_add "${t}" crates/core/Cargo.toml '[features]' 'test-login = []'
tp_viol "N1 F1 feature definition" "${t}" F1=1

t="$(tp_tree n2)"
tp_add "${t}" crates/core/Cargo.toml '[features]' 'mock = []'
tp_add "${t}" crates/core/src/lib.rs '#[cfg(feature = "mock")] // leak-marker' 'fn m() {}'
tp_viol "N2 F1 and F2 feature use" "${t}" F1=1 F2=1
if [[ "${TP_LAST_OUT}" == *"leak-marker"* ]] || [[ "${TP_LAST_OUT}" == *"${work_dir}"* ]]; then
  fail "test-paths: output has no source text or absolute path" "leaked: ${TP_LAST_OUT}"
else
  pass "test-paths: output has no source text or absolute path"
fi

t="$(tp_tree n3)"
tp_add "${t}" crates/core/src/lib.rs 'fn f() { if cfg!(feature = "undefined-feature") {} }'
tp_viol "N3 F3 undefined feature" "${t}" F3=1

t="$(tp_tree n4)"
tp_add "${t}" crates/core/src/lib.rs '#[cfg_attr(feature = "serde", cfg_attr(docsrs, doc(cfg(feature = "serde"))))]' 'fn g() {}'
tp_viol "N4 F3 (two atoms) and F4 nested cfg_attr" "${t}" F3=2 F4=1

t="$(tp_tree n5)"
tp_add "${t}" crates/core/src/lib.rs '#[cfg(any(test, target_os = "linux"))]' 'fn h() {}'
tp_viol "N5 F5 any with test" "${t}" F5=1

t="$(tp_tree n6)"
tp_add "${t}" crates/core/Cargo.toml "[target.'cfg(poc_mutation)'.dependencies]" 'dep-x = "1"'
tp_viol "N6 F4 target cfg" "${t}" F4=1

t="$(tp_tree n7)"
tp_add "${t}" crates/core/Cargo.toml '[lints.rust.unexpected_cfgs]' "check-cfg = ['cfg(docsrs)']"
tp_viol "N7 F4 check-cfg" "${t}" F4=1

t="$(tp_tree n8)"
tp_add "${t}" crates/core/build.rs 'fn main() { println!("cargo:rustc-cfg=special"); }'
tp_viol "N8 F4 build.rs rustc-cfg" "${t}" F4=1

# N9 本番 crate が試験専用ディレクトリのビルドスクリプトを指す形は本番区分で走査する（DPOL-28）
t="$(tp_tree n9)"
tp_add "${t}" crates/core/Cargo.toml '[package.metadata.x]' 'k = 1'
{
  printf '[package]\nbuild = "../adapter-pg/shared-build.rs"\n'
  grep -v '^\[package\]$' "${t}/crates/core/Cargo.toml"
} > "${t}/crates/core/Cargo.toml.new"
mv "${t}/crates/core/Cargo.toml.new" "${t}/crates/core/Cargo.toml"
printf 'fn main() { println!("cargo:rustc-cfg=special"); }\n' > "${t}/crates/adapter-pg/shared-build.rs"
tp_viol "N9 F4 build script in test-only dir referenced by production crate" "${t}" F4=1

# 試験専用メンバーの違反は参考（合否に入れない）
t="$(tp_tree t1)"
tp_add "${t}" crates/adapter-pg/Cargo.toml '[features]' 'fault-injection = []'
tp_add "${t}" crates/adapter-pg/src/lib.rs '#[cfg(feature = "fault-injection")]' 'fn z() {}'
t1_lines=()
while IFS= read -r line; do t1_lines+=("${line}"); done < <(tp_counts ""; tp_counts "T:" F1=1 F2=1; echo "[check-test-paths.sh] scan errors: 0")
tp_run "T1 test-only member is informational" "${t}" 0 "${t1_lines[@]}"

# C1〜C6 検査不能（検知されないまま合格しない）
t="$(tp_tree c1)"
rm "${t}/crates/secret/src/lib.rs"
tp_add "${t}" crates/secret/src/lib.rs 'pub fn s() {}'
tp_run "C1 missing sentinel is not inspectable" "${t}" 2 "[check-test-paths.sh] error: sentinel: crates/secret serde feature or cfg not seen"

t="$(tp_tree c2)"
tp_add "${t}" crates/core/src/lib.rs '#[cfg(feature = "serde"'
tp_run "C2 unclosed bracket is not inspectable" "${t}" 2 "[check-test-paths.sh] error: crates/core/src/lib.rs: unclosed-bracket"

t="$(tp_tree c3)"
tp_add "${t}" crates/core/Cargo.toml '[features'
tp_run "C3 unreadable TOML is not inspectable" "${t}" 2 "[check-test-paths.sh] error: crates/core/Cargo.toml: toml"

t="$(tp_tree c4)"
mkdir -p "${t}/crates/newcrate/src"
printf '[package]\nname = "n"\n' > "${t}/crates/newcrate/Cargo.toml"
c4_line="$(grep '^members' "${t}/Cargo.toml")"
printf '[workspace]\n%s, "crates/newcrate"]\n' "${c4_line%]}" > "${t}/Cargo.toml"
tp_run "C4 unclassified member is not inspectable" "${t}" 2 "[check-test-paths.sh] error: Cargo.toml: unclassified-member newcrate"

t="$(tp_tree c5)"
tp_add "${t}" crates/core/.cargo/config.toml '[build]' 'rustflags = ["--cfg", "x"]'
tp_run "C5 cargo config is not inspectable" "${t}" 2 "[check-test-paths.sh] error: crates/core/.cargo/config.toml: cargo-config-present"

t="$(tp_tree c6)"
# shellcheck disable=SC2016 # マクロ変数の字面を断片として書く
tp_add "${t}" crates/core/src/lib.rs '#[cfg(feature = $x)]'
tp_run "C6 macro variable in predicate is not inspectable" "${t}" 2

# C8 違反と読み取りエラーが同時にあっても 2（未走査の部分が残る）
t="$(tp_tree c8)"
tp_add "${t}" crates/core/Cargo.toml '[features]' 'test-login = []'
tp_add "${t}" crates/core/src/lib.rs '#[cfg(feature = "serde"'
tp_run "C8 violation with scan error is not inspectable" "${t}" 2 "[check-test-paths.sh] error: crates/core/src/lib.rs: unclosed-bracket"

# C9 package.build が走査の対象の外を指す形は検査不能（DPOL-28）
t="$(tp_tree c9)"
tp_add "${t}" crates/core/Cargo.toml '[package.metadata.x]' 'k = 1'
{
  printf '[package]\nbuild = "../../shared-build.rs"\n'
  grep -v '^\[package\]$' "${t}/crates/core/Cargo.toml"
} > "${t}/crates/core/Cargo.toml.new"
mv "${t}/crates/core/Cargo.toml.new" "${t}/crates/core/Cargo.toml"
printf 'fn main() { println!("cargo:rustc-cfg=special"); }\n' > "${t}/shared-build.rs"
tp_run "C9 package.build outside the scan is not inspectable" "${t}" 2 "[check-test-paths.sh] error: crates/core/Cargo.toml: build-script-outside-scan"

# E1〜E6 入力の経路（3/8・#363）。経路ごとの陽性対照
t="$(tp_tree e1)"; tp_add "${t}" crates/core/src/lib.rs 'pub fn r() { let _ = std::env::var("K"); }'
tp_viol "E1 env read" "${t}" E1=1
t="$(tp_tree e2)"; tp_add "${t}" crates/core/src/lib.rs 'pub fn r() { let _ = std::fs::read("p"); }'
tp_viol "E2 fs read" "${t}" E2=1
t="$(tp_tree e3)"; tp_add "${t}" crates/core/src/lib.rs 'pub fn r() { for _a in std::env::args() {} }'
tp_viol "E3 args" "${t}" E3=1
t="$(tp_tree e4)"; tp_add "${t}" crates/core/src/lib.rs 'pub const H: &str = "X-Forwarded-For";'
tp_viol "E4 request header name" "${t}" E4=1
t="$(tp_tree e5)"; tp_add "${t}" crates/core/src/lib.rs 'pub const V: &str = env!("K");'
tp_viol "E5 build-time value" "${t}" E5=1
t="$(tp_tree e6)"; tp_add "${t}" crates/core/src/lib.rs 'pub fn r() { let _ = std::io::stdin(); }'
tp_viol "E6 stdin" "${t}" E6=1
t="$(tp_tree e7)"; tp_add "${t}" crates/core/src/lib.rs 'use std::{env as e, fs};'
tp_viol "E use group and alias are expanded" "${t}" E1=1 E2=1
t="$(tp_tree e8)"; tp_add "${t}" crates/core/src/lib.rs 'use std::env::*;'
tp_viol "E1 glob import" "${t}" E1=1
t="$(tp_tree e9)"; tp_add "${t}" crates/core/src/lib.rs 'use std::*;'
tp_viol "E6 std glob import" "${t}" E6=1
t="$(tp_tree e10)"; tp_add "${t}" crates/core/build.rs 'fn main() { let _ = std::env::var("K"); }'
tp_viol "E5 env read in build.rs" "${t}" E5=1

# 本番の領域の決め方: 試験専用の項目・ファイルは T: に数え、合否に入れない
rd='pub fn r() { let _ = std::env::var("K"); }'
t="$(tp_tree g1)"; tp_add "${t}" crates/core/src/lib.rs '#[cfg(test)]' "mod t { ${rd} }"
tp_run "G1 inline cfg(test) mod is test-only" "${t}" 0 "[check-test-paths.sh] E1: 0" "[check-test-paths.sh] T:E1: 1"
t="$(tp_tree g2)"; tp_add "${t}" crates/core/src/lib.rs '#[cfg(all(test, target_os = "linux"))]' 'mod x;'
tp_add "${t}" crates/core/src/x.rs "${rd}"
tp_run "G2 file behind cfg(all(test, ..)) mod is test-only" "${t}" 0 "[check-test-paths.sh] E1: 0" "[check-test-paths.sh] T:E1: 1"
t="$(tp_tree g3)"; tp_add "${t}" crates/core/tests/a.rs "${rd}"
tp_run "G3 tests/ is test-only" "${t}" 0 "[check-test-paths.sh] E1: 0" "[check-test-paths.sh] T:E1: 1"
t="$(tp_tree g4)"; tp_add "${t}" crates/core/src/lib.rs 'pub struct S {' '    #[cfg(test)]' '    pub a: u8,' '    pub b: u8,' '}' "${rd}"
tp_viol "G4 cfg(test) on a field does not hide later production code" "${t}" E1=1
t="$(tp_tree g5)"; tp_add "${t}" crates/core/src/lib.rs '#[cfg(any(test, target_os = "linux"))]' "${rd}"
tp_viol "G5 any(test, other) stays production" "${t}" E1=1 F5=1
t="$(tp_tree g6)"; tp_add "${t}" crates/core/src/lib.rs 'mod a;'
tp_add "${t}" crates/core/src/a.rs 'pub fn z() {}'
tp_add "${t}" crates/core/src/a/b.rs "${rd}"
tp_run "G6 unreachable source file is not inspectable" "${t}" 2 "[check-test-paths.sh] error: crates/core/src/a/b.rs: unreachable-source"

# 誤検出しない形
t="$(tp_tree h1)"; tp_add "${t}" crates/core/src/lib.rs 'pub const H: &str = "X-Frame-Options";' 'pub fn a(_i: std::net::IpAddr, env: &str) -> bool { env.is_empty() }'
tp_run "H1 response header name, ip type and a variable named env pass" "${t}" 0 "[check-test-paths.sh] E4: 0" "[check-test-paths.sh] E6: 0"
t="$(tp_tree h2)"; tp_add "${t}" crates/core/src/lib.rs '// std::env::var' 'pub const S: &str = "std::fs::read";'
tp_run "H2 comment and string literal pass" "${t}" 0 "[check-test-paths.sh] E1: 0" "[check-test-paths.sh] E2: 0"

# 検査不能
t="$(tp_tree k1)"; tp_add "${t}" crates/core/src/lib.rs 'mod missing;'
tp_run "K1 unresolved mod is not inspectable" "${t}" 2 "[check-test-paths.sh] error: crates/core/src/lib.rs: unresolved-mod"
t="$(tp_tree k2)"; tp_add "${t}" crates/core/src/lib.rs '#[path = "x.rs"]' 'mod y;'
tp_run "K2 path attribute in src is not inspectable" "${t}" 2 "[check-test-paths.sh] error: crates/core/src/lib.rs: path-attribute"

# 出力にソースの中身・絶対パスが出ない
t="$(tp_tree o1)"; tp_add "${t}" crates/core/src/lib.rs 'pub fn r() { let _leak_marker = std::env::var("K"); }'
tp_viol "O1 E1 with source text" "${t}" E1=1
if [[ "${TP_LAST_OUT}" == *"leak_marker"* ]] || [[ "${TP_LAST_OUT}" == *"${work_dir}"* ]]; then
  fail "test-paths: E output has no source text or absolute path" "leaked: ${TP_LAST_OUT}"
else
  pass "test-paths: E output has no source text or absolute path"
fi

# I5 環境変数の読み取りの一覧（4/8。合否に入れない）
P="[check-test-paths.sh] list I5"
t="$(tp_tree i5a)"
tp_run "I5 baseline lists zero rows" "${t}" 0 "${P} production 0" "${P} test-only 0"
t="$(tp_tree i5b)"; tp_add "${t}" crates/core/src/lib.rs 'pub fn r() { let _ = std::env::var("K_1"); }'
tp_viol "I5 production read still fails E1" "${t}" E1=1
tp_run "I5 production read is listed" "${t}" 1 "${P} production 1" "${P} P read crates/core/src/lib.rs:2 K_1"
t="$(tp_tree i5c)"; tp_add "${t}" crates/core/src/lib.rs 'use std::env;' 'pub fn r() { let _ = env::var("lower"); let _ = env::vars(); }'
tp_run "I5 use then call, non-literal name hidden" "${t}" 1 "${P} P import crates/core/src/lib.rs:2 -" "${P} P read crates/core/src/lib.rs:3 (non-literal)" "${P} P read-all crates/core/src/lib.rs:3 -"
if [[ "${TP_LAST_OUT}" == *"lower"* ]]; then fail "test-paths: I5 hides non-literal text" "leaked: ${TP_LAST_OUT}"; else pass "test-paths: I5 hides non-literal text"; fi
t="$(tp_tree i5d)"; tp_add "${t}" crates/rp-stub/src/lib.rs 'pub fn r() { let _ = std::env::var_os("K_T"); }'
tp_run "I5 test-only member read is T and passes" "${t}" 0 "${P} test-only 1" "${P} T read crates/rp-stub/src/lib.rs:2 K_T"
t="$(tp_tree i5e)"; tp_add "${t}" crates/core/src/lib.rs '#[cfg(test)]' 'mod t { fn r() { let _ = std::env::var("K_C"); } }'
tp_run "I5 cfg(test) read is T and passes" "${t}" 0 "${P} production 0" "${P} T read crates/core/src/lib.rs:3 K_C"
t="$(tp_tree i5f)"; tp_add "${t}" crates/core/build.rs 'fn main() { let _ = std::env::var("K_B"); }'
tp_viol "I5 build.rs read still fails E5" "${t}" E5=1
tp_run "I5 build.rs read is listed as build" "${t}" 1 "${P} P build crates/core/build.rs:1 K_B"

# I6 scope とクレームの対応表の一覧（5/8。合否に入れない）
P="[check-test-paths.sh] list I6"
t="$(tp_tree i6a)"
tp_run "I6 baseline lists zero rows" "${t}" 0 "${P} production 0" "${P} test-only 0"
t="$(tp_tree i6b)"; tp_add "${t}" crates/core/src/lib.rs 'pub struct ScopeClaims;' 'pub const S: &str = "profile";'
tp_run "I6 production table and literal are listed and pass" "${t}" 0 "${P} production 2" "${P} P table-name crates/core/src/lib.rs:2 ScopeClaims" "${P} P scope-literal crates/core/src/lib.rs:3 profile"
t="$(tp_tree i6c)"; tp_add "${t}" crates/core/src/lib.rs '#[cfg(test)]' 'mod t { struct ScopeClaims; const S: &str = "profile"; }'
tp_run "I6 cfg(test) table is counted as test-only" "${t}" 0 "${P} production 0" "${P} test-only 2"
t="$(tp_tree i6d)"; tp_add "${t}" crates/rp-stub/src/lib.rs 'pub struct ClaimMap;'
tp_run "I6 test-only member table is counted as test-only" "${t}" 0 "${P} production 0" "${P} test-only 1"
t="$(tp_tree i6e)"; tp_add "${t}" crates/core/src/lib.rs '#[cfg(feature = "test-claims")]' 'pub struct ClaimMap;'
tp_viol "I6 test feature gate fails F2 and F3" "${t}" F2=1 F3=1
t="$(tp_tree i6f)"; tp_add "${t}" crates/core/src/lib.rs 'pub fn r() { let _ = std::env::var("CLAIM_TABLE"); let _ = std::fs::read("c"); let _ = include_str!("c"); }'
tp_viol "I6 injection paths still fail E1 E2 E5" "${t}" E1=1 E2=1 E5=1
tp_run "I6 injection path is listed in I5" "${t}" 1 "[check-test-paths.sh] list I5 P read crates/core/src/lib.rs:2 CLAIM_TABLE"
t="$(tp_tree i6g)"; tp_add "${t}" crates/core/src/lib.rs 'pub const S: &str = "the email address";'
tp_run "I6 sentence is not listed" "${t}" 0 "${P} production 0"
if [[ "${TP_LAST_OUT}" == *"email address"* ]]; then fail "test-paths: I6 hides source text" "leaked: ${TP_LAST_OUT}"; else pass "test-paths: I6 hides source text"; fi

# I7 検証を外す語の一覧（6/8。合否に入れない）
P="[check-test-paths.sh] list I7"
t="$(tp_tree i7a)"
tp_run "I7 baseline lists zero rows" "${t}" 0 "${P} production 0" "${P} test-only 0" "${P} word V disable 0 0"
t="$(tp_tree i7b)"; tp_add "${t}" crates/core/src/lib.rs 'pub fn skip_csrf() {}'
tp_run "I7 production word is listed and passes" "${t}" 0 "${P} production 1" "${P} P V id crates/core/src/lib.rs:2 skip_ skip_csrf" "${P} word V skip_ 1 0"
t="$(tp_tree i7c)"; tp_add "${t}" crates/core/src/lib.rs 'pub struct NoCsrf;'
tp_run "I7 CamelCase word is split" "${t}" 0 "${P} P V id crates/core/src/lib.rs:2 no_csrf NoCsrf"
t="$(tp_tree i7d)"; tp_add "${t}" crates/core/src/lib.rs 'pub const A: &str = "allow-all-secretish";'
tp_run "I7 string hit hides the name" "${t}" 0 "${P} P V str crates/core/src/lib.rs:2 allow_all -"
if [[ "${TP_LAST_OUT}" == *"secretish"* ]]; then fail "test-paths: I7 hides string text" "leaked: ${TP_LAST_OUT}"; else pass "test-paths: I7 hides string text"; fi
t="$(tp_tree i7e)"; tp_add "${t}" crates/core/src/lib.rs '#[cfg(test)]' 'mod t { fn bypass() {} }'
tp_run "I7 cfg(test) word is counted as test-only" "${t}" 0 "${P} production 0" "${P} test-only 1" "${P} word V bypass 0 1"
t="$(tp_tree i7f)"; tp_add "${t}" crates/rp-stub/src/lib.rs 'pub fn disable_all() {}'
tp_run "I7 test-only member word is counted as test-only" "${t}" 0 "${P} production 0" "${P} test-only 1"
t="$(tp_tree i7g)"; tp_add "${t}" crates/core/src/lib.rs '// disable bypass' 'pub fn a() {}'
tp_run "I7 comment is not counted" "${t}" 0 "${P} production 0" "${P} test-only 0"
t="$(tp_tree i7h)"; tp_add "${t}" crates/core/src/lib.rs 'pub fn test_login() {}'
tp_run "I7 login word is listed as L" "${t}" 0 "${P} P L id crates/core/src/lib.rs:2 test_login test_login"
t="$(tp_tree i7i)"; tp_add "${t}" crates/core/src/lib.rs '#[cfg(feature = "test-login")]' 'pub fn a() {}'
tp_viol "I7 test-login feature still fails F2 and F3" "${t}" F2=1 F3=1

# M POC_MUTATION を 1 件として検出する対照（7/8。DPOL-30。E1 と list I5 の既存の規則を固定するだけで、規則は足さない）
P="[check-test-paths.sh] list I5"
t="$(tp_tree m1)"; tp_add "${t}" crates/core/src/lib.rs 'pub fn m() -> Option<String> { std::env::var("POC_MUTATION").ok().filter(|s| !s.is_empty()) }'
tp_viol "M1 POC_MUTATION read is exactly one E1" "${t}" E1=1
tp_run "M1 POC_MUTATION read is listed once in I5" "${t}" 1 "${P} production 1" "${P} P read crates/core/src/lib.rs:2 POC_MUTATION"
if [[ "${TP_LAST_OUT}" == *"filter"* || "${TP_LAST_OUT}" == *"${t}"* || "${TP_LAST_OUT}" == *"${work_dir}"* ]]; then fail "test-paths: M1 hides source text and absolute path" "leaked: ${TP_LAST_OUT}"; else pass "test-paths: M1 hides source text and absolute path"; fi
t="$(tp_tree m2)"; tp_add "${t}" crates/core/src/lib.rs '#[cfg(test)]' 'mod t { fn m() { let _ = std::env::var("POC_MUTATION"); } }'
tp_run "M2 POC_MUTATION in cfg(test) is not a production hit" "${t}" 0 "${P} production 0" "${P} T read crates/core/src/lib.rs:3 POC_MUTATION"
t="$(tp_tree m3)"; tp_add "${t}" crates/core/src/lib.rs 'pub fn m() { let _ = std::env::var("POC_MUTATION"); }' 'pub fn n() { let _ = std::env::var("POC_MUTATION"); }'
tp_viol "M3 two read sites are two E1" "${t}" E1=2

# X E4 の例外（1 ファイル・3 語の完全一致）。当たった件数を出し、外れた形は落ちる
P="[check-test-paths.sh]"
ob=crates/plugin-oidc/src/outbound.rs
t="$(tp_tree x1)"
tp_run "X1 exception is counted" "${t}" 0 "${P} E4: 0" "${P} E4 exempted: 3" "${P} exempt: E4 ${ob}:1 authorization"
for x_f in crates/core/src/lib.rs crates/plugin-oidc/src/lib.rs; do
  t="$(tp_tree "x2-${x_f//\//-}")"
  tp_add "${t}" "${x_f}" 'pub const I: [&str; 3] = ["content-type", "accept", "authorization"];'
  tp_viol "X2 same names in ${x_f} fail" "${t}" E4=3
done
t="$(tp_tree x3)"; tp_add "${t}" "${ob}" 'pub const C: [&str; 2] = ["cookie", "x-forwarded-for"];' 'pub const D: &str = "x-authorization";'
tp_viol "X3 other names in the excepted file fail" "${t}" E4=3
t="$(tp_tree x4)"; tp_add "${t}" "${ob}" 'pub const C: [&str; 3] = ["Authorization", "Content-Type", "ACCEPT"];' 'pub fn h(_m: HeaderMap) {}'
tp_viol "X4 other case and header type in the excepted file fail" "${t}" E4=4
t="$(tp_tree x8)"; tp_add "${t}" "${ob}" 'pub const B: &[u8] = b"authorization";' 'pub const R: &str = r#"accept"#;' 'pub const S: &str = r"accept";' 'pub const X: &str = "\x61uthorization";' 'pub const C: &core::ffi::CStr = c"content-type";'
tp_viol "X8 prefixed or escaped literals in the excepted file fail" "${t}" E4=5
t="$(tp_tree x5)"; printf '%s\n' 'pub const H: [&str; 2] = ["content-type", "accept"];' > "${t}/${ob}"
tp_run "X5 unused exception name is not inspectable" "${t}" 2 "${P} error: ${ob}: e4-exception-unused authorization" "${P} E4 exempted: 2"
t="$(tp_tree x6)"; rm "${t}/${ob}"; printf '%s\n' 'pub fn a() -> u8 { 0 }' > "${t}/crates/plugin-oidc/src/lib.rs"
tp_run "X6 missing excepted file is not inspectable" "${t}" 2 "${P} error: ${ob}: e4-exception-unused accept" "${P} E4 exempted: 0"
t="$(tp_tree x7)"; printf '%s\n' '#[cfg(test)]' 'pub const H: [&str; 3] = ["content-type", "accept", "authorization"];' > "${t}/${ob}"
tp_run "X7 names only under cfg(test) do not satisfy the exception" "${t}" 2 "${P} E4 exempted: 0" "${P} T:E4: 3"

# C7 引数を渡すと 2（外す口を作らない）
c7_rc=0
t="$(tp_tree c7)"
git -C "${t}" init -q
git -C "${t}" add -A
c7_out="$("${HOOK_BASH}" "${t}/scripts/check-test-paths.sh" --skip 2>&1 < /dev/null)" || c7_rc=$?
if [ "${c7_rc}" -eq 2 ]; then
  pass "test-paths: C7 argument is rejected"
else
  fail "test-paths: C7 argument is rejected" "want rc=2, got rc=${c7_rc}: ${c7_out}"
fi

finish "part 23"
