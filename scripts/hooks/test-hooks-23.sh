#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 23（TASK-676 2/8・#362・DPOL-28・DPOL-30・DPOL-32）。
# check-test-paths.sh（`make test-paths`）の入口を使い捨ての git の木で流し、規則ごとの違反・検査不能が検知されることを固定する。
# 入口は test-hooks.sh。bash・git・python3（3.11 以上。tomllib）・mktemp・cp が要る。前提が無ければ CI では失敗、ローカルでは skip する。
# 発見的な走査の試験で、人のレビュー（TASK-83）の代わりにならず、DPOL-28・DPOL-30・DPOL-32 を確定にしない（ACPT-7）。
# script は自分の位置から木を決めるため複製して流す。期待は緩めない（AUDB-6）。part の間で状態は引き継がない。
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

tp_src="${HOOKS_DIR}/../check-test-paths.sh"
tp_lib="${HOOKS_DIR}/../lib.sh"
tp_rules="F1 F2 F3 F4 F5"
tp_prod="core secret db-tests client plugin-oidc backend"
tp_test="rp-stub console-stub it-harness e2e-harness load-harness trial-deps adapter-pg minimal-host"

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
    if ! printf '%s\n' "${out}" | grep -qxF -- "${line}"; then ok=0; fi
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
