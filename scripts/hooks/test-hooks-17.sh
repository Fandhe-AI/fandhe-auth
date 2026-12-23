#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 17（TASK-717 追記・#6330）。lib-api-lib.sh の判定を、道具を使わずに fixture の一覧と対応表で流す。
# LIB-1 の分類（区分の無い項目）と LIB-3 の走査の負の試験。cargo は要らない。期待は緩めない（AUDB-6）。part の間で状態は引き継がない。
set -euo pipefail
# grep -q を pipe で受けると、先に終わった grep により書き手が SIGPIPE になり、pipefail で「一致なし」に化けるため、プロセス置換で渡す（#7505）。
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"
# shellcheck source=../lib-api-lib.sh
source "${HOOKS_DIR}/../lib-api-lib.sh"

cd "${work_dir}"
la_dir="${work_dir}/lib-api"
mkdir -p "${la_dir}"

# 一覧（-sss の形）の基準: 区分のある module だけを持つ。
la_base() {
  cat <<'EOT'
pub mod fandhe_auth_core
pub mod fandhe_auth_core::alpha
pub mod fandhe_auth_core::alpha::inner
pub mod fandhe_auth_core::beta
pub struct fandhe_auth_core::alpha::Thing
pub fn fandhe_auth_core::alpha::Thing::new(impl core::convert::Into<alloc::string::String>) -> Self
pub fn fandhe_auth_core::alpha::inner::deep() -> core::option::Option<std::string::String>
pub fn fandhe_auth_core::root_fn() -> u32
pub trait fandhe_auth_core::beta::Port
pub const fandhe_auth_core::beta::LIMIT: u32
pub const fn fandhe_auth_core::beta::limit() -> u32
pub fandhe_auth_core::alpha::Thing::field: fandhe_auth_secret::SecretString
impl core::fmt::Debug for fandhe_auth_core::alpha::Thing
EOT
}
la_classes() {
  cat <<'EOT'
# test table
core|.|type-judgment|a|LIB-1
core|alpha|type-judgment|a,b|LIB-1
core|beta|state|d|LIB-1
EOT
}

# la_run <名前> <期待の終了コード> <一覧のファイル> <対応表のファイル> [出力に含む文字列]
la_run() {
  local name="$1" want="$2" list="$3" classes="$4" frag="${5:-}" out rc=0
  out="$( { libapi_judge "${classes}" core "${list}"; } | libapi_verdict)" || rc=$?
  if [ "${rc}" = "${want}" ] && { [ -z "${frag}" ] || grep -qF -- "${frag}" < <(printf '%s\n' "${out}"); }; then
    pass "lib-api: ${name} -> ${want}"
  else
    fail "lib-api: ${name} -> ${want}" "got ${rc}"
  fi
}
la_with() { # <名前> <期待> <追加の行> [含む文字列]
  la_base >"${la_dir}/l.txt"
  printf '%s\n' "$3" >>"${la_dir}/l.txt"
  la_classes >"${la_dir}/c.txt"
  la_run "$1" "$2" "${la_dir}/l.txt" "${la_dir}/c.txt" "${4:-}"
}

la_base >"${la_dir}/base.txt"
la_classes >"${la_dir}/classes.txt"
la_run "P1 all classified" 0 "${la_dir}/base.txt" "${la_dir}/classes.txt" "unclassified=0 lib3-violations=0"

la_with "N1 pub fn in a module without a row" 1 'pub mod fandhe_auth_core::gamma
pub fn fandhe_auth_core::gamma::g() -> u32' "unclassified: core fandhe_auth_core::gamma::g"
# 根の行は下の module に継がない。
la_base >"${la_dir}/l.txt"
printf 'pub mod fandhe_auth_core::delta\npub struct fandhe_auth_core::delta::D\n' >>"${la_dir}/l.txt"
printf 'core|.|type-judgment|a|LIB-1\n' >"${la_dir}/c.txt"
la_run "N2 root row does not cover submodules" 1 "${la_dir}/l.txt" "${la_dir}/c.txt" "fandhe_auth_core::delta::D"
la_with "N3 item whose path is outside the crate" 2 'pub fn fandhe_auth_secret::x() -> u32' "outside the crate"
la_with "N4 argument type from a database driver" 1 'pub fn fandhe_auth_core::alpha::f(sqlx::PgPool) -> u32' "root \`sqlx\`"
la_with "N5 field type from an unlisted crate" 1 'pub fandhe_auth_core::alpha::Thing::org: hostorg::Org' "root \`hostorg\`"
la_with "N6 enum variant payload from an http crate" 1 'pub fandhe_auth_core::alpha::E::V(hyper::Request<()>)' "(http)"
la_with "N7 impl for a type from an http framework" 1 'impl core::convert::From<axum::X> for fandhe_auth_core::alpha::Thing' "root \`axum\`"
la_with "N8 both counts reported" 1 'pub mod fandhe_auth_core::gamma
pub fn fandhe_auth_core::gamma::g(sqlx::PgPool) -> u32' "unclassified=1 lib3-violations=1"
la_with "C1 only allowed roots in signatures" 0 'pub fn fandhe_auth_core::alpha::ok(core::option::Option<alloc::vec::Vec<std::string::String>>, fandhe_auth_secret::SecretString) -> core::result::Result<(), fandhe_auth_core::alpha::Thing>'
la_with "F6 unknown line kind" 2 'pub frobnicate fandhe_auth_core::alpha::z'
la_with "F8 pub static is counted and needs a class" 1 'pub mod fandhe_auth_core::zeta
pub static fandhe_auth_core::zeta::S: u32'
la_with "F9 pub macro is counted" 0 'pub macro fandhe_auth_core::alpha::m!'

# 対応表の誤り（2）
la_base >"${la_dir}/l.txt"
la_cls() { # <名前> <期待> <表の本文>
  printf '%b' "$3" >"${la_dir}/c.txt"
  la_run "$1" "$2" "${la_dir}/l.txt" "${la_dir}/c.txt"
}
la_cls "F1 unknown class key" 2 'core|.|other|a|LIB-1\ncore|alpha|state|d|LIB-1\ncore|beta|state|d|LIB-1\n'
la_cls "F2 element not in key" 2 'core|.|outbound|c|LIB-1\n'
la_cls "F3 duplicate row" 2 'core|.|state|d|LIB-1\ncore|.|state|d|LIB-1\n'
la_cls "F4 empty table" 2 '# only a comment\n'
la_cls "F7 crate outside the four" 2 'other|.|state|d|LIB-1\n'
la_cls "F10 wrong field count" 2 'core|.|state|d\n'
: >"${la_dir}/empty.txt"
la_run "F5 empty list" 2 "${la_dir}/empty.txt" "${la_dir}/classes.txt"
printf 'pub struct fandhe_auth_core::alpha::Thing\n' >"${la_dir}/noroot.txt"
la_run "F11 list without the crate root module" 2 "${la_dir}/noroot.txt" "${la_dir}/classes.txt"

# check-lib-api.sh の自己試験の照合（#7537）: 出力がパイプの容量を大きく超え、探す断片が先頭にあっても合格と判定する。関数 self_case だけを取り出して流す（本体は cargo-public-api が要る）。
# パイプで grep -q に流すと書き手が Broken pipe になり、一致が「なし」に化ける。
# bp_la_run <名前> <期待の終了コード> <探す断片>
bp_la_run() {
  local rc=0 out
  # shellcheck disable=SC2016 # 別のシェルの中で展開させるため単引用符のままにする
  out="$("${HOOK_BASH}" -c 'set -euo pipefail; eval "$(awk "index(\$0, \"self_case() {\") == 1 {p = 1} p {print} p && \$0 == \"}\" {p = 0}" "$1")"; TMP="$2/bp"; mkdir -p "${TMP}"; log() { :; }; die2() { exit 2; }; fixture_src() { :; }; list_for() { echo x; }; libapi_judge() { :; }; libapi_verdict() { printf "needle here\n"; awk "BEGIN { for (i = 0; i < 40000; i++) print \"pad 000000000000000000000000000000000000000\" }"; }; self_case t base "" 0 "$3"' _ "${HOOKS_DIR}/../check-lib-api.sh" "${work_dir}" "$3" 2>&1)" || rc=$?
  if [ "${rc}" -eq "$2" ]; then
    pass "$1"
  else
    fail "$1" "want exit $2, got ${rc}: ${out:0:400}"
  fi
}
bp_la_run "lib-api: self_case finds an early fragment in a long output" 0 "needle here"
bp_la_run "lib-api: self_case still fails on a missing fragment" 1 "no such text"

finish "part 17"
