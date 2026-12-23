#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 21（TASK-717 (7/8)・LIB-22・#5219）。check-non-exhaustive.sh を使い捨ての workspace で通しで流す負の試験。
# 入口は test-hooks.sh（`make test-hooks`・CI の test-hooks ジョブ）。cargo・clippy・python3 が要る。無ければ CI（CI か GITHUB_ACTIONS が設定）では失敗、ローカルでは TAP の `# SKIP`（合格に数えない）。
# 本体の自己試験が通らない経路（4 crate・real モードのパス・crate ごとの計数・終了コード）を外から確かめる。終了コード 1 は違反と自己試験の異常の両方なので、NE1 の行と件数も必ず照合する。
# ほかに、check-plugin-args.sh の照合の関数の試験（#7537。cargo 不要）を持つ。
# 作業場所は repo の target/ の下（共有の /tmp の親の .cargo/config.toml を別の利用者に置かれて任意のコードが走るのを防ぐ。part 12 と同じ理由）。
# 期待は緩めない（AUDB-6）。part の間で状態は引き継がない。
set -euo pipefail
# grep -q を pipe で受けると、先に終わった grep により書き手が SIGPIPE になり、pipefail で「一致なし」に化けるため、プロセス置換で渡す（#7505）。
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

cd "${work_dir}"

nx_repo="$(cd "${HOOKS_DIR}/../.." && pwd)"

# X0: 引数は拒否して 2（cargo 不要なので前提の確かめより前に流す）
nx_rc=0
"${HOOK_BASH}" "${nx_repo}/scripts/check-non-exhaustive.sh" extra > /dev/null 2>&1 || nx_rc=$?
if [ "${nx_rc}" -eq 2 ]; then
  pass "non-exhaustive: X0 an argument is rejected (2)"
else
  fail "non-exhaustive: X0 an argument is rejected (2)" "got ${nx_rc}"
fi

# check-plugin-args.sh の自己試験の照合の関数 expect（#7537）: 出力がパイプの容量を大きく超え、探す規則が先頭にあっても見つける。関数だけを取り出して流す。
# パイプで grep -q に流すと書き手が Broken pipe になり、一致が「なし」に化ける。
# bp_pa_run <名前> <探す規則> <期待の FAILS>
bp_pa_run() {
  local rc=0 out
  # shellcheck disable=SC2016 # 別のシェルの中で展開させるため単引用符のままにする
  out="$("${HOOK_BASH}" -c 'set -euo pipefail; eval "$(awk "index(\$0, \"expect() {\") == 1 {p = 1} p {print} p && \$0 == \"}\" {p = 0}" "$1")"; FAILS=0; log() { :; }; scan() { printf "P1 x.rs:1\n"; awk "BEGIN { for (i = 0; i < 40000; i++) print \"pad 000000000000000000000000000000000000000\" }"; }; expect t 0 "$2" d; [ "${FAILS}" -eq "$3" ]' _ "${nx_repo}/scripts/check-plugin-args.sh" "$2" "$3" 2>&1)" || rc=$?
  if [ "${rc}" -eq 0 ]; then
    pass "$1"
  else
    fail "$1" "got ${rc}: ${out:0:400}"
  fi
}
bp_pa_run "plugin-args: expect finds an early rule in a long output" P1 0
bp_pa_run "plugin-args: expect still counts a missing rule" P2 1

if ! command -v cargo > /dev/null 2>&1 || ! HOME="${real_home}" cargo clippy --version > /dev/null 2>&1 || ! command -v python3 > /dev/null 2>&1; then
  if [ -n "${CI:-}" ] || [ -n "${GITHUB_ACTIONS:-}" ]; then
    fail "non-exhaustive: cargo, clippy and python3 are required in CI" "missing prerequisite"
  else
    echo "ok - non-exhaustive # SKIP cargo, clippy or python3 not found (not counted as a pass)"
  fi
  finish "part 21"
  exit 0
fi

mkdir -p "${nx_repo}/target"
nx_root="$(mktemp -d "${nx_repo}/target/test-hooks-21.XXXXXX")"
# part の終了時に作業場所を消す（core の trap を引き継ぎ、自分の分を足す）。
trap 'chmod -R u+rwx "${work_dir}" "${nx_root}" 2> /dev/null; rm -rf "${work_dir}" "${nx_root}"' EXIT
nx_fx="${nx_root}/ne-fx"
nx_pkgs="core secret db-tests client"
nx_tag='[check-non-exhaustive.sh] '
nx_mark='/// non_exhaustive を付けない理由: 変種の集合が仕様で閉じている。'

# nx_write <crate> <lib.rs の本文>: 本体の crate の manifest と lib.rs を書く。
nx_write() {
  mkdir -p "${nx_fx}/crates/$1/src"
  printf '[package]\nname = "fandhe-auth-%s"\nversion = "0.0.0"\nedition = "2021"\npublish = false\n' "$1" > "${nx_fx}/crates/$1/Cargo.toml"
  printf '%s\n' "$2" > "${nx_fx}/crates/$1/src/lib.rs"
}

# nx_default <crate>: 対照の既定（違反なし）の中身に戻す。
nx_default() {
  case "$1" in
    core) nx_write core $'#[non_exhaustive]\npub enum A {\n    X,\n}' ;;
    secret) nx_write secret $'pub struct S {\n    v: u8,\n}\nimpl S {\n    pub fn v(&self) -> u8 {\n        self.v\n    }\n}' ;;
    db-tests) nx_write db-tests "${nx_mark}"$'\n#[expect(clippy::exhaustive_enums, reason = "closed set")]\npub enum D {\n    X,\n}' ;;
    client) nx_write client $'#[non_exhaustive]\npub struct C {\n    pub v: u8,\n}' ;;
  esac
}

# nx_run <名前> <期待の終了コード> <期待する NE1 の違反の行の数> <期待の断片>...: 本物のスクリプトを通しで流す。
# 終了コード・`NE1 ` で始まる行の数（余分な検出も失敗）・全ての断片（出力の行全体の一致）を確かめる。
nx_run() {
  local name="$1" want="$2" nviol="$3" rc=0 out got frag miss=""
  shift 3
  rm -f "${nx_fx}/Cargo.lock"
  out="$(cd "${nx_fx}" && export HOME="${real_home}" && cargo generate-lockfile --offline > /dev/null 2>&1 && "${HOOK_BASH}" scripts/check-non-exhaustive.sh 2>&1)" || rc=$?
  got="$(printf '%s\n' "${out}" | grep -c '^NE1 ' || true)"
  for frag in "$@"; do
    grep -Fxq -- "${frag}" < <(printf '%s\n' "${out}") || miss="${miss} [${frag}]"
  done
  if [ "${rc}" -eq "${want}" ] && [ "${got}" -eq "${nviol}" ] && [ -z "${miss}" ]; then
    pass "non-exhaustive: ${name}"
  else
    fail "non-exhaustive: ${name}" "expected exit ${want} with ${nviol} NE1 line(s), got exit ${rc} with ${got}; missing:${miss}" "${out}"
  fi
}

mkdir -p "${nx_fx}/scripts"
cp "${HOOKS_DIR}/../check-non-exhaustive.sh" "${HOOKS_DIR}/../lib.sh" "${nx_fx}/scripts/"
printf '[workspace]\nresolver = "2"\nmembers = ["crates/*"]\n' > "${nx_fx}/Cargo.toml"
for nx_c in ${nx_pkgs}; do nx_default "${nx_c}"; done

# P0（対照）: 違反なし。4 crate とも 0 件で、db-tests だけ目印つき 1 件
nx_run "P0 clean fixture passes" 0 0 \
  "${nx_tag}fandhe-auth-core: NE1 violations=0 marked=0" \
  "${nx_tag}fandhe-auth-secret: NE1 violations=0 marked=0" \
  "${nx_tag}fandhe-auth-db-tests: NE1 violations=0 marked=1" \
  "${nx_tag}fandhe-auth-client: NE1 violations=0 marked=0" \
  "${nx_tag}ok: no violations"
# N1: core 以外（secret）の目印も属性も無い列挙型。ほかの crate は 0 件のまま
nx_write secret $'pub enum Bad {\n    X,\n}'
nx_run "N1 unmarked enum in secret fails" 1 1 \
  "NE1 crates/secret/src/lib.rs:1 clippy::exhaustive_enums" \
  "${nx_tag}fandhe-auth-secret: NE1 violations=1 marked=0" \
  "${nx_tag}fandhe-auth-core: NE1 violations=0 marked=0" \
  "${nx_tag}fandhe-auth-db-tests: NE1 violations=0 marked=1" \
  "${nx_tag}fandhe-auth-client: NE1 violations=0 marked=0"
nx_default secret
# N2: client で allow による抑止（crate 全体と型）があっても素通りしない
nx_write client $'#![allow(warnings)]\n#[allow(clippy::exhaustive_structs)]\npub struct Open {\n    pub v: u8,\n}'
nx_run "N2 allow attributes do not hide a violation in client" 1 1 \
  "NE1 crates/client/src/lib.rs:3 clippy::exhaustive_structs" \
  "${nx_tag}fandhe-auth-client: NE1 violations=1 marked=0"
nx_default client
# N3: db-tests で目印と型の間に空行がある
nx_write db-tests "${nx_mark}"$'\n\npub enum D {\n    X,\n}'
nx_run "N3 blank line between mark and type fails" 1 1 \
  "NE1 crates/db-tests/src/lib.rs:3 clippy::exhaustive_enums" \
  "${nx_tag}fandhe-auth-db-tests: NE1 violations=1 marked=0"
nx_default db-tests
# N4: core で理由が空の目印と、doc コメントでない目印
nx_write core $'/// non_exhaustive を付けない理由: \npub enum E1 {\n    X,\n}\n// non_exhaustive を付けない理由: 閉じている。\npub enum E2 {\n    X,\n}'
nx_run "N4 empty reason and non-doc mark fail" 1 2 \
  "NE1 crates/core/src/lib.rs:2 clippy::exhaustive_enums" \
  "NE1 crates/core/src/lib.rs:6 clippy::exhaustive_enums" \
  "${nx_tag}fandhe-auth-core: NE1 violations=2 marked=0"
nx_default core
# N5: client で目印を持つ型の直後の、目印の無い型（目印は後の型へ及ばない）
nx_write client "${nx_mark}"$'\npub enum A {\n    X,\n}\npub enum B {\n    X,\n}'
nx_run "N5 mark does not extend to the next type" 1 1 \
  "NE1 crates/client/src/lib.rs:5 clippy::exhaustive_enums" \
  "${nx_tag}fandhe-auth-client: NE1 violations=1 marked=1"
nx_default client
# E1: 対象の crate が欠ける（検査不能 2）
rm -rf "${nx_fx}/crates/client"
nx_run "E1 missing target crate is cannot-inspect (2)" 2 0 "${nx_tag}self-test ok (S1 V, S2 V, S3 none, S4 none, S5 excluded by mark, S6 V)"
nx_default client
# E2: コンパイルの誤り（検査不能 2）
nx_write core 'pub fn f() -> Missing {}'
nx_run "E2 compile error is cannot-inspect (2)" 2 0 "${nx_tag}self-test ok (S1 V, S2 V, S3 none, S4 none, S5 excluded by mark, S6 V)"
nx_default core
# 戻した後は対照が再び通る（試験の間で状態が残っていない）
nx_run "P1 restored fixture passes again" 0 0 "${nx_tag}ok: no violations"

finish "part 21"
