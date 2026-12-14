#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 18（TASK-717 の追記・#6331）。check-method-addition.sh（`make method-add`）を使い捨ての木で流す。
# 入口は test-hooks.sh（`make test-hooks`・CI の test-hooks ジョブ）。bash・awk・find・sort・cp・mkdir が要る（script 本体が使う道具）。
# script は自分の位置からルートを決めるため、script と lib.sh を使い捨ての木へ複製して流す（環境変数や引数で対象を変える口は無い）。
# 陽性（0）・陰性（欠け = 1）・検査不能（2）の期待を固定する。期待は緩めない（AUDB-6）。part の間で状態は引き継がない。
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

ma_src="${HOOKS_DIR}/../check-method-addition.sh"
ma_lib="${HOOKS_DIR}/../lib.sh"

# ma_tree <名前> <列挙子の行> <表の行> <組の行>: 木を作って script の置き場の絶対パスを返す
ma_tree() {
  local root="${work_dir}/ma-$1" rows="$3" suite="$4" v
  mkdir -p "${root}/scripts" "${root}/crates/core/src"
  cp "${ma_src}" "${ma_lib}" "${root}/scripts/"
  {
    echo '#[non_exhaustive]'
    echo 'pub enum ExternalAuthMethod {'
    for v in $2; do echo "    ${v},"; done
    echo '}'
    echo '// method-check: table'
    echo 'fn checks(m: ExternalAuthMethod) -> u8 {'
    echo '    match m {'
    for v in ${rows}; do echo "        ExternalAuthMethod::${v} => 1,"; done
    echo '    }'
    echo '}'
    echo '// method-check: suite'
    echo 'fn suite() {'
    echo '    let _ = ['
    for v in ${suite}; do echo "        ExternalAuthMethod::${v},"; done
    echo '    ];'
    echo '}'
  } > "${root}/crates/core/src/registry.rs"
  printf '%s' "${root}/scripts/check-method-addition.sh"
}

# ma_expect <ケース名> <期待の終了コード> <script のパス> [期待する出力の断片]
ma_expect() {
  local label="$1" want="$2" path="$3" frag="${4:-}" rc=0 out
  out="$("${HOOK_BASH}" "${path}" 2>&1 < /dev/null)" || rc=$?
  if [ "${rc}" -eq "${want}" ] && { [ -z "${frag}" ] || [[ "${out}" == *"${frag}"* ]]; }; then
    pass "method-add: ${label}"
  else
    fail "method-add: ${label}" "want rc=${want} frag='${frag}', got rc=${rc}: ${out}"
  fi
}

base="Oidc OAuth Saml"
ma_expect "tree with base methods only passes" 0 "$(ma_tree base "${base}" "${base}" "${base}")"
ma_expect "added method with row and suite passes" 0 "$(ma_tree ok "${base} Foo" "${base} Foo" "${base} Foo")"
ma_expect "added method without table row fails" 1 "$(ma_tree norow "${base} Foo" "${base}" "${base} Foo")" "M1"
ma_expect "added method without suite entry fails" 1 "$(ma_tree nosuite "${base} Foo" "${base} Foo" "${base}")" "M2"
ma_expect "base method removed is not inspectable" 2 "$(ma_tree rm "Oidc OAuth" "Oidc OAuth" "Oidc OAuth")" "M0"

# 引数を渡すと 2（外す口を作らない）
ma_rc=0
ma_out="$("${HOOK_BASH}" "${ma_src}" --skip 2>&1 < /dev/null)" || ma_rc=$?
if [ "${ma_rc}" -eq 2 ]; then
  pass "method-add: argument is rejected"
else
  fail "method-add: argument is rejected" "want rc=2, got rc=${ma_rc}: ${ma_out}"
fi

# 実 repo は表と組の配置前後で 0（そろった）か 2（目印が無い）になる。どちらも許し、欠け（1）と未知の終了コードだけを失敗にする
ma_rc=0
ma_out="$("${HOOK_BASH}" "${ma_src}" 2>&1 < /dev/null)" || ma_rc=$?
if [ "${ma_rc}" -eq 0 ] || [ "${ma_rc}" -eq 2 ]; then
  pass "method-add: real repo is clean (0) or not inspectable (2)"
else
  fail "method-add: real repo is clean (0) or not inspectable (2)" "got rc=${ma_rc}: ${ma_out}"
fi

finish "part 18"
