#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 27（TASK-74 4/6・ACPT-7・D-2026-11-21-6）。
# spec-status-count.sh を、実行時に合成した入力（実在しない接頭辞 ZZA-・ZZB-）で流す。spec の本文・ID は写さない。
# 一致・不一致・解釈できない行・前提の欠けを分けて確かめる。ACPT-7 を確定にしない。
# 入口は test-hooks.sh。part の間で状態は引き継がない。期待は緩めない（AUDB-6）。
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

ss_tool="${HOOKS_DIR}/../spec-status-count.sh"
ss_seq=0
ss_marker="QQMARKERQQ"
# ss_fx: 一致する 2 ファイル + README を作る。ディレクトリは ss_dir。
ss_fx() {
  ss_seq=$((ss_seq + 1))
  ss_dir="${work_dir}/ss-${ss_seq}"
  mkdir -p "${ss_dir}"
  printf '%s\n' "| ZZA-1 | Must | 確定 | ${ss_marker} |" "| ZZA-2 | Should | 検討中 | x |" "|ZZA-3|Could|確定|" \
    "| ZZA-9 | 一部移管 | ${ss_marker} |" "| ZZC-1 | 移管 | x |" "| ZZD-1 | 置き換え | x |" > "${ss_dir}/a.md"
  printf '| ZZB-1 | Must | 検討中 |\r\n' > "${ss_dir}/b.md"
  ss_readme 2 1 3 0 1 1 2 2 4
}
# ss_readme <a確定 a検討 a合計 b確定 b検討 b合計 計確定 計検討 計合計>
ss_readme() {
  {
    printf '%s\n' "| ファイル | 確定 | 検討中 | 合計 |" "| ZZX-1 | Must | 確定 |" "" "## ステータスサマリー" "" \
      "| ファイル | 確定 | 検討中 | 合計 |" "|---|---|---|---|" \
      "| \`a.md\`（新設） | $1 | $2 | $3 |" "| \`b.md\` | $4 | $5 | $6 |" "| **合計** | **$7** | **$8** | **$9** |" "" "## 次" "" \
      "| ファイル | 確定 | 検討中 | 合計 |" "|---|---|---|---|" "| \`zz.md\` | 9 | 9 | 18 |"
  } > "${ss_dir}/README.md"
}
# ss_run <名前> <期待の終了コード> [引数...]: 終了コード・出力を ss_out・ss_err に取る
ss_run() {
  local name="$1" want="$2" rc=0
  shift 2
  "${ss_tool}" "$@" > "${work_dir}/ss.out" 2> "${work_dir}/ss.err" || rc=$?
  ss_out="$(cat "${work_dir}/ss.out")"
  ss_err="$(cat "${work_dir}/ss.err")"
  if [ "${rc}" -eq "${want}" ]; then pass "spec-status-count: ${name} exits ${want}"; else fail "spec-status-count: ${name} exits ${want}" "got ${rc}"; fi
  case "${ss_out}${ss_err}" in
    *"${ss_marker}"*) fail "spec-status-count: ${name} does not leak row text" ;;
    *) pass "spec-status-count: ${name} does not leak row text" ;;
  esac
}
ss_has() { # <label> <haystack> <needle>
  case "$2" in *"$3"*) pass "spec-status-count: $1" ;; *) fail "spec-status-count: $1" "missing: $3" ;; esac
}

ss_fx
ss_run "match" 0 "${ss_dir}"
ss_has "match: a row" "${ss_out}" "| \`a.md\`（新設） | 2 | 1 | 3 |"
ss_has "match: b row (CRLF)" "${ss_out}" "| \`b.md\` | 0 | 1 | 1 |"
ss_has "match: total" "${ss_out}" '| **合計** | **2** | **2** | **4** |'
ss_has "match: priorities all" "${ss_out}" '- all: Must=2 Should=1 Could=1'
ss_has "match: priorities conf" "${ss_out}" '- conf: Must=1 Should=0 Could=1'
ss_has "match: skipped count" "${ss_err}" 'skipped (not counted): 3'

ss_fx; ss_readme 3 1 4 0 1 1 3 2 5
ss_run "README confirmed too high" 1 "${ss_dir}"
ss_has "mismatch names the file" "${ss_err}" 'a.md: confirmed README=3 counted=2'
ss_fx; ss_readme 2 1 3 0 1 1 2 2 5
ss_run "total row wrong" 1 "${ss_dir}"
ss_fx; ss_readme 2 1 4 0 1 1 2 2 5
ss_run "row total != c+p" 1 "${ss_dir}"
ss_fx; : > "${ss_dir}/c.md"
ss_run "file only on disk" 1 "${ss_dir}"
ss_has "disk-only named" "${ss_err}" 'c.md: found on disk but not listed'
ss_fx; rm "${ss_dir}/b.md"
ss_run "file only in README" 1 "${ss_dir}"
ss_has "README-only named" "${ss_err}" 'b.md: listed in README table but not found on disk'

ss_fx; printf '| ZZA-1 | Must | 確定済み |\n' >> "${ss_dir}/b.md"; ss_run "bad status" 2 "${ss_dir}"
ss_fx; printf '| ZZA-5 | 統合 | 確定 |\n' >> "${ss_dir}/b.md"; ss_run "unknown kind" 2 "${ss_dir}"
ss_fx; printf '| ZZA-5 | Must |\n' >> "${ss_dir}/b.md"; ss_run "missing third cell" 2 "${ss_dir}"
ss_fx; sed -i.bak 's/| 2 | 1 | 3 |/| x | 1 | 3 |/' "${ss_dir}/README.md"; rm -f "${ss_dir}/README.md.bak"; ss_run "non-numeric README cell" 2 "${ss_dir}"
ss_fx; printf '| ZZA-1 | Must | 検討中 |\n' >> "${ss_dir}/a.md"; ss_run "duplicate ID same file" 2 "${ss_dir}"
ss_fx; printf '| ZZA-2 | Must | 確定 |\n' >> "${ss_dir}/b.md"; ss_run "duplicate ID across files" 2 "${ss_dir}"
ss_has "duplicate names ID" "${ss_err}" 'duplicate ID ZZA-2'

ss_run "missing directory" 2 "${work_dir}/ss-none"
ss_fx; rm "${ss_dir}/README.md"; ss_run "missing README" 2 "${ss_dir}"
ss_fx; rm "${ss_dir}/a.md" "${ss_dir}/b.md"; ss_run "no target files" 2 "${ss_dir}"
ss_fx
printf '%s\n' "## ステータスサマリー" "" "no table here" > "${ss_dir}/README.md"
ss_run "zero tables" 2 "${ss_dir}"
ss_fx; printf '%s\n' "" "| ファイル | 確定 | 検討中 | 合計 |" "|---|---|---|---|" "| \`a.md\` | 2 | 1 | 3 |" "| **合計** | **2** | **1** | **3** |" > "${work_dir}/ss-extra"
{ sed '/^## 次/,$d' "${ss_dir}/README.md"; cat "${work_dir}/ss-extra"; } > "${work_dir}/ss-r2"; cp "${work_dir}/ss-r2" "${ss_dir}/README.md"
ss_run "two tables" 2 "${ss_dir}"

ss_fx; ss_run "two args" 2 "${ss_dir}" "${ss_dir}"
ss_run "unknown option" 2 --bogus

finish "test-hooks-27"
