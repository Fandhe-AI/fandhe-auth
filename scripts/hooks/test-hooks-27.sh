#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 27（TASK-74 4/6・ACPT-7・D-2026-11-21-6）。
# spec-status-count.sh を、実行時に合成した入力（実在しない接頭辞 ZZA-・ZZB-）で流す。spec の本文・ID は写さない。
# 一致・不一致・解釈できない行・前提の欠けを分けて確かめる。ACPT-7 を確定にしない。
# 6/6: 両道具が入力を書き換えないこと（目録の前後比較）と、区分・終了コードが docs/status-change/tools.md に載っていることも確かめる。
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

# ---- TASK-74 6/6: 読むだけであること ----
# st_snap <ルート...>: 各ルート以下の一覧と cksum（親の 01-brainstorm.md 等を含めるため、親を渡す）
st_snap() {
  local r
  for r in "$@"; do
    find "${r}" | LC_ALL=C sort
    find "${r}" -type f | LC_ALL=C sort | while IFS= read -r f; do cksum < "${f}"; done
  done
}
# st_mk <ルート> <a.md の行...>: <ルート>/04-behavior と、その親の引く先を作る
st_mk() {
  local root="$1" d c p
  d="${root}/04-behavior"; shift
  mkdir -p "${d}" "${root}/03-poc"
  printf 'b\n' > "${root}/01-brainstorm.md"; printf 'p\n' > "${root}/02-poc-plan.md"; printf 'x\n' > "${root}/03-poc/a.md"
  # shellcheck disable=SC2016 # 本文のバッククォートは文字そのもの
  { for i in 8 9 10 11; do printf '| ACPT-%s | Must | 検討中 | **対応 ID**: `ZZR-1` |\n' "${i}"; done; } > "${d}/s.md"
  printf '%s\n' "$@" > "${d}/a.md"
  c="$(grep -c '| 確定 |' "${d}/a.md" || true)"; p="$(grep -c '| 検討中 |' "${d}/a.md" || true)"
  printf '%s\n' "## ステータスサマリー" "" "| ファイル | 確定 | 検討中 | 合計 |" "|---|---|---|---|" "| \`a.md\` | ${c} | ${p} | $((c + p)) |" \
    "| \`s.md\` | 0 | 4 | 4 |" "| **合計** | **${c}** | **$((p + 4))** | **$((c + p + 4))** |" > "${d}/README.md"
}
# st_ro <名前> <期待する終了コード> <ルート...> -- <コマンド...>: 流す前後で目録が同じで、終了コードが期待どおり（2 = 検査不能を合格にしない。AUDB-6）
st_ro() {
  local name="$1" want="$2" a b rc=0 roots=()
  shift 2
  while [ "$1" != "--" ]; do roots+=("$1"); shift; done
  shift
  a="$(st_snap "${roots[@]}")"
  "$@" > /dev/null 2>&1 || rc=$?
  b="$(st_snap "${roots[@]}")"
  if [ "${rc}" != "${want}" ]; then fail "spec-status: ${name} exit code" "want ${want} got ${rc}"
  elif [ -z "${a}" ]; then fail "spec-status: ${name} leaves inputs unchanged" "empty snapshot"
  elif [ "${a}" = "${b}" ]; then pass "spec-status: ${name} leaves inputs unchanged (rc=${rc})"
  else fail "spec-status: ${name} leaves inputs unchanged"; fi
}
st_ck="${HOOKS_DIR}/../spec-status-check.sh"
ss_fx
st_ro "count match" 0 "${ss_dir}" -- "${ss_tool}" "${ss_dir}"
ss_fx; ss_readme 3 1 4 0 1 1 3 2 5
st_ro "count mismatch" 1 "${ss_dir}" -- "${ss_tool}" "${ss_dir}"
st_mk "${work_dir}/st-b1" '| ZZA-1 | Must | 検討中 | x |'
st_mk "${work_dir}/st-h1" '| ZZA-1 | Must | 確定 | **根拠**: 〔資料〕 x |' '| ZZA-2 | Must | 検討中 | x |'
st_mk "${work_dir}/st-f1" '| ZZA-1 | Must | 確定 | x |'
st_ro "check full (findings)" 1 "${work_dir}/st-f1" -- "${st_ck}" "${work_dir}/st-f1/04-behavior"
st_mk "${work_dir}/st-f0" '| ZZA-1 | Must | 検討中 | x |'
st_ro "check full (none)" 0 "${work_dir}/st-f0" -- "${st_ck}" "${work_dir}/st-f0/04-behavior"
st_ro "check diff (findings)" 1 "${work_dir}/st-b1" "${work_dir}/st-h1" -- "${st_ck}" --base "${work_dir}/st-b1/04-behavior" "${work_dir}/st-h1/04-behavior"
st_mk "${work_dir}/st-h2" '| ZZA-1 | Must | 検討中 | x |'
st_ro "check diff (none)" 0 "${work_dir}/st-b1" "${work_dir}/st-h2" -- "${st_ck}" --base "${work_dir}/st-b1/04-behavior" "${work_dir}/st-h2/04-behavior"
# 目録の比較自体が違いを検出すること（陽性対照）
st_a="$(st_snap "${work_dir}/st-h2")"; printf 'z\n' >> "${work_dir}/st-h2/04-behavior/a.md"; st_b="$(st_snap "${work_dir}/st-h2")"
if [ "${st_a}" != "${st_b}" ]; then pass "spec-status: snapshot detects a changed input"; else fail "spec-status: snapshot detects a changed input"; fi

# ---- TASK-74 6/6: tools.md と道具の一致 ----
st_doc="${HOOKS_DIR}/../../docs/status-change/tools.md"
st_chk="${HOOKS_DIR}/../spec-status-check.sh"
st_has() { # <label> <needle>
  if grep -q -F -- "$2" "${st_doc}"; then pass "tools.md: $1"; else fail "tools.md: $1" "missing: $2"; fi
}
if [ -f "${st_doc}" ] && [ -r "${st_doc}" ]; then
  pass "tools.md exists"
  st_cats="$(grep -o 'split("[a-z0-9 -]*", cats' "${st_chk}" | sed 's/^split("//; s/", cats$//' | tr ' ' '\n' | LC_ALL=C sort -u | grep -E '^[a-z0-9-]+$' || true)"
  st_locs="$(grep -o 'fnd("stage3-target", "[A-Za-z0-9.-]*"' "${st_chk}" | sed 's/.*, "//; s/"$//' | grep -E '^[A-Za-z0-9.-]+$' | LC_ALL=C sort -u || true)"
  if [ -n "${st_cats}" ]; then pass "tools.md: categories extracted"; else fail "tools.md: categories extracted" "0 found"; fi
  if [ -n "${st_locs}" ]; then pass "tools.md: stage3 locations extracted"; else fail "tools.md: stage3 locations extracted" "0 found"; fi
  for st_k in ${st_cats} ${st_locs} summary; do st_has "mentions ${st_k}" "\`${st_k}\`"; done
  st_has "exit code 0" "0 ="
  st_has "exit code 1" "1 ="
  st_has "exit code 2" "2 ="
  st_has "no AI confirm sentence" "AI・自動処理は「確定」にしない"
  st_has "cites ACPT-7" "ACPT-7"
else
  fail "tools.md exists and is readable" "${st_doc}"
fi

finish "test-hooks-27"
