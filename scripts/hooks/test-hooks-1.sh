#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 1（TASK-6）。
# 入口は test-hooks.sh（`make test-hooks`・CI の test-hooks ジョブ）。単体でも実行できる。
# 準備・helper・例示値は test-hooks-lib.sh が持つ。part の間で状態は引き継がない。
set -euo pipefail
# shellcheck source=./test-hooks-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-lib.sh"

print_header

# ---------------------------------------------------------------- secret-scan: 検出
new_repo; stage src/app.txt "x = ${token}"
check_scan "vendor token in new file" 1 src/app.txt

# TMPDIR が未設定でも走査する。未定義の変数で落ちた 1 と区別するため、対象ファイル名の報告も見る
new_repo; stage src/app.txt "x = ${token}"
tu_rc=0
env -u TMPDIR LC_ALL="${utf8_locale}" "${HOOK_BASH}" "${SECRET_SCAN}" > "${work_dir}/out" 2>&1 || tu_rc=$?
tu_out="$(cat "${work_dir}/out")"
if [ "${tu_rc}" -eq 1 ] && [[ "${tu_out}" == *"src/app.txt"* ]] && [[ "${tu_out}" != *"${token}"* ]]; then
  pass "secret-scan: an unset TMPDIR still detects and does not print the value"
else
  fail "secret-scan: an unset TMPDIR still detects and does not print the value" "exit ${tu_rc}"
fi

# sk- の検出の強さを固定する（TASK-6・#6293）。前に付く文字が違っても当たること
new_repo; stage src/app.txt "OPENAI_API_KEY=${sk_value}"
check_scan "sk- token after equals" 1 src/app.txt
expect_out "sk- token after equals rule id" "secret-scan: vendor-token: 1 line(s)"

new_repo; stage src/app.json "{${q}k${q}: ${q}${sk_value}${q}}"
check_scan "sk- token after double quote" 1 src/app.json
expect_out "sk- token after double quote rule id" "secret-scan: vendor-token: 1 line(s)"

new_repo; stage src/app.txt "Authorization: Bearer ${sk_value}"
check_scan "sk- token after space" 1 src/app.txt
expect_out "sk- token after space rule id" "secret-scan: vendor-token: 1 line(s)"

new_repo; stage src/app.txt "${sk_value}"
check_scan "sk- token at line start" 1 src/app.txt
expect_out "sk- token at line start rule id" "secret-scan: vendor-token: 1 line(s)"

new_repo; stage src/app.txt "$(printf 'x\351')${sk_value}"
check_scan "sk- token after non-UTF-8 byte" 1 src/app.txt
expect_out "sk- token after non-UTF-8 byte rule id" "secret-scan: vendor-token: 1 line(s)"

new_repo; stage src/app.txt "k=s""k-${sk_body:0:20}"
check_scan "sk- token with exactly 20 chars" 1 src/app.txt
expect_out "sk- token with exactly 20 chars rule id" "secret-scan: vendor-token: 1 line(s)"

new_repo; stage config.yml "${password_line}"
check_scan "quoted password assignment" 1 config.yml

new_repo; stage config.yml "API_KEY: ${q}abcdefghijklmnop1234${q}"
check_scan "api key assignment (case-insensitive)" 1 config.yml

new_repo; stage config.yml "${dsn_line}"
check_scan "connection string with credentials" 1 config.yml

new_repo; stage id.txt "${key_line}"
check_scan "private key header" 1 id.txt

new_repo; stage notes.txt "first"; git commit -q -m "chore: add"
printf '%s\n%s\n' "first" "x = ${token}" > notes.txt; git add notes.txt
check_scan "token added to existing file" 1 notes.txt

new_repo; stage .env "A=1"
check_scan ".env staged" 1 .env

new_repo; stage config/.env.local "A=1"
check_scan ".env.local in subdirectory staged" 1 config/.env.local

new_repo; stage "日本語/.env" "A=1"
check_scan ".env under non-ASCII directory (core.quotePath)" 1 "日本語/.env"

new_repo; stage "dir with space/app.txt" "x = ${token}"
check_scan "file name with spaces is reported correctly" 1 "dir with space/app.txt"

new_repo; stage src/app.txt "x = ${token}"; mkdir -p sub/dir; cd sub/dir
check_scan "run from a subdirectory scans the whole index" 1 src/app.txt

# 移動元は検出器と走査対象の index の両方に登録した除外の下に置き、除外の境界をまたぐ移動にする（#6011）
new_repo; stage_lock; mkdir -p .agents/skills/vendored-a; stage .agents/skills/vendored-a/doc.md "x = ${token}"
git commit -q -m "chore: vendored"; mkdir -p src; git mv .agents/skills/vendored-a/doc.md src/doc.md
SCAN_BIN="${det_ok}" check_scan "file moved out of an excluded path" 1 src/doc.md
# 除外の無い場所どうしの移動も、移動先の全行を走査する（--no-renames。リネームの検出で本文が出なくならない）
new_repo; stage old/doc.md "x = ${token}"
git commit -q -m "chore: add"; mkdir -p src; git mv old/doc.md src/doc.md
check_scan "file renamed between scanned paths" 1 src/doc.md

# (b) 非 UTF-8 のバイトと同じ行にあるトークン
new_repo; stage latin1.txt "caf"$'\xe9'" ${token}"
check_scan "(b) Latin-1 byte on the same line" 1 latin1.txt

new_repo; stage bytes.txt $'\xff\xfe'" ${token}"
check_scan "(b) invalid UTF-8 prefix on the same line" 1 bytes.txt

# (c) 追加行の本文が `++` で始まる（diff 上は `+++...` になる）
new_repo; stage app.txt "++ b/other.txt ${token}"
check_scan "(c) added line starting with '++ b/' is scanned" 1 app.txt

new_repo; stage app.txt "++${token}"
check_scan "(c) added line starting with '++' is scanned" 1 app.txt

new_repo; printf '%s\n%s\n' "++ b/decoy.txt" "x = ${token}" > app.txt; git add app.txt
check_scan "(c) '++ b/' line in a hunk does not change the reported file" 1 app.txt

# (d) 利用者の git 設定
new_repo; git config color.diff always; stage app.txt "x = ${token}"
check_scan "(d) color.diff=always" 1 app.txt

new_repo; git config color.ui always; stage app.txt "x = ${token}"
check_scan "(d) color.ui=always" 1 app.txt

new_repo; git config diff.external true; stage app.txt "x = ${token}"
check_scan "(d) diff.external" 1 app.txt

new_repo; printf '%s\n' '*.txt diff=hide' > .gitattributes; git config diff.hide.textconv 'sh -c :'
stage app.txt "x = ${token}"
check_scan "(d) textconv driver" 1 app.txt

new_repo; git config diff.noprefix true; stage app.txt "x = ${token}"
check_scan "(d) diff.noprefix keeps file attribution" 1 app.txt

new_repo; git config diff.mnemonicPrefix true; stage app.txt "x = ${token}"
check_scan "(d) diff.mnemonicPrefix keeps file attribution" 1 app.txt

# コピー元は検出器と走査対象の index の両方に登録した除外の下に置き、除外の境界をまたぐコピーにする（#6011）
new_repo; git config diff.renames copies; stage_lock; mkdir -p .agents/skills/vendored-a
stage .agents/skills/vendored-a/doc.md "x = ${token}"; git commit -q -m "chore: vendored"
cp .agents/skills/vendored-a/doc.md copy.md; git add copy.md
SCAN_BIN="${det_ok}" check_scan "(d) diff.renames=copies does not hide a copied file" 1 copy.md

# ---------------------------------------------------------------- secret-scan: 許可
new_repo
check_scan "nothing staged" 0

new_repo; stage app.txt "hello"
check_scan "clean file" 0

new_repo; stage .env.example "A=changeme"; stage .env.sample "A=1"; stage .env.template "A=1"
check_scan ".env.example / .sample / .template" 0

new_repo
# shellcheck disable=SC2016 # ${DB_PASSWORD} は展開させない例示値
stage config.yml 'password = "${DB_PASSWORD}"'
check_scan "env var placeholder" 0

new_repo; stage README.md "see https://example.com/path and user${at}example.com"
check_scan "URL without credentials" 0

new_repo; stage_lock; stage .agents/skills/vendored-a/SKILL.md "x = ${token}"; stage .agents/skills/vendored-b/sub/n.md "${dsn_line}"
SCAN_BIN="${det_ok}" check_scan "paths registered in the detector's skills-lock.json are excluded" 0

# 走査対象の index で登録が消えた名前は、検出器の一覧に残っていても除外しない（共通部分だけを除外に使う。#6000）
new_repo; stage skills-lock.json '{"version":2,"skills":{"vendored-b":{"source":"x"}}}'
stage .agents/skills/vendored-a/SKILL.md "x = ${token}"
SCAN_BIN="${det_ok}" check_scan "a registration removed in the target index no longer excludes the directory" 1 .agents/skills/vendored-a/SKILL.md
new_repo; stage .agents/skills/vendored-a/SKILL.md "x = ${token}"
SCAN_BIN="${det_ok}" check_scan "a target index without skills-lock.json excludes nothing" 1 .agents/skills/vendored-a/SKILL.md

# git add -N（intent-to-add）の skills-lock.json は未登録として扱い、無関係な変更を止めない。実際にステージした空ファイルは拒否する（#6000）
new_repo; stage src/app.txt "hello"; : > skills-lock.json; git add -N skills-lock.json
SCAN_BIN="${det_ok}" check_scan "an intent-to-add skills-lock.json is treated as unregistered" 0
# intent-to-add の判定は固定した index だけで行い、作業ツリーに依らない（add -N の後に作業ツリーから消しても未登録のまま。#6011）
new_repo; stage src/app.txt "hello"; : > skills-lock.json; git add -N skills-lock.json; rm skills-lock.json
SCAN_BIN="${det_ok}" check_scan "an intent-to-add skills-lock.json removed from the working tree is treated as unregistered" 0
# 判定の出力の形を環境に依らせない（GIT_PRINT_SHA1_ELLIPSIS=yes は省略した oid の後に ... を付ける。--no-abbrev で固定する。#6011）
new_repo; stage src/app.txt "hello"; : > skills-lock.json; git add -N skills-lock.json
GIT_PRINT_SHA1_ELLIPSIS=yes SCAN_BIN="${det_ok}" check_scan "an intent-to-add skills-lock.json is treated as unregistered with GIT_PRINT_SHA1_ELLIPSIS=yes" 0
new_repo; stage src/app.txt "hello"; : > skills-lock.json; git add skills-lock.json; rm skills-lock.json
SCAN_BIN="${det_ok}" check_scan "a really staged empty skills-lock.json removed from the working tree is still rejected" 2
new_repo; stage src/app.txt "hello"; : > skills-lock.json; git add skills-lock.json
SCAN_BIN="${det_ok}" check_scan "a really staged empty skills-lock.json is still rejected" 2

# 除外は検出器の skills-lock.json に登録された .agents/skills/<名前>/ の下だけ。パスの形では決めない（#6000）
new_repo; stage_lock; stage .agents/skills/other/SKILL.md "x = ${token}"
SCAN_BIN="${det_ok}" check_scan "unregistered .agents/skills directory is scanned" 1 .agents/skills/other/SKILL.md

new_repo; stage_lock; stage .agents/skills/vendored-a-evil/x.md "x = ${token}"
SCAN_BIN="${det_ok}" check_scan "name prefix match does not exclude a sibling directory" 1 .agents/skills/vendored-a-evil/x.md

new_repo; stage_lock; stage .agents/skills/vendored-a "x = ${token}"
SCAN_BIN="${det_ok}" check_scan "a file named exactly like a registered skill is scanned" 1 .agents/skills/vendored-a

new_repo; stage_lock; stage .agents/skills/loose.md "x = ${token}"
SCAN_BIN="${det_ok}" check_scan "a file directly under .agents/skills is scanned" 1 .agents/skills/loose.md

new_repo; stage_lock; stage .agents/skills/VENDORED-A/x.md "x = ${token}"
SCAN_BIN="${det_ok}" check_scan "case-changed skill name is scanned" 1 .agents/skills/VENDORED-A/x.md
GIT_ICASE_PATHSPECS=1 SCAN_BIN="${det_ok}" check_scan "case-changed skill name is scanned (GIT_ICASE_PATHSPECS=1)" 1 .agents/skills/VENDORED-A/x.md

new_repo; stage_lock; stage nested/.agents/skills/vendored-a/x.md "x = ${token}"
SCAN_BIN="${det_ok}" check_scan "nested .agents/skills path is scanned" 1 nested/.agents/skills/vendored-a/x.md

new_repo; stage deps.lock "x = ${token}"
SCAN_BIN="${det_ok}" check_scan "*.lock at the root is scanned" 1 deps.lock

new_repo; stage a/b/foo.lock "x = ${token}"
SCAN_BIN="${det_ok}" check_scan "nested *.lock is scanned" 1 a/b/foo.lock

new_repo; stage .claude/skills/y/SKILL.md "${dsn_line}"
SCAN_BIN="${det_ok}" check_scan ".claude/skills real directory is scanned" 1 .claude/skills/y/SKILL.md

# 走査対象の repo が自分の skills-lock.json に名前を足しても、除外にならない（中心のケース）
new_repo
printf '%s\n' '{' '  "version": 2,' '  "skills": {' '    "other": {' '      "source": "x"' '    }' '  }' '}' > skills-lock.json
git add skills-lock.json; stage .agents/skills/other/SKILL.md "x = ${token}"
SCAN_BIN="${det_ok}" check_scan "the scanned repo's own skills-lock.json does not add exclusions" 1 .agents/skills/other/SKILL.md

# 走査対象の一覧は除外に使わないが、壊れていれば検査不能（2）にしてマージ前に見つける（#6000）
new_repo
printf '%s\n' '{ "version": 2, "skills": {' > skills-lock.json
git add skills-lock.json; stage src/app.txt "hello"
SCAN_BIN="${det_ok}" check_scan "the scanned repo's broken skills-lock.json is rejected (not adopted)" 2

new_repo
printf '%s\n' '{ "version": 3, "skills": { "other": { "source": "x" } } }' > skills-lock.json
git add skills-lock.json; stage src/app.txt "hello"
SCAN_BIN="${det_ok}" check_scan "the scanned repo's skills-lock.json with an unsupported version is rejected" 2

new_repo; stage .agents/skills/vendored-a/SKILL.md "x = ${token}"
SCAN_BIN="${det_nolock}" check_scan "detector without skills-lock.json excludes nothing" 1 .agents/skills/vendored-a/SKILL.md

# 除外にかからないパスのダミーは検出される（陰性対照。#6000 の受け入れ条件）
new_repo; stage src/app.txt "${dsn_line}"
SCAN_BIN="${det_ok}" check_scan "dummy under a non-excluded path is detected" 1 src/app.txt

check_bad_lock "skills-lock.json with version 3 is rejected" '{
  "version": 3,
  "skills": {
    "vendored-a": {
      "source": "x"
    }
  }
}'
check_bad_lock "skills-lock.json without skills is rejected" '{
  "version": 2
}'
check_bad_lock "skills-lock.json with an empty skills map is rejected" '{
  "version": 2,
  "skills": {
  }
}'
check_bad_lock "skills-lock.json name with a slash is rejected" '{
  "version": 2,
  "skills": {
    "a/b": {
      "source": "x"
    }
  }
}'
check_bad_lock "skills-lock.json name with dot-dot is rejected" '{
  "version": 2,
  "skills": {
    "..": {
      "source": "x"
    }
  }
}'
check_bad_lock "skills-lock.json name with a glob character is rejected" '{
  "version": 2,
  "skills": {
    "a*": {
      "source": "x"
    }
  }
}'
check_bad_lock "skills-lock.json name with a space is rejected" '{
  "version": 2,
  "skills": {
    "a b": {
      "source": "x"
    }
  }
}'
check_bad_lock "skills-lock.json with unbalanced braces is rejected" '{
  "version": 2,
  "skills": {
    "vendored-a": {
      "source": "x"
    }
  }'
check_bad_lock "skills-lock.json with a duplicate name is rejected" '{
  "version": 2,
  "skills": {
    "vendored-a": {
      "source": "x"
    },
    "vendored-a": {
      "source": "y"
    }
  }
}'
check_bad_lock "skills-lock.json with an unexpected top-level key is rejected" '{
  "version": 2,
  "extra": 1,
  "skills": {
    "vendored-a": {
      "source": "x"
    }
  }
}'

# ---------------------------------------------------------------- secret-scan: 前段（行の絞り込み）の故障は検査不能（2）
# awk のシム: 前段の呼び出し（プログラムに records++ がある）で、GATE_FAULT の故障を起こす。
# GATE_ON があるときは、その目印を含む入力だけを壊す（自己テストは通し、本走査の欠けを再現する）。
real_awk="$(command -v awk)"
export REAL_AWK="${real_awk}"
awk_shim="${work_dir}/awk-shim"
mkdir -p "${awk_shim}"
cat > "${awk_shim}/awk" <<'EOF'
#!/bin/sh
case "$1" in
  *records++*) ;;
  *) exec "${REAL_AWK}" "$@" ;;
esac
in="${GATE_DIR}/in"
cat > "${in}"
if [ -n "${GATE_ON:-}" ] && ! grep -q -- "${GATE_ON}" "${in}"; then
  exec "${REAL_AWK}" "$@" < "${in}"
fi
"${REAL_AWK}" "$@" < "${in}" > "${GATE_DIR}/out"
case "${GATE_FAULT}" in
  exit) cat "${GATE_DIR}/out"; exit 3 ;;
  no-trailer) sed '$d' "${GATE_DIR}/out" ;;
  lost-record) sed -e '1,2d' "${GATE_DIR}/out" ;;
  cut-input) head -n 3 "${in}" | "${REAL_AWK}" "$@" ;;
  cut-line) sed 's/^+.*/+x/' "${GATE_DIR}/out" ;;
  empty) : ;;
  match-nothing) tail -n 1 "${GATE_DIR}/out" ;;
esac
EOF
chmod +x "${awk_shim}/awk"
export GATE_DIR="${awk_shim}"
# gate_fault_case <故障> <GATE_ON>
gate_fault_case() {
  local rc=0
  GATE_FAULT="$1" GATE_ON="$2" PATH="${awk_shim}:${PATH}" LC_ALL="${utf8_locale}" \
    "${HOOK_BASH}" "${SECRET_SCAN}" > "${work_dir}/out" 2>&1 || rc=$?
  if [ "${rc}" -eq 2 ] && ! grep -qF -- "${token}" "${work_dir}/out"; then
    pass "secret-scan: line prefilter fault ($1${2:+, scan only}) is fail-closed"
  else
    fail "secret-scan: line prefilter fault ($1${2:+, scan only}) is fail-closed" "exit ${rc}" "output: $(cat "${work_dir}/out")"
  fi
}
new_repo
stage src/app.txt "GATEMARK
x = ${token}"
# 対照: シムを通しても故障が無ければ検出する（GATE_ON が入力に無い）
gate_rc=0
GATE_FAULT=empty GATE_ON=no-such-mark PATH="${awk_shim}:${PATH}" "${HOOK_BASH}" "${SECRET_SCAN}" > "${work_dir}/out" 2>&1 || gate_rc=$?
expect_rc "secret-scan: line prefilter shim without a fault still detects" 1 "${gate_rc}"
for fault in exit no-trailer lost-record cut-input cut-line empty match-nothing; do
  gate_fault_case "${fault}" GATEMARK
done
# 自己テストの段で前段が何も通さない・落ちる場合も 2
gate_fault_case match-nothing ""
gate_fault_case exit ""

# NUL を含む入力の 2 回目の走査（置換版だけにある目印）と、--tracked --summary の経路でも 2
new_repo
printf 'GATE\0SP\nx = %s\n' "${token}" > nul.txt
git add -- nul.txt
for fault in no-trailer cut-line; do
  gate_fault_case "${fault}" "GATE SP"
done
new_repo
stage src/app.txt "GATEMARK
x = ${token}"
gate_rc=0
GATE_FAULT=lost-record GATE_ON=GATEMARK PATH="${awk_shim}:${PATH}" LC_ALL="${utf8_locale}" \
  "${HOOK_BASH}" "${SECRET_SCAN}" --tracked --summary > "${work_dir}/out" 2>&1 || gate_rc=$?
expect_rc "secret-scan: line prefilter fault with --tracked --summary is fail-closed" 2 "${gate_rc}"
if grep -qxF "secret-scan: line prefilter failed; aborting" "${work_dir}/out" && grep_none "app.txt" "${work_dir}/out"; then
  pass "secret-scan: line prefilter fault with --summary prints the fixed message only"
else
  fail "secret-scan: line prefilter fault with --summary prints the fixed message only" "output: $(cat "${work_dir}/out")"
fi

# 規則だけを変えて前段の写しを直さない複製は、検査不能（2）
# stale_rule_case <名前> <sed の式>
stale_rule_case() {
  local rc=0
  make_detector "stale-$1"
  # 写し（gate_ で始まる側）より前の規則の定義だけを書き換える
  sed -e "1,/^rule_count=/ $2" "${SECRET_SCAN}" > "${det_bin}"
  if cmp -s "${SECRET_SCAN}" "${det_bin}"; then
    fail "secret-scan: a changed rule without the prefilter update ($1) is fail-closed" "the mutation did not apply"
    return 0
  fi
  "${HOOK_BASH}" "${det_bin}" > "${work_dir}/out" 2>&1 || rc=$?
  if [ "${rc}" -eq 2 ] && grep -qxF "secret-scan: line prefilter is out of date with the rules; aborting" "${work_dir}/out"; then
    pass "secret-scan: a changed rule without the prefilter update ($1) is fail-closed"
  else
    fail "secret-scan: a changed rule without the prefilter update ($1) is fail-closed" "exit ${rc}" "output: $(cat "${work_dir}/out")"
  fi
}
new_repo
stale_rule_case added-prefix "s/|AIza\[/|zzz_[0-9]{20}|AIza[/"
stale_rule_case added-word "s/|passphrase|/|passphrase|credential|/"
stale_rule_case nocase-from "s/^nocase_from=5\$/nocase_from=0/"

finish "part 1"
