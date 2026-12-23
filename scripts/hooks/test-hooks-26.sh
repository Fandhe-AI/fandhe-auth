#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 26（TASK-671 2/4・DPOL-20）。
# check-deny-expiry.sh（`make deny-expiry`）を、使い捨ての repo と偽の date で流す。DPOL-20 を確定にしない（ACPT-7）。
# 入口は test-hooks.sh。part の間で状態は引き継がない。期待は緩めない（AUDB-6）。
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

de_src="${HOOKS_DIR}/../check-deny-expiry.sh"
de_lib="${HOOKS_DIR}/../lib.sh"
de_lic="${HOOKS_DIR}/../check-license-exceptions.sh"
de_real_deny="${HOOKS_DIR}/../../deny.toml"
de_seq=0
de_ap='# 承認の根拠: 利用者の決定（2026-12-19。D-2099-01-01-1 の (3)(a)）。'
de_block='# 理由: x
# 期限: 2027-06-12 見直し
# 承認の根拠: 利用者の決定（2026-12-19。D-2099-01-01-1 の (3)(a)）。
[[licenses.exceptions]]
crate = "a@=1.0.0"
allow = ["MIT"]'

# de_fx: 使い捨ての repo（scripts と偽の date）を作り、cwd を repo へ移す
de_fx() {
  de_seq=$((de_seq + 1))
  de_root="${work_dir}/de-${de_seq}"
  mkdir -p "${de_root}/scripts" "${de_root}/bin"
  cp "${de_src}" "${de_lib}" "${de_root}/scripts/"
  # shellcheck disable=SC2016 # 偽の date の本文は展開しない
  printf '#!/bin/sh\nprintf "%%s\\n" "${FAKE_DATE}"\n' > "${de_root}/bin/date"
  chmod +x "${de_root}/bin/date"
  cd "${de_root}"
}
# de_run <名前> <期待の終了コード> <日付> [引数...]
de_run() {
  local name="$1" want="$2" day="$3" rc=0
  shift 3
  env PATH="${de_root}/bin:${PATH}" FAKE_DATE="${day}" "${HOOK_BASH}" scripts/check-deny-expiry.sh ${@+"$@"} > "${work_dir}/out" 2> "${work_dir}/err" || rc=$?
  if [ "${rc}" -eq "${want}" ]; then
    pass "check-deny-expiry: ${name}"
  else
    fail "check-deny-expiry: ${name}" "exit ${rc} (expected ${want})" "stdout: $(cat "${work_dir}/out")" "stderr: $(cat "${work_dir}/err")"
  fi
}
de_has() { # <名前> <語>
  if grep -qF -- "$2" "${work_dir}/out" "${work_dir}/err"; then pass "check-deny-expiry: $1"; else fail "check-deny-expiry: $1" "missing: $2" "stdout: $(cat "${work_dir}/out")"; fi
}
de_toml() { printf '%s\n' "$1" > "${de_root}/deny.toml"; }

# 合格・境界
de_fx
de_toml "[licenses]
allow = []
${de_block}"
de_run "pass before the deadline" 0 2027-01-01
de_run "deadline day itself passes" 0 2027-06-12
de_run "the day after is X1" 1 2027-06-13
de_has "X1 line" "violation: X1 licenses.exceptions#1"
if grep -Eq 'a@=1.0.0|/' "${work_dir}/out"; then fail "check-deny-expiry: output has no crate name or path" "$(cat "${work_dir}/out")"; else pass "check-deny-expiry: output has no crate name or path"; fi
de_run "arguments are rejected" 2 2027-01-01 extra
de_run "bad date output is unusable" 2 "not-a-date"
de_run "impossible date output is unusable" 2 2027-02-30

# 例外 0 件
de_fx
de_toml '[advisories]
ignore = []'
de_run "zero exceptions pass" 0 2099-01-01

# X2・X3・X4
de_fx
de_toml '[licenses]
[[licenses.exceptions]]
crate = "a@=1.0.0"
allow = ["MIT"]'
de_run "X2 no block at all" 1 2027-01-01
de_has "X2 line" "violation: X2 licenses.exceptions#1"
de_toml '[licenses]
# 理由: x
[[licenses.exceptions]]
crate = "a@=1.0.0"
allow = ["MIT"]'
de_run "X2 block without a deadline heading" 1 2027-01-01
de_toml '[licenses]
# 期限: 2027-06-12。
[[licenses.exceptions]]
crate = "a@=1.0.0"
allow = ["MIT"]'
de_run "X3 punctuation right after the date" 1 2027-01-01
de_has "X3 line" "violation: X3 licenses.exceptions#1"
de_toml '[licenses]
# 期限: 2027-02-30 x
[[licenses.exceptions]]
crate = "a@=1.0.0"
allow = ["MIT"]'
de_run "X3 impossible calendar date" 1 2027-01-01
de_toml '[licenses]
# 期限: 2027-06-12
# 期限: 2027-06-12
[[licenses.exceptions]]
crate = "a@=1.0.0"
allow = ["MIT"]'
de_run "X3 two deadline headings" 1 2027-01-01
de_toml '# 期限: 2027-06-12

[licenses]
allow = []'
de_run "X4 stray deadline heading" 1 2027-01-01
de_has "X4 line" "violation: X4 line#1"

# 承認の根拠の行（TASK-671 4/4）: A1・A2・A3。出力に役割・決定 ID を出さない
de_ex='[[licenses.exceptions]]
crate = "a@=1.0.0"
allow = ["MIT"]'
de_head='# 期限: 2027-06-12 x'
de_toml "[licenses]
${de_head}
${de_ex}"
de_run "A1 no approval heading" 1 2027-01-01
de_has "A1 line" "violation: A1 licenses.exceptions#1"
de_toml "[licenses]
${de_head}
${de_ap}
${de_ex}"
de_run "approval heading with a trailing period passes" 0 2027-01-01
de_toml "[licenses]
${de_head}
${de_ap%。}
${de_ex}"
de_run "approval heading without a trailing period passes" 0 2027-01-01
de_toml "[licenses]
${de_head}
${de_ap//利用者の決定/利用者が指名した人の決定}
${de_ex}"
de_run "designated person role passes" 0 2027-01-01
de_toml "[licenses]
${de_head}
${de_ap//利用者の決定/Claudeの決定}
${de_ex}"
de_run "A2 automated role" 1 2027-01-01
de_has "A2 line" "violation: A2 licenses.exceptions#1"
if grep -Eq 'Claude|D-2099|利用者' "${work_dir}/out"; then fail "check-deny-expiry: A2 output has no role or decision id" "$(cat "${work_dir}/out")"; else pass "check-deny-expiry: A2 output has no role or decision id"; fi
de_toml "[licenses]
${de_head}
${de_ap//D-2099-01-01-1/}
${de_ex}"
de_run "A2 missing decision id" 1 2027-01-01
de_toml "[licenses]
${de_head}
${de_ap//2026-12-19/2027-01-02}
${de_ex}"
de_run "A2 future approval date" 1 2027-01-01
de_toml "[licenses]
${de_head}
${de_ap}
${de_ap}
${de_ex}"
de_run "A2 two approval headings" 1 2027-01-01
de_toml "# 承認の根拠: 利用者の決定（2026-12-19。D-2099-01-01-1 の (3)）

[licenses]
allow = []"
de_run "A3 stray approval heading" 1 2027-01-01
de_has "A3 line" "violation: A3 line#1"

# 配列の区分
de_toml "[advisories]
ignore = [
  # 期限: 2027-06-12
  ${de_ap}
  \"RUSTSEC-2099-0001\",
  # 期限: 2027-01-01
  ${de_ap}
  { id = \"RUSTSEC-2099-0002\" },
]"
de_run "array form passes before the earliest deadline" 0 2026-12-31
de_run "array form: the second element is X1" 1 2027-01-02
de_has "array X1 line" "violation: X1 advisories.ignore#2"
de_toml '[bans]
skip = [
  { crate = "a@=1.0.0" },
]'
de_run "bans.skip element without a block is X2" 1 2027-01-01
de_has "bans.skip X2 line" "violation: X2 bans.skip#1"

# 検査不能（2）
de_toml '[advisories]
ignore = [ { id = "A" }, { id = "B" } ]'
de_run "two elements on one line are unusable" 2 2027-01-01
de_toml '[licenses]
exceptions = [ { crate = "a@=1.0.0", allow = ["MIT"] } ]'
de_run "inline exceptions are unusable" 2 2027-01-01
de_toml '[advisories'
de_run "TOML error is unusable" 2 2027-01-01
rm -f "${de_root}/deny.toml"
de_run "missing deny.toml is unusable" 2 2027-01-01
printf '[advisories]\n' > "${de_root}/real.toml"
ln -s real.toml "${de_root}/deny.toml"
de_run "symlinked deny.toml is unusable" 2 2027-01-01
rm -f "${de_root}/deny.toml"
printf '[advisories]\nignore = []\n# \377\n' > "${de_root}/deny.toml"
de_run "invalid UTF-8 is unusable" 2 2027-01-01

# X5: 別の例外のファイル
for nm in deny.exceptions.toml .deny.exceptions.toml .cargo/deny.exceptions.toml; do
  for dd in . crates crates/trial-deps crates/trial-deps/fuzz; do
    de_fx
    de_toml '[advisories]
ignore = []'
    mkdir -p "${de_root}/${dd}/$(dirname "${nm}")"
    : > "${de_root}/${dd}/${nm}"
    de_run "X5 ${nm} in ${dd}" 1 2027-01-01
    want="${dd}/${nm}"
    [ "${dd}" = "." ] && want="${nm}"
    de_has "X5 line for ${nm} in ${dd}" "violation: X5 ${want}"
  done
done

# X5 の名前の一覧は check-license-exceptions.sh の E1 と同じ
for nm in deny.exceptions.toml .deny.exceptions.toml .cargo/deny.exceptions.toml; do
  if grep -qF -- "${nm}" "${de_lic}" && grep -qF -- "\"${nm}\"" "${de_src}"; then
    pass "check-deny-expiry: X5 name list matches check-license-exceptions.sh (${nm})"
  else
    fail "check-deny-expiry: X5 name list matches check-license-exceptions.sh (${nm})"
  fi
done

# 実物の deny.toml の写しは、期限の日まで合格・翌日から X1
de_fx
cp "${de_real_deny}" "${de_root}/deny.toml"
de_run "real deny.toml passes on its deadline day" 0 2027-06-12
de_run "real deny.toml fails the day after" 1 2027-06-13

# ---- check-deny-settings.sh（`make deny-settings`。#7500） ----
ds_src="${HOOKS_DIR}/../check-deny-settings.sh"
ds_fx() {
  de_fx
  cp "${ds_src}" "${de_root}/scripts/"
  cp "${de_real_deny}" "${de_root}/deny.toml"
}
ds_run() { # <名前> <期待の終了コード> [引数...]
  local name="$1" want="$2" rc=0
  shift 2
  "${HOOK_BASH}" scripts/check-deny-settings.sh ${@+"$@"} > "${work_dir}/out" 2> "${work_dir}/err" || rc=$?
  if [ "${rc}" -eq "${want}" ]; then
    pass "check-deny-settings: ${name}"
  else
    fail "check-deny-settings: ${name}" "exit ${rc} (expected ${want})" "stdout: $(cat "${work_dir}/out")" "stderr: $(cat "${work_dir}/err")"
  fi
}
ds_edit() { # <sed の式>
  sed "$1" "${de_real_deny}" > "${de_root}/deny.toml"
}

ds_fx
ds_run "the deny.toml of this repo passes" 0
ds_run "arguments are rejected" 2 extra
# repo の deny.toml を 1 か所だけ緩め、期待する規則の行が出ることまで見る（編集の失敗で空になった deny.toml の 1 を合格にしない）
ds_rule() { # <名前> <期待する規則の行の一部>
  ds_run "relaxation is rejected: $1" 1
  if grep -qF -- "deny-settings: violation: $2" "${work_dir}/out"; then
    pass "check-deny-settings: rule line: $1"
  else
    fail "check-deny-settings: rule line: $1" "missing: $2" "stdout: $(cat "${work_dir}/out")"
  fi
}
ds_sub() { # <名前> <規則> <sed の式>
  ds_edit "$3"
  ds_rule "$1" "$2"
}
# 行の追加は sed の置換の改行が BSD と GNU で違うため awk で行う
ds_add() { # <名前> <規則> <この行の直後> <足す行>
  awk -v at="$3" -v add="$4" '{ print } $0 == at { print add }' "${de_real_deny}" > "${de_root}/deny.toml"
  ds_rule "$1" "$2"
}
ds_w='wildcards = "deny"'
ds_sub "ignore added" "V3 advisories.ignore count=1" 's/^ignore = \[\]$/ignore = ["RUSTSEC-2099-0001"]/'
ds_add "skip added" "V4 bans.skip" "${ds_w}" 'skip = ["a@1.0.0"]'
ds_add "skip-tree added" "V4 bans.skip-tree" "${ds_w}" 'skip-tree = ["a"]'
ds_sub "yanked" "V1 advisories.yanked" 's/^yanked = "deny"$/yanked = "warn"/'
ds_sub "unmaintained" "V1 advisories.unmaintained" 's/^unmaintained = "all"$/unmaintained = "none"/'
ds_sub "unsound" "V1 advisories.unsound" 's/^unsound = "all"$/unsound = "none"/'
ds_sub "unknown-git" "V1 sources.unknown-git" 's/^unknown-git = "deny"$/unknown-git = "allow"/'
ds_sub "unknown-registry" "V1 sources.unknown-registry" 's/^unknown-registry = "deny"$/unknown-registry = "allow"/'
ds_sub "wildcards" "V1 bans.wildcards" 's/^wildcards = "deny"$/wildcards = "allow"/'
ds_sub "confidence" "V1 licenses.confidence-threshold" 's/^confidence-threshold = 0.8$/confidence-threshold = 0.1/'
ds_sub "allow-git" "V1 sources.allow-git" 's|^allow-git = \[\]$|allow-git = ["https://example.invalid/x"]|'
ds_add "allow-wildcard-paths" "V2 count=1" "${ds_w}" 'allow-wildcard-paths = true'
ds_add "graph exclude" "V2 count=1" 'all-features = true' 'exclude = ["x"]'
ds_sub "missing value" "V1 advisories.yanked" '/^yanked = "deny"$/d'
ds_add "unknown key" "V2 count=1" "${ds_w}" 'secret-crate-name = true'
if grep -qF -e secret-crate-name -e "${de_root}" "${work_dir}/out" "${work_dir}/err"; then
  fail "check-deny-settings: output has no name from deny.toml or path" "$(cat "${work_dir}/out")"
else
  pass "check-deny-settings: output has no name from deny.toml or path"
fi
printf '[advisories\n' > "${de_root}/deny.toml"
ds_run "broken TOML is unusable" 2
rm -f "${de_root}/deny.toml"
ds_run "missing deny.toml is unusable" 2
cp "${de_real_deny}" "${de_root}/real.toml"
ln -s real.toml "${de_root}/deny.toml"
ds_run "symlinked deny.toml is unusable" 2

finish "part 26"
