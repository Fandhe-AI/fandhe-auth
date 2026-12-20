#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 25（TASK-679 1/4・#370・DPOL-33）。
# fetch-advisory-db.sh（`make audit-fetch`）を、通信せずに流す。PATH の先頭の偽の git が、定数の取得先をローカルの上流へ読み替えて実物の git を呼ぶ。
# 偽の cargo-deny・cargo-audit は版だけを答え、ほかの引数で呼ばれたら記録して失敗する。DPOL-33 を確定にしない（ACPT-7）。
# 入口は test-hooks.sh。part の間で状態は引き継がない。期待は緩めない（AUDB-6）。
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

fa_src="${HOOKS_DIR}/../fetch-advisory-db.sh"
fa_cfg="${HOOKS_DIR}/../check-audit-config.sh"
fa_lib="${HOOKS_DIR}/../lib.sh"
fa_url="https://github.com/RustSec/advisory-db.git"
fa_real_git="$(command -v git)"
fa_deny_ver="$(sed -n 's/^VERIFIED_CARGO_DENY_VERSION="\(.*\)"$/\1/p' "${fa_src}")"
fa_audit_ver="$(sed -n 's/^VERIFIED_CARGO_AUDIT_VERSION="\(.*\)"$/\1/p' "${fa_cfg}")"
fa_ci_deny="$(sed -n 's/^  CARGO_DENY_VERSION: "\(.*\)"$/\1/p' "${HOOKS_DIR}/../../.github/workflows/ci.yml")"
fa_dirname="advisory-db-3157b0e258782691"

if [ -n "${fa_deny_ver}" ] && [ "${fa_deny_ver}" = "${fa_ci_deny}" ]; then
  pass "fetch-advisory-db: measured cargo-deny version matches ci.yml"
else
  fail "fetch-advisory-db: measured cargo-deny version matches ci.yml" "script: ${fa_deny_ver}, ci.yml: ${fa_ci_deny}"
fi

fa_seq=0
# fa_commit <dir> <message>: 上流に commit を足す
fa_commit() {
  (cd "$1" && git add -A && git commit -q -m "$2")
}
# fa_fx: 使い捨ての repo 構成・上流・偽の道具を作り、cwd を repo へ移す。上流は fa_up、HOME は fa_home。
fa_fx() {
  fa_seq=$((fa_seq + 1))
  fa_root="${work_dir}/fa-${fa_seq}/repo"
  fa_up="${work_dir}/fa-${fa_seq}/upstream"
  fa_home="${work_dir}/fa-${fa_seq}/home"
  fa_log="${work_dir}/fa-${fa_seq}/git.log"
  fa_tlog="${work_dir}/fa-${fa_seq}/tool.log"
  mkdir -p "${fa_root}/scripts" "${fa_root}/crates/trial-deps/fuzz" "${fa_root}/bin" "${fa_home}" "${fa_up}/crates/x"
  cp "${fa_src}" "${fa_cfg}" "${fa_lib}" "${fa_root}/scripts/"
  : > "${fa_log}"
  : > "${fa_tlog}"
  echo "id = RUSTSEC-2099-0001" > "${fa_up}/crates/x/RUSTSEC-2099-0001.md"
  echo "old" > "${fa_up}/crates/x/old.md"
  (cd "${fa_up}" && git -c init.defaultBranch=main init -q && git add -A && git commit -q -m "chore: first")
  cat > "${fa_root}/bin/git" <<FAKE
#!/bin/bash
printf '%s\n' "\$*" >> "${fa_log}"
args=()
for a in "\$@"; do
  if [ "\$a" = "${fa_url}" ]; then
    [ -z "\${FAKE_GIT_FAIL:-}" ] || exit 1
    a="${fa_up}"
  fi
  args+=("\$a")
done
exec "${fa_real_git}" "\${args[@]}"
FAKE
  cat > "${fa_root}/bin/cargo-deny" <<FAKE
#!/bin/sh
[ "\$1" = "--version" ] && { echo "cargo-deny \${FAKE_DENY_VER}"; exit 0; }
echo "\$*" >> "${fa_tlog}"
exit 1
FAKE
  cat > "${fa_root}/bin/cargo-audit" <<FAKE
#!/bin/sh
[ "\$2" = "--version" ] && { echo "cargo-audit-audit ${fa_audit_ver}"; exit 0; }
echo "\$*" >> "${fa_tlog}"
exit 1
FAKE
  chmod +x "${fa_root}/bin/git" "${fa_root}/bin/cargo-deny" "${fa_root}/bin/cargo-audit"
  printf '[advisories]\nversion = 2\n' > "${fa_root}/deny.toml"
  (cd "${fa_root}" && git -c init.defaultBranch=main init -q && git add -A && git commit -q -m "chore: fixture")
  cd "${fa_root}"
}
# fa_run <名前> <期待の終了コード> [env NAME=VALUE...]: 実行し、出力を ${work_dir}/out へ置く
fa_run() {
  local name="$1" want="$2" rc=0
  shift 2
  env -u CARGO_HOME -u GIT_DIR FAKE_DENY_VER="${fa_deny_ver}" PATH="${fa_root}/bin:${PATH}" HOME="${fa_home}" ${@+"$@"} \
    "${HOOK_BASH}" scripts/fetch-advisory-db.sh > "${work_dir}/out" 2>&1 || rc=$?
  if [ "${rc}" -eq "${want}" ]; then
    pass "fetch-advisory-db: ${name}"
  else
    fail "fetch-advisory-db: ${name}" "exit ${rc} (expected ${want})" "output: $(cat "${work_dir}/out")"
  fi
}
fa_ok() { # <名前> <条件を表すコマンド...>
  local name="$1"
  shift
  if "$@"; then pass "fetch-advisory-db: ${name}"; else fail "fetch-advisory-db: ${name}" "output: $(cat "${work_dir}/out")"; fi
}
fa_has() {
  if grep -qF -- "$2" "${work_dir}/out"; then pass "fetch-advisory-db: $1"; else fail "fetch-advisory-db: $1" "missing: $2" "output: $(cat "${work_dir}/out")"; fi
}
fa_head() { "${fa_real_git}" -C "$1" rev-parse HEAD; }
fa_adb() { printf '%s' "${fa_home}/.cargo/advisory-db"; }
fa_ddb() { printf '%s' "${fa_home}/.cargo/advisory-dbs/${fa_dirname}"; }
# fa_remote_count: 取得元がリモートの URL の git 呼び出しの数
fa_remote_count() { grep -cF -- "${fa_url}" "${fa_log}" || true; }
fa_tools_unused() { [ ! -s "${fa_tlog}" ]; }
# fa_old_dbs: 古い 2 つの DB（上流の最初の commit）を置く
fa_old_dbs() {
  mkdir -p "${fa_home}/.cargo/advisory-dbs"
  "${fa_real_git}" clone -q "${fa_up}" "$(fa_adb)"
  "${fa_real_git}" clone -q "${fa_up}" "$(fa_ddb)"
}
# fa_advance_upstream: 上流で old.md を改名し、新しい advisory を足す
fa_advance_upstream() {
  (cd "${fa_up}" && git mv crates/x/old.md crates/x/new.md && echo "id = RUSTSEC-2099-0002" > crates/x/RUSTSEC-2099-0002.md)
  fa_commit "${fa_up}" "chore: second"
}

# 1: DB が無い場合
fa_fx
fa_run "no DB: first fetch exits 0" 0
fa_ok "no DB: remote fetch happens exactly once" test "$(fa_remote_count)" = "1"
fa_ok "no DB: the second DB is filled from a local path (no extra remote use)" grep -qF -- "clone -q --branch main $(fa_adb) $(fa_ddb)" "${fa_log}"
fa_ok "no DB: both HEADs equal upstream" test "$(fa_head "$(fa_adb)")" = "$(fa_head "${fa_up}")" -a "$(fa_head "$(fa_ddb)")" = "$(fa_head "${fa_up}")"
fa_ok "no DB: second DB origin is the GitHub URL" test "$("${fa_real_git}" -C "$(fa_ddb)" remote get-url origin)" = "https://github.com/RustSec/advisory-db"
fa_ok "no DB: cargo-deny and cargo-audit are not asked to fetch or audit" fa_tools_unused
fa_has "record: remote fetches line" "fetch-advisory-db: remote fetches: 1"
fa_has "record: commit line" "fetch-advisory-db: commit: $(fa_head "${fa_up}")"
fa_has "record: result line" "fetch-advisory-db: result: ok"
fa_ok "output has no absolute path" test -z "$(grep -F -- "${work_dir}" "${work_dir}/out" || true)"

# 2: 古い DB（上流で改名・削除されたファイルが残らない）
fa_fx
fa_old_dbs
fa_advance_upstream
fa_run "stale DBs: fetch exits 0" 0
fa_ok "stale DBs: remote fetch happens exactly once" test "$(fa_remote_count)" = "1"
fa_ok "stale DBs: both HEADs equal upstream" test "$(fa_head "$(fa_adb)")" = "$(fa_head "${fa_up}")" -a "$(fa_head "$(fa_ddb)")" = "$(fa_head "${fa_up}")"
fa_ok "stale DBs: renamed file leaves nothing behind" test ! -e "$(fa_adb)/crates/x/old.md" -a ! -e "$(fa_ddb)/crates/x/old.md"
fa_ok "stale DBs: no changes in the work trees" test -z "$("${fa_real_git}" -C "$(fa_adb)" status --porcelain --ignored)$("${fa_real_git}" -C "$(fa_ddb)" status --porcelain --ignored)"
fa_ok "stale DBs: tools are not used" fa_tools_unused

# 3: 取得の失敗（HEAD が動かず、成功の行が無い）
fa_fx
fa_old_dbs
before="$(fa_head "$(fa_adb)")"
fa_advance_upstream
fa_run "remote failure exits 2" 2 FAKE_GIT_FAIL=1
fa_ok "remote failure: HEADs do not move" test "$(fa_head "$(fa_adb)")" = "${before}" -a "$(fa_head "$(fa_ddb)")" = "${before}"
fa_ok "remote failure: no retry (one attempt)" test "$(fa_remote_count)" = "1"
fa_ok "remote failure: no success line" test -z "$(grep -F 'fetch-advisory-db: result: ok' "${work_dir}/out" || true)"

# 4: 2 で止まる形
fa_fx
fa_old_dbs
echo "x" > "$(fa_adb)/stray.md"
fa_run "changed first DB exits 2" 2
fa_ok "changed first DB: stopped before any remote use" test "$(fa_remote_count)" = "0"
fa_ok "changed first DB: untracked file is kept" test -e "$(fa_adb)/stray.md"

fa_fx
fa_old_dbs
echo "x" > "$(fa_ddb)/stray.md"
fa_run "changed second DB exits 2" 2
fa_ok "changed second DB: stopped before any remote use" test "$(fa_remote_count)" = "0"

fa_fx
fa_old_dbs
(cd "$(fa_adb)" && echo "local" > crates/x/local.md && git add -A && git -c user.name=t -c user.email=t@example.invalid commit -q -m "chore: diverge")
fa_advance_upstream
fa_run "DB that cannot fast-forward exits 2" 2
fa_ok "non fast-forward: local commit is kept" test -e "$(fa_adb)/crates/x/local.md"

fa_fx
mkdir -p "$(fa_adb)"
echo "x" > "$(fa_adb)/file"
fa_run "DB that is not a git work tree exits 2" 2
fa_ok "not a work tree: stopped before any remote use" test "$(fa_remote_count)" = "0"

fa_fx
fa_old_dbs
fa_advance_upstream
fa_run "cargo-deny version differs exits 2" 2 FAKE_DENY_VER=0.0.1
fa_ok "version differs: stopped before any remote use" test "$(fa_remote_count)" = "0"

fa_fx
printf '[advisories]\ndb-path = "x"\n' > deny.toml
fa_run "deny.toml with db-path exits 2" 2
fa_fx
printf '[advisories]\ndb-urls = ["https://example.invalid/x"]\n' > deny.toml
fa_run "deny.toml with db-urls exits 2" 2
fa_ok "deny.toml db-urls: stopped before any remote use" test "$(fa_remote_count)" = "0"

fa_fx
fa_run "CARGO_HOME set exits 2" 2 CARGO_HOME="${fa_home}/.cargo"
fa_ok "CARGO_HOME set: stopped before any remote use" test "$(fa_remote_count)" = "0"

fa_fx
rc=0
env -u CARGO_HOME FAKE_DENY_VER="${fa_deny_ver}" PATH="${fa_root}/bin:${PATH}" HOME="${fa_home}" "${HOOK_BASH}" scripts/fetch-advisory-db.sh extra > "${work_dir}/out" 2>&1 || rc=$?
if [ "${rc}" -eq 2 ]; then pass "fetch-advisory-db: argument is rejected"; else fail "fetch-advisory-db: argument is rejected" "exit ${rc}"; fi

fa_fx
rm "${fa_root}/bin/cargo-deny"
fa_run "missing required command exits 2" 2 PATH="${fa_root}/bin:/nonexistent"

# 5: 1 で止まる形（承認していない audit.toml。通信の前）
fa_fx
mkdir -p .cargo
printf '[advisories]\nignore = ["RUSTSEC-2099-0001"]\n' > .cargo/audit.toml
fa_run "unapproved audit.toml exits 1" 1
fa_ok "audit.toml: stopped before any remote use" test "$(fa_remote_count)" = "0"

# 6: 隔離（継いだ GIT_DIR・利用者の insteadOf に影響されない）
fa_fx
printf '[url "https://example.invalid/"]\n\tinsteadOf = %s\n' "${fa_url}" > "${work_dir}/gitconfig-evil"
rc=0
env -u CARGO_HOME GIT_DIR="${work_dir}/nonexistent" GIT_CONFIG_GLOBAL="${work_dir}/gitconfig-evil" FAKE_DENY_VER="${fa_deny_ver}" PATH="${fa_root}/bin:${PATH}" HOME="${fa_home}" \
  "${HOOK_BASH}" scripts/fetch-advisory-db.sh > "${work_dir}/out" 2>&1 || rc=$?
if [ "${rc}" -eq 0 ]; then pass "fetch-advisory-db: inherited GIT_DIR and insteadOf do not matter"; else fail "fetch-advisory-db: inherited GIT_DIR and insteadOf do not matter" "exit ${rc}" "output: $(cat "${work_dir}/out")"; fi

finish "part 25"
