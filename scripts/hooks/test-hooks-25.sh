#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 25（TASK-679 1/4・#370・2/4・#371・4/4・#373・DPOL-33）。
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
fa_ok "record: fetched-at line is UTC ISO8601" grep -Eq '^fetch-advisory-db: fetched at \(UTC\): [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$' "${work_dir}/out"
fa_ok "record: commit line is 40 hex" grep -Eq '^fetch-advisory-db: commit: [0-9a-f]{40}$' "${work_dir}/out"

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

# ---- 2/4（#371）: run-dependency-audit.sh（`make audit-run`）。偽の道具が argv と cwd を記録し、用意した JSON を返す ----
ra_src="${HOOKS_DIR}/../run-dependency-audit.sh"
ra_deny_ver="$(sed -n 's/^VERIFIED_CARGO_DENY_VERSION="\(.*\)"$/\1/p' "${ra_src}")"
ra_dirname="$(sed -n 's/^DENY_DB_DIRNAME="\(.*\)"$/\1/p' "${ra_src}")"
ra_dirs="$(sed -n 's/^RUN_DIRS=(\(.*\))$/\1/p' "${ra_src}")"
cfg_dirs="$(sed -n 's/^AUDIT_RUN_DIRS=(\(.*\))$/\1/p' "${fa_cfg}")"
fa_ok "run-dependency-audit: cargo-deny version matches fetch-advisory-db.sh" test -n "${ra_deny_ver}" -a "${ra_deny_ver}" = "${fa_deny_ver}"
ra_audit_ver="$(sed -n 's/^VERIFIED_CARGO_AUDIT_VERSION="\(.*\)"$/\1/p' "${ra_src}")"
fa_ok "run-dependency-audit: cargo-audit version matches check-audit-config.sh" test -n "${ra_audit_ver}" -a "${ra_audit_ver}" = "${fa_audit_ver}"
fa_ok "run-dependency-audit: db directory name matches" test "${ra_dirname}" = "${fa_dirname}"
fa_ok "run-dependency-audit: run dirs match check-audit-config.sh" test -n "${ra_dirs}" -a "${ra_dirs}" = "${cfg_dirs}"

# ra_base_deny: repo の deny.toml からコメントと licenses の例外を除いた見本（期限の日付で将来落ちないようにする）
ra_base_deny() {
  awk '/^[[:space:]]*#/ { next } /^\[\[licenses\.exceptions\]\]/ { skip = 1; next } /^\[/ { skip = 0 } !skip' "${HOOKS_DIR}/../../deny.toml"
}
ra_fx() {
  fa_fx
  cp "${ra_src}" "${HOOKS_DIR}/../check-deny-expiry.sh" "${HOOKS_DIR}/../check-deny-settings.sh" scripts/
  ra_base_deny > deny.toml
  # 例外の前提の検査はスタブ（見本の manifest は本物の cargo metadata を通らない）
  # shellcheck disable=SC2016 # スタブの中で展開させる
  printf '#!/bin/sh\nexit "${FAKE_BASIS_RC:-0}"\n' > scripts/check-license-exceptions.sh
  chmod +x scripts/check-license-exceptions.sh
  mkdir -p "${fa_root}/crates/trial-deps/fuzz"
  for d in . crates/trial-deps/fuzz; do
    printf '[package]\nname = "x"\n' > "${d}/Cargo.toml"
    printf 'version = 4\n' > "${d}/Cargo.lock"
  done
  fa_old_dbs
  cat > "${fa_root}/bin/cargo-deny" <<FAKE
#!/bin/sh
[ "\$1" = "--version" ] && { echo "cargo-deny \${FAKE_DENY_VER}"; exit 0; }
for last; do :; done
echo "deny|\$(basename "\$(pwd)")|\$*" >> "${fa_tlog}"
[ -z "\${FAKE_DENY_HOOK:-}" ] || sh -c "\$FAKE_DENY_HOOK"
if [ -n "\${FAKE_DENY_INDEX:-}" ] && [ "\$last" = advisories ]; then
  if [ "\$FAKE_DENY_INDEX" = index-failure ]; then
    echo '{"fields":{"severity":"warning","code":"index-failure"},"type":"diagnostic"}' >&2
    echo '{"fields":{"advisories":{"errors":0}},"type":"summary"}' >&2
    exit 0
  fi
  echo "{\"fields\":{\"severity\":\"error\",\"code\":\"\$FAKE_DENY_INDEX\"},\"type\":\"diagnostic\"}" >&2
  echo '{"fields":{"advisories":{"errors":1}},"type":"summary"}' >&2
  exit 1
fi
if [ "\${FAKE_DENY_FAIL:-}" = "\$last" ]; then
  echo '{"fields":{"severity":"error","code":"vulnerability","advisory":{"id":"RUSTSEC-2099-0001"}},"type":"diagnostic"}' >&2
  echo '{"fields":{"advisories":{"errors":1}},"type":"summary"}' >&2
  exit 1
fi
[ -z "\${FAKE_DENY_BROKEN:-}" ] || exit 2
[ -z "\${FAKE_DENY_LIAR:-}" ] || echo '{"fields":{"severity":"error","code":"x"},"type":"diagnostic"}' >&2
[ -z "\${FAKE_DENY_SUMERR:-}" ] || { echo '{"fields":{"advisories":{"errors":1}},"type":"summary"}' >&2; exit 0; }
echo '{"fields":{"advisories":{"errors":0}},"type":"summary"}' >&2
exit 0
FAKE
  cat > "${fa_root}/bin/cargo-audit" <<FAKE
#!/bin/sh
[ "\$2" = "--version" ] && { echo "cargo-audit-audit \${FAKE_AUDIT_VER:-${fa_audit_ver}}"; exit 0; }
echo "audit|\$(basename "\$(pwd)")|\$*" >> "${fa_tlog}"
[ -z "\${FAKE_AUDIT_HOOK:-}" ] || [ "\$(basename "\$(pwd)")" != fuzz ] || sh -c "\$FAKE_AUDIT_HOOK"
[ -z "\${FAKE_AUDIT_STDERR:-}" ] || printf '%b\\n' "\$FAKE_AUDIT_STDERR" >&2
if [ -n "\${FAKE_AUDIT_VULN:-}" ]; then
  echo '{"vulnerabilities":{"count":1,"list":[{"advisory":{"id":"RUSTSEC-2099-0001"}}]},"warnings":{}}'
  exit 1
fi
if [ -n "\${FAKE_AUDIT_WARN:-}" ]; then
  echo '{"vulnerabilities":{"found":false,"count":0,"list":[]},"warnings":{"unmaintained":[{"kind":"unmaintained"}]}}'
  exit 0
fi
if [ -n "\${FAKE_AUDIT_WARN_OBJ:-}" ]; then
  echo '{"vulnerabilities":{"found":false,"count":0,"list":[]},"warnings":{"unmaintained":{"count":1,"list":[{"kind":"unmaintained"}]}}}'
  exit 0
fi
if [ -n "\${FAKE_AUDIT_WARN_BAD:-}" ]; then
  echo '{"vulnerabilities":{"found":false,"count":0,"list":[]},"warnings":{"unmaintained":5}}'
  exit 0
fi
echo '{"vulnerabilities":{"found":false,"count":0,"list":[]},"warnings":{}}'
exit 0
FAKE
  chmod +x "${fa_root}/bin/cargo-deny" "${fa_root}/bin/cargo-audit"
}
ra_run() { # <名前> <期待の終了コード> [env NAME=VALUE...]
  local name="$1" want="$2" rc=0
  shift 2
  : > "${fa_tlog}"
  env -u CARGO_HOME -u GIT_DIR FAKE_DENY_VER="${fa_deny_ver}" PATH="${fa_root}/bin:${PATH}" HOME="${fa_home}" ${@+"$@"} \
    "${HOOK_BASH}" scripts/run-dependency-audit.sh > "${work_dir}/out" 2>&1 || rc=$?
  if [ "${rc}" -eq "${want}" ]; then pass "run-dependency-audit: ${name}"; else fail "run-dependency-audit: ${name}" "exit ${rc} (expected ${want})" "output: $(cat "${work_dir}/out")"; fi
}
ra_count() { grep -c -- "$1" "${fa_tlog}" || true; }

# 合格の形
ra_fx
ra_run "all pass exits 0" 0
fa_ok "pass: 10 tool runs (8 deny + 2 audit)" test "$(ra_count '.')" = "10"
fa_ok "pass: every cargo-deny run has --locked and --disable-fetch and the strict deny.toml" test "$(grep -c '^deny|.*--locked .*--config .*/deny.toml --disable-fetch ' "${fa_tlog}")" = "8"
fa_ok "pass: 4 checks in each of 2 dirs" test "$(grep -c '^deny|repo|' "${fa_tlog}")" = "4" -a "$(grep -c '^deny|fuzz|' "${fa_tlog}")" = "4"
fa_ok "pass: every cargo-audit run is exactly audit --no-fetch --file Cargo.lock --json" test "$(grep -c '^audit|.*|audit --no-fetch --file Cargo.lock --json$' "${fa_tlog}")" = "2"
fa_ok "pass: cargo-audit runs in each run dir" test "$(ra_count '^audit|repo|')" = "1" -a "$(ra_count '^audit|fuzz|')" = "1"
fa_ok "pass: no fetch subcommand" test "$(ra_count 'deny|.*|fetch')" = "0" -a "$(ra_count '^deny|[^|]*|fetch')" = "0"
fa_ok "pass: no git network use" test -z "$(grep -E 'fetch|clone|pull' "${fa_log}" || true)"
fa_has "record: result ok" "audit-run: result: ok"
fa_has "record: db commit" "audit-run: db commit: $(fa_head "$(fa_adb)")"
fa_ok "record: audit-run db commit matches a 40 hex commit" grep -Eq '^audit-run: db commit: [0-9a-f]{40}$' "${work_dir}/out"
fa_ok "record: stage line is no-fetch" grep -qxF 'audit-run: stage: no-fetch' "${work_dir}/out"
fa_ok "output has no absolute path" test -z "$(grep -F -- "${work_dir}" "${work_dir}/out" || true)"
fa_ok "invariant: unchanged line on a pass" grep -qxF 'audit-run: invariant: unchanged' "${work_dir}/out"
fa_ok "output has no 64 hex hash" test -z "$(grep -E '[0-9a-f]{64}' "${work_dir}/out" || true)"

# 1 の形（残りの実行は全部流れる）
ra_fx
ra_run "cargo-deny finding exits 1" 1 FAKE_DENY_FAIL=bans
fa_ok "deny finding: all 10 runs still happen" test "$(ra_count '.')" = "10"
fa_has "deny finding: advisory id shown" "advisories: RUSTSEC-2099-0001"
fa_has "deny finding: result findings" "audit-run: result: findings"
ra_fx
ra_run "cargo-audit vulnerability exits 1" 1 FAKE_AUDIT_VULN=1
fa_ok "audit finding: all 10 runs still happen" test "$(ra_count '.')" = "10"
fa_has "audit finding: id shown" "vulnerabilities 1"
ra_fx
ra_run "cargo-audit warnings (kind arrays) exits 0" 0 FAKE_AUDIT_WARN=1
fa_has "audit warnings: counted" "warnings 1"
ra_fx
ra_run "cargo-audit warnings (count/list objects) exits 0" 0 FAKE_AUDIT_WARN_OBJ=1
fa_has "audit warnings object: counted" "warnings 1"
ra_fx
ra_run "cargo-audit unreadable warnings exits 2" 2 FAKE_AUDIT_WARN_BAD=1

# 2 の形（読めない・食い違い）
ra_fx
ra_run "nonzero without readable errors exits 2" 2 FAKE_DENY_BROKEN=1
ra_fx
ra_run "zero exit with errors in output exits 2" 2 FAKE_DENY_LIAR=1
ra_run "summary errors without diagnostics exits 2" 2 FAKE_DENY_SUMERR=1

# 事前の条件の失敗は、道具を 1 度も起動せずに 2
ra_pre() { # <名前>
  ra_run "$1 exits 2" 2 ${2+"$2"}
  fa_ok "$1: no tool run" test ! -s "${fa_tlog}"
}
ra_fx
ra_pre "cargo-deny version differs" FAKE_DENY_VER=0.0.1
ra_fx
ra_pre "cargo-audit version differs" FAKE_AUDIT_VER=0.0.1
ra_fx
printf '[advisories]\ndb-path = "x"\n' > deny.toml
ra_pre "deny.toml with db-path"
ra_fx
rm -rf "$(fa_adb)"
ra_pre "missing DB"
ra_fx
echo x > "$(fa_ddb)/stray.md"
ra_pre "changed DB"
ra_fx
(cd "$(fa_ddb)" && echo y > crates/x/y.md && git add -A && git -c user.name=t -c user.email=t@example.invalid commit -q -m "chore: diverge")
ra_pre "DB HEADs differ"
ra_fx
rm Cargo.lock
ra_pre "missing Cargo.lock"
ra_fx
rm crates/trial-deps/fuzz/Cargo.lock
ln -s ../../../Cargo.lock crates/trial-deps/fuzz/Cargo.lock
ra_pre "Cargo.lock is a symlink"
ra_fx
ra_pre "CARGO_HOME set" CARGO_HOME="${fa_home}/.cargo"
ra_fx
rc=0
env -u CARGO_HOME FAKE_DENY_VER="${fa_deny_ver}" PATH="${fa_root}/bin:${PATH}" HOME="${fa_home}" "${HOOK_BASH}" scripts/run-dependency-audit.sh extra > "${work_dir}/out" 2>&1 || rc=$?
if [ "${rc}" -eq 2 ]; then pass "run-dependency-audit: argument is rejected"; else fail "run-dependency-audit: argument is rejected" "exit ${rc}"; fi

# 1 で止まる形: 承認していない audit.toml なら道具を起動しない
ra_fx
mkdir -p .cargo
printf '[advisories]\nignore = ["RUSTSEC-2099-0001"]\n' > .cargo/audit.toml
ra_run "unapproved audit.toml exits 1 (stopped by the guard)" 1
fa_ok "audit.toml: no tool run" test ! -s "${fa_tlog}"

# 4/4（#373）: 実行の前後の不変の確認。変化は最後の cargo-audit の実行（fuzz）の中で起こす（途中の ガードに捕まらない形）
ra_inv() { # <名前> <期待の終了コード> <changed に含まれる語> [env...]
  local name="$1" want="$2" word="$3"
  shift 3
  ra_run "invariant: ${name} exits ${want}" "${want}" ${@+"$@"}
  fa_has "invariant ${name}: changed line" "audit-run: invariant: changed (${word}"
  fa_has "invariant ${name}: result error" "audit-run: result: error"
  fa_ok "invariant ${name}: all 10 runs happened" test "$(ra_count '.')" = "10"
}
ra_fx
ra_inv "fuzz Cargo.lock appended" 2 "<root>/crates/trial-deps/fuzz/Cargo.lock" FAKE_AUDIT_HOOK='echo x >> Cargo.lock'
fa_ok "invariant: output has no absolute path or hash" test -z "$(grep -E -- "${work_dir}|[0-9a-f]{64}" "${work_dir}/out" || true)"
ra_fx
ra_inv "root Cargo.lock changed by cargo-deny" 2 "<root>/Cargo.lock" FAKE_DENY_HOOK="echo x >> ${fa_root}/Cargo.lock"
ra_fx
ra_inv "audit DB gets an untracked file" 2 "advisory db (cargo-audit)" FAKE_AUDIT_HOOK="echo x > $(fa_adb)/stray.md"
ra_fx
ra_inv "deny DB gets an untracked file" 2 "advisory db (cargo-deny)" FAKE_AUDIT_HOOK="echo x > $(fa_ddb)/stray.md"
ra_fx
ra_inv "both DBs move to the same new commit" 2 "advisory db" FAKE_AUDIT_HOOK="cd $(fa_adb) && echo n > crates/x/n.md && git add -A && git -c user.name=t -c user.email=t@example.invalid commit -q -m n && cd $(fa_ddb) && git pull -q --ff-only $(fa_adb) main"
ra_fx
ra_inv "DB switched to another branch" 2 "advisory db (cargo-audit)" FAKE_AUDIT_HOOK="git -C $(fa_adb) checkout -q -b other"
ra_fx
ra_inv "fuzz Cargo.lock replaced by a symlink" 2 "<root>/crates/trial-deps/fuzz/Cargo.lock" FAKE_AUDIT_HOOK="rm Cargo.lock && ln -s ../../../Cargo.lock Cargo.lock"
ra_fx
ra_inv "findings do not hide a change (2 wins over 1)" 2 "<root>/crates/trial-deps/fuzz/Cargo.lock" FAKE_DENY_FAIL=bans FAKE_AUDIT_HOOK='echo x >> Cargo.lock'
ra_fx
ra_run "invariant: check runs even when the guard skips a cargo-audit" 2 \
  FAKE_DENY_HOOK="echo x >> ${fa_root}/Cargo.lock; mkdir -p ${fa_root}/crates/trial-deps/fuzz/.cargo; printf '[advisories]\\nignore = [\"RUSTSEC-2099-0001\"]\\n' > ${fa_root}/crates/trial-deps/fuzz/.cargo/audit.toml"
fa_has "guard skip: skipped line" "cargo-audit: skipped"
fa_has "guard skip: changed line" "audit-run: invariant: changed (<root>/Cargo.lock"
ra_fx
ra_run "invariant: rewriting the same content is unchanged" 0 FAKE_AUDIT_HOOK='cp Cargo.lock ../Cargo.lock.tmp && cat ../Cargo.lock.tmp > Cargo.lock && rm ../Cargo.lock.tmp'
fa_has "invariant: same content rewrite" "audit-run: invariant: unchanged"
# 併発（P2）: changed と unreadable は両方出し、unchanged は出さない。読めない形は fuzz の Cargo.lock を読めなくして作る（root では作れないので飛ばす）
if [ "$(id -u)" -ne 0 ]; then
  ra_fx
  ra_run "invariant: changed and unreadable together exits 2" 2 FAKE_DENY_HOOK="echo x >> ${fa_root}/Cargo.lock" FAKE_AUDIT_HOOK='chmod 000 Cargo.lock'
  fa_has "invariant both: changed line" "audit-run: invariant: changed (<root>/Cargo.lock"
  fa_has "invariant both: unreadable line" "audit-run: invariant: unreadable"
  fa_ok "invariant both: no unchanged line" test -z "$(grep -xF 'audit-run: invariant: unchanged' "${work_dir}/out" || true)"
fi

# 静的な走査: 対象は run-dependency-audit.sh と check-rsa-absent.sh の 2 ファイル。scripts/*.sh の cargo-deny・cargo-audit の起動の行は固定のフラグを持つ
ra_scan() { # 標準入力の行から、起動の形（直後にフラグが続く）で固定のフラグを欠くものを数える
  local n=0 line
  # here-string やリダイレクトの失敗を「違反なし」と読まないよう、照合はシェル内の =~ で行う
  local re_deny='(^|[ (])cargo[- ]deny --' re_cargo='(^|[ (])cargo audit( |$)' re_audit='(^|[ (])cargo-audit audit'
  while IFS= read -r line; do
    case "${line}" in '#'* | *'--version'*) continue ;; esac
    if [[ "${line}" =~ ${re_deny} ]]; then
      case "${line}" in *--locked*--disable-fetch* | *--disable-fetch*--locked*) ;; *) n=$((n + 1)) ;; esac
    elif [[ "${line}" =~ ${re_cargo} ]]; then
      n=$((n + 1))
    elif [[ "${line}" =~ ${re_audit} ]]; then
      case "${line}" in *--no-fetch*) ;; *) n=$((n + 1)) ;; esac
    fi
  done
  echo "${n}"
}
fa_ok "static scan: scripts have no run without fixed flags" test "$(cat "${HOOKS_DIR}"/../run-dependency-audit.sh "${HOOKS_DIR}"/../check-rsa-absent.sh | ra_scan)" = "0"
fa_ok "static scan: positive control detects a run without --disable-fetch" test "$(printf '%s\n' 'cargo-deny --locked check bans' | ra_scan)" = "1"
fa_ok "static scan: positive control detects cargo audit via cargo" test "$(printf '%s\n' 'cargo audit --no-fetch' | ra_scan)" = "1"
fa_ok "static scan: positive control detects cargo-audit without --no-fetch" test "$(printf '%s\n' 'cargo-audit audit' | ra_scan)" = "1"

# 記録の様式（docs/dependency-audit/record-form.md）が引く出力の行が、スクリプトの echo と様式の両方にある
rf_form="${HOOKS_DIR}/../../docs/dependency-audit/record-form.md"
rf_line() { # <スクリプト> <行>
  grep -qF -- "echo \"$2" "${HOOKS_DIR}/../$1" && grep -qF -- "$2" "${rf_form}"
}
fa_ok "record form: fetch commit line" rf_line fetch-advisory-db.sh "fetch-advisory-db: commit: "
fa_ok "record form: fetch time line" rf_line fetch-advisory-db.sh "fetch-advisory-db: fetched at (UTC): "
fa_ok "record form: run db commit line" rf_line run-dependency-audit.sh "audit-run: db commit: "
fa_ok "record form: run stage line" rf_line run-dependency-audit.sh "audit-run: stage: no-fetch"
fa_ok "record form: run invariant line" rf_line run-dependency-audit.sh "audit-run: invariant: "
fa_ok "record form: run result line" rf_line run-dependency-audit.sh "audit-run: result: "
fa_ok "record form: run exception expiry line" rf_line run-dependency-audit.sh "audit-run: exception expiry: "
fa_ok "record form: run deny settings line" rf_line run-dependency-audit.sh "audit-run: deny settings: "
fa_ok "record form: run exception basis line" rf_line run-dependency-audit.sh "audit-run: exception basis: "
fa_ok "record form: positive control rejects an unknown line" test "$(rf_line fetch-advisory-db.sh "fetch-advisory-db: no-such-line: " && echo y || echo n)" = "n"

# 例外の期限（TASK-671 2/4）。fixture の deny.toml は例外 0 件で、上の事例の数は変わらない
ra_exc() { # <期限> : 例外 1 件の deny.toml を置く
  { ra_base_deny; printf '# 理由: x\n# 期限: %s x\n# 承認の根拠: 利用者の決定（2026-12-19。D-2099-01-01-1 の (3)）。\n[[licenses.exceptions]]\ncrate = "a@=1.0.0"\nallow = ["MIT"]\n' "$1"; } > "${fa_root}/deny.toml"
}
ra_fx
ra_exc 2000-01-01
ra_run "expired exception exits 1 (runs every tool)" 1
fa_has "expiry: findings line" "audit-run: exception expiry: findings (exit 1)"
fa_has "expiry: result findings" "audit-run: result: findings"
fa_ok "expiry: all 10 tool runs still happen" test "$(ra_count '.')" = "10"
ra_fx
ra_exc 2099-01-01
ra_run "future exception exits 0" 0
fa_has "expiry: ok line" "audit-run: exception expiry: ok"
ra_fx
ra_exc 2000-01-01
ra_run "expiry findings and a tool finding exit 1" 1 FAKE_AUDIT_VULN=1
ra_fx
ra_exc 2099-01-01
grep -v "承認の根拠" "${fa_root}/deny.toml" > "${fa_root}/deny.toml.new" && mv "${fa_root}/deny.toml.new" "${fa_root}/deny.toml"
ra_run "exception without an approval heading exits 1" 1
fa_has "approval: findings line" "audit-run: exception expiry: findings (exit 1)"
ra_fx
printf '[advisories]\nignore = [ { id = "A" }, { id = "B" } ]\n' > "${fa_root}/deny.toml"
ra_run "unreadable exception form exits 2" 2
fa_has "expiry: error line" "audit-run: exception expiry: error (exit 2)"

# 合格の行の形は変わらない（scheduled-audit.sh が完全一致で読む）
ra_fx
ra_run "new checks pass" 0
fa_ok "settings: ok line" grep -qxF 'audit-run: deny settings: ok' "${work_dir}/out"
fa_ok "basis: ok line" grep -qxF 'audit-run: exception basis: ok' "${work_dir}/out"
fa_ok "pass line shape is unchanged" grep -qxF 'audit-run: <root> cargo-deny advisories: exit 0, errors 0, warnings 0, advisories: none' "${work_dir}/out"

# index を読めず yanked を確かめられない実行は、道具が 0 でも 2（#7500）
ra_fx
ra_run "cargo-deny index-failure warning with exit 0 exits 2" 2 FAKE_DENY_INDEX=index-failure
fa_has "deny index: line" "cargo-deny advisories: exit 0, index unavailable 1, errors 0, warnings 1, advisories: none"
fa_ok "deny index: all 10 runs still happen" test "$(ra_count '.')" = "10"
ra_fx
ra_run "cargo-deny index-cache-load-failure error exits 2" 2 FAKE_DENY_INDEX=index-cache-load-failure
fa_has "deny index cache: line" "index unavailable 1, errors 1"
ra_fx
ra_run "cargo-audit yanked check failure on stderr exits 2" 2 FAKE_AUDIT_STDERR="\\033[0m\\033[1m\\033[31merror:\\033[0m couldn't check if the package is yanked: x"
fa_has "audit index: line" "cargo-audit: exit 0, index unavailable 1, vulnerabilities 0, warnings 0, advisories: none"
ra_fx
ra_run "cargo-audit index warning on stderr exits 2" 2 FAKE_AUDIT_STDERR="warning: couldn't open crates.io index: x"
ra_fx
ra_run "a finding and an index failure together exit 2" 2 FAKE_AUDIT_VULN=1 FAKE_AUDIT_STDERR="error: couldn't check if the package is yanked: x"
fa_has "audit index with a finding: id is kept" "index unavailable 1, vulnerabilities 1, warnings 0, advisories: RUSTSEC-2099-0001"

# deny.toml の緩和（期限と承認の行が正しい ignore を含む）は findings
ra_fx
{
  ra_base_deny | sed '/^ignore = \[\]$/d' | awk '{ print } /^\[advisories\]/ { print "ignore = ["; print "  # 期限: 2099-01-01"; print "  # 承認の根拠: 利用者の決定（2026-12-19。D-2099-01-01-1 の (3)）。"; print "  \"RUSTSEC-2099-0001\","; print "]" }'
} > deny.toml
ra_run "a well formed ignore entry exits 1" 1
fa_has "ignore: expiry is fine" "audit-run: exception expiry: ok"
fa_has "ignore: settings findings" "audit-run: deny settings: findings (exit 1)"
fa_ok "ignore: all 10 runs still happen" test "$(ra_count '.')" = "10"
ra_fx
ra_base_deny | sed 's/^yanked = "deny"$/yanked = "warn"/' > deny.toml
ra_run "a relaxed yanked value exits 1" 1
fa_has "yanked: settings findings" "audit-run: deny settings: findings (exit 1)"
ra_fx
ra_run "exception basis violation exits 1" 1 FAKE_BASIS_RC=1
fa_has "basis: findings line" "audit-run: exception basis: findings (exit 1)"
fa_ok "basis findings: all 10 runs still happen" test "$(ra_count '.')" = "10"
ra_fx
ra_run "exception basis unusable exits 2" 2 FAKE_BASIS_RC=2
fa_has "basis: error line" "audit-run: exception basis: error (exit 2)"


# check-rsa-absent.sh の判定（#7537）: 一致の行の後に長い出力が続いても見落とさない。パイプで grep -q に流すと書き手が Broken pipe になり、一致が「なし」に化ける。
# script を source し（直接起動でなければ本体は走らない）、cargo-deny を呼ぶ関数を差し替える。長さはパイプの容量（64 KiB）を大きく超える約 2 MiB。
bp_rsa="${HOOKS_DIR}/../check-rsa-absent.sh"
bp_pad="awk 'BEGIN { for (i = 0; i < 40000; i++) print \"INFO pad warning 000000000000000000000000000000\" }'"
# bp_run <名前> <期待の終了コード> <source の後に流す本文>
bp_run() {
  local rc=0 out
  out="$("${HOOK_BASH}" -c "source \"\$1\"; WORK=\"\$2\"; pad() { ${bp_pad}; }; $3" _ "${bp_rsa}" "${work_dir}" 2>&1)" || rc=$?
  if [ "${rc}" -eq "$2" ]; then
    pass "$1"
  else
    fail "$1" "want exit $2, got ${rc}: ${out:0:400}"
  fi
}
bp_run "rsa-absent: rb_check finds an early bans error in a long output (1)" 1 \
  'run_bans() { RC=0; }; judge_bans() { printf "BANNED 0\nINFO x error 1\n"; pad; }; rb_check d e >/dev/null'
bp_run "rsa-absent: rb_check passes a long output without an error line (0)" 0 \
  'run_bans() { RC=0; }; judge_bans() { printf "BANNED 0\n"; pad; }; rb_check d e >/dev/null'
bp_run "rsa-absent: rb_expect finds its early lines in a long output (0)" 0 \
  'rb_check() { printf "BANNED 0\nINFO banned error 1\n"; pad; }; rb_expect BP d 0 0 "INFO banned error 1"'
bp_run "rsa-absent: rb_expect still fails when the expected line is absent (1)" 1 \
  'rb_check() { printf "BANNED 0\n"; pad; }; rb_expect BP d 0 0 "INFO banned error 1"'
# main の末尾の「ほかの bans の error が残る」の分岐だけを取り出して流す。
# shellcheck disable=SC2016 # 別のシェルの中で展開させるため単引用符のままにする
bp_run "rsa-absent: the remaining-bans-error message survives a long summary (0)" 0 \
  'b_info="$(printf "x error 1\n"; pad)"; log() { case "$*" in *"DPOL-18 is not satisfied"*) exit 0 ;; *) exit 1 ;; esac; }; eval "$(awk "/^  if .*b_info.* error /,/^  fi\$/" "$1")"; exit 1'

finish "part 25"
