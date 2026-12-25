#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 33（TASK-681・#1046〜#1049・DPOL-35）。
# 定期の依存の監査（scheduled.yml・install-audit-tools.sh・scheduled-audit.sh・notify-scheduled-audit.sh）を、通信せず GitHub に書き込まずに流す。
# 監査のスクリプトは本物を使い、git の取得先・cargo-deny・cargo-audit・gh・curl だけを偽物にする。偽の道具は cwd の Cargo.lock に訓練の版があるときだけ
#   該当を返すため、本物の道具がその版を検出することは示さない（実測の記録は docs/records/task-681-scheduled-audit.md）。
# 入口は test-hooks.sh。part の間で状態は引き継がない。期待は緩めない（AUDB-6）。DPOL-35 を確定にしない（ACPT-7）。
# shellcheck disable=SC2016 # 単引用符の中の変数は、偽の道具の本文・照合する文字列・信頼できない入力の見本で、展開させない（ファイル全体）
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

sa_scripts="${HOOKS_DIR}/.."
sa_ci="${HOOKS_DIR}/../../.github/workflows/ci.yml"
sa_wf="${HOOKS_DIR}/../../.github/workflows/scheduled.yml"
sa_url="https://github.com/RustSec/advisory-db.git"
sa_git="$(command -v git)"
sa_deny_ver="$(sed -n 's/^  CARGO_DENY_VERSION: "\(.*\)"$/\1/p' "${sa_ci}")"
sa_audit_ver="$(sed -n 's/^  CARGO_AUDIT_VERSION: "\(.*\)"$/\1/p' "${sa_ci}")"
sa_out="${work_dir}/out"
: > "${sa_out}"

ok() { # <名前> <コマンド...>
  local name="$1"
  shift
  if "$@"; then pass "scheduled-audit: ${name}"; else fail "scheduled-audit: ${name}" "output: $(cat "${sa_out}")"; fi
}
has() { ok "$1" grep -qF -- "$2" "${3:-${sa_out}}"; }
lacks() { ok "$1" test -z "$(grep -F -- "$2" "${3:-${sa_out}}" || true)"; }

# ---- 1: ci.yml の deps-audit と scheduled.yml のずれと、scheduled.yml の形 ----
sa_job() { # <workflow> <ジョブ ID>: ジョブの本文（コメントの行は除く）
  awk -v id="  $2:" '$0 == id {on = 1; next} on && /^  [^ #]/ {on = 0} on && !/^ *#/ {print}' "$1"
}
sa_job "${sa_ci}" deps-audit > "${work_dir}/ci-deps"
sa_job "${sa_wf}" audit > "${work_dir}/wf-audit"
sa_job "${sa_wf}" notify > "${work_dir}/wf-notify"
ok "ci.yml deps-audit job is found" test -s "${work_dir}/ci-deps"
# deps-audit の step の並びが変わったら、定期の側（scheduled.yml）も見直す
cat > "${work_dir}/steps.want" << 'WANT'
      - name: Fetch audit target (PR head / pushed commit)
      - name: Install pinned dependency audit tools
      - name: Show tool versions
      - name: Install MSRV toolchain
      - name: Fetch the advisory DB once (make audit-fetch)
      - name: Run the 5 checks on both lockfiles without fetching (make audit-run)
WANT
ok "drift: the ci.yml deps-audit steps are the ones scheduled.yml follows" test "$(grep '^      - ' "${work_dir}/ci-deps")" = "$(cat "${work_dir}/steps.want")"
# 導入の手順は scripts/ の 1 か所だけに置く。2 つの workflow は同じスクリプトを呼び、独自の導入手順を持たない（#7550）
sa_step() { # <ジョブの本文のファイル> <step の名前>: step の全文（コメントと空行は除く）
  awk -v n="      - name: $2" '/^      - / {on = ($0 == n)} on && NF {print}' "$1"
}
cat > "${work_dir}/install.want" << 'WANT'
      - name: Install pinned dependency audit tools
        run: scripts/install-audit-tools.sh
WANT
for f in ci-deps wf-audit; do
  sa_step "${work_dir}/${f}" "Install pinned dependency audit tools" > "${work_dir}/install.got"
  ok "shared install: the whole install step of ${f} only calls the shared script" cmp -s "${work_dir}/install.got" "${work_dir}/install.want"
  ok "shared install: ${f} calls the shared script exactly once" test "$(grep -c 'install-audit-tools' "${work_dir}/${f}")" = "1"
  ok "shared install: ${f} has no install steps of its own" test -z "$(grep -n -i -E 'curl|wget|sha256|tar +-?[xc]|unzip|install -|cargo[ -]+(\+[^ ]+ +)?(install|binstall)|gh (release|api)|releases/download|apt-get|GITHUB_PATH|deps-tools|lint-tools' "${work_dir}/${f}" || true)"
done
# 資産の名前は、導入のスクリプトの 1 本ずつにだけ現れる（ほかの workflow・スクリプトに 2 つ目の導入を作らない）
for pair in "cargo-audit-x86_64:install-audit-tools.sh" 'cargo-deny-${CARGO_DENY_VERSION}:install-cargo-deny.sh'; do
  ok "shared install: ${pair%%:*} appears only in ${pair#*:}" test "$(cd "${sa_scripts}/.." && grep -l -F -- "${pair%%:*}" .github/workflows/*.yml scripts/*.sh)" = "scripts/${pair#*:}"
done
# 導入の後に、PR の監査が道具の版を workflow の env と照合する step は残す。全文で照合し、失敗させない形・取得や導入を足した形を落とす
cat > "${work_dir}/show.want" << 'WANT'
      - name: Show tool versions
        run: |
          set -euo pipefail
          actual_deny="$(cargo-deny --version)"
          actual_audit="$(cargo-audit audit --version)"
          [ "${actual_deny}" = "cargo-deny ${CARGO_DENY_VERSION}" ] || { echo "::error::${actual_deny} != cargo-deny ${CARGO_DENY_VERSION}"; exit 1; }
          [ "${actual_audit}" = "cargo-audit-audit ${CARGO_AUDIT_VERSION}" ] || { echo "::error::${actual_audit} != cargo-audit-audit ${CARGO_AUDIT_VERSION}"; exit 1; }
          echo "${actual_deny}"
          echo "${actual_audit}"
WANT
sa_step "${work_dir}/ci-deps" "Show tool versions" > "${work_dir}/show.got"
ok "shared install: the whole version check step of ci.yml is the expected one" cmp -s "${work_dir}/show.got" "${work_dir}/show.want"
has "drift: ci.yml installs the toolchain with the same command" "        run: scripts/install-msrv.sh" "${work_dir}/ci-deps"
has "drift: scheduled.yml installs the toolchain with the same command" "        run: scripts/install-msrv.sh" "${work_dir}/wf-audit"
ok "drift: ci.yml runs make audit-fetch and audit-run" test "$(grep -c -E '^        run: make audit-(fetch|run)$' "${work_dir}/ci-deps")" = "2"
has "drift: make audit-fetch is the script the wrapper calls" "	@scripts/fetch-advisory-db.sh" "${sa_scripts}/../Makefile"
has "drift: make audit-run is the script the wrapper calls" "	@scripts/run-dependency-audit.sh" "${sa_scripts}/../Makefile"
ok "drift: the audit runner is the same as ci.yml" test "$(grep '^    runs-on:' "${work_dir}/wf-audit")" = "$(grep '^    runs-on:' "${work_dir}/ci-deps")"
ok "drift: checkout is pinned to the sha used in ci.yml" test "$(grep -h -o 'actions/checkout@[^ ]*' "${sa_wf}" | sort -u)" = "$(grep -h -o 'actions/checkout@[^ ]*' "${sa_ci}" | sort -u)"

ok "workflow: top level permissions are empty" grep -qxF 'permissions: {}' "${sa_wf}"
ok "workflow: exactly one write permission" test "$(grep -v '^ *#' "${sa_wf}" | grep -c 'write')" = "1"
has "workflow: the write permission is issues in the notify job" "      issues: write" "${work_dir}/wf-notify"
ok "workflow: exactly one daily cron that avoids minute 0" test "$(grep -c -E '^    - cron: "[1-9][0-9]? [0-9]+ \* \* \*"$' "${sa_wf}")" = "1" -a "$(grep -c 'cron:' "${sa_wf}")" = "1"
lacks "workflow: tool versions are not declared again" "_SHA256" "${sa_wf}"
ok "workflow: the token is only in the notify job" test "$(grep -c 'github.token' "${sa_wf}")" = "1" -a "$(grep -c 'github.token' "${work_dir}/wf-notify")" = "1"
ok "workflow: notify runs even when the audit job fails" grep -qxF '    if: always()' "${work_dir}/wf-notify"
ok "workflow: expressions are only in env, outputs and concurrency" test -z "$(grep -v '^ *#' "${sa_wf}" | grep -F '${{' | grep -v -E '^ +([A-Z_]+|status|stage|target_commit|db_commit|fetched_at|checks|group): ' || true)"

# コメントと空行を除いた全文の照合。監査と通知を外す・弱める変更（--dry-run・訓練の常時化・persist-credentials・ref:・cache・if: 等）を落とす。
# scheduled.yml を変えるときは、下の期待も同じ変更で直す。
cat > "${work_dir}/wf.want" << 'WANT'
name: Scheduled
on:
  schedule:
    - cron: "23 20 * * *"
  workflow_dispatch:
    inputs:
      drill:
        description: 訓練（試験用の lockfile を監査し、題名に [訓練] が付く issue で通知を確かめる。repo の監査はしない）
        type: boolean
        default: false
permissions: {}
concurrency:
  group: scheduled-${{ github.workflow }}-${{ github.ref }}${{ github.event_name == 'workflow_dispatch' && inputs.drill && '-drill' || '' }}
  cancel-in-progress: false
jobs:
  audit:
    name: scheduled dependency audit
    runs-on: ubuntu-latest
    timeout-minutes: 15
    permissions:
      contents: read
    outputs:
      status: ${{ steps.audit.outputs.status }}
      stage: ${{ steps.audit.outputs.stage }}
      target_commit: ${{ steps.audit.outputs.target_commit }}
      db_commit: ${{ steps.audit.outputs.db_commit }}
      fetched_at: ${{ steps.audit.outputs.fetched_at }}
      checks: ${{ steps.audit.outputs.checks }}
    steps:
      - name: Checkout
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Install pinned dependency audit tools
        run: scripts/install-audit-tools.sh
      - name: Install MSRV toolchain
        run: scripts/install-msrv.sh
      - name: Audit and record the advisory DB date
        id: audit
        env:
          DRILL: ${{ github.event_name == 'workflow_dispatch' && inputs.drill }}
        run: |
          if [ "${DRILL}" = "true" ]; then
            scripts/scheduled-audit.sh --drill
          else
            scripts/scheduled-audit.sh
          fi
  notify:
    name: scheduled dependency audit notification
    needs: audit
    if: always()
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions:
      contents: read
      issues: write
    steps:
      - name: Checkout
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Notify by issue when the state changes
        env:
          GH_TOKEN: ${{ github.token }}
          REPOSITORY: ${{ github.repository }}
          REF: ${{ github.ref }}
          RUN_ID: ${{ github.run_id }}
          RUN_ATTEMPT: ${{ github.run_attempt }}
          AUDIT_RESULT: ${{ needs.audit.result }}
          AUDIT_STATUS: ${{ needs.audit.outputs.status }}
          AUDIT_STAGE: ${{ needs.audit.outputs.stage }}
          AUDIT_TARGET: ${{ needs.audit.outputs.target_commit }}
          AUDIT_DB_COMMIT: ${{ needs.audit.outputs.db_commit }}
          AUDIT_FETCHED_AT: ${{ needs.audit.outputs.fetched_at }}
          AUDIT_CHECKS: ${{ needs.audit.outputs.checks }}
          AUDIT_DRILL: ${{ github.event_name == 'workflow_dispatch' && inputs.drill }}
        run: scripts/notify-scheduled-audit.sh
WANT
grep -v -E '^ *(#|$)' "${sa_wf}" > "${work_dir}/wf.got" || true
if cmp -s "${work_dir}/wf.want" "${work_dir}/wf.got"; then
  pass "scheduled-audit: workflow: the whole file is the expected one (without comments)"
else
  fail "scheduled-audit: workflow: the whole file is the expected one (without comments)" "$(diff "${work_dir}/wf.want" "${work_dir}/wf.got" | head -20)"
fi

# ---- 2: install-audit-tools.sh（curl・sha256sum は偽物で、通信しない） ----
# 配布物の代わり: 版だけを答える道具を入れた書庫。偽の curl が URL の末尾の名前で渡す
it_assets="${work_dir}/it-assets"
it_deny_dir="cargo-deny-${sa_deny_ver}-x86_64-unknown-linux-musl"
it_audit_dir="cargo-audit-x86_64-unknown-linux-musl-v${sa_audit_ver}"
mkdir -p "${it_assets}/${it_deny_dir}" "${it_assets}/${it_audit_dir}"
printf '#!/bin/sh\necho "cargo-deny %s"\n' "${sa_deny_ver}" > "${it_assets}/${it_deny_dir}/cargo-deny"
printf '#!/bin/sh\necho "cargo-audit-audit ${FAKE_AUDIT_VERSION:-%s}"\n' "${sa_audit_ver}" > "${it_assets}/${it_audit_dir}/cargo-audit"
chmod +x "${it_assets}/${it_deny_dir}/cargo-deny" "${it_assets}/${it_audit_dir}/cargo-audit"
(cd "${it_assets}" && tar -czf "${it_deny_dir}.tar.gz" "${it_deny_dir}" && tar -czf "${it_audit_dir}.tgz" "${it_audit_dir}")
it_n=0
# it_fx: 偽の curl は引数の全部を argv に、URL を urls に残す。偽の sha256sum は照合の行を sums に残し、引数が -c - でないか FAKE_SUM_FAIL_AT 回目は失敗する
it_fx() {
  it_n=$((it_n + 1))
  it_root="${work_dir}/it-${it_n}"
  mkdir -p "${it_root}/scripts" "${it_root}/.github/workflows" "${it_root}/bin" "${it_root}/tmp"
  cp "${sa_scripts}/install-audit-tools.sh" "${sa_scripts}/install-cargo-deny.sh" "${sa_scripts}/lib.sh" "${it_root}/scripts/"
  cp "${sa_ci}" "${it_root}/.github/workflows/ci.yml"
  cat > "${it_root}/bin/curl" << FAKE
#!/bin/sh
echo "\$*" >> "${it_root}/argv"
out=""
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    -o) out="\$2"; shift ;;
    https://*) url="\$1"; echo "\$1" >> "${it_root}/urls" ;;
  esac
  shift
done
cp "${it_assets}/\${url##*/}" "\${out}"
FAKE
  cat > "${it_root}/bin/sha256sum" << FAKE
#!/bin/sh
read -r line
echo "\$line" >> "${it_root}/sums"
[ "\$*" = "-c -" ] || exit 1
[ "\$(grep -c . "${it_root}/sums")" != "\${FAKE_SUM_FAIL_AT:-0}" ]
FAKE
  chmod +x "${it_root}/bin/curl" "${it_root}/bin/sha256sum"
  : > "${it_root}/urls"
  : > "${it_root}/argv"
  : > "${it_root}/sums"
  : > "${it_root}/path"
}
it_run() { # <名前> [env...]: 失敗（2）を期待する
  it_exec "$1" 2 "${@:2}"
}
it_exec() { # <名前> <期待の終了コード> [env...]
  local name="$1" want="$2" rc=0
  shift 2
  env RUNNER_TEMP="${it_root}/tmp" GITHUB_PATH="${it_root}/path" PATH="${it_root}/bin:${PATH}" ${@+"$@"} \
    "${HOOK_BASH}" "${it_root}/scripts/install-audit-tools.sh" > "${sa_out}" 2>&1 || rc=$?
  ok "install: ${name} exits ${want}" test "${rc}" -eq "${want}"
}
it_pin() { sed -n "s/^  $1: \"\(.*\)\"\$/\1/p" "${sa_ci}"; }
it_fx
it_exec "a valid pair of tools" 0
ok "install: both archives are verified with the sha256 of ci.yml" test "$(cat "${it_root}/sums")" = "$(it_pin CARGO_DENY_SHA256)  ${it_deny_dir}.tar.gz
$(it_pin CARGO_AUDIT_SHA256)  ${it_audit_dir}.tgz"
ok "install: both tools are on the path" test "$(cat "${it_root}/path")" = "${it_root}/tmp/lint-tools/bin
${it_root}/tmp/deps-tools/bin"
# curl の引数の全文。https だけで、証明書の検証を外す指定（--insecure・-k 等）が入れば落ちる
it_curl="-fsSL --proto =https --proto-redir =https --retry 5 --retry-delay 5 --retry-all-errors --retry-max-time 120 --connect-timeout 20 --max-time 60 -o"
ok "install: the curl arguments are exactly the expected ones" test "$(cat "${it_root}/argv")" = "${it_curl} ${it_root}/tmp/lint-tools/work/${it_deny_dir}.tar.gz https://github.com/EmbarkStudios/cargo-deny/releases/download/${sa_deny_ver}/${it_deny_dir}.tar.gz
${it_curl} ${it_root}/tmp/deps-tools/work/${it_audit_dir}.tgz https://github.com/rustsec/rustsec/releases/download/cargo-audit%2Fv${sa_audit_ver}/${it_audit_dir}.tgz"
it_fx
it_run "a checksum mismatch of the second archive (cargo-audit)" FAKE_SUM_FAIL_AT=2
ok "install: cargo-audit is not installed on a mismatch" test ! -e "${it_root}/tmp/deps-tools/bin/cargo-audit"
lacks "install: cargo-audit is not on the path on a mismatch" "deps-tools" "${it_root}/path"
it_fx
it_run "a cargo-audit of another version" FAKE_AUDIT_VERSION=0.0.1
it_fx
it_run "a checksum mismatch of the first archive (cargo-deny)" FAKE_SUM_FAIL_AT=1
ok "install: the version is read from ci.yml, not from the environment" test "$(cat "${it_root}/urls")" = "https://github.com/EmbarkStudios/cargo-deny/releases/download/${sa_deny_ver}/cargo-deny-${sa_deny_ver}-x86_64-unknown-linux-musl.tar.gz"
has "install: the checksum of ci.yml is verified" "$(sed -n 's/^  CARGO_DENY_SHA256: "\(.*\)"$/\1/p' "${sa_ci}")" "${it_root}/sums"
ok "install: nothing is added to the path on a mismatch" test ! -s "${it_root}/path"
it_fx
it_run "an environment override does not matter: checksum mismatch" FAKE_SUM_FAIL_AT=1 CARGO_DENY_VERSION=0.0.1 CARGO_DENY_SHA256=x
lacks "install: the overridden version is not used" "0.0.1" "${it_root}/urls"
for bad in 's/^  CARGO_AUDIT_VERSION: .*$/  CARGO_AUDIT_VERSION: "0.22.2; id"/' 's/^  CARGO_AUDIT_SHA256: .*$/  CARGO_AUDIT_SHA256: "abc"/' '/^  CARGO_DENY_VERSION:/d'; do
  it_fx
  sed "${bad}" "${sa_ci}" > "${it_root}/.github/workflows/ci.yml"
  it_run "a pin that is missing or malformed"
  ok "install: malformed pin stops before any download" test ! -s "${it_root}/urls"
done
it_fx
printf '  CARGO_DENY_VERSION: "0.19.8"\n' >> "${it_root}/.github/workflows/ci.yml"
it_run "a duplicated pin"
ok "install: duplicated pin stops before any download" test ! -s "${it_root}/urls"
it_fx
it_run "missing GITHUB_PATH" GITHUB_PATH=

# ---- 3: scheduled-audit.sh ----
sa_n=0
sa_fx() {
  sa_n=$((sa_n + 1))
  sa_root="${work_dir}/sa-${sa_n}/repo"
  sa_up="${work_dir}/sa-${sa_n}/upstream"
  sa_home="${work_dir}/sa-${sa_n}/home"
  sa_go="${work_dir}/sa-${sa_n}/output"
  sa_sum="${work_dir}/sa-${sa_n}/summary"
  sa_log="${work_dir}/sa-${sa_n}/tool.log"
  local d f
  mkdir -p "${sa_root}/scripts" "${sa_root}/bin" "${sa_root}/crates/trial-deps/fuzz" "${sa_home}" "${sa_up}/crates/x"
  for f in lib.sh fetch-advisory-db.sh run-dependency-audit.sh check-audit-config.sh check-deny-expiry.sh check-deny-settings.sh scheduled-audit.sh; do
    cp "${sa_scripts}/${f}" "${sa_root}/scripts/${f}"
  done
  # repo の deny.toml からコメントと licenses の例外を除いた見本
  awk '/^[[:space:]]*#/ { next } /^\[\[licenses\.exceptions\]\]/ { skip = 1; next } /^\[/ { skip = 0 } !skip' "${sa_scripts}/../deny.toml" > "${sa_root}/deny.toml"
  # 例外の前提の検査はスタブ（見本の manifest は本物の cargo metadata を通らない）
  printf '#!/bin/sh\nexit "${FAKE_BASIS_RC:-0}"\n' > "${sa_root}/scripts/check-license-exceptions.sh"
  chmod +x "${sa_root}/scripts/check-license-exceptions.sh"
  for d in . crates/trial-deps/fuzz; do
    printf '[package]\nname = "x"\n' > "${sa_root}/${d}/Cargo.toml"
    printf 'version = 4\n' > "${sa_root}/${d}/Cargo.lock"
  done
  : > "${sa_go}"
  : > "${sa_sum}"
  : > "${sa_log}"
  echo "id" > "${sa_up}/crates/x/RUSTSEC-2021-0003.md"
  (cd "${sa_up}" && git -c init.defaultBranch=main init -q && git add -A && git commit -q -m "chore: first")
  cat > "${sa_root}/bin/git" << FAKE
#!/bin/bash
args=()
for a in "\$@"; do
  if [ "\$a" = "${sa_url}" ]; then
    [ -z "\${FAKE_GIT_FAIL:-}" ] || exit 1
    a="${sa_up}"
  fi
  args+=("\$a")
done
exec "${sa_git}" "\${args[@]}"
FAKE
  # 偽の道具: cwd の Cargo.lock に smallvec 1.6.0 があるときだけ該当を返す
  cat > "${sa_root}/bin/cargo-deny" << FAKE
#!/bin/sh
[ "\$1" = "--version" ] && { echo "cargo-deny ${sa_deny_ver}"; exit 0; }
for last; do :; done
echo "deny \$last" >> "${sa_log}"
[ "\${FAKE_DENY_BROKEN:-}" != "\$last" ] || exit 2
if [ -n "\${FAKE_DENY_INDEX:-}" ] && [ "\$last" = advisories ]; then
  echo '{"fields":{"severity":"warning","code":"index-failure"},"type":"diagnostic"}' >&2
  echo '{"fields":{"advisories":{"errors":0}},"type":"summary"}' >&2
  exit 0
fi
if { [ "\$last" = advisories ] && grep -q '^version = "1.6.0"' Cargo.lock; } || [ "\${FAKE_DENY_FAIL:-}" = "\$last" ]; then
  echo "{\"fields\":{\"severity\":\"error\",\"code\":\"vulnerability\",\"advisory\":{\"id\":\"\${FAKE_ID:-RUSTSEC-2021-0003}\"}},\"type\":\"diagnostic\"}" >&2
  echo '{"fields":{"advisories":{"errors":1}},"type":"summary"}' >&2
  exit 1
fi
echo '{"fields":{"advisories":{"errors":0}},"type":"summary"}' >&2
FAKE
  cat > "${sa_root}/bin/cargo-audit" << FAKE
#!/bin/sh
[ "\$2" = "--version" ] && { echo "cargo-audit-audit ${sa_audit_ver}"; exit 0; }
echo "audit" >> "${sa_log}"
if [ -z "\${FAKE_AUDIT_BLIND:-}" ] && grep -q '^version = "1.6.0"' Cargo.lock; then
  echo '{"vulnerabilities":{"count":1,"list":[{"advisory":{"id":"RUSTSEC-2021-0003"}}]},"warnings":{}}'
  exit 1
fi
echo '{"vulnerabilities":{"count":0,"list":[]},"warnings":{}}'
FAKE
  chmod +x "${sa_root}/bin/"*
  (cd "${sa_root}" && git -c init.defaultBranch=main init -q && git add -A && git commit -q -m "chore: fixture")
  sa_head="$("${sa_git}" -C "${sa_root}" rev-parse HEAD)"
  sa_db="$("${sa_git}" -C "${sa_up}" rev-parse HEAD)"
}
sa_run() { # <名前> <期待の終了コード> <引数（- は無し）> [env...]
  local name="$1" want="$2" arg="$3" rc=0
  shift 3
  set -- env -u CARGO_HOME -u GITHUB_REF PATH="${sa_root}/bin:${PATH}" HOME="${sa_home}" GITHUB_OUTPUT="${sa_go}" GITHUB_STEP_SUMMARY="${sa_sum}" \
    TMPDIR="${work_dir}" ${@+"$@"} "${HOOK_BASH}" "${sa_root}/scripts/scheduled-audit.sh"
  [ "${arg}" = "-" ] || set -- "$@" "${arg}"
  "$@" > "${sa_out}" 2>&1 || rc=$?
  ok "run: ${name} exits ${want}" test "${rc}" -eq "${want}"
}
get() { sed -n "s/^$1=//p" "${sa_go}"; }

sa_fx
sa_run "a clean audit" 0 -
ok "clean: status and stage" test "$(get status) $(get stage) [$(get checks)]" = "ok audit []"
ok "clean: the audited commit and the DB commit are recorded" test "$(get target_commit) $(get db_commit)" = "${sa_head} ${sa_db}"
ok "clean: the fetched-at value is the line of the fetch stage" test "$(get fetched_at)" = "$(sed -n 's/^fetch-advisory-db: fetched at (UTC): //p' "${sa_out}")" -a -n "$(get fetched_at)"
has "clean: the summary has the DB commit" "| 取得の段の DB の commit | ${sa_db} |" "${sa_sum}"
has "clean: the summary has the fetch date" "| 取得日 | $(get fetched_at | cut -c1-10) |" "${sa_sum}"
ok "clean: all 10 checks ran" test "$(grep -c . "${sa_log}")" = "10"
lacks "clean: no absolute path in the summary" "${work_dir}" "${sa_sum}"

# 起動した ref が main かを固定の語で残す。ref の名前は出さず、合否と出力の形は変えない
sa_ref() { # <名前> <期待（main・other）> [env...]
  local name="ref: $1" want="$2" row="| 起動した ref | main |" line="scheduled-audit: ref: main"
  shift 2
  if [ "${want}" = "other" ]; then
    row="| 起動した ref | main 以外（main の監査ではない） |"
    line="scheduled-audit: ref: not main (not an audit of main)"
  fi
  sa_fx
  sa_run "${name}" 0 - ${@+"$@"}
  ok "${name}: the summary row" test "$(grep -F '| 起動した ref |' "${sa_sum}")" = "${row}"
  ok "${name}: the log line" test "$(grep '^scheduled-audit: ref:' "${sa_out}")" = "${line}"
  ok "${name}: the outputs keep their keys" test "$(cut -d= -f1 "${sa_go}" | tr '\n' ' ')" = "stage target_commit db_commit fetched_at checks status "
  ok "${name}: the ref name is not printed" test -z "$(cat "${sa_out}" "${sa_sum}" "${sa_go}" | grep -F -e refs/ -e evil-name || true)"
}
sa_ref "main" main GITHUB_REF=refs/heads/main
sa_ref "another branch" other GITHUB_REF=refs/heads/evil-name
sa_ref "a branch whose name starts with main" other GITHUB_REF=refs/heads/main-evil-name
sa_ref "a branch whose name ends with main" other GITHUB_REF=refs/heads/evil-name/main
sa_ref "a tag named main" other GITHUB_REF=refs/tags/main
sa_ref "an empty value" other GITHUB_REF=
sa_ref "an unset variable" other

sa_fx
sa_run "a finding" 1 - FAKE_DENY_FAIL=bans
ok "finding: both lockfiles are reported" test "$(get status) $(get checks)" = "findings fuzz/bans:findings:1:RUSTSEC-2021-0003 root/bans:findings:1:RUSTSEC-2021-0003"
sa_fx
sa_run "a finding whose id has another shape" 1 - FAKE_DENY_FAIL=bans FAKE_ID=GHSA-abc
has "odd id: replaced by a fixed word" "root/bans:findings:1:OTHER" "${sa_go}"
lacks "odd id: not in the outputs" "GHSA-abc" "${sa_go}"
sa_fx
sa_run "an unreadable tool result" 2 - FAKE_DENY_BROKEN=licenses
ok "unreadable: status error with the check name" test "$(get status) $(get checks)" = "error fuzz/licenses:error:0:- root/licenses:error:0:-"
sa_fx
sa_run "a failed fetch" 2 - FAKE_GIT_FAIL=1
ok "failed fetch: stage fetch and no invented date" test "$(get status) $(get stage) [$(get fetched_at)$(get db_commit)]" = "error fetch []"
has "failed fetch: the summary says unrecorded" "| 取得日 | 未記録 |" "${sa_sum}"
ok "failed fetch: no check ran" test ! -s "${sa_log}"
sa_fx
mkdir -p "${sa_root}/.cargo"
printf '[advisories]\nignore = ["RUSTSEC-2021-0003"]\n' > "${sa_root}/.cargo/audit.toml"
sa_run "an unapproved audit.toml" 1 -
ok "audit.toml: reported as config" test "$(get status) $(get checks)" = "findings config:findings:0:-"
sa_fx
printf '#!/bin/sh\nexit 0\n' > "${sa_root}/scripts/run-dependency-audit.sh"
sa_run "a zero exit without the expected lines" 2 -
ok "silent audit: not ok" test "$(get status)" = "error"
sa_fx
sa_run "an unknown argument" 2 --no-such

# 監査のスクリプトの中の Python が落ちたら検査不能（2）。例外の終了コード 1 を「検出あり」（1）と取り違えない。
# 偽の python3 は、結果をまとめる呼び出し（-I - normal・-I - drill）だけを変え、ほかは本物に渡す
sa_py="$(command -v python3)"
sa_crash() { # <名前> <start・record・exit1> [env...]
  local name="crash: $1" how="$2"
  shift 2
  sa_fx
  cat > "${sa_root}/bin/python3" << FAKE
#!/bin/bash
if [ "\${2:-}" = "-" ] && { [ "\${3:-}" = normal ] || [ "\${3:-}" = drill ]; }; then
  echo hit >> "${sa_root}/../py-hit"
  case "${how}" in
    start) { echo 'raise RuntimeError("x")'; cat; } | "${sa_py}" "\$@"; exit \$? ;;
    record) sed 's/^print("scheduled-audit: ref: .*/raise RuntimeError("x")/' | "${sa_py}" "\$@"; exit \$? ;;
    exit1) exit 1 ;;
  esac
fi
exec "${sa_py}" "\$@"
FAKE
  chmod +x "${sa_root}/bin/python3"
  sa_run "${name}" 2 - ${@+"$@"}
  ok "${name}: the fake was used once" test "$(cat "${sa_root}/../py-hit")" = "hit"
}
sa_crash "an exception at the start" start
ok "crash: no outputs before the record" test ! -s "${sa_go}"
sa_crash "an exception at the start of a run with a finding" start FAKE_DENY_FAIL=bans
sa_crash "python3 exits 1" exit1
sa_crash "an exception after the record" record
ok "crash: the outputs of the clean run were written" test "$(get status)" = "ok"
cp "${sa_go}" "${work_dir}/crash-output"
# Python の外で予期せず止まった 1 も検査不能にする
sa_fx
rm "${sa_root}/scripts/lib.sh"
sa_run "crash: lib.sh is missing" 2 -
# 監査の入口が 1 で終わっても、検出の行が無く検査不能の行だけなら検出ありにしない
sa_fx
printf '#!/bin/sh\necho "audit-run: <root> cargo-deny bans: unreadable"\nexit 1\n' > "${sa_root}/scripts/run-dependency-audit.sh"
sa_run "crash: the audit entry exits 1 with only an error line" 2 -
ok "crash: status error for only an error line" test "$(get status) $(get checks)" = "error root/bans:error:0:-"

# 合格の条件を 1 つずつ外す: 監査のスクリプトを、合格した実行の行を 1 か所だけ変えて出し 0 で終わる偽物にする。どれも合格にしない
sa_fx
sa_run "a clean audit for the canned lines" 0 -
grep -E '^(audit-config|fetch-advisory-db): ' "${sa_out}" > "${work_dir}/canned.fetch"
grep -E '^audit-run: ' "${sa_out}" > "${work_dir}/canned.run"
sa_canned() { # <名前> <期待の終了コード> <fetch への sed> <run への sed>
  sa_fx
  sed "$3" "${work_dir}/canned.fetch" > "${sa_root}/fetch.txt"
  sed "$4" "${work_dir}/canned.run" > "${sa_root}/run.txt"
  printf '#!/bin/sh\ncat "%s/fetch.txt"\n' "${sa_root}" > "${sa_root}/scripts/fetch-advisory-db.sh"
  printf '#!/bin/sh\ncat "%s/run.txt"\n' "${sa_root}" > "${sa_root}/scripts/run-dependency-audit.sh"
  [ "$1" != "no target commit" ] || mv "${sa_root}/.git" "${sa_root}/git-moved"
  sa_run "canned lines: $1" "$2" - GIT_CEILING_DIRECTORIES="${sa_root}"
}
sa_l1='audit-run: <root> cargo-deny bans: '
sa_l2='audit-run: <root> cargo-deny sources: '
sa_canned "unchanged (control)" 0 '' ''
sa_canned "a check line is missing" 2 '' "/^${sa_l1}/d"
sa_canned "a check line is repeated in place of another" 2 '' "s/^${sa_l1}/${sa_l2}/"
sa_canned "an extra failed check line" 2 '' "/^${sa_l1}/{p;s/exit 0, errors 0/exit 1, errors 1/;}"
sa_canned "the result line says findings" 2 '' 's/^audit-run: result: ok$/audit-run: result: findings/'
sa_canned "the expiry line is missing" 2 '' '/^audit-run: exception expiry: /d'
sa_canned "the deny settings line is missing" 2 '' '/^audit-run: deny settings: /d'
sa_canned "the exception basis line is missing" 2 '' '/^audit-run: exception basis: /d'
sa_canned "the invariant line is missing" 2 '' '/^audit-run: invariant: /d'
sa_canned "the no-fetch stage line is missing" 2 '' '/^audit-run: stage: /d'
sa_canned "the fetch date is missing" 2 '/^fetch-advisory-db: fetched at /d' ''
sa_canned "both DB commits are missing" 2 '/^fetch-advisory-db: commit: /d' '/^audit-run: db commit: /d'
sa_canned "the DB commits differ" 2 '' "s/^audit-run: db commit: .*/audit-run: db commit: $(printf 'b%.0s' 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40)/"
sa_canned "no target commit" 2 '' ''

# deny.toml の設定・例外の前提の結果と、index の失敗が出力に写る（#7500）
sa_fx
sa_run "an exception basis violation" 1 - FAKE_BASIS_RC=1
ok "basis findings: reported" test "$(get status) $(get checks)" = "findings basis:findings:0:-"
sa_fx
sa_run "an unusable exception basis check" 2 - FAKE_BASIS_RC=2
ok "basis error: reported" test "$(get status) $(get checks)" = "error basis:error:0:-"
sa_fx
sed 's/^yanked = "deny"$/yanked = "warn"/' "${sa_root}/deny.toml" > "${sa_root}/deny.toml.new" && mv "${sa_root}/deny.toml.new" "${sa_root}/deny.toml"
sa_run "a relaxed deny.toml" 1 -
ok "settings findings: reported" test "$(get status) $(get checks)" = "findings settings:findings:0:-"
has "settings findings: in the summary" "| deny.toml の設定の確認 | findings (exit 1) |" "${sa_sum}"
sa_fx
printf '[advisories\n' > "${sa_root}/deny.toml"
sa_run "a broken deny.toml" 2 -
sa_fx
sa_run "an unreadable crates.io index" 2 - FAKE_DENY_INDEX=1
ok "index failure: reported as error" test "$(get status) $(get checks)" = "error fuzz/advisories:error:0:- root/advisories:error:0:-"

# 監査の入口が呼ぶスクリプトは、訓練の木の写しの一覧に全部ある
sa_called="$(sed -n 's/.*"\${DIR}\/\([a-z0-9-]*\.sh\)".*/\1/p' "${sa_scripts}/run-dependency-audit.sh" | sort -u)"
sa_copied="$(sed -n 's/^  for f in \(lib\.sh .*\); do$/\1/p' "${sa_scripts}/scheduled-audit.sh")"
ok "drill: the called scripts are found" test "$(printf '%s\n' "${sa_called}" | grep -c .)" -ge 4
for sa_f in ${sa_called}; do
  ok "drill: ${sa_f} is copied into the drill tree" test "${sa_copied/${sa_f}/}" != "${sa_copied}"
done

# 脆弱性の例外は認めない（D-2026-12-22-10 の (3)(m)）。監査のスクリプトが 0 で終わっても合格にしない
sa_ignore() { # <名前> <期待の終了コード> <deny.toml の中身>
  sa_fx
  printf '#!/bin/sh\ncat "%s"\n' "${work_dir}/canned.fetch" > "${sa_root}/scripts/fetch-advisory-db.sh"
  printf '#!/bin/sh\ncat "%s"\n' "${work_dir}/canned.run" > "${sa_root}/scripts/run-dependency-audit.sh"
  printf '%s\n' "$3" > "${sa_root}/deny.toml"
  sa_run "ignore: $1" "$2" -
}
sa_ignore "an empty list passes" 0 '[advisories]
ignore = []'
sa_ignore "one id" 1 '[advisories]
ignore = ["RUSTSEC-2021-0003"]'
ok "ignore: status findings with the count and without the id" test "$(get status) $(get checks)" = "findings advisories-ignore:findings:1:-"
sa_ignore "a table with a reason in a dotted key" 1 'advisories.ignore = [{ id = "RUSTSEC-2021-0003", reason = "x" }]'
sa_ignore "not a list" 2 '[advisories]
ignore = "RUSTSEC-2021-0003"'
sa_ignore "an unreadable deny.toml" 2 '[advisories'
ok "ignore: the deny.toml of this repo has an empty list" test "$(grep -c '^ignore = \[\]$' "${sa_scripts}/../deny.toml")" = "1"

# 訓練（TASK-681 4/4）: 該当する依存がある lockfile を mktemp の中に作る。repo の lockfile は変えない
sa_fx
sa_run "drill" 1 --drill
ok "drill: both tools find the advisory only in the root lockfile" test "$(get status) $(get checks)" = "findings root/advisories:findings:1:RUSTSEC-2021-0003 root/cargo-audit:findings:1:RUSTSEC-2021-0003"
ok "drill: the repo is not changed" test -z "$("${sa_git}" -C "${sa_root}" status --porcelain)"
has "drill: the summary says it is a drill" "| 実行の種類 | 訓練（repo の lockfile の監査ではない） |" "${sa_sum}"
ok "drill: the temporary tree is removed" test -z "$(find "${work_dir}" -maxdepth 2 -type d -name drill)"
drill_out="${work_dir}/drill-output"
cp "${sa_go}" "${drill_out}"
sa_fx
sa_run "drill where one tool misses the advisory" 2 --drill FAKE_AUDIT_BLIND=1
ok "drill miss: status error" test "$(get status)" = "error"
has "drill miss: reported as drill" "drill:error:0:-" "${sa_go}"

# ---- 4: notify-scheduled-audit.sh（偽の gh。POST は記録だけ） ----
nt_dir="${work_dir}/nt"
mkdir -p "${nt_dir}/bin"
cat > "${nt_dir}/bin/gh" << FAKE
#!/bin/bash
echo "\$*" >> "${nt_dir}/calls"
[ -z "\${FAKE_GH_FAIL:-}" ] || { echo "secret-looking error" >&2; exit 1; }
if [ "\$2" = "-X" ]; then
  case "\$4" in
    */assignees)
      echo "\$4" >> "${nt_dir}/assigns"
      cp "\$6" "${nt_dir}/assign-payload"
      [ -z "\${FAKE_ASSIGN_FAIL:-}" ] || { echo "secret-looking error" >&2; exit 1; }
      echo "\${FAKE_ASSIGN_RESULT:-true}"
      exit 0
      ;;
  esac
  [ -z "\${FAKE_GH_POST_FAIL:-}" ] || exit 1
  echo "\$4" >> "${nt_dir}/posts"
  cp "\$6" "${nt_dir}/payload"
  case "\$4" in
    */comments) echo "https://example.invalid/1" ;;
    *) echo "\${FAKE_CREATE_RESULT-1 https://example.invalid/1}" ;;
  esac
  exit 0
fi
case "\$3" in
  */comments*) cat "${nt_dir}/comments" ;;
  *) cat "${nt_dir}/issues" ;;
esac
FAKE
chmod +x "${nt_dir}/bin/gh"
nt_reset() { : > "${nt_dir}/issues"; : > "${nt_dir}/comments"; }
nt_c40="$(printf 'a%.0s' 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40)"
nt_run() { # <名前> <期待の終了コード> <引数（- は無し）> [env...]
  local name="$1" want="$2" arg="$3" rc=0
  shift 3
  : > "${nt_dir}/posts"
  : > "${nt_dir}/assigns"
  : > "${nt_dir}/assign-payload"
  : > "${nt_dir}/payload"
  : > "${nt_dir}/calls"
  set -- env PATH="${nt_dir}/bin:${PATH}" REPOSITORY=o/r REF=refs/heads/main RUN_ID=42 RUN_ATTEMPT=1 AUDIT_RESULT=failure AUDIT_STATUS=findings \
    AUDIT_STAGE=audit AUDIT_TARGET="${nt_c40}" AUDIT_DB_COMMIT="${nt_c40}" AUDIT_FETCHED_AT=2026-12-22T00:00:00Z \
    AUDIT_CHECKS=root/advisories:findings:1:RUSTSEC-2021-0003 AUDIT_DRILL=false ${@+"$@"} "${HOOK_BASH}" "${sa_scripts}/notify-scheduled-audit.sh"
  [ "${arg}" = "-" ] || set -- "$@" "${arg}"
  "$@" > "${sa_out}" 2> "${nt_dir}/stderr" || rc=$?
  cat "${nt_dir}/stderr" >> "${sa_out}"
  ok "notify: ${name} exits ${want}" test "${rc}" -eq "${want}"
}
nt_posts() { ok "notify: $1" test "$(cat "${nt_dir}/posts")" = "$2"; }
nt_assigns() { ok "notify: $1" test "$(cat "${nt_dir}/assigns")" = "$2"; }
# nt_body: 直前の POST の本文を取り出す
nt_body() { python3 -I -c 'import json,sys; sys.stdout.write(json.load(open(sys.argv[1], encoding="utf-8"))["body"])' "${nt_dir}/payload"; }
# nt_item <番号> <login> <type> <pr> : 標準入力の本文を持つ 1 行の JSON を出す（gh の --jq の出力の形）。担当者の人数は NT_ASSIGNEES（既定 1）
nt_item() {
  python3 -I -c 'import json,sys; print(json.dumps({"number": int(sys.argv[1]), "login": sys.argv[2], "type": sys.argv[3], "pr": sys.argv[4] == "1", "body": sys.stdin.read(), "assignees": int(sys.argv[5])}))' "$@" "${NT_ASSIGNEES:-1}"
}
nt_ok=(AUDIT_RESULT=success AUDIT_STATUS=ok AUDIT_CHECKS=)

nt_reset
nt_run "settings and basis names are accepted" 0 --dry-run AUDIT_CHECKS="basis:error:0:- settings:findings:0:-"
has "notify: settings row" "| \`settings\` | 検出 |"
has "notify: basis row" "| \`basis\` | 検査不能 |"

nt_reset
nt_run "clean with no open issue" 0 - "${nt_ok[@]}"
nt_posts "clean with no open issue writes nothing" ""

# 訓練の監査の出力（上の 3 の本物のスクリプトの出力）を dry-run で通す（#1049）
dget() { sed -n "s/^$1=//p" "${drill_out}"; }
nt_run "drill output in dry-run" 0 --dry-run AUDIT_DRILL=true AUDIT_STATUS="$(dget status)" AUDIT_STAGE="$(dget stage)" AUDIT_TARGET="$(dget target_commit)" \
  AUDIT_DB_COMMIT="$(dget db_commit)" AUDIT_FETCHED_AT="$(dget fetched_at)" AUDIT_CHECKS="$(dget checks)"
nt_posts "dry-run writes nothing" ""
has "dry-run: title is marked as a drill" "title: [訓練] 定期の依存の監査が合格しなかった（scheduled.yml）"
has "dry-run: advisory row of cargo-deny" "| \`root/advisories\` | 検出 | 1 | \`RUSTSEC-2021-0003\` |"
has "dry-run: advisory row of cargo-audit" "| \`root/cargo-audit\` | 検出 | 1 | \`RUSTSEC-2021-0003\` |"
has "dry-run: DB commit" "| advisory DB の commit | \`$(dget db_commit)\` |"
has "dry-run: fetch time" "| advisory DB の取得日時（UTC） | \`$(dget fetched_at)\` |"
has "dry-run: run url" "https://github.com/o/r/actions/runs/42 "
has "dry-run: start a new run, not a re-run" "run の再実行（Re-run）ではなく、新しく起動する。"
has "dry-run: people decide" "advisory の扱い（依存の更新・例外の追加など）は人が決める。"

has "dry-run: assignee" "assignee: Fandhe-Nancy"
nt_assigns "dry-run assigns nothing on create" ""

nt_run "first finding" 0 -
nt_posts "first finding creates one issue" "repos/o/r/issues"
nt_assigns "the created issue is assigned" "repos/o/r/issues/1/assignees"
ok "notify: the assignee payload" test "$(cat "${nt_dir}/assign-payload")" = '{"assignees":["Fandhe-Nancy"]}'
has "the assignment is logged" "notify-scheduled-audit: assigned Fandhe-Nancy"
has "the created url is logged" "https://example.invalid/1"
ok "notify: created issue has a title and no label" test "$(python3 -I -c 'import json,sys; print(sorted(json.load(open(sys.argv[1], encoding="utf-8"))))' "${nt_dir}/payload")" = "['body', 'title']"
nt_body > "${nt_dir}/first"
nt_item 7 "github-actions[bot]" Bot 0 < "${nt_dir}/first" > "${nt_dir}/issues"
nt_run "the same state again" 0 -
nt_posts "the same state writes nothing" ""
nt_run "the same finding with a newer DB and run" 0 - AUDIT_FETCHED_AT=2026-12-23T00:00:00Z RUN_ID=43
nt_posts "a newer DB alone writes nothing" ""
nt_run "a new advisory while the issue is open" 0 - AUDIT_CHECKS=root/advisories:findings:2:RUSTSEC-2021-0003,RUSTSEC-2099-0001
nt_posts "a new advisory comments on the same issue" "repos/o/r/issues/7/comments"
nt_body > "${nt_dir}/second"
has "new advisory: listed" "RUSTSEC-2099-0001" "${nt_dir}/second"
nt_item 0 "github-actions[bot]" Bot 0 < "${nt_dir}/second" > "${nt_dir}/comments"
nt_run "the new state again" 0 - AUDIT_CHECKS=root/advisories:findings:2:RUSTSEC-2021-0003,RUSTSEC-2099-0001
nt_posts "the last comment is the current state" ""
nt_run "back to the first state" 0 -
nt_posts "back to an older state comments again" "repos/o/r/issues/7/comments"
nt_run "back to ok" 0 - "${nt_ok[@]}"
nt_posts "back to ok comments once" "repos/o/r/issues/7/comments"
nt_body > "${nt_dir}/third"
has "back to ok: people close" "close するかは人が決める" "${nt_dir}/third"
nt_item 0 "github-actions[bot]" Bot 0 < "${nt_dir}/third" >> "${nt_dir}/comments"
nt_run "ok again" 0 - "${nt_ok[@]}"
nt_posts "ok again writes nothing" ""
# 担当者（#7724）: 対象の open の issue に担当者がいないときだけ付ける。コメントする回はコメントの前、何も書かない回も付け直す
NT_ASSIGNEES=0 nt_item 7 "github-actions[bot]" Bot 0 < "${nt_dir}/first" > "${nt_dir}/issues"
: > "${nt_dir}/comments"
nt_run "the same state on an unassigned issue" 0 -
nt_assigns "an unassigned issue is assigned on a quiet run" "repos/o/r/issues/7/assignees"
nt_posts "the quiet run writes no comment" ""
nt_run "a new state on an unassigned issue" 0 - "${nt_ok[@]}"
nt_assigns "an unassigned issue is assigned on a comment run" "repos/o/r/issues/7/assignees"
nt_posts "the comment run still comments" "repos/o/r/issues/7/comments"
ok "notify: assigns before commenting" test "$(grep -- '-X POST' "${nt_dir}/calls" | awk '{print $4}' | tr '\n' ' ')" = "repos/o/r/issues/7/assignees repos/o/r/issues/7/comments "
nt_run "a failed assignment on a comment run" 0 - "${nt_ok[@]}" FAKE_ASSIGN_FAIL=1
nt_posts "a failed assignment does not stop the comment" "repos/o/r/issues/7/comments"
has "a failed assignment is logged on a comment run" "::warning::notify-scheduled-audit: could not assign Fandhe-Nancy to issue #7;"
nt_run "an unassigned issue in dry-run" 0 --dry-run
nt_assigns "dry-run assigns nothing" ""
has "dry-run: the pending assignment is shown" "notify-scheduled-audit: dry-run: assign Fandhe-Nancy (issue: 7)"
nt_item 7 "github-actions[bot]" Bot 0 < "${nt_dir}/first" > "${nt_dir}/issues"
nt_run "a new state on an assigned issue" 0 - "${nt_ok[@]}"
nt_assigns "an assigned issue is left as it is" ""
ok "notify: the assignee count is read from the list" grep -qF -- 'assignees: ((.assignees // []) | length)' "${nt_dir}/calls"

# 別の人・PR・引用された目印は状態として扱わない
nt_reset
nt_item 7 someone User 0 < "${nt_dir}/first" > "${nt_dir}/issues"
nt_item 8 "github-actions[bot]" Bot 1 < "${nt_dir}/first" >> "${nt_dir}/issues"
sed 's/^/> /' "${nt_dir}/first" | nt_item 9 "github-actions[bot]" Bot 0 >> "${nt_dir}/issues"
nt_run "markers written by others" 0 -
nt_posts "markers written by others are ignored" "repos/o/r/issues"
# 目印の判定を 1 つずつ外した形。どれも状態として扱わず、新しい issue を作る（控えの 1 行目は正しい目印）
nt_mark() { # <名前> <login> <type> <pr> <本文への sed>
  nt_reset
  sed "$5" "${nt_dir}/first" | nt_item 7 "$2" "$3" "$4" > "${nt_dir}/issues"
  nt_run "marker: $1" 0 -
  nt_posts "marker: $1 is not a state" "repos/o/r/issues"
}
nt_bot="github-actions[bot]"
nt_mark "another login of type Bot" "other[bot]" Bot 0 ''
nt_mark "the same login of type User" "${nt_bot}" User 0 ''
nt_mark "a pull request" "${nt_bot}" Bot 1 ''
nt_mark "text after the marker" "${nt_bot}" Bot 0 '1s/$/ x/'
nt_mark "text before the marker" "${nt_bot}" Bot 0 '1s/^/x /'
nt_mark "the marker on the second line" "${nt_bot}" Bot 0 '1s/^/\
/'
nt_mark "another version" "${nt_bot}" Bot 0 '1s/:v1 /:v2 /'
nt_mark "a short state key" "${nt_bot}" Bot 0 '1s/[0-9a-f] -->/ -->/'
nt_reset
awk '{printf "%s\r\n", $0}' "${nt_dir}/first" | nt_item 7 "${nt_bot}" Bot 0 > "${nt_dir}/issues"
nt_run "marker: CRLF body" 0 -
nt_posts "marker: a CRLF body is still the state" ""
ok "notify: only open issues made by the bot are listed" grep -qF -- 'api --paginate repos/o/r/issues?state=open&creator=github-actions%5Bbot%5D&per_page=100 --jq ' "${nt_dir}/calls"
ok "notify: comments of the found issue are read" grep -qF -- 'api --paginate repos/o/r/issues/7/comments?per_page=100 --jq ' "${nt_dir}/calls"
# コメントの側の目印も、bot が書いたものだけを読む
nt_item 0 someone User 0 < "${nt_dir}/second" > "${nt_dir}/comments"
nt_run "marker: a comment by a person" 0 -
nt_posts "marker: a comment by a person does not change the state" ""
# 訓練の issue と本物の issue は互いを見ない
nt_reset
nt_item 7 "github-actions[bot]" Bot 0 < "${nt_dir}/first" > "${nt_dir}/issues"
nt_run "drill while a real issue is open" 0 - AUDIT_DRILL=true
nt_posts "a drill makes its own issue" "repos/o/r/issues"
nt_assigns "a created drill issue is assigned" "repos/o/r/issues/1/assignees"
nt_body | nt_item 5 "github-actions[bot]" Bot 0 > "${nt_dir}/issues"
nt_run "a real finding while a drill issue is open" 0 -
nt_posts "a drill issue does not hide a real finding" "repos/o/r/issues"
nt_run "the second drill" 0 - AUDIT_DRILL=true
nt_posts "the second drill writes nothing" ""
# 担当者のいない訓練の issue が開いていても、本番の実行は訓練の issue に付与しない（本番の監査が不合格・合格の 2 通り。#7724）
nt_reset
nt_run "a drill body for the unassigned case" 0 - AUDIT_DRILL=true
nt_body | NT_ASSIGNEES=0 nt_item 5 "github-actions[bot]" Bot 0 > "${nt_dir}/issues"
nt_run "a real finding while an unassigned drill issue is open" 0 -
nt_assigns "a failing real run assigns only its own new issue" "repos/o/r/issues/1/assignees"
nt_run "a clean real run while an unassigned drill issue is open" 0 - "${nt_ok[@]}"
nt_posts "a clean real run writes nothing to the drill issue" ""
nt_assigns "a clean real run does not assign the drill issue" ""

# fail-closed: 出力が無い・形が合わない・ジョブの結果と食い違うときも知らせ、値は載せない
nt_bad() { # <名前> [env...]
  local name="$1"
  shift
  nt_reset
  nt_run "${name}" 0 - "$@"
  nt_posts "${name}: an issue is created" "repos/o/r/issues"
  nt_body > "${nt_dir}/bad"
  has "${name}: error" "| 結果 | 検査不能（\`error\`） |" "${nt_dir}/bad"
  has "${name}: values are dropped" "| advisory DB の commit | 未記録 |" "${nt_dir}/bad"
  lacks "${name}: no untrusted text" "EVIL" "${nt_dir}/bad"
}
nt_none=(AUDIT_STATUS= AUDIT_STAGE= AUDIT_TARGET= AUDIT_DB_COMMIT= AUDIT_FETCHED_AT= AUDIT_CHECKS=)
nt_bad "job failed before the audit" "${nt_none[@]}"
nt_bad "job cancelled" AUDIT_RESULT=cancelled "${nt_none[@]}"
nt_bad "job succeeded without outputs" AUDIT_RESULT=success "${nt_none[@]}"
nt_bad "ok from a failed job" AUDIT_STATUS=ok AUDIT_CHECKS=
# 監査のスクリプトの本物の出力を、途中で切れた形で渡す。status が最後なので、どこで切れても検査不能になる
nt_from() { # <名前> <出力のファイル>
  local f="$2"
  oget() { sed -n "s/^$1=//p" "${f}"; }
  nt_bad "$1" AUDIT_STATUS="$(oget status)" AUDIT_STAGE="$(oget stage)" AUDIT_TARGET="$(oget target_commit)" \
    AUDIT_DB_COMMIT="$(oget db_commit)" AUDIT_FETCHED_AT="$(oget fetched_at)" AUDIT_CHECKS="$(oget checks)"
}
nt_from "a crash after a clean record" "${work_dir}/crash-output"
ok "notify: the drill output has 6 lines" test "$(grep -c . "${drill_out}")" = "6"
for n in 0 1 2 3 4 5; do
  awk -v n="${n}" 'NR <= n' "${drill_out}" > "${work_dir}/cut-output"
  nt_from "outputs cut after ${n} lines" "${work_dir}/cut-output"
done
nt_bad "ok without a fetch date" AUDIT_RESULT=success AUDIT_STATUS=ok AUDIT_CHECKS= AUDIT_FETCHED_AT=
nt_bad "findings from a successful job" AUDIT_RESULT=success
nt_bad "untrusted advisory id" 'AUDIT_CHECKS=root/advisories:findings:1:@EVIL'
nt_bad "untrusted extra text" 'AUDIT_CHECKS=root/advisories:findings:1:RUSTSEC-2021-0003 [EVIL](https://example.invalid)'
nt_bad "text glued to a valid check" 'AUDIT_CHECKS=root/advisories:findings:1:RUSTSEC-2021-0003[EVIL]'
nt_bad "untrusted commit" 'AUDIT_DB_COMMIT=EVIL`$(id)`'
nt_bad "untrusted date" 'AUDIT_FETCHED_AT=2026-12-22T00:00:00Z EVIL'
nt_bad "newline in the target" "AUDIT_TARGET=${nt_c40}
EVIL"

# 書き込まない・失敗する形
nt_reset
nt_run "another ref" 0 - REF=refs/heads/other
nt_posts "another ref writes nothing" ""
has "another ref: the body is shown" "notify-scheduled-audit: dry-run: create"
nt_run "missing ref" 0 - REF=
nt_posts "missing ref writes nothing" ""
nt_run "a failed read" 2 - FAKE_GH_FAIL=1
lacks "failed read: the gh error is not shown" "secret-looking"
nt_run "a failed write" 2 - FAKE_GH_POST_FAIL=1
lacks "failed write: no success line" "created"
nt_assigns "a failed create assigns nothing" ""
# 担当者を付けられないときも知らせは作り、終了コードは 0 のまま、固定の警告だけを残す
nt_fail_assign() { # <名前> <env> <警告の中の宛先>
  nt_run "$1" 0 - "$2"
  nt_posts "$1: the issue is still created" "repos/o/r/issues"
  has "$1: logged" "::warning::notify-scheduled-audit: could not assign Fandhe-Nancy to $3;"
  lacks "$1: no success line" "notify-scheduled-audit: assigned"
  ok "notify: $1: the warning is on stdout" test -z "$(grep -F -- '::warning::' "${nt_dir}/stderr" || true)"
  lacks "$1: the gh error is not shown" "secret-looking"
}
nt_fail_assign "assignment call fails" FAKE_ASSIGN_FAIL=1 "issue #1"
nt_fail_assign "assignment silently ignored" FAKE_ASSIGN_RESULT=false "issue #1"
nt_fail_assign "create response without a number" "FAKE_CREATE_RESULT=null https://example.invalid/1" "the issue"
nt_run "an invalid repository" 2 - 'REPOSITORY=o/r?x=1'
nt_run "an invalid run id" 2 - RUN_ID=0
nt_run "an unknown argument" 2 --force
# Python が 1 で終わる・予期せず止まるときも 2（文書の終了コードは 0 と 2 だけ）
for how in select decide print; do
  cat > "${nt_dir}/bin/python3" << FAKE
#!/bin/bash
case "${how}:\${2:-}:\${3:-}" in select:-:select | decide:-:decide | print:-c:*) exit 1 ;; esac
exec "${sa_py}" "\$@"
FAKE
  chmod +x "${nt_dir}/bin/python3"
  nt_reset
  nt_run "python3 exits 1 at ${how}" 2 --dry-run
done
rm "${nt_dir}/bin/python3"

finish "part 33"
