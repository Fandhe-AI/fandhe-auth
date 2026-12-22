#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 19（TASK-785 3/4・#5588・AAUD-42）。
# check-audit-ids.sh（`make audit-ids`）の入口を使い捨ての git の木で流し、違反が検知されることを固定する。
# 入口は test-hooks.sh。bash・git・awk・find・sort・mktemp・cp が要る。発見的な走査の試験で、人のレビュー（TASK-83）の代わりにならず、AAUD-42 を確定にしない（ACPT-7）。
# script は自分の位置から木を決めるため複製して流す。本走査は git ls-files を使うので、木ごとに git init と add が要る。
# 期待は緩めない（AUDB-6）。part の間で状態は引き継がない。
set -euo pipefail
# grep -q を pipe で受けると、先に終わった grep により書き手が SIGPIPE になり、pipefail で「一致なし」に化けるため、プロセス置換で渡す（#7505）。
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

ai_src="${HOOKS_DIR}/../check-audit-ids.sh"
ai_lib="${HOOKS_DIR}/../lib.sh"
ai_rules="R1a R1b R1c R2 R3a R3b R3c R3d"

# ai_tree <名前>: 番兵を満たす基準の木を作る。script の置き場は ${work_dir}/ai-<名前>/scripts
ai_tree() {
  local root="${work_dir}/ai-$1"
  mkdir -p "${root}/scripts" "${root}/crates/core/src/db_contract" "${root}/crates/db-tests/src/contract" "${root}/crates/client/src"
  cp "${ai_src}" "${ai_lib}" "${root}/scripts/"
  printf '%s\n' \
    'pub struct PrincipalId(Vec<u8>);' \
    'impl PrincipalId { pub fn as_bytes(&self) -> &[u8] { &self.0 } }' \
    > "${root}/crates/core/src/db_contract/principal.rs"
  printf '%s\n' \
    'pub enum AuditActor { Principal(PrincipalId) }' \
    'pub enum AuditTarget { Principal(PrincipalId) }' \
    'pub struct NewAuditEntry { actor: Option<AuditActor> }' \
    'impl NewAuditEntry { pub fn actor(&self) -> Option<&AuditActor> { None } }' \
    'pub trait AuditStore { fn append_audit_entry(&self, e: NewAuditEntry); }' \
    'audit_bytes_id!(' \
    '    AuditAuthnEventId' \
    ');' \
    'pub struct AuditAuthnEventPair { internal: AuditAuthnEventId }' \
    'pub struct AuditSectorAuthnEventId(Vec<u8>);' \
    > "${root}/crates/core/src/db_contract/audit.rs"
  printf '%s\n' \
    'pub struct ReadBackAuditEntry { a: AuditActor }' \
    'pub trait AuditReadBack { fn read_back_audit_entries(&self) -> Vec<ReadBackAuditEntry>; }' \
    > "${root}/crates/db-tests/src/contract/audit.rs"
  printf '%s\n' 'pub mod db_contract;' 'pub fn version() -> u8 { 1 }' > "${root}/crates/core/src/lib.rs"
  printf '%s\n' 'pub fn hello() -> u8 { 0 }' > "${root}/crates/client/src/lib.rs"
  printf '%s' "${root}"
}

# ai_run <ケース名> <木> <期待の終了コード> [期待する出力の行]...: git init と add の後に入口を流す
ai_run() {
  local label="$1" root="$2" want="$3" rc=0 out line ok=1
  shift 3
  git -C "${root}" init -q
  git -C "${root}" add -A
  out="$("${HOOK_BASH}" "${root}/scripts/check-audit-ids.sh" 2>&1 < /dev/null)" || rc=$?
  if [ "${rc}" -ne "${want}" ]; then ok=0; fi
  for line in ${@+"$@"}; do
    if ! grep -qxF -- "${line}" < <(printf '%s\n' "${out}"); then ok=0; fi
  done
  if [ "${ok}" -eq 1 ]; then
    pass "audit-ids: ${label}"
  else
    fail "audit-ids: ${label}" "want rc=${want} lines='${*:-}', got rc=${rc}: ${out}"
  fi
  AI_LAST_OUT="${out}"
}

# ai_viol <ケース名> <木> <当たる規則> <件数>: 終了コード 1・当たる規則の件数・ほかの規則 0・scan errors 0
ai_viol() {
  local label="$1" root="$2" hit="$3" n="$4" r lines=()
  for r in ${ai_rules}; do
    if [ "${r}" = "${hit}" ]; then lines+=("[check-audit-ids.sh] ${r}: ${n}"); else lines+=("[check-audit-ids.sh] ${r}: 0"); fi
  done
  lines+=("[check-audit-ids.sh] scan errors: 0")
  ai_run "${label}" "${root}" 1 "${lines[@]}"
}

# ai_add <木> <crate 内の相対パス> <行>...: 違反の断片を足す
ai_add() {
  local root="$1" f="$2"
  shift 2
  mkdir -p "$(dirname "${root}/${f}")"
  printf '%s\n' "$@" >> "${root}/${f}"
}

AI_LAST_OUT=""
base_lines=("[check-audit-ids.sh] scan errors: 0")
for r in ${ai_rules}; do base_lines+=("[check-audit-ids.sh] ${r}: 0"); done

# P0 陽性対照
t="$(ai_tree p0)"
ai_run "baseline tree passes" "${t}" 0 "${base_lines[@]}"

# N1 R1a 公開の fn が内部の本人 ID を返す（出力にソースの行の中身・絶対パスが出ないことも確かめる）
t="$(ai_tree n1)"
ai_add "${t}" crates/core/src/session.rs \
  'use crate::db_contract::principal::PrincipalId;' \
  'pub struct Session { owner: PrincipalId }' \
  'impl Session { pub fn owner(&self) -> &PrincipalId { &self.owner } } // leak-marker'
ai_viol "N1 R1a principal id in return value" "${t}" R1a 1
if [[ "${AI_LAST_OUT}" == *"leak-marker"* ]] || [[ "${AI_LAST_OUT}" == *"&self.owner"* ]] || [[ "${AI_LAST_OUT}" == *"${work_dir}"* ]]; then
  fail "audit-ids: output has no source text or absolute path" "leaked: ${AI_LAST_OUT}"
else
  pass "audit-ids: output has no source text or absolute path"
fi

# N2 R1a 認証イベント ID の名前の形
t="$(ai_tree n2)"
ai_add "${t}" crates/core/src/event.rs \
  'pub struct AuthEventId(u64);' \
  'pub struct Ev { id: AuthEventId }' \
  'impl Ev { pub fn id(&self) -> AuthEventId { todo!() } }'
ai_viol "N2 R1a auth event id in return value" "${t}" R1a 1

# N3 R1a 境界の中の型を外で返す
t="$(ai_tree n3)"
ai_add "${t}" crates/core/src/pending.rs 'pub fn pending() -> Vec<NewAuditEntry> { vec![] }'
ai_viol "N3 R1a boundary type returned outside" "${t}" R1a 1

# N4 R1b 別の crate の公開の欄
t="$(ai_tree n4)"
ai_add "${t}" crates/client/src/claims.rs 'pub struct Claims { pub principal: PrincipalId }'
ai_viol "N4 R1b public field" "${t}" R1b 1

# N5 R1c View の型
t="$(ai_tree n5)"
ai_add "${t}" crates/core/src/db_contract/audit.rs 'pub struct AuditRecordView { actor: AuditActor }'
ai_viol "N5 R1c view type" "${t}" R1c 1

# N6 R2 照会の口
t="$(ai_tree n6)"
ai_add "${t}" crates/core/src/query.rs 'pub trait AuditQuery { fn list_audit_entries(&self) -> Vec<u8>; }'
ai_viol "N6 R2 query entry point" "${t}" R2 2

# N7 R3a カーソルが形を見せる
t="$(ai_tree n7)"
ai_add "${t}" crates/core/src/cursor.rs 'pub struct ExportCursor { pub pos: u64 }'
ai_viol "N7 R3a cursor shape" "${t}" R3a 1

# N8 R3c カーソルの引数が整数
t="$(ai_tree n8)"
ai_add "${t}" crates/core/src/page.rs 'pub fn next_page(cursor: u64) -> u8 { 0 }'
ai_viol "N8 R3c cursor argument" "${t}" R3c 1

# N9 R3d カーソルの定義が内部 ID を持つ
t="$(ai_tree n9)"
ai_add "${t}" crates/core/src/cur.rs \
  'pub struct PageCursor(Vec<u8>);' \
  'pub struct ResumeCursor { last: PrincipalId }'
ai_viol "N9 R3d cursor holds internal id" "${t}" R3d 1

# N10 R3b カーソル型の公開の口の戻り値が整数
t="$(ai_tree n10)"
ai_add "${t}" crates/core/src/pagecur.rs \
  'pub struct PageCursor(Vec<u8>);' \
  'impl PageCursor { pub fn pos(&self) -> u64 { 0 } }'
ai_viol "N10 R3b cursor method returns integer" "${t}" R3b 1

# N11 R1a マクロで作る内部の認証イベント ID を外の公開の口が返す
t="$(ai_tree n11)"
ai_add "${t}" crates/client/src/ev.rs 'pub fn ev() -> AuditAuthnEventId { todo!() }'
ai_viol "N11 R1a authn event id in return value" "${t}" R1a 1

# N12 R1a 対の型（内部の認証イベント ID を含む）を外の公開の口が返す
t="$(ai_tree n12)"
ai_add "${t}" crates/client/src/pair.rs 'pub fn pair() -> AuditAuthnEventPair { todo!() }'
ai_viol "N12 R1a authn event pair in return value" "${t}" R1a 1

# N13 sector ごとの値だけを返す形は 0（外へ出してよい値と区別する）
t="$(ai_tree n13)"
ai_add "${t}" crates/client/src/sec.rs 'pub fn sec() -> AuditSectorAuthnEventId { todo!() }'
ai_run "N13 sector value alone is not a violation" "${t}" 0

# C1〜C3 検査不能（検知されないまま合格しない）
t="$(ai_tree c1)"
rm "${t}/crates/core/src/db_contract/principal.rs"
ai_run "C1 missing sentinel is not inspectable" "${t}" 2 "[check-audit-ids.sh] error: sentinel type or file is missing (R0); cannot inspect"

t="$(ai_tree c1b)"
sed -i.bak '/^    AuditAuthnEventId$/d' "${t}/crates/core/src/db_contract/audit.rs"
rm -f "${t}/crates/core/src/db_contract/audit.rs.bak"
ai_run "C1b missing authn event id sentinel is not inspectable" "${t}" 2 "[check-audit-ids.sh] error: sentinel type or file is missing (R0); cannot inspect"

t="$(ai_tree c2)"
ai_add "${t}" crates/newcrate/src/lib.rs 'pub fn x() {}'
ai_run "C2 unclassified crate is not inspectable" "${t}" 2
if [[ "${AI_LAST_OUT}" == *"crate not classified"* ]]; then
  pass "audit-ids: C2 reports unclassified crate"
else
  fail "audit-ids: C2 reports unclassified crate" "${AI_LAST_OUT}"
fi

# C3 引数を渡すと 2（外す口を作らない）
c3_rc=0
t="$(ai_tree c3)"
git -C "${t}" init -q
git -C "${t}" add -A
c3_out="$("${HOOK_BASH}" "${t}/scripts/check-audit-ids.sh" --skip 2>&1 < /dev/null)" || c3_rc=$?
if [ "${c3_rc}" -eq 2 ]; then
  pass "audit-ids: C3 argument is rejected"
else
  fail "audit-ids: C3 argument is rejected" "want rc=2, got rc=${c3_rc}: ${c3_out}"
fi

finish "part 19"
