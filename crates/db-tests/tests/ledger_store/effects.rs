//! 本人・資格情報・鍵の状態を持つ偽の実装と、その壊した形（`ledger_effects` の表に渡す）。

use super::{Fake, Mode, State, YieldOnce};
use fandhe_auth_core::db_contract::{
    CredentialId, LedgerEntryKind, LedgerRecord, LedgerSeq, LedgerTarget, PrincipalId,
    SigningKeyId, StoreError,
};
use fandhe_auth_db_tests::contract::ledger_effects::{
    LedgerEffectReadBack, LedgerEffectSeed, LedgerPrincipalEffects, LedgerPrincipalState,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy)]
struct Principal {
    state: LedgerPrincipalState,
    state_seq: i64,
    api_keys: i64,
    contact: bool,
}

impl Default for Principal {
    fn default() -> Self {
        Self {
            state: LedgerPrincipalState::Active,
            state_seq: 0,
            api_keys: 0,
            contact: false,
        }
    }
}

/// 対象ごとの状態。credential と鍵の値は最初の失効・退役の時刻。
#[derive(Default)]
pub(crate) struct Effects {
    principals: BTreeMap<Vec<u8>, Principal>,
    credentials: BTreeMap<Vec<u8>, Option<i64>>,
    keys: BTreeMap<String, Option<i64>>,
    /// 再適用で時刻を置いた記録の番号（壊した形と対照だけが使う）。
    credential_from: BTreeMap<Vec<u8>, i64>,
    key_from: BTreeMap<String, i64>,
    /// 通常の操作が時刻を置いた credential。`true` は復旧の完了。
    removed: BTreeMap<Vec<u8>, bool>,
    /// 効果を書かずに済みにした番号（壊した形だけが使う）。
    lost: BTreeSet<i64>,
}

fn drops(mode: Mode, target: &LedgerTarget) -> bool {
    matches!(
        (mode, target),
        (Mode::EffectsDropPrincipal, LedgerTarget::Principal(_))
            | (Mode::EffectsDropCredential, LedgerTarget::Credential(_))
            | (Mode::EffectsDropKey, LedgerTarget::SigningKey(_))
    )
}

impl Effects {
    /// 通常の削除・復旧の完了の後の読み返し。`at_ms` は失効させたときだけ渡し、既にある時刻は動かさない。
    pub(super) fn removed(&mut self, credential: &[u8], at_ms: Option<i64>, recovery: bool) {
        let slot = self.credentials.entry(credential.to_vec()).or_default();
        if slot.is_none() && at_ms.is_some() {
            *slot = at_ms;
            self.removed.insert(credential.to_vec(), recovery);
        }
    }
}

/// 適用した時刻を書く壊した形の固定の値。どの記録の時刻とも、秒へ丸めた値とも違う。
const APPLY_AT_MS: i64 = 1_800_000_000_000;

fn set_time(slot: &mut Option<i64>, at_ms: i64, rewrite: bool) {
    if rewrite || slot.is_none() {
        *slot = Some(at_ms);
    }
}

/// 再適用の記録 1 件の時刻を書く。`from` はその時刻を置いた記録の番号。
fn reapply_time(
    mode: Mode,
    slot: &mut Option<i64>,
    from: Option<i64>,
    record: &LedgerRecord,
    fresh: bool,
    rewrite: bool,
) -> bool {
    let seq = record.seq().get();
    let at_ms = match mode {
        Mode::EffectsStampsApplyTime => APPLY_AT_MS,
        Mode::EffectsTruncatesTime => record.at_ms() - record.at_ms() % 1_000,
        _ => record.at_ms(),
    };
    let moves = match mode {
        Mode::EffectsNewerRecordMovesTime => from.is_some_and(|from| seq > from),
        Mode::EffectsAlignsToOldestRecord => from.is_some_and(|from| seq < from),
        Mode::EffectsLowersTime => fresh && slot.is_some_and(|old| record.at_ms() < old),
        _ => false,
    };
    let writes = rewrite || moves || slot.is_none();
    if writes {
        *slot = Some(at_ms);
    }
    writes
}

/// 記録 1 件を状態へ反映する。
///
/// - `fresh`: この記録が初めて済みになる。
/// - `raced`: 呼び出しの最初の読みでは済みでなく、書く時には別の呼び出しが済みにしていた。
fn write(state: &mut State, mode: Mode, record: &LedgerRecord, fresh: bool, raced: bool) {
    use LedgerEntryKind as K;
    let seq = record.seq().get();
    let unguarded = match mode {
        Mode::EffectsRewritesStateOnRepeat => !fresh,
        Mode::EffectsStaleStateWrite => raced,
        Mode::EffectsOlderStopWins => fresh && record.kind() == K::PrincipalSuspension,
        _ => false,
    };
    let effects = &mut state.effects;
    match record.target() {
        LedgerTarget::Principal(id) => {
            let entry = effects
                .principals
                .entry(id.as_bytes().to_vec())
                .or_default();
            match record.kind() {
                K::PrincipalSuspension | K::PrincipalReactivation => {
                    let ignores_deletion = mode == Mode::EffectsReactivatesDeleted
                        || (mode == Mode::EffectsStopsDeleted
                            && record.kind() == K::PrincipalSuspension);
                    let deleted = entry.state == LedgerPrincipalState::Deleted && !ignores_deletion;
                    // この形は、呼び出し側が落とすと決めた記録の状態を書かない。
                    let dropped = mode == Mode::EffectsPicksLatestBeforeActor;
                    if !deleted && !dropped && (unguarded || seq > entry.state_seq) {
                        entry.state = if record.kind() == K::PrincipalSuspension {
                            LedgerPrincipalState::Suspended
                        } else {
                            LedgerPrincipalState::Active
                        };
                        entry.state_seq = seq;
                        if mode == Mode::EffectsStateWriteClearsContact {
                            entry.contact = false;
                        }
                    }
                }
                K::PrincipalDeletion => {
                    entry.state = LedgerPrincipalState::Deleted;
                    entry.state_seq = entry.state_seq.max(seq);
                }
                K::ContactChange => {
                    entry.contact = true;
                    if mode == Mode::EffectsContactWriteReactivates {
                        entry.state = LedgerPrincipalState::Active;
                    }
                }
                _ => {}
            }
            let revokes = match record.kind() {
                K::PrincipalApiKeysRevocation => true,
                K::PrincipalSuspension | K::PrincipalDeletion => mode != Mode::EffectsNoApiKeys,
                _ => false,
            };
            if mode == Mode::EffectsApiKeysWriteReactivates
                && record.kind() == K::PrincipalApiKeysRevocation
            {
                entry.state = LedgerPrincipalState::Active;
            }
            let revoked_after_deletion = record.kind() == K::PrincipalApiKeysRevocation
                && entry.state == LedgerPrincipalState::Deleted;
            if mode == Mode::EffectsDeletedApiKeysGoBack && revoked_after_deletion {
                entry.api_keys = 0;
                return;
            }
            if mode == Mode::EffectsIgnoresRevocationAfterDeletion && revoked_after_deletion {
                return;
            }
            if revokes {
                entry.api_keys = if mode == Mode::EffectsApiKeysOverwrite {
                    seq
                } else {
                    entry.api_keys.max(seq)
                };
            }
            if mode == Mode::EffectsApiKeysFollowLatest && record.kind() == K::PrincipalReactivation
            {
                entry.api_keys = 0;
            }
        }
        LedgerTarget::Credential(id) => {
            let key = id.as_bytes();
            let rewrite = mode == Mode::EffectsRewritesCredentialTime
                || (mode == Mode::EffectsReapplyMovesRemovalTime
                    && effects.removed.get(key) == Some(&false))
                || (mode == Mode::EffectsReapplyMovesRecoveryTime
                    && effects.removed.get(key) == Some(&true))
                || (mode == Mode::EffectsCollapsesBatchPerTarget
                    && effects.credential_from.contains_key(key));
            let from = effects.credential_from.get(key).copied();
            if let Some(slot) = effects.credentials.get_mut(key)
                && reapply_time(mode, slot, from, record, fresh, rewrite)
            {
                effects.credential_from.insert(key.to_vec(), seq);
            }
        }
        LedgerTarget::SigningKey(id) => {
            let key = id.as_str();
            let rewrite = mode == Mode::EffectsRewritesKeyTime
                || (mode == Mode::EffectsCollapsesBatchPerTarget
                    && effects.key_from.contains_key(key));
            let from = effects.key_from.get(key).copied();
            if let Some(slot) = effects.keys.get_mut(key)
                && reapply_time(mode, slot, from, record, fresh, rewrite)
            {
                effects.key_from.insert(key.to_owned(), seq);
            }
        }
        _ => {}
    }
}

/// 1 回の並びの中の別の記録を理由に、この記録の反映を落とす壊した形。
fn drops_in_batch(mode: Mode, batch: &[LedgerRecord], record: &LedgerRecord) -> bool {
    use LedgerEntryKind as K;
    let same_kind = |r: &&LedgerRecord| r.kind() == record.kind();
    let per_kind = matches!(
        record.target(),
        LedgerTarget::Credential(_) | LedgerTarget::SigningKey(_)
    );
    let state =
        |r: &LedgerRecord| matches!(r.kind(), K::PrincipalSuspension | K::PrincipalReactivation);
    let others = |newer: bool| {
        batch
            .iter()
            .filter(move |r| r.seq() != record.seq() && (r.seq() > record.seq()) == newer)
    };
    match mode {
        Mode::EffectsCollapsesBatchPerTarget => {
            per_kind && others(false).any(|r| r.target() == record.target())
        }
        Mode::EffectsFirstPerKind => per_kind && others(false).any(|r| same_kind(&r)),
        Mode::EffectsLastPerKind => per_kind && others(true).any(|r| same_kind(&r)),
        Mode::EffectsPicksLatestBeforeActor => {
            state(record) && others(true).any(|r| state(r) && r.target() == record.target())
        }
        Mode::EffectsTwoPerKind => {
            let mut earlier: Vec<&LedgerTarget> = Vec::new();
            for r in others(false).filter(|r| same_kind(r)) {
                if r.target() != record.target() && !earlier.contains(&r.target()) {
                    earlier.push(r.target());
                }
            }
            per_kind && earlier.len() >= 2
        }
        Mode::EffectsOneApiKeysRevocation => {
            record.kind() == K::PrincipalApiKeysRevocation && others(false).any(|r| same_kind(&r))
        }
        Mode::EffectsPicksLatestDestructive => others(true).any(|r| {
            r.target() == record.target()
                && matches!(
                    r.kind(),
                    K::CredentialRemoval
                        | K::RecoveryCredentialRemoval
                        | K::SigningKeyRetirement
                        | K::PrincipalDeletion
                )
        }),
        _ => false,
    }
}

/// 適用する記録の反映。`read_done` は呼び出しの最初に読んだ済みの番号。
pub(super) fn apply(
    state: &mut State,
    mode: Mode,
    batch: &[LedgerRecord],
    record: &LedgerRecord,
    fresh: bool,
    halted: bool,
    read_done: &BTreeSet<i64>,
) {
    let seq = record.seq().get();
    if mode == Mode::EffectsDropsBehindSkipped && (halted || state.effects.lost.contains(&seq)) {
        state.effects.lost.insert(seq);
        return;
    }
    // 失効の番号は残し、状態の書き込みだけを落とす形。
    let state_only = mode == Mode::EffectsPicksLatestBeforeActor;
    if drops(mode, record.target()) || (!state_only && drops_in_batch(mode, batch, record)) {
        return;
    }
    let raced = !fresh && !read_done.contains(&record.seq().get());
    let mode_of_write = if state_only && !drops_in_batch(mode, batch, record) {
        Mode::Correct
    } else {
        mode
    };
    write(state, mode_of_write, record, fresh, raced);
    // 再適用は、表が件数で読み返す passkey も失効させる。
    if let LedgerTarget::Credential(id) = record.target() {
        for own in state.credentials.values_mut() {
            if let Some(revoked) = own.get_mut(id.as_bytes()) {
                *revoked = true;
            }
        }
    }
    if mode == Mode::EffectsChangesUnrecorded {
        for principal in state.effects.principals.values_mut() {
            principal.contact |= record.kind() == LedgerEntryKind::ContactChange;
        }
        if matches!(record.target(), LedgerTarget::Credential(_)) {
            for slot in state.effects.credentials.values_mut() {
                set_time(slot, record.at_ms(), false);
            }
        }
        if matches!(record.target(), LedgerTarget::SigningKey(_)) {
            for slot in state.effects.keys.values_mut() {
                set_time(slot, record.at_ms(), false);
            }
        }
    }
}

/// 飛ばしたと報告する記録。壊した形だけが反映する。
pub(super) fn apply_skipped(state: &mut State, mode: Mode, record: &LedgerRecord) {
    let applies = matches!(
        (mode, record.target()),
        (
            Mode::EffectsAppliesSkippedPrincipal,
            LedgerTarget::Principal(_)
        ) | (
            Mode::EffectsAppliesSkippedCredential,
            LedgerTarget::Credential(_)
        ) | (Mode::EffectsAppliesSkippedKey, LedgerTarget::SigningKey(_))
    );
    if applies {
        write(state, mode, record, true, false);
    }
}

impl LedgerEffectSeed for Fake {
    async fn seed_active_principal(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        YieldOnce(false).await;
        let mut state = self.state();
        let id = principal.as_bytes().to_vec();
        state.effects.principals.entry(id).or_default();
        Ok(())
    }

    async fn seed_active_credential(
        &self,
        _: &PrincipalId,
        credential: &CredentialId,
    ) -> Result<(), StoreError> {
        YieldOnce(false).await;
        let mut state = self.state();
        let id = credential.as_bytes().to_vec();
        state.effects.credentials.insert(id, None);
        Ok(())
    }

    async fn seed_unretired_signing_key(&self, kid: &SigningKeyId) -> Result<(), StoreError> {
        YieldOnce(false).await;
        let mut state = self.state();
        state.effects.keys.insert(kid.as_str().to_owned(), None);
        Ok(())
    }
}

impl LedgerEffectReadBack for Fake {
    async fn read_ledger_principal_effects(
        &self,
        principal: &PrincipalId,
    ) -> Result<LedgerPrincipalEffects, StoreError> {
        YieldOnce(false).await;
        let state = self.state();
        let found = state.effects.principals.get(principal.as_bytes());
        let found = found.copied().unwrap_or_default();
        Ok(LedgerPrincipalEffects {
            state: found.state,
            api_keys_revoked_through: LedgerSeq::new(found.api_keys),
            contact_needs_reconfirmation: found.contact,
        })
    }

    async fn read_ledger_credential_revoked_at(
        &self,
        credential: &CredentialId,
    ) -> Result<Option<i64>, StoreError> {
        YieldOnce(false).await;
        let state = self.state();
        let found = state.effects.credentials.get(credential.as_bytes());
        found.copied().ok_or(StoreError::Unknown)
    }

    async fn read_ledger_signing_key_retired_at(
        &self,
        kid: &SigningKeyId,
    ) -> Result<Option<i64>, StoreError> {
        YieldOnce(false).await;
        let state = self.state();
        let found = state.effects.keys.get(kid.as_str());
        found.copied().ok_or(StoreError::Unknown)
    }
}
