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
}

fn drops(mode: Mode, target: &LedgerTarget) -> bool {
    matches!(
        (mode, target),
        (Mode::EffectsDropPrincipal, LedgerTarget::Principal(_))
            | (Mode::EffectsDropCredential, LedgerTarget::Credential(_))
            | (Mode::EffectsDropKey, LedgerTarget::SigningKey(_))
    )
}

fn set_time(slot: &mut Option<i64>, at_ms: i64, rewrite: bool) {
    if rewrite || slot.is_none() {
        *slot = Some(at_ms);
    }
}

/// 記録 1 件を状態へ反映する。
///
/// - `fresh`: この記録が初めて済みになる。
/// - `raced`: 呼び出しの最初の読みでは済みでなく、書く時には別の呼び出しが済みにしていた。
fn write(state: &mut State, mode: Mode, record: &LedgerRecord, fresh: bool, raced: bool) {
    use LedgerEntryKind as K;
    let seq = record.seq().get();
    let at_ms = record.at_ms();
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
                    let deleted = entry.state == LedgerPrincipalState::Deleted
                        && mode != Mode::EffectsReactivatesDeleted;
                    if !deleted && (unguarded || seq > entry.state_seq) {
                        entry.state = if record.kind() == K::PrincipalSuspension {
                            LedgerPrincipalState::Suspended
                        } else {
                            LedgerPrincipalState::Active
                        };
                        entry.state_seq = seq;
                    }
                }
                K::PrincipalDeletion => {
                    entry.state = LedgerPrincipalState::Deleted;
                    entry.state_seq = entry.state_seq.max(seq);
                }
                K::ContactChange => entry.contact = true,
                _ => {}
            }
            let revokes = match record.kind() {
                K::PrincipalApiKeysRevocation => true,
                K::PrincipalSuspension | K::PrincipalDeletion => mode != Mode::EffectsNoApiKeys,
                _ => false,
            };
            if revokes {
                entry.api_keys = entry.api_keys.max(seq);
            }
            if mode == Mode::EffectsApiKeysFollowLatest && record.kind() == K::PrincipalReactivation
            {
                entry.api_keys = 0;
            }
        }
        LedgerTarget::Credential(id) => {
            if let Some(slot) = effects.credentials.get_mut(id.as_bytes()) {
                set_time(slot, at_ms, mode == Mode::EffectsRewritesCredentialTime);
            }
        }
        LedgerTarget::SigningKey(id) => {
            if let Some(slot) = effects.keys.get_mut(id.as_str()) {
                set_time(slot, at_ms, mode == Mode::EffectsRewritesKeyTime);
            }
        }
        _ => {}
    }
}

/// 適用する記録の反映。`read_done` は呼び出しの最初に読んだ済みの番号。
pub(super) fn apply(
    state: &mut State,
    mode: Mode,
    record: &LedgerRecord,
    fresh: bool,
    read_done: &BTreeSet<i64>,
) {
    if drops(mode, record.target()) {
        return;
    }
    let raced = !fresh && !read_done.contains(&record.seq().get());
    write(state, mode, record, fresh, raced);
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
