//! 署名鍵の登録・切り替え・有効な kid の読み取り（`AUDB-24`）。鍵の本体は持たない。

use fandhe_auth_core::db_contract::{NewSigningKey, Rejection, SigningKeyId, StoreError};
use fandhe_auth_core::signing_alg::SigningAlg;

use super::{MemoryStore, State, fail_at, rejected};

#[derive(Clone)]
pub(super) struct SigningKeyRow {
    kid: SigningKeyId,
    alg: SigningAlg,
    status: KeyStatus,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyStatus {
    Standby,
    Active,
    Retired { at_ms: i64 },
}

/// 鍵の切り替えの失敗の注入点（試験専用。仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchInjection {
    /// 今の有効な鍵の退役の後。
    AfterRetire,
    /// 新しい鍵を入れた後、確定の直前。
    BeforeCommit,
}

/// kid は退役した行を含めて一意。行は消さない。
fn add(state: &mut State, key: &NewSigningKey, status: KeyStatus) -> Result<(), StoreError> {
    if state.signing_keys.iter().any(|r| r.kid == *key.kid()) {
        return Err(rejected(Rejection::AlreadyRegistered));
    }
    state.signing_keys.push(SigningKeyRow {
        kid: key.kid().clone(),
        alg: key.alg(),
        status,
    });
    Ok(())
}

impl MemoryStore {
    pub(super) fn add_standby_key(&self, key: &NewSigningKey) -> Result<(), StoreError> {
        self.atomically(|s| add(s, key, KeyStatus::Standby))
    }

    /// 旧い鍵の退役と新しい鍵の投入は同じ単位。
    pub(super) fn switch_key(
        &self,
        key: &NewSigningKey,
        now_ms: i64,
        stop: Option<SwitchInjection>,
    ) -> Result<(), StoreError> {
        self.atomically(|s| {
            for row in &mut s.signing_keys {
                if row.alg == key.alg() && row.status == KeyStatus::Active {
                    row.status = KeyStatus::Retired { at_ms: now_ms };
                }
            }
            fail_at(stop, SwitchInjection::AfterRetire)?;
            add(s, key, KeyStatus::Active)?;
            fail_at(stop, SwitchInjection::BeforeCommit)
        })
    }

    pub(super) fn active_keys(&self, alg: SigningAlg) -> Result<Vec<SigningKeyId>, StoreError> {
        Ok(self
            .lock()?
            .signing_keys
            .iter()
            .filter(|r| r.alg == alg && r.status == KeyStatus::Active)
            .map(|r| r.kid.clone())
            .collect())
    }

    /// 試験専用: `at` で失敗させる切り替え。契約の操作と同じ経路を通る。
    ///
    /// # Errors
    /// 注入点で [`StoreError::Unknown`]。それより前の拒否は契約の操作と同じ。
    pub async fn switch_active_signing_key_interrupted(
        &self,
        key: &NewSigningKey,
        now_ms: i64,
        at: SwitchInjection,
    ) -> Result<(), StoreError> {
        self.switch_key(key, now_ms, Some(at))
    }

    /// 試験の読み返し: 退役した鍵の退役の時刻。
    ///
    /// # Errors
    /// ロックが毒されていれば `Unknown`。
    pub async fn signing_key_retired_at(
        &self,
        kid: &SigningKeyId,
    ) -> Result<Option<i64>, StoreError> {
        Ok(self
            .lock()?
            .signing_keys
            .iter()
            .find_map(|r| match r.status {
                KeyStatus::Retired { at_ms } if r.kid == *kid => Some(at_ms),
                _ => None,
            }))
    }
}
