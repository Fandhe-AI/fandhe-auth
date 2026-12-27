//! ストレージ契約（`fandhe_auth_core::db_contract`）のメモリ実装（`LIB-6`・`TASK-716`）。
//!
//! 役割: 組込み先の DB を使わずに本体を試験で動かすための代替アダプター。呼び出し元は試験だけ。
//! 領域ごとの trait を 1 つの型 [`MemoryStore`] が実装し、状態は 1 つのロックで守る。
//!
//! - 書き込みは全て `atomically` を通し、状態の変更と記録を 1 単位で確定する（`AUDB-2`・`HOST-11`）。
//! - 秘密値は SHA-256 で持つ（`SECR-34`）。応答で返す `state`・`nonce`・WebAuthn の本体と、ユーザーコードの HMAC は core の型のまま持つ。
//! - 未実装の必須の操作は `Err(StoreError::Unknown)` を返す（fail-closed）。
//! - 一度だけの消費・原子性の操作のうち未実装のもの:
//!   - #7905（決定）・#7906（実装）: コード交換からの refresh の系列の開始。
//!   - #7772: 監査の追記。
//! - `Debug` は中身を出さない（`SECR-23`）。
//! - `seed_*`・`count_*`・`*_interrupted`・`fail_session_operation` は試験の準備・読み返し・失敗の注入の口で、契約の操作ではない。
//!
//! 参照は毎回ロックを取って状態を読むので、失効の操作が返った直後の参照・更新は失効後の状態を見る（`SESS-9`）。
//! 契約テストは、一部の契約を入口（`fandhe_auth_db_tests::suite`）で、ほかは表ごとに流す
//! （crate 内の `contract_*_tests.rs` と、配備の形の比較の `tests/placement.rs`。残りは未実施）。
//! 同じプロセスのロックで守るだけで、プロセスをまたぐ原子性の証拠にならない。
//! 名前と module の分け方は仮称で、人が確定する（`ACPT-7`）。

pub(crate) mod auth_code;
#[cfg(test)]
mod contract_grant_tests;
#[cfg(test)]
mod contract_identity_tests;
#[cfg(test)]
mod contract_recovery_tests;
#[cfg(test)]
mod contract_revocation_tests;
#[cfg(test)]
mod contract_session_suite_tests;
#[cfg(test)]
mod contract_session_tests;
#[cfg(test)]
mod contract_session_value_tests;
#[cfg(test)]
mod contract_suite_tests;
#[cfg(test)]
mod contract_tests;
#[cfg(test)]
mod contract_token_tests;
#[cfg(test)]
mod contract_unlink_tests;
mod credential;
mod device;
mod digest;
mod flow;
mod grant;
mod identity;
pub(crate) mod issuance;
mod ops;
mod outbox;
mod own_session;
#[cfg(test)]
mod own_session_tests;
mod pending;
pub(crate) mod records;
pub(crate) mod recovery;
pub(crate) mod redemption;
pub(crate) mod refresh;
pub(crate) mod reinvitation;
mod revocation;
mod session;
pub(crate) mod session_failure;
pub(crate) mod session_value;
pub(crate) mod signing;
mod webauthn;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Mutex, MutexGuard};

use fandhe_auth_core::db_contract::{
    AgentRegistrationId, CredentialEnrollment, DeviceRequestId, ExternalIdentityKey,
    ExternalRegistration, ExternalStore, FirstPasskeyGrantId, HeldPendingAuthz, IssuanceRequestId,
    IssuedClientId, PrincipalHandle, PrincipalId, RecoveryCodeId, Rejection, StoreError,
    WebauthnStateId,
};
use fandhe_auth_core::external_login::ConnectionId;

use digest::Digest;

/// 秘密値が空か。取り出しの箇所を増やさず、ハッシュの比較で見る（`SECR-16`）。
pub(crate) fn is_empty_secret(secret: &fandhe_auth_secret::SecretString) -> bool {
    digest::sha256(secret) == digest::sha256(&fandhe_auth_secret::SecretString::new(""))
}

/// ロックで守る状態。書き込みは写しに対して行うので `Clone`。
#[derive(Clone, Default)]
struct State {
    connections: Vec<ExternalRegistration>,
    webauthn: HashMap<WebauthnStateId, webauthn::WebauthnRow>,
    devices: HashMap<DeviceRequestId, device::DeviceRow>,
    pending: HashMap<Digest, HeldPendingAuthz>,
    recovery: HashMap<RecoveryCodeId, recovery::RecoveryRow>,
    sessions: HashMap<Digest, session::SessionRow>,
    agents: HashMap<AgentRegistrationId, revocation::AgentRow>,
    auth_codes: HashMap<Digest, auth_code::AuthCodeRow>,
    invitations: HashMap<Digest, redemption::InvitationRow>,
    principals: HashMap<PrincipalId, redemption::PrincipalRow>,
    enrollments: HashMap<PrincipalId, CredentialEnrollment>,
    /// 認証手段。失効しても行は残し、同じ ID を登録し直せないようにする。
    credentials: Vec<credential::CredentialRow>,
    /// ハンドルと本人。書き込む契約の操作は無く、試験の準備だけが入れる。
    handles: Vec<(PrincipalHandle, PrincipalId)>,
    links: Vec<(ExternalIdentityKey, PrincipalId)>,
    /// 無効な本人。無効化する契約の操作は無く、試験の準備だけが入れる。
    inactive_principals: HashSet<PrincipalId>,
    /// 有効と確認済みの接続。書き込む契約の操作は無く、試験の準備だけが入れる。解除はこれだけを数える。
    active_connections: HashSet<ConnectionId>,
    /// 無効な接続。無効化する契約の操作は無く、試験の準備だけが入れる。
    inactive_connections: HashSet<ConnectionId>,
    grants: HashMap<FirstPasskeyGrantId, grant::GrantRow>,
    pairwise: identity::PairwiseRows,
    attempts: HashMap<WebauthnStateId, redemption::AttemptRow>,
    reinvitations: HashMap<Digest, reinvitation::ReinvitationRow>,
    issuance_requests: HashSet<IssuanceRequestId>,
    issued_clients: HashSet<(PrincipalId, IssuedClientId)>,
    signing_keys: Vec<signing::SigningKeyRow>,
    lineages: HashMap<u64, refresh::LineageRow>,
    refreshes: HashMap<Digest, refresh::RefreshRow>,
    notices: Vec<outbox::NoticeRow>,
    /// 通知の ID と `jti` に使う連番。
    notice_seq: u64,
    changes: Vec<records::ChangeEntry>,
}

/// ストレージ契約のメモリ実装（試験専用）。
#[derive(Default)]
pub struct MemoryStore {
    state: Mutex<State>,
    /// 失敗の切り替え。`atomically` の写しに含めないため、状態と別のロックで持つ。
    session_failures: Mutex<session_failure::Failures>,
}

impl MemoryStore {
    /// 空のメモリ実装を作る。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 毒されたロックは成否不明に倒す。
    fn lock(&self) -> Result<MutexGuard<'_, State>, StoreError> {
        self.state.lock().map_err(|_| StoreError::Unknown)
    }

    /// 1 回のロックの中で写しを書き換え、`Ok` のときだけ差し替える。`Err` は何も残さない。
    ///
    /// 拒否を返しつつ書き込みを確定する経路は、`f` が `Ok` で返して呼び出し側が戻り値へ写す。
    fn atomically<T>(
        &self,
        f: impl FnOnce(&mut State) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut guard = self.lock()?;
        let mut staged = guard.clone();
        let out = f(&mut staged)?;
        *guard = staged;
        Ok(out)
    }
}

/// 契約の結果としての拒否。
fn rejected(kind: Rejection) -> StoreError {
    StoreError::Rejected(kind)
}

/// 指定の点で失敗させる（試験の注入）。契約の操作は `None` を渡す。
fn fail_at<P: PartialEq>(stop: Option<P>, here: P) -> Result<(), StoreError> {
    if stop == Some(here) {
        Err(StoreError::Unknown)
    } else {
        Ok(())
    }
}

impl fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryStore").finish_non_exhaustive()
    }
}

impl ExternalStore for MemoryStore {
    /// 確認と追加を 1 回のロックで行う（`AUDB-2`）。
    ///
    /// 同じ ID で内容が違う登録は、既存を残して `AlreadyRegistered` で拒否する。
    /// この扱いは仮で、未決（`Q-2026-11-02-13`）。
    async fn put_connection_registration(
        &self,
        registration: &ExternalRegistration,
    ) -> Result<(), StoreError> {
        self.atomically(|state| {
            let existing = state
                .connections
                .iter()
                .find(|r| r.connection_id() == registration.connection_id());
            match existing {
                Some(r) if r == registration => Ok(()),
                Some(_) => Err(rejected(Rejection::AlreadyRegistered)),
                None => {
                    state.connections.push(registration.clone());
                    Ok(())
                }
            }
        })
    }

    async fn list_connection_registrations(&self) -> Result<Vec<ExternalRegistration>, StoreError> {
        Ok(self.lock()?.connections.clone())
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use super::*;

    fn run<T>(f: impl Future<Output = T>) -> T {
        let mut f = pin!(f);
        match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("not ready"),
        }
    }

    // AUDB-2: 途中の失敗は何も残さず、成功は全部を反映する。
    #[test]
    fn atomically_commits_only_on_ok() {
        let store = MemoryStore::new();
        let write = |s: &mut State| {
            outbox::push_notice(s, outbox::NoticeTarget::Lineage(1))?;
            outbox::push_notice(s, outbox::NoticeTarget::Lineage(2))
        };
        let failed: Result<(), StoreError> = store.atomically(|s| {
            write(s)?;
            Err(StoreError::Unknown)
        });
        assert_eq!(failed, Err(StoreError::Unknown));
        assert!(store.lock().unwrap().notices.is_empty());
        store.atomically(write).unwrap();
        assert_eq!(store.lock().unwrap().notices.len(), 2);
    }

    // AUDB-5: 毒されたロックは成功と読まない。
    #[test]
    fn poisoned_lock_is_unknown() {
        let store = MemoryStore::new();
        std::thread::scope(|s| {
            let joined = s
                .spawn(|| {
                    let _guard = store.state.lock().unwrap();
                    panic!("poison");
                })
                .join();
            assert!(joined.is_err());
        });
        assert_eq!(
            run(store.list_connection_registrations()).map(|v| v.len()),
            Err(StoreError::Unknown)
        );
    }
}
