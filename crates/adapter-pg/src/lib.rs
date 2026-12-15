//! 認証 DB の契約の PostgreSQL 参照実装（試験専用。credential 登録は TASK-587 2/4〔AUDB-8〕、デバイスコードは TASK-591 2/4〔AUDB-13〕）。
//!
//! 本番のビルドには含めない。本番の DB 実装と migration は組込み先の担当で、ここでは作らない
//! （DPOL-38・LIB-14）。名前・置き場は仮称で、人の確認待ち。
//! WebAuthn の state の参照実装（TASK-588 2/4。AUDB-9）と、復旧コードの 1 コード 1 行の保存と消費（TASK-590 2/4。AUDB-12）、招待の消費・本人作成・初回 credential 登録（TASK-592 2/4。AUDB-14）も同じ crate に置く。
//! 冪等な発行（TASK-604 2/6。AUDB-28）と署名鍵（TASK-600 2/6。AUDB-24）の参照実装も同じ crate に置く。
//! outbox の貸出の参照実装も同じ crate に置く（TASK-599 2/8。AUDB-22）。
//! 監査の追記の参照実装も同じ crate に置く（TASK-611 2/4。AUDB-50）。契約テストは #846、更新・削除の拒否は #847。
//! 認証セッションの延長・失効の参照実装も同じ crate に置く（TASK-598 2/4。AUDB-21）。
//! セッションの値から 1 回で引く参照実装も同じ crate に置く（TASK-625 2/6。AUDB-59）。
//! 認可コードの発行の参照実装も同じ crate に置く（TASK-589 2/8。AUDB-10・AUDB-11）。交換・発行物の保存・再提示の失効・契約テストは実装済みで、結果は `docs/records/task-589-auth-code.md` にある。系列（TASK-594）との結び付けは未充足。
//! refresh の回転の参照実装も同じ crate に置く（TASK-594 2/6。AUDB-17）。再利用の検知・系列の失効・失効の通知の記録（#780）と失敗の注入（3/6）は実装済み。通知の宛先と内容は未充足。
//! 追加した操作（復旧コードの所有者・失効・再発行、再招待、登録の冪等、再認証・スコープ、連絡先・role）の参照実装も同じ crate に置く（TASK-610 5/8。AUDB-49。検討中のまま）。契約テストは #840・#841、一連の流れの結果は `docs/records/task-610-profile-ops.md`（#842）。
//! 再試行の扱いの分類も同じ crate に置く（TASK-605 1/8。AUDB-29。値は持たない）。
//! 上限つきで最初から再試行するループも同じ crate に置く（TASK-605 2/8。AUDB-29。値は持たない）。
//! この実装の合格は組込み先の実装の合格に数えず、AUDB-8・AUDB-9・AUDB-10・AUDB-11・AUDB-12・AUDB-13・AUDB-14・AUDB-17・AUDB-18・AUDB-21・AUDB-22・AUDB-24・AUDB-28・AUDB-29・AUDB-49・AUDB-50・AUDB-59 の確定にもならない（ACPT-7）。

#![forbid(unsafe_code)]

mod audit;
mod auth_code;
mod credential;
mod device_request;
mod invitation;
mod issuance;
mod principal;
mod recovery_code;
mod retry;
mod retry_class;
mod revocation;
mod session;
mod signing_key;
mod token;
mod webauthn_state;

pub use audit::{PgAuditStore, install_audit_schema};
pub use auth_code::{PgAuthCodeStore, install_auth_code_schema};
pub use credential::{PgCredentialStore, install_schema};
pub use device_request::{PgDeviceRequestStore, install_device_request_schema};
#[cfg(feature = "fault-injection")]
pub use invitation::InvitationFault;
pub use invitation::{PgInvitationStore, install_invitation_schema};
pub use issuance::{PgIssuanceStore, install_issuance_schema};
pub use principal::{PgPrincipalStore, install_principal_schema};
pub use recovery_code::{
    PgRecoveryCodeStore, consume_recovery_code_in, install_recovery_code_schema,
};
pub use retry::{AttemptError, RetryPolicy, RetryRun, run_from_start};
pub use retry_class::{RetryClass, reclassify_aborted, retry_class};
#[cfg(feature = "fault-injection")]
pub use revocation::RevocationFault;
pub use revocation::{PgRevocationStore, install_revocation_schema};
pub use session::{PgSessionStore, install_session_schema};
pub use signing_key::{PgSigningKeyStore, install_signing_key_schema};
pub use token::{PgTokenStore, install_token_schema};
#[cfg(feature = "fault-injection")]
pub use token::{RefreshFault, ReuseFault};
pub use webauthn_state::{PgWebauthnStateStore, install_webauthn_state_schema};

#[cfg(test)]
mod test_util {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};

    /// 単体試験用のランダムな秘密値（SECR-23）。
    pub(crate) fn rand_secret() -> String {
        (0..4)
            .map(|_| format!("{:016x}", RandomState::new().build_hasher().finish()))
            .collect()
    }
}
