//! 認証 DB の永続化の契約 trait を、領域ごとに置く場所の骨組み（TASK-584 1/8）。
//!
//! 置き場は core の module とする案（2026-12-01 に利用者から委任を受けた主エージェントの案。決定ではなく、spec に記録なし）。
//! DPOL-38 は core に置く案を〔提案〕として許す（検討中）。module 名（仮称 `db_contract`）は人の確認待ち。
//! 独立 crate `fandhe-auth-db-contract` への切り出しは、人が LIB-15 の基準で判定して記録するまで行わない（DPOL-38）。
//!
//! 呼び出し元は組込み先の DB 実装と契約テスト（`fandhe-auth-db-tests`）。
//! DB ごとの実装・migration は組込み先の担当で、ここには置かない（LIB-1・LIB-14）。
//!
//! 後続の段で守る規則（本文は spec を正とし、ここでは ID で引く）:
//! - 全領域を受ける汎用 CRUD の trait は 0 個。書き込みは領域の意味を持つ名前の原子的な操作だけにする（AUDB-1・AUDB-2）。
//! - 具体的な問い合わせ文・ロック・DB の誤りコード・DB の具象型を、引数・戻り値・誤り型に出さない
//!   （AUDB-3・AUDB-5・DPOL-37・LIB-3）。
//! - DB ドライバ・非同期ランタイムに依存しない（DPOL-1・LIB-2）。時刻は引数で受ける（AUDB-16・DPOL-3）。
//!
//! 置かないもの: 運用・検査用の口（置き場は組込み先。DPOL-38）、メモリの代替アダプター（LIB-6）、契約テスト本体。
//! Plugin の登録簿を引く口（[`crate::external_login`]）は AUDB の契約ではないので、ここへ移さない。領域ごとの trait（14 個）を置いた。どれもメソッドを持たず、操作は後続の段で足す。
//! 将来の非同期の操作は既存の port と同じ `fn …(…) -> impl Future<Output = …> + Send` の形で足す想定（申し送り。形の決定ではない）。

// TODO(TASK-584): 書き込みを原子的な操作に限ることを実装する（3/8）。
// 独立 crate へ切り出すかの判定の記録は人が行う（LIB-15・DPOL-38）。LIB-15 の 4 基準を満たすと人が記録したときだけ切り出す。
// TODO(TASK-684): DPOL-37・DPOL-38 の依存の検査の対象に含める（中身は TASK-684 を正とする）。

mod audit;
mod auth_code;
mod credential;
mod device_request;
mod invitation;
mod issuance;
mod principal;
mod rate_limit;
mod recovery_code;
mod revocation;
mod session;
mod signing_key;
mod token;
mod webauthn_state;

pub use audit::AuditStore;
pub use auth_code::AuthCodeStore;
pub use credential::CredentialStore;
pub use device_request::DeviceRequestStore;
pub use invitation::InvitationStore;
pub use issuance::IssuanceStore;
pub use principal::PrincipalStore;
pub use rate_limit::RateLimitStore;
pub use recovery_code::RecoveryCodeStore;
pub use revocation::RevocationStore;
pub use session::SessionStore;
pub use signing_key::SigningKeyStore;
pub use token::TokenStore;
pub use webauthn_state::WebauthnStateStore;

/// 14 の trait を crate の外から名指しでき、`Send + Sync` の型が実装できる（AUDB-1）。
///
/// ```
/// use fandhe_auth_core::db_contract::*;
/// struct Unit;
/// impl PrincipalStore for Unit {}
/// impl CredentialStore for Unit {}
/// impl WebauthnStateStore for Unit {}
/// impl AuthCodeStore for Unit {}
/// impl TokenStore for Unit {}
/// impl SessionStore for Unit {}
/// impl DeviceRequestStore for Unit {}
/// impl InvitationStore for Unit {}
/// impl RecoveryCodeStore for Unit {}
/// impl SigningKeyStore for Unit {}
/// impl AuditStore for Unit {}
/// impl RevocationStore for Unit {}
/// impl RateLimitStore for Unit {}
/// impl IssuanceStore for Unit {}
/// fn assert_all<T: PrincipalStore + CredentialStore + WebauthnStateStore + AuthCodeStore + TokenStore + SessionStore + DeviceRequestStore + InvitationStore + RecoveryCodeStore + SigningKeyStore + AuditStore + RevocationStore + RateLimitStore + IssuanceStore>() {}
/// assert_all::<Unit>();
/// ```
///
/// `Send` でない型は実装できない（上位 trait の確認）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::PrincipalStore;
/// struct NotSend(std::rc::Rc<()>);
/// impl PrincipalStore for NotSend {}
/// ```
const _DOC: () = ();
