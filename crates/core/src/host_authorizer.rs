//! 組込み先の認可のポート `HostAuthorizer` の契約と誤りの型（TASK-725 1/6。HOST-14）。
//!
//! 呼ぶ側は本体、実装する側は組込み先。本体は管理操作の実行の前にこの口で認可を問い、`Ok(Decision::Allow)` のときだけ
//! 次の判定（再認証の窓・確認の明示・人の承認者）に進める。`Decision::Deny` と `Err(AuthorizeError)` は拒否として扱う
//! （HOST-14・HOST-15）。名前・置き場・`AdminAction` と `AuthorizeError` の集合は〔提案〕で、人の確認待ち（ACPT-7）。
//! 口の形は `D-2026-11-21-8`（HOST-21 の追記）に従い、特定のランタイムに依存しない（DPOL-1）。`actor`・`resource` は
//! 不透明な識別子で、組込み先の組織・所属の型を含まない（LIB-3）。
//!
//! 誤りを拒否へ畳み、拒否を監査へ送る公開の口は [`authorize_admin_action_recorded`]（`HOST-12`・`HOST-13`・`HOST-15`・`LIFE-40`）。
//!
//! 人の承認を `Allow` だけで通さない判定は `human_approval`（HOST-16・HAPR-1。#5287。crate 内のみ）。
//!
//! 管理者の 6 操作（招待・管理者の招待・再招待・停止・再開・削除）の関門は `admin_operation`（HAPR-20。#5699。crate 内のみ）。
//! 使い方と行・試験の対応は `docs/records/` の TASK-789 の記録（#5702。ファイル名の頭は `task-789-appr` で、`docs/records/` で 1 件だけに当たる）。
//!
//! 拒否を監査へ渡す道は `audit`（`HOST-13`・`HOST-15`）。公開するのは上の口と欄の型だけで、関門の側は crate 内のみ。
//!
//! 再招待の注記の型と検証は `reinvite_attestation`（HAPR-10。#550。crate 内のみ。判定の関数には渡さない）。
//!
//! 管理者の再招待の本文から確認の明示と注記を受ける入口は `reinvite_entry`（HAPR-8。#552。運用コマンドの attest は #553。crate 内のみ）。
//!
//! 代替アダプター（許可・拒否の固定値と失敗の注入）は `fake`（試験ビルドだけ。#5288）。
//!
//! 契約テストと許可に倒す変異の検知は `contract_tests`（試験ビルドだけ。#5289）。
//!
//! 管理者の 6 操作の関門の契約テストと、認可を省く変異の検知は `admin_operation_contract_tests`（試験ビルドだけ。#5701）。
//!
//! 本段で扱わないもの: `HostDeps` と `dyn` の取り方（TASK-714）。
//!
//! # 使い方（組込み先向け。#5290）
//!
//! 組込み先は [`HostAuthorizer`] を実装する。判定できないときは `Ok(Decision::Allow)` を返さず `Err` を返し、
//! 期限は組込み先が持って超えたら [`AuthorizeError::Timeout`] を返す（HOST-14・HOST-15）。
//! 管理操作では `authorize` を直接呼ばず（型では止められない）[`authorize_admin_action_recorded`] を通し、[`HostAuthorized`] の印を
//! 受けたときだけ次へ進む。拒否は理由を区別しない 1 種類の [`AdminActionDenied`] になる。`Allow` は人の承認を代えない（HOST-16）。
//! 読み違えの注意と行・試験の対応は `docs/records/task-725-host-authorizer.md`。
//!
//! ```
//! use core::future::Future;
//! use core::pin::pin;
//! use core::task::{Context, Poll, Waker};
//! use fandhe_auth_core::auth_event_sink::{AuthEvent, AuthEventSink, SinkError};
//! use fandhe_auth_core::host_authorizer::{
//!     ActorId, AdminAction, AuthorizeError, Decision, HostAuthorizer, ResourceId,
//!     authorize_admin_action_recorded,
//! };
//! use fandhe_auth_core::ports::Clock;
//!
//! struct MySink;
//!
//! impl AuthEventSink for MySink {
//!     async fn record(&self, _: AuthEvent) -> Result<(), SinkError> {
//!         Ok(()) // 記録先へ書き、書けなければ `Err` を返す。
//!     }
//! }
//!
//! struct MyClock;
//!
//! impl Clock for MyClock {
//!     fn now(&self) -> i64 {
//!         0 // 現在の UTC ミリ秒。
//!     }
//! }
//!
//! struct MyAuthorizer;
//!
//! impl HostAuthorizer for MyAuthorizer {
//!     async fn authorize(
//!         &self,
//!         actor: &ActorId,
//!         action: AdminAction,
//!         _: &ResourceId,
//!     ) -> Result<Decision, AuthorizeError> {
//!         match (actor.as_str(), action) {
//!             ("actor-1", AdminAction::Invite) => Ok(Decision::Allow),
//!             // 許可を決めていない操作（後から足される操作を含む）は拒否する。
//!             ("actor-1" | "actor-2", _) => Ok(Decision::Deny),
//!             _ => Err(AuthorizeError::Unavailable),
//!         }
//!     }
//! }
//!
//! fn run<T>(f: impl Future<Output = T>) -> T {
//!     let mut f = pin!(f);
//!     match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
//!         Poll::Ready(v) => v,
//!         Poll::Pending => panic!("not ready"),
//!     }
//! }
//!
//! let res = ResourceId::new("res-1").unwrap();
//! let allowed = |actor: &ActorId, action| {
//!     match run(authorize_admin_action_recorded(&MyAuthorizer, &MySink, &MyClock, actor, action, &res)) {
//!         Ok(mark) => {
//!             assert_eq!(mark.actor(), actor);
//!             true
//!         }
//!         Err(outcome) => {
//!             // 記録の成否は利用者への応答に出さない。
//!             let (_denied, recorded) = outcome.into_parts();
//!             assert_eq!(recorded, Ok(()));
//!             false
//!         }
//!     }
//! };
//! let ok = ActorId::new("actor-1").unwrap();
//! assert!(allowed(&ok, AdminAction::Invite));
//! assert!(!allowed(&ok, AdminAction::Delete));
//! for other in ["actor-2", "actor-3"] {
//!     assert!(!allowed(&ActorId::new(other).unwrap(), AdminAction::Invite));
//! }
//! ```
//!
//! # 型で閉じる道
//!
//! `Decision` に `Default`・`From<bool>` は無い。
//! ```compile_fail
//! use fandhe_auth_core::host_authorizer::Decision;
//! let _ = Decision::default();
//! ```
//! ```compile_fail
//! use fandhe_auth_core::host_authorizer::Decision;
//! let _ = Decision::from(true);
//! ```
//! 陽性対照:
//! ```
//! use fandhe_auth_core::host_authorizer::Decision;
//! let d = Decision::Deny;
//! assert_eq!(d, Decision::Deny);
//! ```
//! `AuthorizeError` は `#[non_exhaustive]` で、外の crate の網羅 `match` は通らない。
//! ```compile_fail
//! use fandhe_auth_core::host_authorizer::AuthorizeError;
//! fn f(e: AuthorizeError) -> u8 {
//!     match e {
//!         AuthorizeError::Unavailable => 0,
//!         AuthorizeError::Timeout => 1,
//!         AuthorizeError::Failed => 2,
//!     }
//! }
//! ```
//! ```
//! use fandhe_auth_core::host_authorizer::AuthorizeError;
//! fn f(e: AuthorizeError) -> u8 {
//!     match e {
//!         AuthorizeError::Unavailable => 0,
//!         _ => 1,
//!     }
//! }
//! assert_eq!(f(AuthorizeError::Timeout), 1);
//! ```
//! 不透明な識別子を経ずに `authorize` を呼べない。
//! ```compile_fail
//! use fandhe_auth_core::host_authorizer::{AdminAction, HostAuthorizer};
//! async fn f(h: &impl HostAuthorizer) {
//!     let _ = h.authorize("a", AdminAction::Invite, "r").await;
//! }
//! ```
//! ```
//! use fandhe_auth_core::host_authorizer::{ActorId, AdminAction, HostAuthorizer, ResourceId};
//! async fn f(h: &impl HostAuthorizer) {
//!     let a = ActorId::new("a").unwrap();
//!     let r = ResourceId::new("r").unwrap();
//!     let _ = h.authorize(&a, AdminAction::Invite, &r).await;
//! }
//! ```

use core::fmt;
use core::future::Future;

use crate::db_contract::PrincipalId;
use crate::dpop::base64url;
use crate::external_login::IdentifierError;

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until issuance (TASK-263) and transitions call the gate and the placement is decided by a human"
    )
)]
pub(crate) mod admin_operation;
#[cfg(test)]
mod admin_operation_contract_tests;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until issuance and transitions call the recorded admin gate (TASK-263)"
    )
)]
pub(crate) mod audit;
#[cfg(test)]
mod audit_tests;
#[cfg(test)]
mod contract_tests;
mod decide;
#[cfg(test)]
pub(crate) mod fake;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until issuance and transitions call the admin gate (TASK-263) and the placement of approval evidence is decided by a human"
    )
)]
pub(crate) mod human_approval;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until issuance wires the entry and audit (TASK-263) and the placement is decided by a human"
    )
)]
pub(crate) mod reinvite_attestation;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until issuance wires the entry (TASK-263) and the placement is decided by a human"
    )
)]
pub(crate) mod reinvite_entry;
pub use audit::authorize_admin_action_recorded;
pub use decide::{AdminActionDenied, HostAuthorized};
pub(crate) use decide::{AdminDenyReason, authorize_admin_action};

/// 操作する本人の不透明な識別子。空文字だけを拒否し、正規化しない（LIB-3）。
///
/// 組込み先の組織・所属・権限の型を持たない。本人の内部 ID は監査に載せてよい項目のため
/// `Debug` は値を出す（HOST-13）。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ActorId(String);

impl ActorId {
    /// 空文字なら誤り。
    pub fn new(value: impl Into<String>) -> Result<Self, IdentifierError> {
        let value = value.into();
        if value.is_empty() {
            return Err(IdentifierError);
        }
        Ok(Self(value))
    }

    /// 文字列として返す。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// 操作の対象の不透明な識別子。作り方は [`ActorId`] と同じ（LIB-3）。
///
/// 内部 ID に限る。メールアドレスなどを渡さない（HOST-13）。例外は [`AdminAction::DelegateApiKeyScope`] の scope の文字列。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResourceId(String);

impl ResourceId {
    /// 空文字なら誤り。
    pub fn new(value: impl Into<String>) -> Result<Self, IdentifierError> {
        let value = value.into();
        if value.is_empty() {
            return Err(IdentifierError);
        }
        Ok(Self(value))
    }

    /// 文字列として返す。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// 本人の内部 ID を認可へ渡す不透明な識別子（base64url。パディングなし）にする。内部 ID だけを渡す（`HOST-13`・`LIB-3`）。
pub(crate) fn principal_ref(p: &PrincipalId) -> String {
    base64url::encode(p.as_bytes())
}

/// 認可を問う操作。HOST-14 の操作の欄が名指す 4 つ、`HAPR-20` の再開・削除、`AMTH-24` の他の本人のキーの失効、`AMTH-19` の scope、本人の自己削除（集合は〔提案〕）。
///
/// 値の文字列表現（監査のラベル等）は未定のため持たない。
// 足したら、契約テスト（`crates/db-tests/src/contract/host_authorizer.rs`）の `ACTIONS` にも足す。自動では増えない。
// TODO(TASK-263): 復旧の承認などの追加と発行の規則。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AdminAction {
    /// 招待。
    Invite,
    /// 再招待。操作者自身を対象にした要求は、認可が許可しても [`authorize_admin_action_recorded`] が拒否する（`LIFE-40`）。
    Reinvite,
    /// 停止。操作者自身を対象にした要求は、認可が許可しても拒否する（`LIFE-39`・`LIFE-49`）。
    /// 組織の管理者であることだけを理由に許可しない（`LIFE-49`）。
    Suspend,
    /// API Key の発行。
    IssueApiKey,
    /// 他の本人の API Key の失効（`AMTH-24`。自分のキーの失効は認可を要しない）。
    RevokeApiKey,
    // 判別値を変えないため、既存の列挙子の後ろに足す（cargo-semver-checks の enum_no_repr_variant_discriminant_changed）。
    /// 再開。
    Resume,
    /// 管理者による削除。操作者自身を対象にした要求は、認可が許可しても拒否する（`LIFE-39`・`LIFE-49`）。
    /// 組織の管理者であることだけを理由に許可しない（`LIFE-49`）。
    Delete,
    /// `actor` が、`resource`（API Key の scope の要素の文字列。内部 ID ではない）の権限を今持つか（`AMTH-19`）。
    ///
    /// 発行時だけでなくキーの使用のたびに問う。`actor` はキーの持ち主で、その時点で操作している本人とは限らない。
    DelegateApiKeyScope,
    /// 管理者の招待。一般の招待（[`AdminAction::Invite`]）の許可とは別に判断する。名前は仮称で人の確認待ち。
    InviteAdministrator,
    /// 未使用の招待の取り消し。名前は仮称で人の確認待ち。
    RevokeInvitation,
    /// 未使用の招待の一覧の読み取り。名前は仮称で人の確認待ち。
    ListInvitations,
    /// 操作者が自分自身を削除する。`actor` と `resource` は同じ本人。名前は仮称で人の確認待ち。
    ///
    /// 組込み先は、操作者が管理者のときと判断できないときに `Ok(Decision::Allow)` を返さない（`LIFE-39`・`LIFE-49`）。
    /// 本体は操作者が管理者かを判定しない。
    DeleteOwnPrincipal,
}

impl AdminAction {
    /// 操作者自身を対象にできない操作か。認可が許可しても拒否する（`LIFE-39`・`LIFE-40`・`LIFE-49`）。
    /// wildcard を使わず、追加時に見直しを強いる。
    pub(crate) const fn forbids_self_target(self) -> bool {
        match self {
            Self::Reinvite | Self::Suspend | Self::Delete => true,
            Self::Invite
            | Self::IssueApiKey
            | Self::RevokeApiKey
            | Self::Resume
            | Self::DelegateApiKeyScope
            | Self::InviteAdministrator
            | Self::RevokeInvitation
            | Self::ListInvitations
            | Self::DeleteOwnPrincipal => false,
        }
    }
}

/// 自己対象を禁じる操作で、操作者と対象が同じか。本人の自己削除は、逆に違えば拒否する。比較は文字列の一致。
fn is_forbidden_self_target(action: AdminAction, actor: &ActorId, resource: &ResourceId) -> bool {
    let same = actor.as_str() == resource.as_str();
    match action {
        AdminAction::DeleteOwnPrincipal => !same,
        _ => action.forbids_self_target() && same,
    }
}

/// 認可の判定。2 値に閉じる。
///
/// `Default`・`From<bool>`・`FromStr` を実装せず、許可に倒れる暗黙の道を作らない（HOST-14）。
/// `#[non_exhaustive]` を付けないのは 2 値に閉じるためで（付けない理由を文書に書くことは `LIB-22` が求める）、
/// 網羅できる enum に列挙子を足すのは、Rust の semver の一般則で major になる。
/// `Allow` は人の承認の型へ変換できない。`From`・`Into` を持たない（HOST-16・HAPR-1。判定は `human_approval`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum Decision {
    /// 許可。次の判定へ進めてよいだけで、人の承認を代えない。
    Allow,
    /// 拒否。
    Deny,
}

/// 認可の呼び出しの失敗の種別。欄・`source`・文字列を持たない（SECR-23）。
///
/// 外向きの応答に出さず、認可の拒否と区別しない同じ形にする。本体はどの種別も拒否として扱う
/// （HOST-15。畳み込みは [`authorize_admin_action_recorded`]）。集合は〔提案〕。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthorizeError {
    /// 接続できない・応答が無い。
    Unavailable,
    /// 組込み先が持つ期限の内に終わらなかった（D-2026-11-21-8・Q-2026-11-01-16 の (a)）。
    Timeout,
    /// 組込み先が判定の誤りを返した。
    Failed,
}

impl fmt::Display for AuthorizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "host authorizer unavailable",
            Self::Timeout => "host authorizer timed out",
            Self::Failed => "host authorizer failed",
        })
    }
}

impl std::error::Error for AuthorizeError {}

/// 組込み先が実装する認可の口。本体が管理操作の実行の前に呼ぶ（HOST-14。名前は仮称）。
///
/// 必須メソッドだけを置く。`HOST-23` の追記（既定の実装を置くなら安全側に限る）に沿い、安全側の既定も置かない（この repo の選択）。
///
/// 実装側の義務:
/// - 判定できないときは `Ok(Decision::Allow)` を返さず `Err` を返す。
/// - 期限を自分で持ち、超えたら [`AuthorizeError::Timeout`] を返す。
/// - `Send + Sync` を満たす（HOST-25）。
/// - 知らない操作には `Ok(Decision::Allow)` を返さない。
/// - `action` を見ずに許可する実装・`_ => Allow` の実装は、操作が増えると更新しただけで許可が広がる
///   （管理者の招待 `InviteAdministrator` も許可する）ので直す。
/// - 操作を見る前に「管理者なら許可」と答える実装は、[`AdminAction::DeleteOwnPrincipal`] で管理者の自己削除を通す。
///   この操作を先に分け、管理者には許可しない。
///
/// 本体側の扱い: `Ok(Allow)` だけが次の判定に進める。`Deny` と `Err` は拒否（HOST-14・HOST-15）。
pub trait HostAuthorizer: Send + Sync {
    /// `actor` が `resource` に対し `action` をしてよいかを問う。
    ///
    /// # Errors
    ///
    /// 判定できなかったときの種別を返す。呼び出し側は許可として扱わない（HOST-15）。
    fn authorize(
        &self,
        actor: &ActorId,
        action: AdminAction,
        resource: &ResourceId,
    ) -> impl Future<Output = Result<Decision, AuthorizeError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

    struct Fixed(Result<Decision, AuthorizeError>);

    impl HostAuthorizer for Fixed {
        fn authorize(
            &self,
            _: &ActorId,
            _: AdminAction,
            _: &ResourceId,
        ) -> impl Future<Output = Result<Decision, AuthorizeError>> + Send {
            let r = self.0;
            async move { r }
        }
    }

    fn run<T>(f: impl Future<Output = T>) -> T {
        let mut f = pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        match f.as_mut().poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("not ready"),
        }
    }

    fn assert_send<T: Send>(_: &T) {}
    fn assert_err<T: std::error::Error + Send + Sync + 'static>() {}
    fn assert_ss<T: Send + Sync>() {}

    #[test]
    fn empty_identifiers_rejected() {
        assert!(ActorId::new("").is_err());
        assert!(ResourceId::new("").is_err());
        assert_eq!(ActorId::new("a").unwrap().as_str(), "a");
        assert_eq!(ResourceId::new("r").unwrap().as_str(), "r");
    }

    #[test]
    fn error_display_distinct_and_static_bounds() {
        let all = [
            AuthorizeError::Unavailable,
            AuthorizeError::Timeout,
            AuthorizeError::Failed,
        ];
        let texts: Vec<String> = all.iter().map(|e| e.to_string()).collect();
        for t in &texts {
            assert!(!t.is_empty());
            assert_eq!(texts.iter().filter(|x| *x == t).count(), 1);
        }
        assert_err::<AuthorizeError>();
        assert_ss::<Fixed>();
    }

    #[test]
    fn result_passes_through() {
        let a = ActorId::new("a").unwrap();
        let r = ResourceId::new("r").unwrap();
        for want in [
            Ok(Decision::Allow),
            Ok(Decision::Deny),
            Err(AuthorizeError::Timeout),
        ] {
            let h = Fixed(want);
            let fut = h.authorize(&a, AdminAction::Suspend, &r);
            assert_send(&fut);
            assert_eq!(run(fut), want);
        }
    }
}
