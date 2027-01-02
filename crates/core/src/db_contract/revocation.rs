//! 領域「失効と送信 outbox」の契約 trait（TASK-584 2/8・TASK-599 1/8・TASK-602 1/6。AUDB-1・AUDB-22・AUDB-62）。
//!
//! 名前・型・操作の形はすべて仮称で人の確認待ち（ACPT-7）。型を置いただけで AUDB-22 を満たしたことにはならず、
//! 満たすかは DB ごとの実装（組込み先）と契約テスト（#787・#788・#789）で確かめる。
//! 1 領域として 1 つの trait にする。04 の仮称 `OutboxStore` の操作もここへ足す。

use std::fmt;
use std::future::Future;
use std::num::NonZeroU32;

use super::{
    ActingSessionCondition, AuthenticatedSession, CredentialId, LedgerEntryKind, LedgerRecord,
    LedgerTarget, PrincipalId, Recorded, SessionHandle, SessionId, SessionRevocation, StoreError,
};
use crate::auth_config::AuthConfig;

macro_rules! opaque_id {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Clone, PartialEq, Eq, Hash)]
        pub struct $name(Vec<u8>);

        impl $name {
            /// 空なら `None`。
            pub fn new(bytes: Vec<u8>) -> Option<Self> {
                if bytes.is_empty() {
                    None
                } else {
                    Some(Self(bytes))
                }
            }

            /// 元のバイト列。
            pub fn as_bytes(&self) -> &[u8] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    };
}

opaque_id!(
    /// outbox の 1 件の ID（不透明なバイト列。仮称）。比較は完全一致で、`Debug` は値を出さない。
    OutboxEntryId
);
opaque_id!(
    /// 通知の冪等キー `jti`（仮称）。受け側はこれで冪等にする（AUDB-22・AUDB-23）。`Debug` は値を出さない。
    /// 値は失効の記録のときに決め、貸出・再送・pull で変えない（`RVPG-8`）。
    OutboxJti
);
opaque_id!(
    /// 貸出を受ける送信者の識別（仮称）。`Debug` は値を出さない。
    OutboxSenderId
);

opaque_id!(
    /// エージェントの登録の ID（不透明なバイト列。仮称）。`Debug` は値を出さない。
    AgentRegistrationId
);

/// 本人単位の失効 1 件（仮称。`RVPG-3`）。欄は private。時刻は呼び出し側が渡す（AUDB-16）。
#[derive(Debug, Clone)]
pub struct PrincipalRevocation {
    principal: PrincipalId,
    at_ms: i64,
}

impl PrincipalRevocation {
    /// 失効の対象の本人と時刻（UTC ミリ秒）から作る。
    pub fn new(principal: PrincipalId, at_ms: i64) -> Self {
        Self { principal, at_ms }
    }

    /// 失効の対象の本人。
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// 失効の時刻（UTC ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
}

/// 本人の全セッションの失効 1 件（仮称。`AUDB-47`・`SESS-28`）。欄は private。
///
/// `keep_session` は操作中のセッションで、失効させず、その `sid` の通知も 0 件にする（欄の形は仮置き）。
#[derive(Debug, Clone)]
pub struct PrincipalSessionsRevocation {
    principal: PrincipalId,
    keep_session: Option<super::SessionId>,
    at_ms: i64,
}

impl PrincipalSessionsRevocation {
    /// 本人・残すセッション・時刻（UTC ミリ秒）から作る。
    pub fn new(principal: PrincipalId, keep_session: Option<super::SessionId>, at_ms: i64) -> Self {
        Self {
            principal,
            keep_session,
            at_ms,
        }
    }

    /// 失効の対象の本人。
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// 失効させない認証セッション。
    pub fn keep_session(&self) -> Option<&super::SessionId> {
        self.keep_session.as_ref()
    }

    /// 失効の時刻（UTC ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
}

/// 本人が識別子で指した自分の認証セッション 1 件の失効（仮称。`SESS-29`）。欄は private。
///
/// `principal` と `current`（操作中のセッション）は要求の認証結果から取り、利用者の入力から組み立てない。`handle` は入力でよい。
#[derive(Debug)]
pub struct OwnSessionRevocation {
    acting: ActingSessionCondition,
    handle: SessionHandle,
}

impl OwnSessionRevocation {
    /// 本人・対象の識別子・操作中のセッション・時刻（UTC ミリ秒）から作る。
    pub fn new(
        principal: PrincipalId,
        handle: SessionHandle,
        current: SessionId,
        at_ms: i64,
    ) -> Self {
        let current = AuthenticatedSession::new(current, principal);
        Self {
            acting: ActingSessionCondition::new(current, at_ms),
            handle,
        }
    }

    /// 失効を求めた本人。
    pub fn principal(&self) -> &PrincipalId {
        self.acting.principal()
    }

    /// 対象を指す識別子。
    pub fn handle(&self) -> &SessionHandle {
        &self.handle
    }

    /// 操作中のセッション。[`ActingSessionCondition`] の条件を満たすことが失効の条件で、結果（[`OwnSessionRevoked`]）の判定にも使う。
    pub fn current(&self) -> &SessionId {
        self.acting.session()
    }

    /// 失効の時刻（UTC ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.acting.at_ms()
    }
}

/// 個別失効で失効させた行が、操作中のセッションかどうか（仮称。`LGUI-22`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OwnSessionRevoked {
    /// 操作中のセッションを失効させた。呼び出し側は認証 Cookie を消去する。
    Current,
    /// 操作中でないセッションを失効させた。
    Other,
}

/// 認証手段の失効の後に、操作中のセッションをどうするか（名前は仮称。`SESS-33`・`SESS-34`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ActingSessionAfter {
    /// 操作中のセッションだけを残し、本人のほかのセッションと系列を失効させる（`SESS-34`）。
    Keep,
    /// 操作中のセッションも含めて、本人の全部を失効させる。
    Revoke,
}

/// 認証手段の失効 1 件（仮称。`SESS-33`・`SESS-34`）。欄は private。
///
/// 本人と時刻は操作中のセッションの条件（[`ActingSessionCondition`]）から取り、条件を省く形は無い。
#[derive(Debug, Clone)]
pub struct CredentialRevocation {
    acting: ActingSessionCondition,
    credential_id: CredentialId,
    after: ActingSessionAfter,
    ledger_record: Option<LedgerRecord>,
}

impl CredentialRevocation {
    /// 操作中のセッションの条件・認証手段・失効の後のセッションの扱いから作る。
    pub fn new(
        acting: ActingSessionCondition,
        credential_id: CredentialId,
        after: ActingSessionAfter,
    ) -> Self {
        Self {
            acting,
            credential_id,
            after,
            ledger_record: None,
        }
    }

    /// 台帳に先に書いた記録（仮称）を添える。適用済みの番号は実装が進める。
    ///
    /// 種類が passkey の削除でない・対象が [`Self::credential_id`] でない・
    /// [`LedgerEntryKind::accepts_actor`] を満たさない記録は `None`。
    ///
    /// 欠番と記録した番号の記録を添えた操作は、実装が `Err` にし、何も変えない
    /// （[`LedgerApplicationStore::settle_ledger_gaps`](super::LedgerApplicationStore::settle_ledger_gaps)）。
    pub fn with_ledger_entry(mut self, record: LedgerRecord) -> Option<Self> {
        let matches = record.kind() == LedgerEntryKind::CredentialRemoval
            && matches!(record.target(), LedgerTarget::Credential(id) if *id == self.credential_id)
            && record.kind().accepts_actor(record.actor());
        matches.then(|| {
            self.ledger_record = Some(record);
            self
        })
    }

    /// 添えた台帳の記録。
    pub fn ledger_entry(&self) -> Option<&LedgerRecord> {
        self.ledger_record.as_ref()
    }

    /// 失効の条件にする操作中のセッション。
    pub fn acting(&self) -> &ActingSessionCondition {
        &self.acting
    }

    /// 認証手段を持つ本人（操作中のセッションの本人）。
    pub fn principal(&self) -> &PrincipalId {
        self.acting.principal()
    }

    /// 失効させる認証手段。
    pub fn credential_id(&self) -> &CredentialId {
        &self.credential_id
    }

    /// 失効の後の操作中のセッションの扱い。
    pub fn after(&self) -> ActingSessionAfter {
        self.after
    }

    /// 失効させない認証セッション。[`ActingSessionAfter::Keep`] のときの操作中のセッション。
    pub fn keep_session(&self) -> Option<&super::SessionId> {
        match self.after {
            ActingSessionAfter::Keep => Some(self.acting.session()),
            ActingSessionAfter::Revoke => None,
        }
    }

    /// 失効の時刻（UTC ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.acting.at_ms()
    }
}

/// エージェントの登録の失効 1 件（仮称。`AGCR-37`・`RVPG-2`）。欄は private。
#[derive(Debug, Clone)]
pub struct AgentRegistrationRevocation {
    id: AgentRegistrationId,
    at_ms: i64,
}

impl AgentRegistrationRevocation {
    /// 失効の対象の登録と時刻（UTC ミリ秒）から作る。
    pub fn new(id: AgentRegistrationId, at_ms: i64) -> Self {
        Self { id, at_ms }
    }

    /// 失効の対象の登録。
    pub fn id(&self) -> &AgentRegistrationId {
        &self.id
    }

    /// 失効の時刻（UTC ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
}

/// 貸出の結果（仮称）。欄は private。
///
/// 通知の本文は持たない。本文の型は #801 では決めておらず、欄を足すと
/// コンストラクタが変わりうる（申し送り）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeasedOutboxNotice {
    entry_id: OutboxEntryId,
    jti: OutboxJti,
    lease_expires_at_ms: i64,
}

impl LeasedOutboxNotice {
    /// 貸出の結果を作る。
    pub fn new(entry_id: OutboxEntryId, jti: OutboxJti, lease_expires_at_ms: i64) -> Self {
        Self {
            entry_id,
            jti,
            lease_expires_at_ms,
        }
    }

    /// 貸し出した 1 件の ID。
    pub fn entry_id(&self) -> &OutboxEntryId {
        &self.entry_id
    }

    /// 冪等キー。
    pub fn jti(&self) -> &OutboxJti {
        &self.jti
    }

    /// 貸出の期限（UNIX ミリ秒）。`now_ms` がこの値以上なら期限切れ。
    pub fn lease_expires_at_ms(&self) -> i64 {
        self.lease_expires_at_ms
    }
}

/// 貸出の期限 `now_ms + lease_ms` を求める（AUDB-16）。あふれたら `None`。
pub fn outbox_lease_expires_at_ms(now_ms: i64, lease_ms: NonZeroU32) -> Option<i64> {
    now_ms.checked_add(i64::from(lease_ms.get()))
}

/// 貸出の期限の設定の検査の拒否の理由（`AUDB-23`・`HOST-17`）。設定値は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutboxLeaseError {
    /// 未設定。
    Unset,
    /// ミリ秒に切り捨てると 0 になる（期限 0 は貸出を外す形になる。AUDB-22）。
    TooShort,
    /// 契約の引数（`u32` のミリ秒）で表せない。型の表現の限界で、要件の上限ではない。
    NotRepresentable,
}

impl fmt::Display for OutboxLeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::Unset => "unset",
            Self::TooShort => "too short",
            Self::NotRepresentable => "not representable",
        };
        write!(f, "invalid outbox_lease: {kind}")
    }
}

impl std::error::Error for OutboxLeaseError {}

/// 設定から貸出の期限のミリ秒を検査して作る。未設定は拒否し、既定値で埋めない（fail-closed。`HOST-17`）。
/// 切り捨ては期限を短くする向きで、重複は増えうるが取りこぼしは増えない。
///
/// 数値の上限は置かない（実際の値の決定は組込み先。`AUDB-23`。`D-2026-12-25-4` の (3)(b)。#7894）。
/// 数値の下限は置かない（利用者の決定。`D-2026-12-25-5` の (3)(d)）。短すぎる値は、送り直しの側に倒れる。
/// ただし `AuthConfig::validate` は、`outbound_timeout` 以下（`D-2026-12-28-2` の (3)(e)）と、通知の送出の 2 秒以下を
/// 拒否する。2 秒の側は実質の下限で、上の決定を改めた（利用者の答え。2026-12-28。仕様への記録は次の回）。この関数はどちらも見ない。
pub(crate) fn outbox_lease_ms(config: &AuthConfig) -> Result<NonZeroU32, OutboxLeaseError> {
    let lease = config.outbox_lease().ok_or(OutboxLeaseError::Unset)?;
    let millis =
        u32::try_from(lease.as_millis()).map_err(|_| OutboxLeaseError::NotRepresentable)?;
    NonZeroU32::new(millis).ok_or(OutboxLeaseError::TooShort)
}

/// 失効と送信 outbox の永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// 原子的な単位: 失効の確定と通知の記録は 4 種（セッション・本人・認証手段・エージェントの登録）の口ごとに 1 操作（AUDB-62）。
/// 通知だけを単独で記録する口は置かない。取り出しは貸出の期限つきの 1 操作（AUDB-22）。
///
/// ```
/// use std::num::NonZeroU32;
/// use fandhe_auth_core::db_contract::{
///     AgentRegistrationRevocation, CredentialRevocation, LeasedOutboxNotice, OutboxEntryId,
///     OutboxSenderId, PrincipalRevocation, PrincipalSessionsRevocation, Recorded, RevocationStore,
///     SessionRevocation, StoreError,
/// };
/// struct Unit;
/// impl RevocationStore for Unit {
///     fn lease_outbox_notice(
///         &self,
///         _sender: &OutboxSenderId,
///         _now_ms: i64,
///         _lease_ms: NonZeroU32,
///     ) -> impl std::future::Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
///         std::future::ready(Ok(None))
///     }
///     fn complete_outbox_notice(
///         &self,
///         _entry_id: &OutboxEntryId,
///         _now_ms: i64,
///     ) -> impl std::future::Future<Output = Result<bool, StoreError>> + Send {
///         std::future::ready(Ok(false))
///     }
///     fn revoke_session_with_notice(
///         &self,
///         _: Recorded<SessionRevocation>,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Ok(()))
///     }
///     fn revoke_principal_with_notice(
///         &self,
///         _: Recorded<PrincipalRevocation>,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Ok(()))
///     }
///     fn revoke_principal_sessions_with_notice(
///         &self,
///         _: Recorded<PrincipalSessionsRevocation>,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
///     fn revoke_credential_with_notice(
///         &self,
///         _: Recorded<CredentialRevocation>,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Ok(()))
///     }
///     fn revoke_agent_registration_with_notice(
///         &self,
///         _: Recorded<AgentRegistrationRevocation>,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Ok(()))
///     }
/// }
/// ```
///
/// 操作は必須で、本体の無い実装は通らない（既定の実装で緩めない。HOST-23）。
///
/// 通知は at-least-once で、重複の送出はありうる。受け側は `jti` で冪等にする（`AUDB-23`）。
/// 失敗した送出の再送・試行の回数・打ち切りはこの trait に持たない（`AUDB-22` が `RVPG-28`〜`RVPG-37` へ分ける）。
///
/// 記録（[`Recorded`]）の無い失効は渡せない（HOST-11）。
///
/// 組込み先がコードで確かめること（契約テストでは見つけられない形がある）:
///
/// - 操作を確定した後に、系列の失効や通知を別の書き込みで行わない（`AUDB-18`）。その間に止まると系列が残る。
///   契約テストが途中で止めて系列まで見るのは、1 件のセッション・本人・本人の全セッション・認証手段・
///   登録 1 件の失効、ログインでの値の入れ替え、復旧の完了、コードの再提示、登録が持ち主の系列の refresh の再提示。
///   どれも、試験専用の口が本番と同じ並びを流し、別の書き込みより後の点でも止まるときだけ見つけられる。
///   全部の点が最初の確定の前にある作りは分からない。
///   自分のセッションの個別の失効・接続単位の失効・系列 1 本の失効と、セッションが持ち主の系列の refresh の
///   再提示は、途中で止める口が無く、戻った後の読み返しでは区別できない。
///
/// 破壊的変更: 失効の 4 口は必須で、既存の実装（参照実装と組込み先）は 4 口の実装が必須になる（追跡は TASK-602）。
/// 参照実装（adapter-pg）は 4 口を実装した（#801）。原子性の失敗注入は #802、変異は #803。
/// TASK-608 2/8 で `revoke_principal_sessions_with_notice` も同じ形の必須メソッドとして足した。
/// TASK-608 3/8 で本人単位の 2 口に系列の失効の義務を足した（署名は変えない）。既存の実装は新しい契約テストに落ちうる（LIB-12）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{RevocationStore, SessionId, SessionRevocation};
/// async fn f(s: &impl RevocationStore) {
///     let r = SessionRevocation::new(SessionId::new("x").unwrap(), 0);
///     let _ = s.revoke_session_with_notice(r).await;
/// }
/// ```
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::RevocationStore;
/// struct Unit;
/// impl RevocationStore for Unit {}
/// ```
pub trait RevocationStore: Send + Sync {
    /// 未完了の 1 件を貸し出す（AUDB-22）。
    ///
    /// 契約:
    /// - 1 つの原子的な操作で、貸出の無い 1 件か、貸出の期限が切れた（`lease_expires_at_ms <= now_ms`）1 件を貸し出す。
    ///   期限切れの取り直しはこの操作の義務で、外した実装は取りこぼしになる。
    /// - 期限は `now_ms + lease_ms`（[`outbox_lease_expires_at_ms`]）で、送信者を記録する。
    ///   `lease_ms` は設定（`AuthConfig` の `outbox_lease`）から渡し、コードに直書きしない（AUDB-23）。
    ///   回復時間の最大値が期限以下に収まることは契約テスト側で確かめる（#788・#790）。
    /// - 期限内の貸出のある 1 件を別の送信者へ同時に貸さない。複数の送信者が同時に呼んでも、同じ 1 件を持つのは 1 者だけ。
    /// - 読んでから書く 2 往復に分けず、トランザクション・接続・ロックを外に出さない（AUDB-2・AUDB-3・DPOL-37）。
    ///   原子性は型で縛れず、実装（組込み先）の義務で、契約テストで確かめる。
    /// - 期限は引数の `now_ms` だけで判定し、DB・プロセスの時計を読まない（AUDB-16）。
    /// - 対象が無ければ `Ok(None)`。完了済みの 1 件は時刻によらず貸し出さない。取り出す順序は保証しない（未決）。
    /// - 期限の計算があふれるときは状態を変えず `Ok(None)`（取りこぼしにならない側）。
    /// - 成否不明は [`StoreError::Unknown`]。成功と読まず、貸出を受けていないものとして扱う（AUDB-28）。
    ///   反映されていても期限切れで取り直されるので、取りこぼしは出ない。
    /// - 誤りは DB の誤りコード・問い合わせ文・ロックの名前を運ばない（AUDB-5・LIB-3）。
    fn lease_outbox_notice(
        &self,
        sender: &OutboxSenderId,
        now_ms: i64,
        lease_ms: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send;

    /// 送出に成功した 1 件を完了済みにする（AUDB-22）。
    ///
    /// 契約:
    /// - 1 つの原子的な条件付き更新。完了済みの 1 件は以後どの時刻でも貸し出されない。
    /// - 未完了から完了へ移したら `Ok(true)`。既に完了済み、または保存されていない ID なら状態を変えず `Ok(false)`。
    ///   何度呼んでも結果の状態は同じ。`false` は at-least-once の重複した送出の材料になる。
    /// - `now_ms` は完了の時刻の記録に使い、DB の時計を読まない（AUDB-16）。
    /// - 成否不明は [`StoreError::Unknown`]。成功と読まない。反映されていなければ期限切れで取り直され再送になる。
    /// - 未決（仮称。決める人は利用者）: 貸出の期限が切れた後・別の送信者が取り直した後の完了を受け付けるか。
    ///   暫定は受け付ける（持ち主を照合しない）。受け付けても取りこぼしは増えず、拒むと送出済みの再送が増えるため。
    fn complete_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        now_ms: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// 認証セッション 1 件の失効の確定と、送信 outbox への通知の記録を 1 操作で行う（AUDB-62・HOST-11・HOST-12）。
    ///
    /// 契約（以降の 3 つの失効の口も同じ。違いは各口の doc）:
    /// - 原子性: 失効の確定・outbox への通知の記録・[`Recorded`] の記録を 1 つの原子的な操作で書く。
    ///   どれかを書けないときは操作ごと失敗にし、状態を何も残さない。「失効だけ」「通知だけ」の状態は 0 件で、
    ///   型では縛れず実装の義務（契約テストで確かめる。#802・#803）。トランザクションを外に出さない（AUDB-2・AUDB-3）。
    /// - 対象: 未失効のそのセッション。通知は、その `sid` の行（トークンを交換したクライアントの分）ごとに 1 件（SESS-31・RVPG-1）。
    /// - 系列（TASK-608 3/8）: そのセッションに属する未失効の refresh の系列も同じ操作で失効させ、`jti` の全件を記録する
    ///   （AUDB-18 と同じ単位）。通知は新しく失効した系列ごとに 1 件で、既に失効済みの系列には書かない（`D-2026-12-31-3` の (3)(s)）。
    /// - 通知の `jti`: 実装が通知ごとに一意に付け、再送で変えない（RVPG-8。付け方は仮置きで人の確認待ち）。
    /// - 結果: 状態を変えたら `Ok(())`。未知の ID・失効済みは区別せず同じ [`StoreError::Rejected`]
    ///   （[`Rejection::AlreadyConsumed`](super::Rejection::AlreadyConsumed) を仮置き）を返し、行も記録も通知も変えない（THRT-25）。
    ///   必須要件は「未知と失効済みで差が出ない」ことだけ。
    /// - 時刻は引数の `at_ms` だけで扱い、DB・プロセスの時計を読まない（AUDB-16）。
    /// - 成否不明は [`StoreError::Unknown`] で成功と読まない（AUDB-28）。`Rejected` は再試行しない（AUDB-30）。
    ///   誤りに DB の誤りコード・問い合わせ文・ロックの名前を出さない（AUDB-5）。
    ///
    /// 未決（決める人は利用者）: 一様の拒否の種別。既存の [`SessionStore::revoke_session`](super::SessionStore::revoke_session) との関係
    /// （残す・畳む・通知の義務を足す）。それまで既存の失効の操作は通知の記録を約束しない。
    fn revoke_session_with_notice(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 本人単位の失効の確定と通知の記録を 1 操作で行う（AUDB-62・RVPG-3・RVPG-4・AGCR-40）。
    ///
    /// - 対象: その本人の未失効の認証セッション全部と、エージェントの登録全部。通知は失効したセッションの `sid` ごとと登録ごと。
    ///   登録を含めるのは厳しい側の仮置き（RVPG-4 は検討中）。
    /// - 系列（TASK-608 3/8）: その本人に属する refresh の系列の全件（本人のセッションと登録に属するもの。失効済みのセッションの分を含む）も同じ操作で失効させる。
    ///   系列の全ての refresh の失効と失効した `jti` の全件の記録を同じ単位で書く（AUDB-18 と同じ単位）。通知は新しく失効した系列ごとに 1 件で、既に失効済みの系列には書かない（`D-2026-12-31-3` の (3)(s)。契約ケース `AUDB-47/*-notices` が見る）。
    ///   系列と本人の結び付きの持ち方は実装に委ね、未決（決める人は利用者）。他の本人の系列・セッション・登録は変えない（AGCR-40）。
    /// - 結果: 失効させる対象が 0 件でも `Ok(())`。2 回目の呼び出しで通知を二重にしない（失効済みに通知を積まない）。
    ///   未知の本人は [`StoreError::Rejected`] で、行も記録も通知も変えない（形は仮置き）。
    /// - 原子性・`jti`・時刻・誤りは [`Self::revoke_session_with_notice`] と同じ。
    fn revoke_principal_with_notice(
        &self,
        revocation: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 本人の全セッション（操作中の 1 件を除く）の失効の確定と通知の記録を 1 操作で行う（AUDB-47・AUDB-62・SESS-28）。
    ///
    /// - 対象: その本人の未失効のセッションのうち `keep_session` 以外。エージェントの登録は変えない。
    ///   `keep_session` は本人で絞った後に除き、本人の未失効のセッションでなければ無視して全件を失効させる
    ///   （他の本人のセッションを残す手段にしない）。
    /// - 操作している側の無操作の期限（`SESS-19`）: `keep_session` が本人の未失効のセッションで、`at_ms` が
    ///   「最後の操作の時刻 + 無操作の期限の長さ」以上（ちょうどを含む。和を `i64` で表せない場合も）なら、
    ///   失効と同じ原子的な操作の中で [`StoreError::Rejected`]
    ///   （[`Rejection::AlreadyConsumed`](super::Rejection::AlreadyConsumed) を仮置き）にし、行も記録も通知も変えない。
    ///   失効させられる側には期限の条件を足さない。`keep_session` が `None` の呼び出しには条件が無い。通知は失効した `sid` の行ごとで、`keep_session` の分は 0 件（SESS-31・RVPG-1）。
    /// - 操作している側の絶対期限とスコープ（`SESS-28`・`D-2026-12-30-6` の (3)(i)）: `keep_session` が本人の未失効のセッションで、
    ///   `at_ms` が絶対期限以上（ちょうどを含む）か、スコープが通常でない（復旧用と未割り当て）なら、無操作の期限と同じく
    ///   全体を拒否し、1 件も失効させず、行も記録も通知も変えない。判定は失効と同じ原子的な操作の中で行う。
    ///   `keep_session` が `None`・本人の未失効のセッションでない呼び出しと、失効させられる側には、この条件を足さない。
    ///   呼び出し側は、拒否されたらログインし直させる。
    ///   全体を拒否する点は同 (4)(j) の記録者の読み、未割り当ても拒否する点は `LIFE-29` に合わせた Claude の読みで、
    ///   どちらも決定の文には無い。
    /// - 結果: 対象が 0 件（2 回目の呼び出しを含む）でも `Ok(())` で通知を二重にしない。
    ///   未知の本人は [`StoreError::Rejected`]（仮置き）で、行も記録も通知も変えない。
    /// - 系列（TASK-608 3/8）: `keep_session` 以外の本人のセッションに属する系列も同じ操作で失効させる（`jti` の記録も同じ単位）。
    ///   通知は新しく失効した系列ごとに 1 件で、既に失効済みの系列には書かない（`D-2026-12-31-3` の (3)(s)。契約ケース `AUDB-47/*-notices` が見る）。`keep_session` の系列の分は 0 件。
    ///   本人の未失効の `keep_session` の系列と、登録に属する系列は変えない。`keep_session` が失効済みなら残す対象にならず、その系列も失効させる。
    ///   結び付きの持ち方は実装に委ね、未決。
    /// - 一覧（`SessionStore::list_principal_sessions`）の結果をこの操作の入力にしない（AUDB-2）。
    /// - 原子性・`jti`・時刻・誤りは [`Self::revoke_session_with_notice`] と同じ。
    ///
    /// 未決（決める人は利用者）: 置き場・名前、未知の本人の扱い、`keep_session` が失効済みか他の本人のときの扱い。AUDB-47 は検討中で、この宣言だけで充足にしない（ACPT-7）。
    fn revoke_principal_sessions_with_notice(
        &self,
        revocation: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 本人が識別子で指した自分の認証セッション 1 件の失効と通知の記録を 1 操作で行う（`SESS-29`・`AUDB-62`）。
    ///
    /// 契約:
    /// - 対象: 本人が一致し、識別子が一致し、未失効である行だけ。識別子の無い行は対象にならない。
    /// - 操作中のセッションの条件: [`OwnSessionRevocation::current`] と本人・時刻が [`ActingSessionCondition`] の
    ///   有効の条件（無操作の期限を含む。`SESS-19`）を満たす。失効させられる側には期限の条件を足さない。呼び出し側の事前の確認には頼らず、失効と同じ原子的な操作の中で判定する。
    /// - 原子性: 上の条件の確認と失効は 1 つの原子的な操作で行い、引いてから失効させる 2 往復に分けない（`AUDB-2`）。
    ///   操作中のセッションの失効が並行するときも、失効した後の `current` で別の行を失効させない。
    /// - 結果: 失効させた行が `current` の行なら [`OwnSessionRevoked::Current`]、ほかは
    ///   [`OwnSessionRevoked::Other`]（`LGUI-22`）。この判定も失効と同じ原子的な操作の中で行う。拒否（未知・他の本人・失効済み・
    ///   識別子の無い行・`current` の条件の不成立）は区別せず
    ///   [`StoreError::Rejected`]（[`Rejection::AlreadyConsumed`](super::Rejection::AlreadyConsumed) を仮置き）で、
    ///   行も記録も通知も変えない（`THRT-25`）。
    /// - 通知・系列・原子性・`jti`・時刻・誤りは [`Self::revoke_session_with_notice`] と同じ（`AUDB-18`・`AUDB-16`・`AUDB-28`・`AUDB-30`）。
    /// - 既定の実装は何も書かず未対応の誤り（`StoreError::unsupported()`）を返す（fail-closed。`HOST-23`）。
    fn revoke_own_session_with_notice(
        &self,
        revocation: Recorded<OwnSessionRevocation>,
    ) -> impl Future<Output = Result<OwnSessionRevoked, StoreError>> + Send {
        async move {
            let _ = revocation;
            Err(StoreError::unsupported())
        }
    }

    /// 認証手段の失効の確定と通知の記録を 1 操作で行う（AUDB-62・SESS-33・SESS-34・AGCR-41）。
    ///
    /// - 対象: その本人に属する認証手段と、同じ本人の認証セッションのうち `keep_session` 以外。
    ///   `keep_session` は失効させず、その `sid` の通知も 0 件。エージェントの登録は変えない（AGCR-41・RVPG-4）。
    ///   残したセッションの作成時刻と絶対期限は変えない（SESS-34・検討中）。
    /// - 結果: 本人に属さない・未知の認証手段は [`StoreError::Rejected`] で、行も記録も通知も変えない（形は仮置き）。
    ///   2 回目の呼び出しで通知を二重にしない。
    /// - 失効済みの認証手段への 2 回目の呼び出し: 未知と区別せず [`StoreError::Rejected`] を返し、行も記録も通知も変えない
    ///   （仮置き。`Ok(())` にするかは未決で、決める人は利用者）。
    /// - 系列（TASK-608 3/8）: 残す対象の `keep_session` を除く、本人のセッション（既に失効済みのものを含む）に属する
    ///   未失効の系列も同じ操作で失効させ（`jti` の記録も同じ単位。`D-2026-12-31-3` の (3)(t)）、
    ///   通知は新しく失効した系列ごとに 1 件で、既に失効済みの系列には書かない（`D-2026-12-31-3` の (3)(s)。契約ケース `AUDB-47/credential-delete-*` が見る）。`keep_session` の系列と登録に属する系列は変えない。
    ///   失効済みのセッション宛の通知は増やさない。記録を付けた形は `AUDB-18/recorded-*` も見る。
    /// - 操作中のセッションの条件: [`CredentialRevocation::acting`] が [`ActingSessionCondition`] の有効の条件を
    ///   全部満たす（`D-2026-12-26-1` の (3)(l)）。失効と同じ原子的な操作の中で確かめ、呼び出し側の事前の確認に
    ///   頼らない（`AUDB-2`）。不成立は理由を区別しない [`StoreError::Rejected`]
    ///   （[`Rejection::AlreadyConsumed`](super::Rejection::AlreadyConsumed) を仮置き）で、行・記録・通知・台帳の番号を
    ///   変えない（`THRT-25`）。[`ActingSessionAfter::Revoke`] で成立した後の呼び直しは、この条件で拒否になる。
    /// - passkey の削除（SESS-33）はこの失効で表す（物理的な削除か失効の印かの語と形は仮置きで、決める人は利用者）。
    ///   契約ケース `AUDB-47/credential-delete-*` が、全セッション失効の形、`keep_session` を残す形（SESS-34・検討中）の印・通知の件数・
    ///   作成時刻と絶対期限、削除の前に失効していたセッションの系列の失効と、操作中のセッションの条件の拒否を見る。
    /// - 登録状態の保存（`IDLK-21`・`IDLK-25`）: credential を取り除いても登録状態は変えない（登録済みのまま。件数から導かない）。
    /// - 原子性・`jti`・時刻・誤りは [`Self::revoke_session_with_notice`] と同じ。
    ///
    /// [`CredentialRevocation::ledger_entry`] があるときの実装の義務（上の失効済みの拒否より優先する）:
    /// - 状態の更新・番号の記録・適用済みの番号の前進を 1 つのトランザクションにし、失敗したら全部戻す。
    /// - 番号は続けて済んでいる所までしか進めず、番号の行は最後にロックする（`D-2026-12-12-17`）。
    /// - 本人の認証手段が失効済みでも、残るセッションと系列を失効させ、番号を済みにして `Ok`（通知は二重にしない）。
    ///   未知・他人の認証手段は拒否し、番号も変えない。
    /// - 記録の台帳の ID（[`LedgerRecord::ledger`]）が DB に登録した ID と違えば
    ///   [`Rejection::DifferentLedger`](super::Rejection::DifferentLedger)、未登録なら
    ///   [`Rejection::UnregisteredLedger`](super::Rejection::UnregisteredLedger) の [`StoreError::Rejected`]。
    ///   同じトランザクションで、何も書く前に、本人・認証手段の確かめより先に照らす（済んだ番号でも照らす）。
    ///   登録した ID を読めなければ [`StoreError::Rejected`] にせず、ほかの保存の失敗と同じに返す。
    /// - 操作中のセッションの条件の拒否でも番号を済みにしない（台帳の ID の照合との順は定めない）。
    ///   書いた記録は台帳の再適用（操作中のセッションの無い経路）が適用する。
    /// - 番号を記録できない実装は、何も変えずに [`StoreError::Unknown`] を返す（記録を黙って無視しない）。
    /// - 遅れて届いた削除も、条件を満たせば残りのセッションを失効させる。間に復旧の完了と新しいログインが挟まると、
    ///   その新しいセッションも失効しうる。
    ///
    /// [`CredentialRevocation::ledger_entry`] が無いときの実装の義務（`D-2026-12-31-2` の (3)(a)）:
    /// - 台帳の ID を登録した DB では
    ///   [`Rejection::LedgerRecordRequired`](super::Rejection::LedgerRecordRequired) の [`StoreError::Rejected`]。
    ///   同じトランザクションで、何も書く前に、本人・認証手段の確かめより先に拒む。
    /// - 登録した ID を読めなければ [`StoreError::Rejected`] にせず、ほかの保存の失敗と同じに返す。
    /// - 未登録の DB では上の結果のまま。
    ///
    /// 記録を付けない呼び出しは台帳先行（`AUDB-68`・`ORST-12`）を満たさないので、本番の削除に使わない。
    /// 限界: 未登録の DB では防げない。
    fn revoke_credential_with_notice(
        &self,
        revocation: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// エージェントの登録の失効の確定と通知の記録を 1 操作で行う（AUDB-62・AGCR-37・RVPG-2）。
    ///
    /// - 対象: その登録と、系列の refresh・アクセストークンの `jti` の失効。通知は 1 件。
    ///   系列の資格情報の契約の操作は未定義で、ここは義務の宣言だけ（この宣言で満たしたと読まない）。
    /// - 系列（TASK-608 3/8）: 登録に属する未失効の系列も同じ操作で失効させ（`jti` の記録も同じ単位）、
    ///   通知は新しく失効した系列ごとに 1 件で、既に失効済みの系列には書かない（`D-2026-12-31-3` の (3)(s)）。ほかの登録・セッションの系列は変えない。
    /// - 結果: 未知の ID・失効済みは区別せず同じ [`StoreError::Rejected`] を返し、行も記録も通知も変えない（THRT-25）。
    /// - 原子性・`jti`・時刻・誤りは [`Self::revoke_session_with_notice`] と同じ。
    fn revoke_agent_registration_with_notice(
        &self,
        revocation: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

#[cfg(test)]
mod outbox_lease_tests {
    use std::time::Duration;

    use super::*;

    // 試験の数値は要件の値ではない（AUDB-23）。
    fn ms(config: &AuthConfig) -> Result<u32, OutboxLeaseError> {
        outbox_lease_ms(config).map(NonZeroU32::get)
    }

    #[test]
    fn unset_is_rejected() {
        assert_eq!(ms(&AuthConfig::new()), Err(OutboxLeaseError::Unset));
    }

    #[test]
    fn sub_millisecond_is_too_short() {
        for d in [Duration::ZERO, Duration::from_nanos(999_999)] {
            assert_eq!(
                ms(&AuthConfig::new().with_outbox_lease(d)),
                Err(OutboxLeaseError::TooShort)
            );
        }
    }

    #[test]
    fn truncates_toward_shorter() {
        let c = AuthConfig::new().with_outbox_lease(Duration::from_millis(1));
        assert_eq!(ms(&c), Ok(1));
        let c = AuthConfig::new().with_outbox_lease(Duration::new(0, 1_999_999));
        assert_eq!(ms(&c), Ok(1));
    }

    #[test]
    fn representation_limit() {
        let max = Duration::from_millis(u64::from(u32::MAX));
        assert_eq!(ms(&AuthConfig::new().with_outbox_lease(max)), Ok(u32::MAX));
        let over = max + Duration::from_millis(1);
        assert_eq!(
            ms(&AuthConfig::new().with_outbox_lease(over)),
            Err(OutboxLeaseError::NotRepresentable)
        );
    }

    #[test]
    fn display_has_no_value() {
        for e in [
            OutboxLeaseError::Unset,
            OutboxLeaseError::TooShort,
            OutboxLeaseError::NotRepresentable,
        ] {
            let s = e.to_string();
            assert!(s.starts_with("invalid outbox_lease: "));
            assert!(!s.chars().any(|c| c.is_ascii_digit()));
        }
    }
}
