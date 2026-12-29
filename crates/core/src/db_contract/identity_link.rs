//! 領域「外部 Identity の連結」の契約（TASK-751 4/8。`IDLK-2`・`IDLK-3`・`AUDB-74`）。
//!
//! 同じ [`ExternalIdentityKey`] は高々 1 人の本人にだけ連結される、という一意性の契約を置く。
//! 名前・型・操作の形は仮称で人の確認待ち（ACPT-7）。型を置いただけで `IDLK-2` を満たしたことにはならず、
//! 満たすかは実装（組込み先）と契約テスト（7/8）で確かめる。
//! 範囲外: メモリ実装と同時の連結の試験（5/8）、負の試験（6/8）、契約テスト（7/8）、連結の行の内部 ID・
//! 本人が有効かの判定（`TASK-794`・`IDLK-8`）、step-up・完了処理・監査と通知（`TASK-752`）。
//!
//! `TASK-794` 2/6 で解除の操作 `unlink_external_identity` と入力型 [`ExternalIdentityUnlink`]・結果型
//! [`IdentityUnlinkOutcome`] を足した（`IDLK-8`・`AUDB-74`。承認なしの先取りで、人の確認待ち）（→ 2026-12-20: 利用者の答えで承認の形になった。spec の `D-2026-12-20-1` の (3)(a)。必須にするかは同 (5)(a) で未決）。
//!
//! `TASK-794` 3/6 で [`IdentityLinkStore`] の doc にトランザクション境界の節を足した（`AUDB-74`・`IDLK-7`・`IDLK-20`）。
//! 上の「本人が有効かの判定」の範囲外は、連結の判定として 3/6 で契約にした（承認なしの先取りで人の確認待ち）。
//!
//! `TASK-757` 1/6 で一覧の要約の型 [`LinkedIdentitySummary`] と操作 `list_linked_identity_summaries` を足し（`IDLK-18`）、
//! 3/6 で行が保存する項目を限る型 [`StoredIdentityLink`] を足した（`IDLK-19`）。
//! 範囲外: セッションから本人を引く入口、時刻を書く操作（連結日時・最後のログインの更新）、契約テスト（5/6）。

use std::future::Future;

use super::{PrincipalId, Recorded, StoreError};
use crate::external_assertion::{ConnectionId, ExternalIdentityKey};

/// 連結する 1 件（本人と外部 Identity の組。仮称）。欄は private。
///
/// メール・表示名・認証根拠の欄は持たない（`IDLK-1`・`IDLK-4`）。`Debug` は両方の値を出さない（`IDLK-18`・`SECR-23`）。
///
/// ```
/// // 陽性対照: new と getter が使える
/// use fandhe_auth_core::db_contract::{ExternalIdentityKey, ExternalIdentityLink, PrincipalId};
/// use fandhe_auth_core::external_assertion::{AssertionIssuer, ConnectionId, ExternalSubject};
/// let key = ExternalIdentityKey::new(
///     ConnectionId::new("c").unwrap(),
///     AssertionIssuer::new("i").unwrap(),
///     ExternalSubject::new("s").unwrap(),
/// );
/// let link = ExternalIdentityLink::new(PrincipalId::new(vec![1]).unwrap(), key.clone());
/// assert_eq!(link.key(), &key);
/// ```
///
/// ```compile_fail
/// // 構造体リテラルで作れない（欄が private）
/// use fandhe_auth_core::db_contract::{ExternalIdentityKey, ExternalIdentityLink, PrincipalId};
/// fn f(principal: PrincipalId, key: ExternalIdentityKey) {
///     let _ = ExternalIdentityLink { principal, key };
/// }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ExternalIdentityLink {
    principal: PrincipalId,
    key: ExternalIdentityKey,
}

impl ExternalIdentityLink {
    /// 本人と外部 Identity の識別の組から作る。
    #[must_use]
    pub fn new(principal: PrincipalId, key: ExternalIdentityKey) -> Self {
        Self { principal, key }
    }

    /// 連結する本人。
    #[must_use]
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// 連結する外部 Identity の識別の組。
    #[must_use]
    pub fn key(&self) -> &ExternalIdentityKey {
        &self.key
    }
}

impl std::fmt::Debug for ExternalIdentityLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalIdentityLink")
            .field("principal", &format_args!("<redacted>"))
            .field("key", &format_args!("<redacted>"))
            .finish()
    }
}

/// 解除する 1 件（本人と外部 Identity の組。仮称）。欄は private。
///
/// [`ExternalIdentityLink`] とは別の型で、連結の値を解除に取り違えて渡せない。`Debug` は両方の値を出さない（`SECR-23`）。
///
/// ```
/// // 陽性対照: new と getter が使える
/// use fandhe_auth_core::db_contract::{ExternalIdentityKey, ExternalIdentityUnlink, PrincipalId};
/// use fandhe_auth_core::external_assertion::{AssertionIssuer, ConnectionId, ExternalSubject};
/// let key = ExternalIdentityKey::new(
///     ConnectionId::new("c").unwrap(),
///     AssertionIssuer::new("i").unwrap(),
///     ExternalSubject::new("s").unwrap(),
/// );
/// let unlink = ExternalIdentityUnlink::new(PrincipalId::new(vec![1]).unwrap(), key.clone());
/// assert_eq!(unlink.key(), &key);
/// ```
///
/// ```compile_fail
/// // 構造体リテラルで作れない（欄が private）
/// use fandhe_auth_core::db_contract::{ExternalIdentityKey, ExternalIdentityUnlink, PrincipalId};
/// fn f(principal: PrincipalId, key: ExternalIdentityKey) {
///     let _ = ExternalIdentityUnlink { principal, key };
/// }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ExternalIdentityUnlink {
    principal: PrincipalId,
    key: ExternalIdentityKey,
}

impl ExternalIdentityUnlink {
    /// 本人と外部 Identity の識別の組から作る。
    #[must_use]
    pub fn new(principal: PrincipalId, key: ExternalIdentityKey) -> Self {
        Self { principal, key }
    }

    /// 解除する本人。
    #[must_use]
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// 解除する外部 Identity の識別の組。
    #[must_use]
    pub fn key(&self) -> &ExternalIdentityKey {
        &self.key
    }
}

impl std::fmt::Debug for ExternalIdentityUnlink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalIdentityUnlink")
            .field("principal", &format_args!("<redacted>"))
            .field("key", &format_args!("<redacted>"))
            .finish()
    }
}

/// 連結の行が保存してよい項目だけを持つ型（仮称。`IDLK-19`）。欄は private。
///
/// 持つのは本人・識別の組・連結日時・最後のログインの時刻だけで、外部のトークン・生の claims・メール・表示名を
/// 入れる欄は無い。時刻は UTC ミリ秒で、引数で受ける（現在時刻を読まない。`AUDB-36`・`DPOL-1`）。2 つの時刻の前後は検査しない。
/// 型だけでは組込み先の表の列を縛れないので、列の側の義務は [`IdentityLinkStore`] に書く。`Debug` は全欄を出さない（`SECR-23`）。
// TODO(TASK-794): 状態の欄は値の集合が決まってから足す。
///
/// ```
/// // 陽性対照: new と getter が使える
/// use fandhe_auth_core::db_contract::{
///     ExternalIdentityKey, ExternalIdentityLink, PrincipalId, StoredIdentityLink,
/// };
/// use fandhe_auth_core::external_assertion::{AssertionIssuer, ConnectionId, ExternalSubject};
/// let key = ExternalIdentityKey::new(
///     ConnectionId::new("c").unwrap(),
///     AssertionIssuer::new("i").unwrap(),
///     ExternalSubject::new("s").unwrap(),
/// );
/// let link = ExternalIdentityLink::new(PrincipalId::new(vec![1]).unwrap(), key.clone());
/// let row = StoredIdentityLink::new(link, 10, Some(20));
/// assert_eq!(row.key(), &key);
/// assert_eq!(row.linked_at_ms(), 10);
/// assert_eq!(row.last_login_at_ms(), Some(20));
/// ```
///
/// ```compile_fail
/// // 構造体リテラルで作れない（欄が private）
/// use fandhe_auth_core::db_contract::{ExternalIdentityKey, PrincipalId, StoredIdentityLink};
/// fn f(principal: PrincipalId, key: ExternalIdentityKey) {
///     let _ = StoredIdentityLink { principal, key, linked_at_ms: 0, last_login_at_ms: None };
/// }
/// ```
///
/// ```compile_fail
/// // Default で作れない
/// use fandhe_auth_core::db_contract::StoredIdentityLink;
/// let _ = StoredIdentityLink::default();
/// ```
///
/// ```compile_fail
/// // 外部のトークンの文字列を渡す口は無い
/// use fandhe_auth_core::db_contract::{ExternalIdentityLink, StoredIdentityLink};
/// fn f(link: ExternalIdentityLink) {
///     let _ = StoredIdentityLink::new(link, 0, None, String::new());
/// }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct StoredIdentityLink {
    principal: PrincipalId,
    key: ExternalIdentityKey,
    linked_at_ms: i64,
    last_login_at_ms: Option<i64>,
}

impl StoredIdentityLink {
    /// 連結（本人と識別の組）と 2 つの時刻から作る。最後のログインの記録が無ければ `None`。
    #[must_use]
    pub fn new(
        link: ExternalIdentityLink,
        linked_at_ms: i64,
        last_login_at_ms: Option<i64>,
    ) -> Self {
        let ExternalIdentityLink { principal, key } = link;
        Self {
            principal,
            key,
            linked_at_ms,
            last_login_at_ms,
        }
    }

    /// 連結された本人。
    #[must_use]
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// 連結された外部 Identity の識別の組。
    #[must_use]
    pub fn key(&self) -> &ExternalIdentityKey {
        &self.key
    }

    /// 連結日時（UTC ミリ秒）。
    #[must_use]
    pub fn linked_at_ms(&self) -> i64 {
        self.linked_at_ms
    }

    /// 最後のログインの時刻（UTC ミリ秒）。記録が無ければ `None`。
    #[must_use]
    pub fn last_login_at_ms(&self) -> Option<i64> {
        self.last_login_at_ms
    }
}

impl std::fmt::Debug for StoredIdentityLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredIdentityLink")
            .field("principal", &format_args!("<redacted>"))
            .field("key", &format_args!("<redacted>"))
            .field("linked_at_ms", &format_args!("<redacted>"))
            .field("last_login_at_ms", &format_args!("<redacted>"))
            .finish()
    }
}

/// 連結済みの外部 Identity の一覧の 1 件（仮称。`IDLK-18`）。欄は private。
///
/// 持つのは接続 ID と 2 つの時刻（連結日時・最後のログイン）だけで、issuer・外部の subject の全体・外部のトークン・
/// claims・メール・本人 ID は持たない（`IDLK-1`・`IDLK-4`・`IDLK-18`）。接続の表示名は接続 ID から呼び出し側が引く（Claude の案）。
/// 時刻は [`new`](Self::new) では `None` で、`None` は値が渡されていないことを表し、未ログインの意味に読まない。
/// `Debug` は値を出さない（`SECR-23`）。順序・件数の上限・ページ送りは約束しない。
///
/// ```
/// // 陽性対照: new と getter が使える
/// use fandhe_auth_core::db_contract::LinkedIdentitySummary;
/// use fandhe_auth_core::external_assertion::ConnectionId;
/// let c = ConnectionId::new("c").unwrap();
/// let s = LinkedIdentitySummary::new(c.clone());
/// assert_eq!(s.connection_id(), &c);
/// ```
///
/// ```compile_fail
/// // 構造体リテラルで作れない（欄が private）
/// use fandhe_auth_core::db_contract::LinkedIdentitySummary;
/// use fandhe_auth_core::external_assertion::ConnectionId;
/// fn f(connection_id: ConnectionId) {
///     let _ = LinkedIdentitySummary { connection_id, linked_at_ms: None, last_login_at_ms: None };
/// }
/// ```
///
/// ```compile_fail
/// // subject を返す読み取りは無い
/// use fandhe_auth_core::db_contract::LinkedIdentitySummary;
/// fn f(s: &LinkedIdentitySummary) {
///     let _ = s.subject();
/// }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct LinkedIdentitySummary {
    connection_id: ConnectionId,
    linked_at_ms: Option<i64>,
    last_login_at_ms: Option<i64>,
}

impl LinkedIdentitySummary {
    /// 接続 ID から作る（組込み先のストレージ実装が作る）。時刻は両方 `None`。
    #[must_use]
    pub fn new(connection_id: ConnectionId) -> Self {
        Self {
            connection_id,
            linked_at_ms: None,
            last_login_at_ms: None,
        }
    }

    /// 保存された行から作る。写すのは接続 ID と 2 つの時刻だけで、本人・issuer・subject は写さない（`IDLK-18`）。
    #[must_use]
    pub fn from_stored(row: &StoredIdentityLink) -> Self {
        Self {
            connection_id: row.key.connection_id().clone(),
            linked_at_ms: Some(row.linked_at_ms),
            last_login_at_ms: row.last_login_at_ms,
        }
    }

    /// 連結先の接続の ID。
    #[must_use]
    pub fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    /// 連結日時（UTC ミリ秒）。`None` は値が渡されていないことを表す。
    #[must_use]
    pub fn linked_at_ms(&self) -> Option<i64> {
        self.linked_at_ms
    }

    /// 最後のログインの時刻（UTC ミリ秒）。`None` は値が渡されていないことを表し、未ログインの意味に読まない。
    #[must_use]
    pub fn last_login_at_ms(&self) -> Option<i64> {
        self.last_login_at_ms
    }
}

impl std::fmt::Debug for LinkedIdentitySummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkedIdentitySummary")
            .field("connection_id", &format_args!("<redacted>"))
            .field("linked_at_ms", &format_args!("<redacted>"))
            .field("last_login_at_ms", &format_args!("<redacted>"))
            .finish()
    }
}

/// 連結の操作が成功したときの結果（仮称）。
///
/// 別の本人に連結済みの鍵は結果ではなく [`Rejection::AlreadyLinked`](super::Rejection::AlreadyLinked)。
/// 成否不明は [`StoreError::Unknown`]（`AUDB-28`）。列挙子を足しても破壊的変更にならない（`non_exhaustive`）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::IdentityLinkOutcome;
/// fn f(o: IdentityLinkOutcome) -> u8 {
///     match o {
///         IdentityLinkOutcome::Linked => 1,
///         IdentityLinkOutcome::Unchanged => 2,
///     }
/// }
/// ```
///
/// `_` の腕があれば書ける。
///
/// ```
/// use fandhe_auth_core::db_contract::IdentityLinkOutcome;
/// fn f(o: IdentityLinkOutcome) -> u8 {
///     match o {
///         IdentityLinkOutcome::Linked => 1,
///         _ => 2,
///     }
/// }
/// assert_eq!(f(IdentityLinkOutcome::Linked), 1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentityLinkOutcome {
    /// この呼び出しで新しく連結した。
    Linked,
    /// 同じ本人に同じ鍵がすでに連結されていた（`IDLK-6` の冪等）。行も記録も増えない。
    Unchanged,
}

/// 解除の操作が `Ok` で返す結果（仮称）。
///
/// `Unsupported` は成功ではない。解除を行う実装が無く、解除していない（行も記録も何も変えていない）ことを表す。
/// `Unlinked` だけが解除の成立で、`NotLinked` は連結が無かったことを表す。
///
/// 最後の認証手段を失う解除は結果ではなく [`Rejection::LastLoginMethod`](super::Rejection::LastLoginMethod)。
/// 成否不明は [`StoreError::Unknown`]（`AUDB-28`）。列挙子を足しても破壊的変更にならない（`non_exhaustive`）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::IdentityUnlinkOutcome;
/// fn f(o: IdentityUnlinkOutcome) -> u8 {
///     match o {
///         IdentityUnlinkOutcome::Unlinked => 1,
///         IdentityUnlinkOutcome::NotLinked => 2,
///     }
/// }
/// ```
///
/// `_` の腕があれば書ける。
///
/// ```
/// use fandhe_auth_core::db_contract::IdentityUnlinkOutcome;
/// fn f(o: IdentityUnlinkOutcome) -> u8 {
///     match o {
///         IdentityUnlinkOutcome::Unlinked => 1,
///         _ => 2,
///     }
/// }
/// assert_eq!(f(IdentityUnlinkOutcome::Unlinked), 1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentityUnlinkOutcome {
    /// この呼び出しで解除した。
    Unlinked,
    /// その本人にその鍵の連結が無い。未連結と別の本人に連結済みを区別しない（`THRT-25`）。行も記録も変えない。
    NotLinked,
    /// この実装は解除に未対応（既定の実装が返す）。何も変えず、記録も書かない。呼び出し側は解除できたと読まず、
    /// 利用者へは `NotLinked` と区別して外に出さない（`THRT-25`）。仮称で人の確認待ち。
    Unsupported,
}

/// 外部 Identity の連結の永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（`AUDB-1`）。共有して使う前提を `Send + Sync` で表す。
///
/// # トランザクション境界（`AUDB-74`・`IDLK-7`・`IDLK-20`。`TASK-794` 3/6）
///
/// - 単位に入るもの。連結は、本人の行の固定・本人が有効かの判定・一意性（鍵と（本人, 接続 ID））・行の保存・記録
///   （`ChangeKind::Link`）。解除は、本人の行の固定・残る認証手段の判定（`IDLK-8`）・行の削除・記録（`ChangeKind::Unlink`）。
/// - 途中の状態（連結だけ・記録だけ・解除だけ）は、ほかの操作・読み取りから見えない（`HOST-11`・`HOST-12`）。
/// - 拒否・`Retryable`（と commit 前の失敗）で `Err` を返すとき、確定した変更は無い。`Unknown` は途中の状態を確定しない
///   （変更と記録の原子性は保つ）が、commit 後の断線などで操作全体が反映済みの可能性があり、成否は不明で、成功とも
///   失敗とも読まない（`AUDB-28`）。拒否・`Unchanged`・`NotLinked`・`Unsupported` は行も記録も書かない。
///   成立した操作の数と記録の数は一致する。
/// - 同じ本人への同時の操作は、いずれかの順に直列に実行した結果と一致する（`IDLK-20`）。対象の組は、連結と解除、
///   解除と passkey の最後の削除、連結と本人の無効化、連結と接続の無効化。接続の無効化は連結の行を消さない（`IDLK-10`）。
/// - 判定材料（本人の状態・接続の有効・passkey の失効の状態）は、実装が同じ単位の中で読む。呼び出し側が先に読んで
///   渡す口は置かない（読んでから書く形になる。`AUDB-2`・`AUDB-15`。Claude の案で人の確認待ち）。
/// - トランザクション・接続・ロックの型は出さない（`AUDB-3`・`DPOL-37`）。型では縛れないので実装の義務で、
///   確かめは契約テストの境界の表と組込み先の試験。3/6 の表（`boundary_cases`）が確かめるのは、連結の途中失敗の注入と記録の
///   件数の一致だけで、無効な本人の拒否・同時の操作の直列との一致（`IDLK-20`）・接続の無効化が行を消さないこと（`IDLK-10`）の
///   試験は未作成。受け先は `TASK-794` の後続（5/6 など）（→ 2026-12-20: 5/6 で解除の表・解除の境界の表・無効な本人への連結の拒否を db-tests に足した。同時の連結と本人・接続の無効化は未確認）。
///
/// 実装する側の義務: 連結の行に保存する項目は [`StoredIdentityLink`] の項目に限り、外部のトークン・生の claims の列を
/// 持たない（`IDLK-19`・`PLG-12`）。型は表の列を縛れないので、列の確認は組込み先の側で行う。
///
/// ```
/// use fandhe_auth_core::db_contract::{
///     ExternalIdentityKey, ExternalIdentityLink, ExternalIdentityUnlink, IdentityLinkOutcome,
///     IdentityLinkStore, IdentityUnlinkOutcome, LinkedIdentitySummary, PrincipalId, Recorded,
///     StoreError,
/// };
/// struct Unit;
/// impl IdentityLinkStore for Unit {
///     fn link_external_identity(
///         &self,
///         _link: Recorded<ExternalIdentityLink>,
///     ) -> impl std::future::Future<Output = Result<IdentityLinkOutcome, StoreError>> + Send {
///         std::future::ready(Ok(IdentityLinkOutcome::Linked))
///     }
///     fn find_linked_principal(
///         &self,
///         _key: &ExternalIdentityKey,
///     ) -> impl std::future::Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
///         std::future::ready(Ok(None))
///     }
///     fn list_external_identities(
///         &self,
///         _principal: &PrincipalId,
///     ) -> impl std::future::Future<Output = Result<Vec<ExternalIdentityKey>, StoreError>> + Send {
///         std::future::ready(Ok(Vec::new()))
///     }
///     fn list_linked_identity_summaries(
///         &self,
///         _principal: &PrincipalId,
///     ) -> impl std::future::Future<Output = Result<Vec<LinkedIdentitySummary>, StoreError>> + Send {
///         std::future::ready(Ok(Vec::new()))
///     }
///     fn unlink_external_identity(
///         &self,
///         _unlink: Recorded<ExternalIdentityUnlink>,
///     ) -> impl std::future::Future<Output = Result<IdentityUnlinkOutcome, StoreError>> + Send {
///         std::future::ready(Ok(IdentityUnlinkOutcome::NotLinked))
///     }
/// }
/// ```
///
/// 保存・取得の操作は必須で、本体の無い実装は通らない（既定の実装で緩めない。`HOST-23`）。ただし `list_linked_identity_summaries` と
/// `unlink_external_identity` は互換を保つ追加のため、既定の実装を持つ（前者は一覧から要約を作る、後者は解除しない拒否。いずれも安全側）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::IdentityLinkStore;
/// struct Unit;
/// impl IdentityLinkStore for Unit {}
/// ```
pub trait IdentityLinkStore: Send + Sync {
    /// 外部 Identity を本人に連結する。1 つの原子的な操作で行う（`IDLK-2`・`AUDB-74`）。
    ///
    /// - 同じ鍵は全ての本人をまたいで高々 1 人に連結される。比較は 3 要素の完全一致で、正規化しない。
    /// - 鍵が別の本人に連結済み: 連結せず、上書きも付け替えもしない。`Err(Rejected(AlreadyLinked))`。再試行しない
    ///   （`AUDB-5`・`AUDB-30`）。
    /// - 同じ本人に同じ鍵が連結済み: `Ok(Unchanged)`。行も記録も増やさない（`IDLK-6`）。同時に出した連結で
    ///   `Linked` になるのはちょうど 1 件で、ほかは `Unchanged`（同じ本人）か `AlreadyLinked`（別の本人）。
    ///   読みは Claude の案で人の確認待ち。
    /// - 本人の行を固定して本人が有効かを判定し、無効な本人には連結しない（`AUDB-74`・`IDLK-20`）。
    ///   拒否は `Err(Rejected(AlreadyLinked))` に一様に寄せ、行も記録も書かない（`THRT-25`）。
    ///   種類は人の確認待ち（Claude の案）。
    /// - 同じ本人が同じ接続 ID の別の鍵（issuer か subject が異なる）を持つ: `Err(Rejected(AlreadyLinked))`
    ///   （`IDLK-3`・`D-2026-12-18-5`）。「同じ接続」は接続 ID だけで見る（拒否が多い側。人の確認待ち）。
    ///   無効化された接続の数え方は未決（`IDLK-10`）で、この契約は数える側。本人あたりの総数の上限は置かない。
    /// - 別の接続の鍵は、同じ本人に複数連結できる。
    /// - 一意性は DB の条件（鍵の一意と、（本人, 接続 ID）の一意）で守る。読んでから書く 2 往復に割らず、
    ///   トランザクション・接続・ロックを外に出さない（`AUDB-2`・`AUDB-3`・`AUDB-15`・`DPOL-37`）。
    ///   型では縛れないので実装の義務で、契約テスト（7/8）で確かめる。
    /// - 変更と記録は同じ単位（種別は `ChangeKind::Link`）。記録を書けないときは操作ごと `Err` にする
    ///   （`HOST-11`・`HOST-12`・`IDLK-7`）。拒否と `Unchanged` は状態も記録も書かない（Claude の案）。
    ///   拒否の監査の事象は呼び出し側が出す（`TASK-752`）。
    /// - 成否不明は [`StoreError::Unknown`]。成功と読まず、そのまま繰り返さない（`AUDB-28`）。
    /// - 誤りは DB の誤りコード・問い合わせ文・ロックの名前を運ばず、拒否の種類は利用者への応答にそのまま出さない
    ///   （`AUDB-5`・`LIB-3`・`THRT-25`）。
    /// - 入力にメール・表示名は無く、識別にも連結にも使わない（`IDLK-1`・`IDLK-4`）。
    fn link_external_identity(
        &self,
        link: Recorded<ExternalIdentityLink>,
    ) -> impl Future<Output = Result<IdentityLinkOutcome, StoreError>> + Send;

    /// 鍵が連結されている本人を返す。連結が無ければ `Ok(None)`。読み取りだけで、どの行も変えない（`IDLK-2`）。
    ///
    /// - 本人の状態で絞らない。停止・無効な本人でも連結があればその本人を返し、`Ok(None)` にしない（`IDLK-11`。
    ///   本人なしと読まれると招待・JIT での作成へ進みうる。Claude の案で人の確認待ち）。
    /// - 本人が返ってもログインの許可ではない。停止・無効の拒否は呼び出し側の判定で、本体にはまだ無い（`TASK-267`）。
    ///   本体は代わりに拒否しないので、この口を直接呼ぶ側は、拒否を先に入れてから引き当ての条件を外す。
    /// - 削除された本人の連結の扱いは未定。
    ///
    /// 成否不明は [`StoreError::Unknown`]（`AUDB-28`）。
    fn find_linked_principal(
        &self,
        key: &ExternalIdentityKey,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send;

    /// 本人に連結された外部 Identity の鍵を返す（`IDLK-2`）。その本人の鍵だけで、ほかの本人のものを含めない。
    ///
    /// `IDLK-2` の引き当ての一致のための口。利用者への一覧（`IDLK-18`）には `list_linked_identity_summaries` を使い、
    /// subject の全体を含むこの戻り値を外へ出さない。
    ///
    /// 本人が未知でも `Ok(vec![])` で、区別しない（`THRT-25`）。順序は約束せず、件数の上限・ページ送りは置かない。
    /// 成否不明は [`StoreError::Unknown`]（`AUDB-28`）。
    fn list_external_identities(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<ExternalIdentityKey>, StoreError>> + Send;

    /// 本人に連結された外部 Identity の一覧（要約）を返す（`IDLK-18`・`SESS-29`）。
    ///
    /// - 返すのは引数の本人の分だけで、ほかの本人のものを 1 件も含めない。引数は、呼び出し側が提示されたセッションから
    ///   `SessionStore::authenticate_session` で引いた本人を渡す義務がある（利用者の入力の本人 ID を渡さない）。
    ///   セッションを受ける入口はこの段では置かない。
    /// - 1 件は [`list_external_identities`](Self::list_external_identities) の 1 件に 1 対 1 で対応する（件数が一致する）。
    /// - 要約は外部の subject の全体・issuer・外部のトークン・メールを運ばない。
    /// - 本人が未知でも `Ok(vec![])` で、区別しない（`THRT-25`）。読み取りだけで、どの行も変えない。
    ///   順序は約束せず、件数の上限・ページ送りは置かない。
    /// - 成否不明は [`StoreError::Unknown`]（`AUDB-28`）。誤りは DB の誤りコード・問い合わせ文を運ばない（`AUDB-5`・`LIB-3`）。
    ///
    /// 既定の実装は [`list_external_identities`](Self::list_external_identities) の 1 件ごとに接続 ID だけの要約を作る
    /// （件数が 1 対 1 で一致し、誤りはそのまま返す。時刻は `None`）。引数の本人の分だけを返し、権限を緩めない
    /// （`HOST-23`・`D-2026-11-21-8`）。実装する側は上書きしてよい。
    fn list_linked_identity_summaries(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<LinkedIdentitySummary>, StoreError>> + Send {
        async move {
            let keys = self.list_external_identities(principal).await?;
            Ok(keys
                .iter()
                .map(|k| LinkedIdentitySummary::new(k.connection_id().clone()))
                .collect())
        }
    }

    /// 外部 Identity の連結を本人から外す（解除。`IDLK-8`・`AUDB-74`）。
    ///
    /// 既定の実装は何も変えず `Ok(Unsupported)` を返す（解除しない安全側。契約の側は誤りの分類を持たないため結果の列挙子で表す。`HOST-23`・`D-2026-11-21-8`）。
    /// 既存の実装を壊さない互換を保つ追加のためで、解除を行う実装する側は上書きする。この操作を必須にするか・
    /// 追加先と段階は人の確認待ち（ACPT-7）（→ 2026-12-20: 利用者の答えで承認の形になった。spec の `D-2026-12-20-1` の (3)(a)。必須にするかは同 (5)(a) で未決）。以下は上書きする実装の契約。
    ///
    /// `Ok(Unsupported)` は「解除していない」ことを表す。行も記録（`ChangeKind::Unlink`）も何も変えておらず、
    /// 呼び出し側は「解除済み」「連結が無い」（`NotLinked`）と読んではならない。解除の完了を前提にした処理
    /// （セッションの失効・利用者への応答・次の操作）へ進めず、解除を行う実装が無いものとして扱う。
    /// 既定の実装そのものを使う型は、この結果を返し何も変えない（試験で確かめる）。
    ///
    /// - 対象は、本人と鍵（3 要素の完全一致。正規化しない）の両方が一致する 1 行だけ。ほかの本人の連結は変えない。
    /// - 解除の後にログインできる認証手段が 1 つ以上残るときだけ成立する（`IDLK-8`）。残らなければ
    ///   `Err(Rejected(LastLoginMethod))` で、再試行しない（`AUDB-30`）。数えるのは、失効していない passkey と、
    ///   接続が有効な外部 Identity だけ。有効と確かめられない接続は数えない（拒否の側。Claude の案で人の確認待ち）。
    /// - その本人にその鍵の連結が無い: `Ok(NotLinked)`。別の本人に連結済みの鍵も同じで、区別しない（`THRT-25`）。
    ///   行も記録も変えない。
    /// - 判定・行の削除・記録（種別は `ChangeKind::Unlink`）は、本人の行を固定した 1 つの原子的な操作で行う。
    ///   読んでから別の文で書く形にせず、トランザクション・接続・ロックを外に出さない
    ///   （`AUDB-2`・`AUDB-3`・`AUDB-15`・`IDLK-20`・`DPOL-37`）。型では縛れないので実装の義務。
    /// - 記録を書けないときは操作ごと `Err` にする（`HOST-11`・`HOST-12`・`IDLK-7`）。拒否と `NotLinked` は
    ///   状態も記録も書かない。
    /// - 残る認証手段を数える材料（passkey の失効の状態・接続の有効）は、実装が同じ単位の中で読む。
    ///   呼び出し側が数えて渡す口は置かない（`IDLK-8` を偽の入力で外せないため。Claude の案で人の確認待ち）。
    /// - 認証手段が 0 になる解除を許す口は無い。再適用の解除は別の操作として `TASK-752` が扱う。
    ///   セッションの確認と step-up（`IDLK-9`）は呼び出し側（`TASK-752`）の義務。
    /// - 成否不明は [`StoreError::Unknown`]。成功と読まない（`AUDB-28`）。誤りは DB の内部を運ばず、拒否の種類は
    ///   利用者への応答にそのまま出さない（`AUDB-5`・`LIB-3`・`THRT-25`）。
    fn unlink_external_identity(
        &self,
        unlink: Recorded<ExternalIdentityUnlink>,
    ) -> impl Future<Output = Result<IdentityUnlinkOutcome, StoreError>> + Send {
        async move {
            let _ = unlink;
            Ok(IdentityUnlinkOutcome::Unsupported)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::external_assertion::{AssertionIssuer, ConnectionId, ExternalSubject};

    #[test]
    fn debug_hides_principal_and_key_values() {
        let key = ExternalIdentityKey::new(
            ConnectionId::new("conn-secret-x").unwrap(),
            AssertionIssuer::new("iss-secret-x").unwrap(),
            ExternalSubject::new("sub-secret-x").unwrap(),
        );
        let link =
            ExternalIdentityLink::new(PrincipalId::new(b"pid-secret-x".to_vec()).unwrap(), key);
        for s in [format!("{link:?}"), format!("{link:#?}")] {
            assert!(!s.contains("secret-x"), "{s}");
        }
    }

    fn sample_key() -> ExternalIdentityKey {
        ExternalIdentityKey::new(
            ConnectionId::new("conn-secret-x").unwrap(),
            AssertionIssuer::new("iss-secret-x").unwrap(),
            ExternalSubject::new("sub-secret-x").unwrap(),
        )
    }

    #[test]
    fn stored_and_summary_fields_are_fixed() {
        let link = ExternalIdentityLink::new(PrincipalId::new(vec![1]).unwrap(), sample_key());
        let row = StoredIdentityLink::new(link, 1, None);
        // 欄を足すと分解がコンパイルできず、見直しを促す。
        let StoredIdentityLink {
            principal: _p,
            key: _k,
            linked_at_ms: _l,
            last_login_at_ms: _o,
        }: StoredIdentityLink = row.clone();
        let _: (&PrincipalId, &ExternalIdentityKey, i64, Option<i64>) = (
            row.principal(),
            row.key(),
            row.linked_at_ms(),
            row.last_login_at_ms(),
        );
        let LinkedIdentitySummary {
            connection_id: _c,
            linked_at_ms: _l2,
            last_login_at_ms: _o2,
        } = LinkedIdentitySummary::from_stored(&row);
    }

    #[test]
    fn stored_and_summary_debug_hide_values_and_times() {
        let link = ExternalIdentityLink::new(
            PrincipalId::new(b"pid-secret-x".to_vec()).unwrap(),
            sample_key(),
        );
        let row = StoredIdentityLink::new(link, 987_654_321, Some(987_654_322));
        let sum = LinkedIdentitySummary::from_stored(&row);
        for d in [
            format!("{row:?}"),
            format!("{row:#?}"),
            format!("{sum:?}"),
            format!("{sum:#?}"),
        ] {
            assert!(!d.contains("secret-x"), "{d}");
            assert!(!d.contains("98765432"), "{d}");
        }
    }

    #[test]
    fn summary_debug_hides_connection_id() {
        let s = LinkedIdentitySummary::new(ConnectionId::new("conn-secret-x").unwrap());
        for d in [format!("{s:?}"), format!("{s:#?}")] {
            assert!(!d.contains("secret-x"), "{d}");
        }
    }

    #[test]
    fn unlink_debug_hides_values() {
        let u = ExternalIdentityUnlink::new(
            PrincipalId::new(b"pid-secret-x".to_vec()).unwrap(),
            sample_key(),
        );
        for d in [format!("{u:?}"), format!("{u:#?}")] {
            assert!(!d.contains("secret-x"), "{d}");
        }
    }
}
