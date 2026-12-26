//! 領域「本人」の契約 trait（TASK-584 2/8・TASK-610 2/8。AUDB-1・AUDB-49）。
//!
//! 名前は仮称で人の確認待ち。本人の作成は招待の消費の 1 操作の中で行う（`InvitationStore::redeem_invitation`。AUDB-14）。
//! 04 の仮称 `UserStateStore`（lifecycle）との関係は未決。

use std::fmt;
use std::future::Future;

use super::{Recorded, StoreError};

/// 本人の識別子（不透明なバイト列。仮称。表現・置き場・名前は人の確認待ち）。
///
/// 空は作れない。`Debug` は値を出さない（SECR-23）。UUID などの形は前提にしない。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PrincipalId(Vec<u8>);

impl PrincipalId {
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

impl fmt::Debug for PrincipalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrincipalId(..)")
    }
}

/// 連絡先（メールアドレスを想定。仮称）。
///
/// 配送に使う元の値（[`as_str`](Self::as_str)）と、一意性の比較用キー（[`comparison_key`](Self::comparison_key)）を分けて持つ。
/// 元の値は書き換えない。受ける文字は ASCII の図形文字だけで、比較用キーは大文字を小文字にそろえる
/// （LIFE-18 の変種を同じキーにするか落とす）。この正規化の方針は仮の案で人の確認待ち（TASK-253。決める人は利用者）。
/// 一意は比較用キーで判定する。`==` は元の値の完全一致で、一意の判定に使わない。
/// 個人情報なので `Debug` は値を出さず、`Display` は実装しない（SECR-23）。
#[derive(Clone, PartialEq, Eq)]
pub struct Contact {
    value: String,
    comparison_key: String,
}

impl Contact {
    /// 空、または ASCII の図形文字（`!`〜`~`）でない文字を含む値は `None`。
    pub fn new(value: String) -> Option<Self> {
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        let comparison_key = value.to_ascii_lowercase();
        Some(Self {
            value,
            comparison_key,
        })
    }

    /// 渡した値そのもの。保存と配送に使う。
    pub fn as_str(&self) -> &str {
        &self.value
    }

    /// 一意性の比較用キー。配送に使わない。
    pub fn comparison_key(&self) -> &str {
        &self.comparison_key
    }
}

impl fmt::Debug for Contact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Contact(<redacted>)")
    }
}

/// 本人の role（仮称。値の集合は LIFE-10 と PoC-8 の案で未決。決める人は利用者）。
///
/// 誰を管理者とみなすかの判断は組込み先の `HostAuthorizer`（HOST-14）の担当で、この型を判定に使う口は足さない。
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalRole {
    /// 一般の本人。
    Member,
    /// 管理者。
    Administrator,
}

/// 連絡先の保存の入力（仮称）。欄は private。`Debug` は固定の文字列（SECR-23）。
pub struct ContactRegistration {
    principal: PrincipalId,
    contact: Contact,
    at_ms: i64,
}

impl ContactRegistration {
    /// 本人・連絡先・時刻（UTC の Unix ミリ秒）から作る。
    pub fn new(principal: PrincipalId, contact: Contact, at_ms: i64) -> Self {
        Self {
            principal,
            contact,
            at_ms,
        }
    }

    /// 対象の本人。
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// 連絡先。
    pub fn contact(&self) -> &Contact {
        &self.contact
    }

    /// 時刻（UTC の Unix ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
}

impl fmt::Debug for ContactRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ContactRegistration(<redacted>)")
    }
}

/// role の保存の入力（仮称）。欄は private。`Debug` は固定の文字列（SECR-23）。
pub struct RoleAssignment {
    principal: PrincipalId,
    role: PrincipalRole,
    at_ms: i64,
}

impl RoleAssignment {
    /// 本人・role・時刻（UTC の Unix ミリ秒）から作る。
    pub fn new(principal: PrincipalId, role: PrincipalRole, at_ms: i64) -> Self {
        Self {
            principal,
            role,
            at_ms,
        }
    }

    /// 対象の本人。
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// 保存する role。
    pub fn role(&self) -> PrincipalRole {
        self.role
    }

    /// 時刻（UTC の Unix ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
}

impl fmt::Debug for RoleAssignment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RoleAssignment(<redacted>)")
    }
}

/// 本人の永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// 原子的な単位: 招待の消費・本人の作成・最初の credential の登録は 1 つの操作にする（AUDB-14）。置き場は `InvitationStore`（TASK-592 1/4）で、本人を単独で作る操作はこの trait に置かない。
///
/// 連絡先と role の保存の口は、上書きしない挿入だけである（AUDB-49。TASK-610 2/8）。変更の操作は足さない
/// （連絡先の変更は TASK-253・TASK-560、role の変更と管理者の下限は LIFE-39・TASK-262）。
/// 連絡先の無い招待の消費は `InvitationStore::redeem_invitation` が拒否する（IDLK-26）。この口は本人への保存用で、必須にするかは決めない。招待の消費と同じ単位で書く形（TASK-620）は後で足す。
/// 追記（TASK-620 2/4）: 招待の消費と同じ単位で書く形は `InvitationStore::redeem_invitation` が持つ。この trait の口は既存の本人への保存用に残す。
///
/// 破壊的変更（TASK-610 2/8）: 必須メソッド 2 つを足した。既存の実装者は足さないとコンパイルできない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::PrincipalStore;
/// struct Unit;
/// impl PrincipalStore for Unit {}
/// ```
///
/// 連絡先は `Display` を持たない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::Contact;
/// fn f(c: Contact) -> String { format!("{c}") }
/// ```
pub trait PrincipalStore: Send + Sync {
    /// 既存の本人に連絡先を 1 度だけ保存する（AUDB-49・LIFE-18）。
    ///
    /// 契約:
    /// - 状態と記録を 1 つの原子的な操作で書く（HOST-11・HOST-12）。時刻は引数だけで受ける（AUDB-16）。
    /// - 本人が無いときは [`Rejection::AlreadyConsumed`](super::Rejection::AlreadyConsumed) を返し、行を作らない
    ///   （本人を作る経路にしない。LIFE-5）。分類は未決（決める人は利用者）。
    /// - その本人に連絡先が既にあれば、または別の本人が同じ連絡先を持てば
    ///   [`Rejection::AlreadyRegistered`](super::Rejection::AlreadyRegistered)。上書きしない。
    ///   一意は DB の条件で守る（AUDB-15）。一意の制約は db-tests の契約ケース（`contract::principal`）で確かめる。
    /// - 保存するのは [`Contact::as_str`]（元の値）。一意は [`Contact::comparison_key`] の完全一致で判定する。
    ///   保存先から読んだ値は [`Contact::new`] を通して使う。
    /// - 連絡先で本人を引く口は足さない（LIFE-18・LIFE-19）。
    ///
    /// 型は原子性を縛れない。実装（組込み先）の義務で、契約テストで確かめる。
    /// 記録の種別は未決（決める人は利用者）。
    // TODO(TASK-253): 連絡先の変更は台帳を先に書く別の操作として足す。この口で上書きしない。
    fn register_principal_contact(
        &self,
        registration: Recorded<ContactRegistration>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 既存の本人に role を 1 度だけ保存する（AUDB-49）。
    ///
    /// 契約:
    /// - 状態と記録を 1 つの原子的な操作で書く（HOST-11・HOST-12）。時刻は引数だけで受ける（AUDB-16）。
    /// - 本人が無いときは [`Rejection::AlreadyConsumed`](super::Rejection::AlreadyConsumed) を返し、行を作らない。分類は未決。
    /// - その本人に role が既にあれば [`Rejection::AlreadyRegistered`](super::Rejection::AlreadyRegistered)。
    ///   上書き・権限の付け外しはしない。
    /// - AI・自動処理が承認の代わりに呼ぶ経路を作らない。呼ぶ側の関門の担当（HAPR-3）。
    ///
    /// 型は原子性を縛れない。実装（組込み先）の義務で、契約テストで確かめる。
    /// 未決（決める人は利用者）: `PrincipalRole` の値の集合、記録の種別。
    // TODO(TASK-262): role の変更は管理者の下限（LIFE-39）を同じ単位で守る別の操作として足す。
    fn assign_principal_role(
        &self,
        assignment: Recorded<RoleAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}
