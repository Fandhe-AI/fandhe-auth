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

/// 連絡先（メールアドレスか電話番号。仮称）。種類は `@` の有無で決まり、2 つの形は重ならない。
///
/// 配送に使う元の値（[`as_str`](Self::as_str)）と、一意性の比較用キー（[`comparison_key`](Self::comparison_key)）を分けて持つ。
/// 元の値は書き換えない。受けるのは ASCII の 1 つの宛先の形だけで（[`new`](Self::new)）、比較用キーは大文字を小文字にそろえる
/// （LIFE-18 の変種を同じキーにするか落とす）。受ける形と比べ方は利用者の答え（TASK-253。#1733・2026-12-27。spec の `D-2026-12-27-1` の (3)(e)）。
/// 一意は比較用キーで判定する。`==` は実装しない（元の値の一致を一意の判定と取り違えないため）。
/// 個人情報なので `Debug` は値を出さず、`Display` は実装しない（SECR-23）。
///
/// 電話番号を登録できることは SMS のコードを有効にすることではない（AMTH-28〜32 は変わらない）。SMS を有効にしない構成で
/// 電話番号だけを登録した本人は、確認コードを受け取れない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::Contact;
/// fn f(a: Contact, b: Contact) -> bool { a == b }
/// ```
#[derive(Clone)]
pub struct Contact {
    value: String,
    comparison_key: String,
}

impl Contact {
    /// 次のメールアドレスか電話番号の形に合わない値は `None`。値は切り詰めも書き換えもしない（形の根拠は型の説明のとおり）。
    ///
    /// メールアドレス（`@` を含む値）:
    ///
    /// - [WHATWG HTML の valid email address](https://html.spec.whatwg.org/multipage/input.html#valid-email-address):
    ///   `@` はちょうど 1 個。前は atext（英数字と `` !#$%&'*+-/=?^_`{|}~ ``）と `.` の 1 文字以上。
    ///   後ろは `.` でつないだラベルで、各ラベルは英数字とハイフンの 1〜63 文字、先頭と末尾は英数字。
    /// - 全体で 254 文字まで（RFC 3696 の Errata 1690）。
    ///
    /// 電話番号（`@` を含まない値。E.164 の国際形式）: `+` の後に ASCII の数字だけで、先頭の数字は 1〜9、数字は 15 桁まで。
    /// 桁数の下限は決めていない（1 桁以上を受ける）。比較用キーは元の値と同じ。
    ///
    /// 国ごとの番号計画は見ない（国内の先頭の 0 を残した値と除いた値は、別の連絡先になる）。
    /// 正規の E.164 にしてから渡すのは呼び出し側の義務。
    ///
    /// 空白・制御文字・非 ASCII・カンマ・セミコロン・山括弧・引用符・丸括弧を含む値は、どちらの形にも合わない。
    pub fn new(value: String) -> Option<Self> {
        let valid = if value.contains('@') {
            is_single_address(&value)
        } else {
            is_phone_number(&value)
        };
        if !valid {
            return None;
        }
        let comparison_key = value.to_ascii_lowercase();
        Some(Self {
            value,
            comparison_key,
        })
    }

    /// 電話番号の形の値か。[`Self::new`] が受けた値は、`@` が無ければ電話番号。
    pub(crate) fn is_phone(&self) -> bool {
        !self.value.contains('@')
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

/// [`Contact::new`] の電話番号の形の検査。
fn is_phone_number(value: &str) -> bool {
    const MAX_DIGITS: usize = 15;
    value.strip_prefix('+').is_some_and(|digits| {
        digits.len() <= MAX_DIGITS
            && digits.bytes().next().is_some_and(|b| b != b'0')
            && digits.bytes().all(|b| b.is_ascii_digit())
    })
}

/// [`Contact::new`] のメールアドレスの形の検査。
fn is_single_address(value: &str) -> bool {
    const MAX_ADDRESS: usize = 254;
    const MAX_LABEL: usize = 63;
    let atext_or_dot = |b: u8| b.is_ascii_alphanumeric() || b".!#$%&'*+-/=?^_`{|}~".contains(&b);
    let label = |l: &str| {
        let b = l.as_bytes();
        b.len() <= MAX_LABEL
            && b.first().is_some_and(u8::is_ascii_alphanumeric)
            && b.last().is_some_and(u8::is_ascii_alphanumeric)
            && b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'-')
    };
    // 2 個目の `@` はラベルの文字に無いので、後ろ側の検査で落ちる。
    value.len() <= MAX_ADDRESS
        && value.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && local.bytes().all(atext_or_dot) && domain.split('.').all(label)
        })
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
