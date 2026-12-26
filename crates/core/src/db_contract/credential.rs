//! 領域「credential」の契約 trait（TASK-584 2/8・TASK-587 1/4。AUDB-1・AUDB-8）。
//!
//! 名前・型・操作の形はすべて仮称で人の確認待ち（ACPT-7）。型を置いただけで AUDB-8 を満たしたことにはならず、
//! 満たすかは DB ごとの実装（組込み先）と契約テスト（#715）で確かめる。
//! passkey 等の一部は任意の別 crate へ移る予定（B-store、`D-2026-12-03-20`）。`LIB-15` の判定の記録までは今の置き場で扱う。
//! 一覧・署名カウンタの更新・ハンドルからの引き当て・名前の変更は TASK-606 1/6 で足した（AUDB-45）。

use std::fmt;
use std::future::Future;

use super::{ActingSessionCondition, PrincipalId, StoreError};

/// credential ID（不透明なバイト列。仮称）。比較はバイト列の完全一致。
///
/// 空は作れない。本人に結び付きうる識別子なので、`Debug` は値を出さない（SECR-23）。
/// 長さの上限・表現・列の型は DB ごとの実装の事柄で、ここでは決めない（AUDB-39。移管済みで、実行は組込み先）。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CredentialId(Vec<u8>);

impl CredentialId {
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

impl fmt::Debug for CredentialId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CredentialId(..)")
    }
}

/// 登録する credential（仮称）。欄は private。
///
/// 持つのは AUDB-8 が要る 2 つだけ。公開鍵などの属性は、それを使う TASK が足す（欄の追加は破壊的変更）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCredential {
    principal: PrincipalId,
    credential_id: CredentialId,
}

impl NewCredential {
    /// 本人と credential ID から作る。
    pub fn new(principal: PrincipalId, credential_id: CredentialId) -> Self {
        Self {
            principal,
            credential_id,
        }
    }

    /// 属する本人。
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// credential ID。
    pub fn credential_id(&self) -> &CredentialId {
        &self.credential_id
    }
}

/// セッションのある本人が足す credential（仮称。`SESS-38`・`AUDB-2`）。欄は private。
///
/// 本人は操作中のセッションの条件からだけ取る。引数に本人を取らないので、取り違えた組は作れない。
///
/// ```
/// use fandhe_auth_core::db_contract::{ActingSessionCondition, CredentialAddition, CredentialId};
/// fn f(acting: ActingSessionCondition, id: CredentialId) {
///     let _ = CredentialAddition::new(acting, id);
/// }
/// ```
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{ActingSessionCondition, CredentialAddition, CredentialId};
/// fn f(acting: ActingSessionCondition, new_credential: CredentialId) {
///     let _ = CredentialAddition { acting, new_credential };
/// }
/// ```
pub struct CredentialAddition {
    acting: ActingSessionCondition,
    new_credential: CredentialId,
}

impl CredentialAddition {
    /// 操作中のセッションの条件と、足す credential ID から作る。
    pub fn new(acting: ActingSessionCondition, new_credential: CredentialId) -> Self {
        Self {
            acting,
            new_credential,
        }
    }

    /// 書き込みの条件にする操作中のセッション。
    pub fn acting(&self) -> &ActingSessionCondition {
        &self.acting
    }

    /// 属する本人（操作中のセッションの本人）。
    pub fn principal(&self) -> &PrincipalId {
        self.acting.principal()
    }

    /// 足す credential ID。
    pub fn credential_id(&self) -> &CredentialId {
        &self.new_credential
    }
}

// SECR-23・AAUD-42: 本人・セッション・credential ID を出さない固定の文字列。
impl fmt::Debug for CredentialAddition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CredentialAddition(..)")
    }
}

/// credential の表示名（仮称。AUDB-45）。空は作れない。
///
/// 長さの上限・文字種の検査は置かない（値と置き場は未決。決める人は利用者）。
/// 表示するときのエスケープは呼び出し側の責任（LGUI-14・UISF-2）。`Debug` は値を出さない（SECR-23）。
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialName(String);

impl CredentialName {
    /// 空なら `None`。
    pub fn new(name: impl Into<String>) -> Option<Self> {
        let name = name.into();
        if name.is_empty() {
            None
        } else {
            Some(Self(name))
        }
    }

    /// 元の文字列。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for CredentialName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CredentialName(..)")
    }
}

/// ログインで入力するハンドル（ユーザー名。仮称。AUDB-45）。空は作れない。
///
/// 比較は渡した値の完全一致。正規化（大文字小文字・Unicode）は未決（決める人は利用者）。
/// 本人に結び付きうるので `Debug` は値を出さない（SECR-23）。
#[derive(Clone, PartialEq, Eq)]
pub struct PrincipalHandle(String);

impl PrincipalHandle {
    /// 空なら `None`。
    pub fn new(handle: impl Into<String>) -> Option<Self> {
        let handle = handle.into();
        if handle.is_empty() {
            None
        } else {
            Some(Self(handle))
        }
    }

    /// 元の文字列。
    ///
    /// ハンドルは秘密値ではなくログインで入力する識別子（SECR-16 の `expose()` の対象外）。
    /// 実装側が検索の条件として DB へ渡すためだけに公開する。ログ・誤りの文言・応答へ出さない
    /// （`Debug` が値を出さないのと同じ理由。SECR-23）。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for PrincipalHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrincipalHandle(..)")
    }
}

/// 一覧で返す保存済みの credential（仮称。AUDB-45）。欄は private。
///
/// 本人の ID は持たない（一覧は本人ごとに引く）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCredential {
    credential_id: CredentialId,
    name: Option<CredentialName>,
    sign_count: u32,
}

impl StoredCredential {
    /// ID・名前・署名カウンタから作る。
    pub fn new(credential_id: CredentialId, name: Option<CredentialName>, sign_count: u32) -> Self {
        Self {
            credential_id,
            name,
            sign_count,
        }
    }

    /// credential ID。
    pub fn credential_id(&self) -> &CredentialId {
        &self.credential_id
    }

    /// 表示名。未設定なら `None`。
    pub fn name(&self) -> Option<&CredentialName> {
        self.name.as_ref()
    }

    /// 保存している署名カウンタ。
    pub fn sign_count(&self) -> u32 {
        self.sign_count
    }
}

/// credentialの永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// 原子的な単位: 登録は 1 操作で、全体で一意・1 本人だけに属することを守る（AUDB-8）。
/// カウンタの更新と名前の変更も、それぞれ条件付きの 1 文の 1 操作（AUDB-45）。
///
/// ```
/// use fandhe_auth_core::db_contract::{
///     CredentialAddition, CredentialId, CredentialName, CredentialStore, NewCredential,
///     PrincipalHandle, PrincipalId, StoredCredential, StoreError,
/// };
/// struct Unit;
/// impl CredentialStore for Unit {
///     fn register_credential(
///         &self,
///         _credential: &NewCredential,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Ok(()))
///     }
///     fn register_additional_credential(
///         &self,
///         _addition: &CredentialAddition,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
///     fn list_credentials(
///         &self,
///         _principal: &PrincipalId,
///     ) -> impl std::future::Future<Output = Result<Vec<StoredCredential>, StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
///     fn update_sign_count(
///         &self,
///         _principal: &PrincipalId,
///         _credential_id: &CredentialId,
///         _sign_count: u32,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
///     fn find_principal_by_handle(
///         &self,
///         _handle: &PrincipalHandle,
///     ) -> impl std::future::Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
///     fn rename_credential(
///         &self,
///         _principal: &PrincipalId,
///         _credential_id: &CredentialId,
///         _name: &CredentialName,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
/// }
/// ```
///
/// 操作は必須で、本体の無い実装は通らない（既定の実装で緩めない。HOST-23）。
///
/// 破壊的変更（LIB-12）: `list_credentials`・`update_sign_count`・`find_principal_by_handle`・`rename_credential`（AUDB-45。TASK-606）を必須メソッドとして足した。
/// このトレイトを実装する側（組込み先のストレージ実装・`adapter-pg`・試験用の見本）は、4 操作を実装するまでコンパイルできない。
///
/// 破壊的変更（LIB-12）: `register_additional_credential`（`SESS-38`・`AUDB-2`。TASK-236）を必須メソッドとして足した。
/// 実装する側は、条件（有効なセッションと登録済みの本人）の確認と書き込みを 1 つの原子的な操作にし、不成立なら何も書かず一様に拒否する。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::CredentialStore;
/// struct Unit;
/// impl CredentialStore for Unit {}
/// ```
pub trait CredentialStore: Send + Sync {
    /// credential を登録する（AUDB-8）。
    ///
    /// セッションのある本人の追加には使わず、[`CredentialStore::register_additional_credential`] を使う。
    ///
    /// 契約:
    /// - credential ID は全ての本人をまたいで一意で、1 つの credential は 1 本人だけに属する。
    /// - 1 つの原子的な操作で、一意性は DB の条件（一意制約）で守る。読んでから書く 2 往復に分けない（AUDB-2・AUDB-15）。
    ///   トランザクション・接続・ロックを外に出さない（AUDB-3・DPOL-37）。
    /// - 同じ credential ID が既にあれば、どの本人からの要求でも登録しない。上書きも本人の付け替えもしない。
    ///   結果は [`StoreError::Rejected`]（[`Rejection::AlreadyRegistered`](super::Rejection::AlreadyRegistered)）で、契約の結果なので再試行しない（AUDB-5・AUDB-30）。
    /// - 成否不明は [`StoreError::Unknown`] で返す。成功と読まない。登録は要求 ID を持たないので、そのまま繰り返さない（AUDB-28）。
    /// - 同時に出しても成功はちょうど 1 件（契約テストは #715）。
    /// - 誤りは DB の誤りコード・問い合わせ文・ロックの名前を運ばない（AUDB-5・LIB-3）。
    ///   拒否の種類は内部の分類で、利用者への応答にそのまま出さない（THRT-25）。
    ///
    /// - 登録状態の保存（`IDLK-21`・`AUDB-79`）: credential の保存と同じ原子的な単位で、登録状態を未登録のときだけ登録済みへ進める条件付き更新を行う。確定した拒否・ロールバックでは登録状態を変えない。`Unknown` は credential と登録状態が一体で反映済みかもしれない（`AUDB-28`）。
    ///
    /// 型は原子性を縛れない。実装（組込み先）の義務で、契約テストで確かめる。
    ///
    /// 未決（決める人は利用者）: 登録を HOST-11 の同じ単位の記録の対象にするか、AUDB-79 (b) の許可の消費との同一トランザクションの関係。
    fn register_credential(
        &self,
        credential: &NewCredential,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 操作中のセッションが有効で、本人が登録済みの場合にだけ、その本人に credential を足す
    /// （`SESS-38`・`IDLK-17`・`AUDB-2`・`AUDB-8`）。
    ///
    /// 契約:
    /// - 条件は [`ActingSessionCondition`] の有効の条件と、本人の登録状態が登録済み（`Enrolled`）であること。
    ///   確認と credential の保存を 1 つの原子的な操作で行い、先に読んでから書く 2 往復にしない。
    /// - 未登録の本人（登録状態の記録が無い本人を含む）の最初の登録はこの操作で行わない（`IDLK-17`・`IDLK-21`）。
    ///   登録済みの条件は `IDLK-17` に合わせて厳しくした Claude の案で、`D-2026-12-26-1` の (3)(l) の決定には無い。
    /// - 条件の不成立は理由を区別せず、何も変えずに `Rejected` の [`AlreadyConsumed`](super::Rejection::AlreadyConsumed)
    ///   （仮置き。`THRT-25`）。
    /// - 条件の不成立は credential ID の重複より優先する（仮置き）。条件が成立し ID が重複するときだけ `AlreadyRegistered`。
    /// - 一意性・成否不明・再試行しないことは [`CredentialStore::register_credential`] と同じ。
    ///
    /// - 登録状態の保存（`IDLK-21`・`AUDB-79`）: 登録済みの本人にだけ保存し、登録状態は変えない。`Unknown` は credential が反映済みかもしれない（`AUDB-28`）。
    ///
    /// 型は条件の確認を縛れない。実装（組込み先）の義務で、契約テストで確かめる。
    ///
    /// 未決（決める人は利用者）: HOST-11 の同じ単位の記録の対象にするか。
    fn register_additional_credential(
        &self,
        addition: &CredentialAddition,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 本人の credential を一覧する（AUDB-45。読み取りだけ）。
    ///
    /// 契約:
    /// - 返すのはその本人に属する credential だけで、ほかの本人のものを 1 件も含めない。
    /// - 失効の印のある認証手段は返さない（AUDB-54。復旧の完了は全削除を印で表す）。
    /// - 本人が未知でも `Ok(vec![])` で、未知かどうかを区別しない（THRT-25）。
    /// - 並び順は約束しない。件数の上限・ページ送りは置かない（未決。決める人は利用者）。
    /// - どの行も変えず、WebAuthn の state を読まず消費もしない（AUDB-9）。
    /// - 誤りは DB の内部を運ばない（AUDB-5・LIB-3）。成否不明は [`StoreError::Unknown`]。
    fn list_credentials(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<StoredCredential>, StoreError>> + Send;

    /// 署名カウンタを進める（AUDB-45。`PKEY-31` の更新の契約）。
    ///
    /// 契約:
    /// - 条件付きの更新の 1 文で行い、条件は「credential ID が一致しかつ本人が一致する」かつ「保存値 < 新しい値」。読んでから書く 2 往復に分けない。
    /// - 本人が一致しない credential は未知の ID と区別せず、どの行も変えずに拒否する（THRT-25・PKEY-31）。
    ///   トランザクション・接続・ロックを外に出さない（AUDB-2・AUDB-3・AUDB-15・DPOL-37）。
    /// - 保存値はどんな同時の呼び出しの下でも減らない。同じ値を同時に出して進める成功は多くて 1 件。
    /// - 拒否したときはどの行も変えない。credential を自動で使えなくする経路は 0 件（`PKEY-31`）。本人への通知は組込み先の担当。
    /// - 結果の種別は仮置き（決める人は利用者）。他の本人の credential・未知の ID も `Reused` を仮置きで使う。保存値も新しい値も 0 なら変えずに `Ok(())`。
    ///   進まないとき（0 と 0 を除く）と ID が未知のときは区別せず `Rejected` の [`Reused`](super::Rejection::Reused)。
    ///   後退の判定（0 と 0 を含む）は `PKEY-31` の担当で未決。
    /// - WebAuthn の state を読まず・消費せず・戻さない。リプレイの防止は state の一度だけの消費（AUDB-9）が担い、
    ///   この操作はその代わりにならない。呼び出しの順序の想定は state の消費、応答の検証、カウンタの更新（申し送り）。
    /// - 成否不明は [`StoreError::Unknown`] で、成功と読まない（AUDB-28）。拒否は再試行しない（AUDB-30）。
    /// - 拒否の種類は利用者への応答にそのまま出さない（THRT-25）。
    fn update_sign_count(
        &self,
        principal: &PrincipalId,
        credential_id: &CredentialId,
        sign_count: u32,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// ハンドルから本人を引き当てる（AUDB-45。読み取りだけ）。
    ///
    /// 契約:
    /// - 一致があれば `Ok(Some(..))`、無ければ `Ok(None)`。どの行も変えない。
    /// - ハンドルは本人ごとに一意でなければならない（AUDB-2）。同じハンドルに複数の本人が一致する状態を実装が作らない。
    ///   万一複数に一致したときは、どれか 1 人を返さず、`None` と同じ扱い（`Ok(None)`）にする（THRT-25）。
    ///   大文字小文字・Unicode 正規化の同一視の規則は未決（決める人は利用者。docs/records/task-606-passkey-manage.md の残り）。
    /// - 呼び出し側は `None` を応答の違いとして外へ出さない（THRT-25・THRT-28）。
    ///
    /// 未決（決める人は利用者）: ハンドルを書き込む契約の操作が無い（`redeem_invitation` の入力と合わせて決める）。
    fn find_principal_by_handle(
        &self,
        handle: &PrincipalHandle,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send;

    /// credential の名前を変える（AUDB-45）。
    ///
    /// 契約:
    /// - 条件付きの更新の 1 文で行い、条件は credential ID が一致しかつ本人が一致すること。
    /// - 未知の ID とほかの本人の credential は区別せず、どちらもどの行も変えずに拒否する（THRT-25）。
    ///   拒否の種別は仮置きで `Rejected` の [`AlreadyConsumed`](super::Rejection::AlreadyConsumed)（専用の種別は未定。決める人は利用者。意味は「消費済み」でなく「条件に合わない」）。
    /// - 同じ名前への変更は `Ok(())`。名前を消す操作は置かない（未決）。一覧・カウンタ・state には触れない。
    /// - 成否不明は [`StoreError::Unknown`] で、成功と読まない（AUDB-28）。
    ///
    /// 未決（決める人は利用者）: HOST-11 の同じ単位の記録の対象にするか。
    fn rename_credential(
        &self,
        principal: &PrincipalId,
        credential_id: &CredentialId,
        name: &CredentialName,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}
