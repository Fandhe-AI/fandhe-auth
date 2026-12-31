//! 領域「認可コード」の契約 trait（TASK-584 2/8・TASK-589 1/8。AUDB-1・AUDB-10・AUDB-11）。
//!
//! 名前・型・操作の形はすべて仮称で人の確認待ち（ACPT-7）。名前は 04 の仮称 `CodeStore` が復旧コード等と紛れるので別名にした。
//! 型を置いただけで AUDB-10・AUDB-11 を満たしたことにはならず、満たすかは DB ごとの実装（組込み先）と契約テスト（`crates/db-tests`）・変異（`tests/mutation/auth_code_m3.rs`）で確かめる。結果は `docs/records/task-589-auth-code.md`。
//! 任意の別 crate へ移る予定（B-store）。`LIB-15` の判定の記録までは今の置き場で扱う。

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;

use fandhe_auth_secret::SecretString;

use super::{IssuedTokenSet, Recorded, SessionId, StoreError};

/// 認可コードの値（仮称）。[`SecretString`] だけを持つ（SECR-30・SECR-33）。
///
/// 空は作れない。`Debug` は固定の文字列で、`Display`・`PartialEq`・`Clone`・`Serialize` は実装しない（SECR-11・SECR-12・SECR-17）。
/// 保存は鍵なしの SHA-256 だけで、平文・可逆な形では保存しない（実装の義務。SECR-1・SECR-2・SECR-34）。
pub struct AuthCodeValue(SecretString);

impl AuthCodeValue {
    /// 空なら `None`。
    pub fn new(value: SecretString) -> Option<Self> {
        if value.expose().is_empty() {
            None
        } else {
            Some(Self(value))
        }
    }

    /// 中身。`expose` はハッシュ化の直前だけで呼ぶ（SECR-16）。
    pub fn secret(&self) -> &SecretString {
        &self.0
    }
}

impl fmt::Debug for AuthCodeValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthCodeValue(<redacted>)")
    }
}

/// 認可コードが結び付く付与の内部 ID（不透明なバイト列。仮称）。空は作れない。
///
/// `Debug` は値を出さない（SECR-23）。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AuthCodeGrantId(Vec<u8>);

impl AuthCodeGrantId {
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

impl fmt::Debug for AuthCodeGrantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthCodeGrantId(..)")
    }
}

/// 認可コードに結び付くクライアントの内部 ID（不透明なバイト列。仮称）。空は作れない。`Debug` は値を出さない（SECR-23）。
///
/// refresh の系列の発行先にも使う（[`RefreshRotation`](super::RefreshRotation)）。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AuthCodeClientId(Vec<u8>);

impl AuthCodeClientId {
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

impl fmt::Debug for AuthCodeClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthCodeClientId(..)")
    }
}

/// 認可要求の `redirect_uri`（仮称）。空は作れない。正規化せず、比較は完全一致（OPRV-34）。`Debug` は値を出さない。
#[derive(Clone, PartialEq, Eq)]
pub struct AuthCodeRedirectUri(String);

impl AuthCodeRedirectUri {
    /// 空なら `None`。
    pub fn new(value: String) -> Option<Self> {
        if value.is_empty() {
            None
        } else {
            Some(Self(value))
        }
    }

    /// 元の文字列。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AuthCodeRedirectUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthCodeRedirectUri(..)")
    }
}

/// PKCE の S256 の challenge（SHA-256 の 32 バイト。仮称）。`Debug` は値を出さない。
///
/// 呼び出し側が `code_challenge` を復号した値、または `code_verifier` の SHA-256 を渡す。この型は比べるだけで、暗号を実装しない（DPOL-47）。
#[derive(Clone, PartialEq, Eq)]
pub struct PkceS256Challenge([u8; 32]);

impl PkceS256Challenge {
    /// 長さが 32 以外なら `None`。
    pub fn new(bytes: &[u8]) -> Option<Self> {
        <[u8; 32]>::try_from(bytes).ok().map(Self)
    }

    /// 元のバイト列。
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for PkceS256Challenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PkceS256Challenge(..)")
    }
}

/// 認可コードが結び付く scope（RFC 6749 3.3 のトークンの重複なしの集合。仮称）。空の集合は作れない。
#[derive(Clone, PartialEq, Eq)]
pub struct AuthCodeScope(BTreeSet<String>);

impl AuthCodeScope {
    /// 空の集合、または空・範囲外の文字（`%x21` `%x23-5B` `%x5D-7E` の外）を含むトークンがあれば `None`。
    pub fn new<I: IntoIterator<Item = String>>(tokens: I) -> Option<Self> {
        let set: BTreeSet<String> = tokens.into_iter().collect();
        let ok = !set.is_empty()
            && set.iter().all(|t| {
                !t.is_empty()
                    && t.bytes().all(|b| {
                        b == 0x21 || (0x23..=0x5B).contains(&b) || (0x5D..=0x7E).contains(&b)
                    })
            });
        ok.then_some(Self(set))
    }

    /// トークンを辞書順に返す。
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(String::as_str)
    }
}

impl fmt::Debug for AuthCodeScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthCodeScope(..)")
    }
}

/// 交換の要求が提示する値（仮称）。`redirect_uri` と PKCE の省略・形式違反は `None` で、不一致として扱う（OPRV-32）。
#[derive(Clone, PartialEq, Eq)]
pub struct AuthCodeBinding {
    client: AuthCodeClientId,
    redirect_uri: Option<AuthCodeRedirectUri>,
    pkce: Option<PkceS256Challenge>,
}

impl AuthCodeBinding {
    /// 提示の値から作る。`pkce` は提示された `code_verifier` の SHA-256。
    pub fn new(
        client: AuthCodeClientId,
        redirect_uri: Option<AuthCodeRedirectUri>,
        pkce: Option<PkceS256Challenge>,
    ) -> Self {
        Self {
            client,
            redirect_uri,
            pkce,
        }
    }

    /// 提示のクライアント。
    pub fn client(&self) -> &AuthCodeClientId {
        &self.client
    }

    /// 提示の `redirect_uri`。省略・形式違反は `None`。
    pub fn redirect_uri(&self) -> Option<&AuthCodeRedirectUri> {
        self.redirect_uri.as_ref()
    }

    /// 提示の PKCE（`code_verifier` の SHA-256）。省略・形式違反は `None`。
    pub fn pkce(&self) -> Option<&PkceS256Challenge> {
        self.pkce.as_ref()
    }
}

impl fmt::Debug for AuthCodeBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthCodeBinding(..)")
    }
}

/// 認可コードに結び付く付与（仮称）。発行で保存し、交換の成功で返す。`auth_time_ms` は発行の時点の値で固定し、交換では読み直さない。
#[derive(Clone, PartialEq, Eq)]
pub struct AuthCodeGrant {
    id: AuthCodeGrantId,
    client: AuthCodeClientId,
    redirect_uri: AuthCodeRedirectUri,
    pkce: PkceS256Challenge,
    scope: AuthCodeScope,
    auth_time_ms: i64,
}

impl AuthCodeGrant {
    /// 付与の ID・クライアント・`redirect_uri`・PKCE の challenge・scope・認証時刻（UTC ミリ秒）から作る。
    pub fn new(
        id: AuthCodeGrantId,
        client: AuthCodeClientId,
        redirect_uri: AuthCodeRedirectUri,
        pkce: PkceS256Challenge,
        scope: AuthCodeScope,
        auth_time_ms: i64,
    ) -> Self {
        Self {
            id,
            client,
            redirect_uri,
            pkce,
            scope,
            auth_time_ms,
        }
    }

    /// 付与の ID。
    pub fn id(&self) -> &AuthCodeGrantId {
        &self.id
    }

    /// 結び付いたクライアント。
    pub fn client(&self) -> &AuthCodeClientId {
        &self.client
    }

    /// 結び付いた `redirect_uri`。
    pub fn redirect_uri(&self) -> &AuthCodeRedirectUri {
        &self.redirect_uri
    }

    /// 結び付いた PKCE の challenge。
    pub fn pkce(&self) -> &PkceS256Challenge {
        &self.pkce
    }

    /// 付与された scope。
    pub fn scope(&self) -> &AuthCodeScope {
        &self.scope
    }

    /// 認証時刻（UTC ミリ秒）。
    pub fn auth_time_ms(&self) -> i64 {
        self.auth_time_ms
    }

    /// 提示の値が、クライアント・`redirect_uri`・PKCE の全部で保存値と一致するときだけ真。`None` は偽。
    ///
    /// メモリ・偽の実装が使う。DB の実装は、消費と同じ 1 操作の中で同じ比較をする。
    pub fn matches(&self, presented: &AuthCodeBinding) -> bool {
        self.client == presented.client
            && presented.redirect_uri.as_ref() == Some(&self.redirect_uri)
            && presented.pkce.as_ref() == Some(&self.pkce)
    }
}

impl fmt::Debug for AuthCodeGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthCodeGrant(<redacted>)")
    }
}

/// 発行する認可コード 1 件（仮称。欄は private）。時刻は UTC の Unix ミリ秒。
///
/// 値・付与・発行した認証セッション（AUDB-11 の結び付け）・期限を持つ。`Debug` は固定の文字列で、`Clone` は実装しない。
pub struct NewAuthCode {
    value: AuthCodeValue,
    grant: AuthCodeGrant,
    session: SessionId,
    expires_at_ms: i64,
}

impl NewAuthCode {
    /// 値・付与・発行したセッション・期限から作る。
    pub fn new(
        value: AuthCodeValue,
        grant: AuthCodeGrant,
        session: SessionId,
        expires_at_ms: i64,
    ) -> Self {
        Self {
            value,
            grant,
            session,
            expires_at_ms,
        }
    }

    /// コードの値。
    pub fn value(&self) -> &AuthCodeValue {
        &self.value
    }

    /// 結び付く付与（クライアント・`redirect_uri`・PKCE・scope・認証時刻を含む）。
    pub fn grant(&self) -> &AuthCodeGrant {
        &self.grant
    }

    /// 発行した認証セッション。
    pub fn session(&self) -> &SessionId {
        &self.session
    }

    /// 期限（UTC ミリ秒）。
    pub fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }
}

impl fmt::Debug for NewAuthCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NewAuthCode(<redacted>)")
    }
}

/// 認可コードの永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// 原子的な単位: 発行は 1 操作。交換は、セッションの有効性の条件を含めて 1 操作にする（AUDB-10・AUDB-11）。
///
/// ```
/// use fandhe_auth_core::db_contract::{
///     AuthCodeBinding, AuthCodeGrant, AuthCodeStore, AuthCodeValue, IssuedTokenSet, NewAuthCode,
///     Recorded,
///     StoreError,
/// };
/// struct Unit;
/// impl AuthCodeStore for Unit {
///     fn issue_auth_code(
///         &self,
///         _code: &NewAuthCode,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
///     fn exchange_auth_code(
///         &self,
///         _code: &AuthCodeValue,
///         _presented: &AuthCodeBinding,
///         _now_ms: i64,
///         _issued: Recorded<&IssuedTokenSet>,
///     ) -> impl std::future::Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
/// }
/// ```
///
/// 操作は必須で、本体の無い実装は通らない（既定の実装で緩めない。HOST-23）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::AuthCodeStore;
/// struct Unit;
/// impl AuthCodeStore for Unit {}
/// ```
pub trait AuthCodeStore: Send + Sync {
    /// 認可コードを発行（保存）する。
    ///
    /// 契約:
    /// - 1 つの原子的な操作で保存する。ハッシュが同じコード（消費済みを含む）が既にあるときは保存も上書きもせず
    ///   [`StoreError::Rejected`]（[`Rejection::AlreadyRegistered`](super::Rejection::AlreadyRegistered)）を返す。
    ///   消費済みを未消費に戻さないためで、契約の結果なので再試行しない（AUDB-30）。
    /// - 発行の時点ではセッションの有効性を条件にしない。有効性は交換の文で判定する（AUDB-11）。
    /// - 成否不明は [`StoreError::Unknown`]（AUDB-28）。成功と読まない。
    ///
    /// 型は原子性を縛れない。実装（組込み先）の義務で、契約テストで確かめる。
    fn issue_auth_code(
        &self,
        code: &NewAuthCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 認可コードを交換する（AUDB-10・AUDB-11・AUDB-48）。成功では発行時に保存した付与を返す。
    ///
    /// 契約:
    /// - 提示の値（`presented`）が付与のクライアント・`redirect_uri`・PKCE の全部と一致するときだけ成功する（OPRV-32・OPRV-34。`None` は不一致）。
    ///   比較は消費と同じ 1 操作の中で行う。未消費・期限内・セッション有効のコードで不一致なら、消費だけを確定して
    ///   [`Rejection::AlreadyConsumed`](super::Rejection::AlreadyConsumed) で拒否し、`issued` は保存しない。その後の正しい提示も拒否で、`Unknown` にしない。
    ///   クライアント認証の失敗は呼び出し側が先に拒否し、この操作を呼ばない（OPRV-33）。前に読んで確かめる口は足さない（AUDB-11・AUDB-15・DPOL-37）。
    /// - 成功の条件は、コードが未消費で `now_ms < expires_at_ms`、かつ結び付いた認証セッションが同じ文
    ///   （1 つの条件付き更新か 1 つのトランザクション）の中で有効（未失効で、絶対期限と無操作の期限の内）で、スコープが通常
    ///   （[`SessionScope::Standard`](super::SessionScope::Standard)）であること（LIFE-29・AUDB-48）。
    ///   無操作の期限（`SESS-19`）は `now_ms < last_active_at + 行の無操作の期限` で、ちょうどは期限切れ。和を `i64` で表せない行は有効にしない。
    ///   切れたセッションは、下の項の「結び付いたセッションが無効なとき」に当たる（コードは消費しない）。
    ///   このときだけ消費済みにし、同じ単位で `issued` を「このコードの最初の交換の発行物」として保存し、`Ok(grant)` を返す。
    ///   同じ単位で、`issued.refresh()` を最初の refresh とする新しい系列を始める。持ち主はコードに結び付いたセッションで、
    ///   以後は [`TokenStore::rotate_refresh`](super::TokenStore::rotate_refresh) の対象になる。
    ///   交換の前の別の読み取りでセッションを確かめない。呼び出し側に先に読む口も足さない（AUDB-2・AUDB-11・AUDB-15・DPOL-37）。
    /// - `issued.refresh()` の値か jti が保存済みのときは、消費も含めて何も残さず [`StoreError::Unknown`]（仮置き。人の確認待ち）。
    ///   [`Rejection::AlreadyRegistered`](super::Rejection::AlreadyRegistered) を交換の拒否として外へ出さない。
    ///   新しい refresh の期限は `now_ms` と比べない（期限切れの値は回転で拒否される）。
    /// - 同時に出しても成功はちょうど 1 件（AUDB-10。契約テストは `crates/db-tests`）。
    /// - 消費済みのコードの再提示は、時刻とセッションの状態によらず [`Rejection::AlreadyConsumed`](super::Rejection::AlreadyConsumed) で拒否する。
    ///   同じ 1 操作の中で、最初の交換で始めた系列を（回転で増えた refresh も含めて）全部失効させ、系列の全 jti の失効の記録と
    ///   失効の通知（再利用の検知と同じ経路。仮置き。人の確認待ち）を書き、アクセストークンの `jti`（`AccessTokenJti`）を失効させる。
    ///   系列が失効済みなら最初の時刻を保ち、記録も通知も重ねない。同じセッションのほかの系列には触れない。
    ///   ほかの操作と違い、拒否を返しつつこの失効の書き込みは確定させる。
    ///   失効の書き込みに失敗したときは拒否で返さず、[`StoreError::Retryable`] か [`StoreError::Unknown`] で返す。渡された `issued` は保存しない。
    /// - 期限切れの未消費のコード、または結び付いたセッションが無効なときは [`Rejection::Expired`](super::Rejection::Expired) で拒否し、
    ///   どの行も変えない。保存されていない値は `AlreadyConsumed` で拒否し、どの行も変えず失効もしない。
    /// - 期限内の未消費のコードで、提示が一致し、結び付いたセッションが有効でもスコープが復旧
    ///   （[`SessionScope::RecoveryPasskeyRegistration`](super::SessionScope::RecoveryPasskeyRegistration)）か未保存のときは、
    ///   保存されていない値と同じ `AlreadyConsumed` で拒否し、何も変えない（LIFE-29・AUDB-48）。提示が一致していても消費せず、
    ///   系列も発行物も作らず、記録も失効の通知も書かない。不一致の提示は、スコープによらず上の項のとおり消費だけを確定し、
    ///   以後の正しい提示も拒否する（OPRV-32）。期限切れとセッション無効は、スコープより先に上の `Expired` にする。
    ///   判定の途中でスコープが保存されたときは、一致の提示の拒否は `Expired`・`AlreadyConsumed` のどちらでもよく、
    ///   拒否で返すなら消費しない。
    ///   拒否の種類は内部の分類で、利用者への応答にそのまま出さない（THRT-25）。契約の結果なので再試行しない（AUDB-30）。
    /// - 時刻は `now_ms`（UTC ミリ秒）だけで判定し、DB・プロセスの時計を読まない。`now_ms == expires_at_ms` は期限切れ（AUDB-16）。
    /// - トランザクション・接続・ロック・DB の誤りコード・問い合わせ文を引数・戻り値・誤りに出さない（AUDB-3・AUDB-5・DPOL-37）。
    ///   誤りと `Debug` に値を出さない（SECR-23・SECR-24）。
    ///
    /// 記録（HOST-11・HOST-12・AUDB-52。仮置き。人の確認待ち）:
    /// - 成功（消費と発行物の保存）は発行、再提示による発行物の失効は失効にあたる。
    ///   呼び出し側は `Recorded::new(&issued, ChangeKind::Issuance).with_kind(ChangeKind::Revocation)` で両方の種別を渡す（型では縛れない）。
    /// - 実装は、通った経路に合う種別の記録を、状態の変更と同じトランザクションで書く。書けないときは操作ごと
    ///   [`StoreError::Retryable`] か [`StoreError::Unknown`] で失敗にして状態を残さず、拒否に見せない（AUDB-28）。
    /// - `Issuance` と `Revocation` の両方を含まない、または知らない種別を含むときは、経路によらず DB に触れず [`StoreError::Unknown`]。
    ///   どの経路になるかは DB を読むまで分からず、再提示の失効を記録なしで確定させないため（AUDB-52）。
    /// - 提示の不一致（`binding_mismatch`）では消費だけを確定し、発行物も発行・失効の記録も書かない（AUDB-48・OPRV-32）。
    /// - 期限切れ・セッション無効・通常のスコープでない持ち主への一致の提示・未知の値の拒否では、状態を変えないので記録を書かない。
    ///
    /// **破壊的変更**: 持ち主のセッションに通常のスコープを求める（#8059）。復旧のスコープと未保存のセッションの
    /// コードは交換できない。不一致の提示がコードを無効にするのは変わらない。
    ///
    /// 交換で始める系列の発行先は、保存済みのコードに結び付いたクライアントにする。提示の値から作らない（[`TokenStore`](super::TokenStore)）。
    ///
    /// **破壊的変更**: [`IssuedTokenSet`] は refresh を [`NewRefresh`](super::NewRefresh) で受け、交換は系列の開始と再提示での系列の失効を義務にする。
    ///
    /// 失効の通知の宛先（SESS-31・RVPG-1）:
    /// - 交換が成立するときは、同じ 1 つの原子的な操作で、保存済みのコードのクライアント（提示の値ではない）をそのセッションの失効の
    ///   通知の宛先に残す（[`RevocationStore::revoke_session_with_notice`](super::RevocationStore::revoke_session_with_notice)）。
    /// - 同じセッションで同じクライアントが何度交換しても、宛先は 1 つ。
    /// - 拒否・失敗では宛先を残さない。成否不明では、交換が確定していれば宛先も残り、確定していなければどちらも残らない
    ///   （片方だけにしない。後から宛先だけを消さない）。
    ///
    /// **破壊的変更**: 署名は同じだが、実装は交換で宛先を残す義務を負う（`LIB-12`）。
    ///
    /// 型は原子性を縛れない。実装（組込み先）の義務で、契約テストと変異で確かめる。
    ///
    /// 未決（決める人は利用者）:
    /// - セッション無効に `Expired`、未知の値に `AlreadyConsumed` を使うこと（先例に揃えた仮置き。`Rejection` に足すかも未決）。
    /// - 期限の後・セッション無効の後の再提示でも失効させること（安全側の案）。
    /// - 発行・交換・再提示の失効を HOST-11 の同じ単位の記録の対象にするか（先例は未決のまま取っていない。取ると決まれば破壊的変更）。
    ///   2026-12-15 追記（TASK-619 2/4）: 交換と再提示の失効は記録の対象にした（AUDB-52・HOST-11。Claude の読み）。
    ///   発行（`issue_auth_code`）は未決のまま。両方の種別を渡す形と、参照を包む形は人の確認待ち。
    ///   （[`IssuedTokenSet`] の形と回転との共有は `D-2026-12-25-4` で閉じた。）
    /// - グラントの仮置き（TASK-609 2/8）: 提示の照合を交換の引数にする形、PKCE を必須にすること、不一致に `AlreadyConsumed` を使うこと、
    ///   `nonce`・`state` を持たないこと。詳細は `docs/records` の TASK-609 の記録。
    fn exchange_auth_code(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
    ) -> impl Future<Output = Result<AuthCodeGrant, StoreError>> + Send;
}
