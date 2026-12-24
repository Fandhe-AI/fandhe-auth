//! 領域「認可要求の保留」の契約 trait（TASK-609 3/8。AUDB-48・OPRV-17・OPRV-23・OPRV-24）。
//!
//! 名前・型・操作の形はすべて仮称で人の確認待ち（ACPT-7）。合格しても AUDB-48・OPRV-17・OPRV-23・OPRV-24 を確定にしない（CG-2）。
//! T（保留の期限）と N（全体の上限）の値は置かず、呼び出し側が引数で渡す。未決は docs/records の TASK-609 の記録に集める。
//! 任意の別 crate へ移る予定（B-store）。`LIB-15` の判定の記録までは今の置き場で扱う。

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::num::NonZeroU32;

use fandhe_auth_secret::SecretString;

use super::{AuthCodeClientId, AuthCodeRedirectUri, AuthCodeScope, PkceS256Challenge, StoreError};

/// 保留の鍵の最短の文字数（仮の値。人の確認待ち）。
///
/// 128 ビット以上の乱数（SECR-1）を、一般的な ASCII の符号化（base64url）で表せる最短の長さ。
/// 下限であって十分条件ではない。エントロピーは暗号論的な乱数で作る呼び出し側の義務（HOST-2）。
pub const PENDING_AUTHZ_KEY_MIN_CHARS: usize = 22;

/// 保留の鍵（`req`。仮称）。[`PENDING_AUTHZ_KEY_MIN_CHARS`] 文字未満は作れない。
///
/// 保存は鍵なしの SHA-256 だけで、平文は保存しない（実装の義務。SECR-1・SECR-34）。
/// 鍵なしのハッシュは低エントロピーの値を辞書で復元されうるため、鍵は 128 ビット以上の乱数にする（呼び出し側の義務）。
/// `Debug` は固定の文字列で、`Display`・`PartialEq`・`Clone`・`Serialize` は実装しない。
pub struct PendingAuthzKey(SecretString);

impl PendingAuthzKey {
    /// 空、または [`PENDING_AUTHZ_KEY_MIN_CHARS`] 文字未満なら `None`。
    pub fn new(value: SecretString) -> Option<Self> {
        (value.expose().chars().count() >= PENDING_AUTHZ_KEY_MIN_CHARS).then_some(Self(value))
    }

    /// 中身。`expose` はハッシュ化の直前だけで呼ぶ（SECR-16）。
    pub fn secret(&self) -> &SecretString {
        &self.0
    }
}

impl fmt::Debug for PendingAuthzKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingAuthzKey(<redacted>)")
    }
}

macro_rules! opaque_secret {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Clone)]
        pub struct $name(SecretString);

        impl $name {
            /// 空なら `None`。
            pub fn new(value: SecretString) -> Option<Self> {
                (!value.expose().is_empty()).then_some(Self(value))
            }

            /// 値を取り出す。応答の組み立ての直前だけで呼ぶ（SECR-16）。
            pub fn expose(&self) -> &str {
                self.0.expose()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(<redacted>)"))
            }
        }
    };
}

opaque_secret!(
    /// 認可要求の `nonce`（仮称）。トークンで返すので取り出せる形で保存する。
    /// 秘密値の一覧（SECR-10）には載っていないが、安全側で秘密値の型で包む（未決）。
    PendingAuthzNonce
);
opaque_secret!(
    /// 認可要求の `state`（仮称）。応答で返すので取り出せる形で保存する。包み方は [`PendingAuthzNonce`] と同じ。
    PendingAuthzState
);

/// 認可要求の `prompt`（空白区切りのトークンの重複なしの集合。仮称）。空の集合は作れない。解釈は呼び出し側。
#[derive(Clone, PartialEq, Eq)]
pub struct PendingAuthzPrompt(BTreeSet<String>);

impl PendingAuthzPrompt {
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

impl fmt::Debug for PendingAuthzPrompt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingAuthzPrompt(..)")
    }
}

/// 保留する認可要求の項目（仮称。OPRV-17）。引き継がれない項目 0 件のため、`nonce`・`state` も持つ。
#[derive(Clone)]
pub struct PendingAuthzRequest {
    client: AuthCodeClientId,
    redirect_uri: AuthCodeRedirectUri,
    pkce: PkceS256Challenge,
    scope: AuthCodeScope,
    nonce: Option<PendingAuthzNonce>,
    state: Option<PendingAuthzState>,
    max_age_s: Option<u32>,
    prompt: Option<PendingAuthzPrompt>,
}

impl PendingAuthzRequest {
    /// 全項目から作る。任意の項目は `None` を許す。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        client: AuthCodeClientId,
        redirect_uri: AuthCodeRedirectUri,
        pkce: PkceS256Challenge,
        scope: AuthCodeScope,
        nonce: Option<PendingAuthzNonce>,
        state: Option<PendingAuthzState>,
        max_age_s: Option<u32>,
        prompt: Option<PendingAuthzPrompt>,
    ) -> Self {
        Self {
            client,
            redirect_uri,
            pkce,
            scope,
            nonce,
            state,
            max_age_s,
            prompt,
        }
    }

    /// クライアント。
    pub fn client(&self) -> &AuthCodeClientId {
        &self.client
    }

    /// `redirect_uri`。
    pub fn redirect_uri(&self) -> &AuthCodeRedirectUri {
        &self.redirect_uri
    }

    /// PKCE の challenge。
    pub fn pkce(&self) -> &PkceS256Challenge {
        &self.pkce
    }

    /// scope。
    pub fn scope(&self) -> &AuthCodeScope {
        &self.scope
    }

    /// `nonce`。
    pub fn nonce(&self) -> Option<&PendingAuthzNonce> {
        self.nonce.as_ref()
    }

    /// `state`。
    pub fn state(&self) -> Option<&PendingAuthzState> {
        self.state.as_ref()
    }

    /// `max_age`（秒）。
    pub fn max_age_s(&self) -> Option<u32> {
        self.max_age_s
    }

    /// `prompt`。
    pub fn prompt(&self) -> Option<&PendingAuthzPrompt> {
        self.prompt.as_ref()
    }
}

impl fmt::Debug for PendingAuthzRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingAuthzRequest(<redacted>)")
    }
}

/// 保存する保留 1 件（仮称）。時刻は UTC の Unix ミリ秒。`Clone` は実装しない。
pub struct NewPendingAuthz {
    key: PendingAuthzKey,
    request: PendingAuthzRequest,
    created_at_ms: i64,
    expires_at_ms: i64,
}

impl NewPendingAuthz {
    /// `expires_at_ms <= created_at_ms` なら `None`。
    pub fn new(
        key: PendingAuthzKey,
        request: PendingAuthzRequest,
        created_at_ms: i64,
        expires_at_ms: i64,
    ) -> Option<Self> {
        (expires_at_ms > created_at_ms).then_some(Self {
            key,
            request,
            created_at_ms,
            expires_at_ms,
        })
    }

    /// 鍵。
    pub fn key(&self) -> &PendingAuthzKey {
        &self.key
    }

    /// 保留する項目。
    pub fn request(&self) -> &PendingAuthzRequest {
        &self.request
    }

    /// 作成時刻。
    pub fn created_at_ms(&self) -> i64 {
        self.created_at_ms
    }

    /// 期限。
    pub fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }
}

impl fmt::Debug for NewPendingAuthz {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NewPendingAuthz(<redacted>)")
    }
}

/// 取り出した保留（仮称）。作成時刻は自社 RP の step-up の検査（`auth_time` が保留の作成より後。OPRV-25・OPRV-29）の材料。
#[derive(Clone)]
pub struct HeldPendingAuthz {
    request: PendingAuthzRequest,
    created_at_ms: i64,
    expires_at_ms: i64,
}

impl HeldPendingAuthz {
    /// 項目と時刻から作る。`expires_at_ms <= created_at_ms` なら `None`（[`NewPendingAuthz::new`] と同じ）。
    pub fn new(
        request: PendingAuthzRequest,
        created_at_ms: i64,
        expires_at_ms: i64,
    ) -> Option<Self> {
        (expires_at_ms > created_at_ms).then_some(Self {
            request,
            created_at_ms,
            expires_at_ms,
        })
    }

    /// 保留した項目。
    pub fn request(&self) -> &PendingAuthzRequest {
        &self.request
    }

    /// 作成時刻。
    pub fn created_at_ms(&self) -> i64 {
        self.created_at_ms
    }

    /// 期限。
    pub fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }
}

impl fmt::Debug for HeldPendingAuthz {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HeldPendingAuthz(<redacted>)")
    }
}

/// 保留の全体の上限 N（仮称）。0 と無制限は表せず、既定値も置かない（OPRV-24）。
/// この型は上限を検査しない。既定値と上限の検査は `AuthConfig` が持つ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingAuthzCapacity(NonZeroU32);

impl PendingAuthzCapacity {
    /// 0 でない値から作る。
    pub fn new(limit: NonZeroU32) -> Self {
        Self(limit)
    }

    /// 上限。
    pub fn get(&self) -> u32 {
        self.0.get()
    }
}

/// 認可要求の保留の永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// - 時刻は引数だけで判定し、DB・プロセスの時計を読まない。`now_ms == expires_at_ms` は期限切れ（AUDB-16）。
/// - 成否不明は [`StoreError::Unknown`]（AUDB-28）。成功と読まない。
/// - トランザクション・接続・ロック・DB の誤りコード・問い合わせ文を外に出さない（AUDB-2・AUDB-3・DPOL-37）。
/// - 誤りと `Debug` に値を出さない（SECR-23・SECR-24）。拒否は内部の分類で、外への応答にそのまま出さない（THRT-25）。
///
/// ```
/// use fandhe_auth_core::db_contract::{
///     HeldPendingAuthz, NewPendingAuthz, PendingAuthzCapacity, PendingAuthzKey,
///     PendingAuthzStore, StoreError,
/// };
/// use std::future::{Future, ready};
/// struct Unit;
/// impl PendingAuthzStore for Unit {
///     fn hold_pending_authz(
///         &self,
///         _: &NewPendingAuthz,
///         _: PendingAuthzCapacity,
///     ) -> impl Future<Output = Result<(), StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
///     fn find_pending_authz(
///         &self,
///         _: &PendingAuthzKey,
///         _: i64,
///     ) -> impl Future<Output = Result<Option<HeldPendingAuthz>, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
///     fn resume_pending_authz(
///         &self,
///         _: &PendingAuthzKey,
///         _: i64,
///     ) -> impl Future<Output = Result<Option<HeldPendingAuthz>, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
///     fn purge_expired_pending_authz(
///         &self,
///         _: i64,
///     ) -> impl Future<Output = Result<u64, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
/// }
/// ```
///
/// 操作は必須で、本体の無い実装は通らない（既定の実装で緩めない。HOST-23）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::PendingAuthzStore;
/// struct Unit;
/// impl PendingAuthzStore for Unit {}
/// ```
pub trait PendingAuthzStore: Send + Sync {
    /// 保留を保存する（OPRV-17・OPRV-24）。
    ///
    /// - 数えることと挿入を 1 つの原子的な単位で行う。保存済みの行数（期限切れで未掃除の行を含む）が `capacity` 以上なら
    ///   保存せず [`Rejection::CapacityReached`](super::Rejection::CapacityReached) で拒否し、行は増えない。
    /// - 同じ鍵の行があれば上書きせず [`Rejection::AlreadyRegistered`](super::Rejection::AlreadyRegistered)。
    ///   上限に達していても同じ鍵なら `AlreadyRegistered`（同じ鍵の判定を上限の判定より先にする）。
    /// - 送信元ごとの計数は組込み先の前段の担当で、この操作に含めない（THRT-26）。前段の制限が無い構成を本体の要求を満たす構成と読まない。
    ///
    /// 型は原子性を縛れない。実装（組込み先）の義務で、契約テストで確かめる。
    fn hold_pending_authz(
        &self,
        pending: &NewPendingAuthz,
        capacity: PendingAuthzCapacity,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 保留を消費せずに取り出す。画面の分岐（`max_age`・`prompt`。OPRV-23）の前に読む口で、状態を変えない。
    ///
    /// 無い鍵は `Ok(None)`、期限後は [`Rejection::Expired`](super::Rejection::Expired)。
    /// コードを出すかの判断はこの結果でせず、[`resume_pending_authz`](Self::resume_pending_authz) の戻り値で行う。
    fn find_pending_authz(
        &self,
        key: &PendingAuthzKey,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<HeldPendingAuthz>, StoreError>> + Send;

    /// 保留を一度だけ消費して全項目を返す（OPRV-17・OPRV-23）。
    ///
    /// - 未消費かつ `now_ms < expires_at_ms` のときだけ、1 つの条件付きの操作で行を消して `Some` を返す。同時に呼んでも成功はちょうど 1 件。
    /// - 期限後は [`Rejection::Expired`](super::Rejection::Expired) で、行を変えない。無い鍵（消費済み・掃除済みを含む）は `Ok(None)`。
    fn resume_pending_authz(
        &self,
        key: &PendingAuthzKey,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<HeldPendingAuthz>, StoreError>> + Send;

    /// `expires_at_ms <= now_ms` の行を 1 つの操作で消し、件数を返す。期限内の行は変えない。実行のジョブは組込み先（OPRV-24）。
    fn purge_expired_pending_authz(
        &self,
        now_ms: i64,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;
}
