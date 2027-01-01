//! 領域「認証セッション」の契約 trait（TASK-584 2/8・TASK-598 1/4。AUDB-1・AUDB-21）。
//!
//! 再認証の時刻とスコープの操作は TASK-610 3/8（AUDB-49）で足した。
//!
//! セッションの値から（セッション ID, 本人）を 1 回で引く操作は TASK-625 1/6（AUDB-59）で足した。
//!
//! 名前・型・操作の形はすべて仮称で人の確認待ち（ACPT-7）。型を置いただけで AUDB-21 を満たしたことにはならず、
//! 満たすかは DB ごとの実装（組込み先）と契約テスト（#756・#757）で確かめる。

use std::fmt;
use std::future::Future;

use fandhe_auth_secret::SecretString;

use super::SessionHandle;
use super::{
    PrincipalId, Recorded, SessionAuthentication, SessionOriginRevocation, SessionReauthentication,
    SessionRecord, SessionRenewal, SessionScopeAssignment, SessionTouchInterval,
    SessionTouchOutcome, SessionValueHash, StoreError,
};

/// 認証セッションの内部識別子（不透明な文字列。仮称）。
///
/// セッション値そのものを入れない（SESS-2・SECR-23）。空は作れない。秘密値の型で持ち（SECR-15・SECR-30）、
/// 取り出しは [`SessionId::expose`] だけ（SECR-16）。`Debug` は値を出さない。
/// DB 実装が列の値として取り出す経路は、人の判断が出るまで「要確認」（SECR-16・ACPT-7）。
///
/// 等値比較は持たない（`SecretString` が `PartialEq` を持たないため。SECR-10）。`expose()` の `&str` 同士の比較で
/// 照合せず、列の値との照合は DB の条件付き更新の中で行う。定数時間の比較が要るかと置き場は未定（TASK-598 の計画で決める。決める人は利用者）。
#[derive(Clone)]
pub struct SessionId(SecretString);

impl SessionId {
    /// 空なら `None`。
    pub fn new(value: impl Into<String>) -> Option<Self> {
        let value = value.into();
        if value.is_empty() {
            None
        } else {
            Some(Self(SecretString::new(value)))
        }
    }

    /// セッション値のハッシュの小文字 16 進を ID にする。
    ///
    /// 仮置きで、組込み先への要求ではない（値と ID の関係は未決。`TASK-213`・`TASK-504`）。導き方の違う保存先では、
    /// この ID で始めたセッションを提示値から認証できない。
    pub(crate) fn from_value_hash(hash: SessionValueHash) -> Self {
        Self(hash.into_hex())
    }

    /// 値を明示的に取り出す唯一の経路（SECR-16）。照合・保存の直前だけで呼ぶ。
    pub fn expose(&self) -> &str {
        self.0.expose()
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionId(..)")
    }
}

/// 提示されたセッションの値（仮称。`AUDB-59`）。欄は private。空は作れない。
///
/// 秘密値の型で持ち（SECR-15・SECR-30）、`Debug` は固定の文字列、`Display`・`PartialEq`・`Clone` は持たない（SECR-10・SECR-11）。
/// ハッシュ化と照会は実装（組込み先）が行い、core は暗号を持たない（DPOL-47）。`expose` はハッシュ化の直前だけで呼ぶ（SECR-16）。
/// 値と [`SessionId`] の関係とハッシュの種類は未決（TASK-213・TASK-504。決める人は利用者）。
pub struct PresentedSession(SecretString);

impl PresentedSession {
    /// 空なら `None`。
    pub fn new(secret: SecretString) -> Option<Self> {
        if secret.expose().is_empty() {
            None
        } else {
            Some(Self(secret))
        }
    }

    /// 値を持つ秘密値（取り出しは `expose` だけ。SECR-16）。
    pub fn secret(&self) -> &SecretString {
        &self.0
    }
}

impl fmt::Debug for PresentedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PresentedSession(<redacted>)")
    }
}

/// セッションの値から 1 回で引けた（セッション ID, 本人）の組（仮称。`AUDB-59`）。欄は private。
///
/// `session()` は、他の `SessionStore` の操作が受け付ける識別子。spec の言う「セッション ID」との対応は未決（決める人は利用者）。
/// スコープは持たない。復旧セッション（LIFE-29）を通常として扱わず、重要な操作は `session_authentication` で確かめる。
/// `Debug` は値を出さない（SECR-11）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{AuthenticatedSession, PrincipalId, SessionId};
/// fn f(session: SessionId, principal: PrincipalId) {
///     let _ = AuthenticatedSession { session, principal };
/// }
/// ```
#[derive(Debug, Clone)]
pub struct AuthenticatedSession {
    session: SessionId,
    principal: PrincipalId,
}

impl AuthenticatedSession {
    /// セッションと本人から作る。
    pub fn new(session: SessionId, principal: PrincipalId) -> Self {
        Self { session, principal }
    }

    /// 他の `SessionStore` の操作が受け付ける識別子。
    pub fn session(&self) -> &SessionId {
        &self.session
    }

    /// セッションの本人。
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// 複製せずに（セッション ID, 本人）へ分ける。
    pub(crate) fn into_parts(self) -> (SessionId, PrincipalId) {
        (self.session, self.principal)
    }
}

/// セッションの失効 1 件（仮称）。欄は private。失効の時刻は呼び出し側が渡す（AUDB-16）。
#[derive(Debug, Clone)]
pub struct SessionRevocation {
    id: SessionId,
    at_ms: i64,
}

impl SessionRevocation {
    /// 失効の対象と時刻（UTC ミリ秒）から作る。
    pub fn new(id: SessionId, at_ms: i64) -> Self {
        Self { id, at_ms }
    }

    /// 失効の対象。
    pub fn id(&self) -> &SessionId {
        &self.id
    }

    /// 失効の時刻（UTC ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
}

/// 本人のセッションの一覧の 1 行（仮称。`AUDB-47`・`SESS-28`）。欄は private。
///
/// セッション値・`SessionId`・ハッシュ・本人 ID は持たない（SESS-2・SESS-3・SECR-23）。
/// 欄は仮置き。個別の失効に使う識別子は任意の欄（`SESS-29`・`SESS-37`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalSessionSummary {
    created_at_ms: i64,
    auth_time_ms: Option<i64>,
    last_active_at_ms: i64,
    expires_at_ms: i64,
    is_current: bool,
    handle: Option<SessionHandle>,
}

impl PrincipalSessionSummary {
    /// 各時刻（UTC ミリ秒）と、操作中のセッションかから作る。
    pub fn new(
        created_at_ms: i64,
        auth_time_ms: Option<i64>,
        last_active_at_ms: i64,
        expires_at_ms: i64,
        is_current: bool,
    ) -> Self {
        Self {
            created_at_ms,
            auth_time_ms,
            last_active_at_ms,
            expires_at_ms,
            is_current,
            handle: None,
        }
    }

    /// 行に保存した個別失効の識別子を付ける（`SESS-29`・`SESS-37`）。
    #[must_use]
    pub fn with_handle(mut self, handle: SessionHandle) -> Self {
        self.handle = Some(handle);
        self
    }

    /// 個別失効の識別子。`None` の行はこの一覧からは指せないので、個別失効の操作を出さない。
    pub fn handle(&self) -> Option<&SessionHandle> {
        self.handle.as_ref()
    }

    /// 作成時刻。
    pub fn created_at_ms(&self) -> i64 {
        self.created_at_ms
    }

    /// 認証時刻。能動的な認証が無ければ `None`。
    pub fn auth_time_ms(&self) -> Option<i64> {
        self.auth_time_ms
    }

    /// 最後の操作の時刻。
    pub fn last_active_at_ms(&self) -> i64 {
        self.last_active_at_ms
    }

    /// 絶対期限。
    pub fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }

    /// 呼び出し側が渡した操作中のセッションの行か。
    pub fn is_current(&self) -> bool {
        self.is_current
    }
}

/// 認証セッションの永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// 破壊的変更（TASK-598 1/4・TASK-795 3/6）: `touch_session`・`revoke_session`・`revoke_sessions_by_connection` は
/// 既定の実装の無い必須メソッドで、既存の実装者は足さないとコンパイルできない（HOST-23）。失効の操作の形は TASK-602 で変わりうる。
/// TASK-610 3/8 で `record_session_reauthentication`・`session_authentication`・`assign_session_scope` も同じ形の必須メソッドとして足した。
///
/// TASK-608 2/8 で `list_principal_sessions` も同じ形の必須メソッドとして足した。
/// TASK-625 1/6 で `authenticate_session` も同じ形の必須メソッドとして足した。
/// TASK-213 3/8 で `insert_session` を既定の実装つき（未対応の誤り）で足した。
/// TASK-218 1/6 で `rotate_session_with_notice` を同じ形（既定の実装は未対応の誤り）で足した。
/// TASK-219 1/8 で `renew_session_value` を同じ形で足した。
///
/// 原子的な単位: 延長は有効（未失効・両方の期限の内）のときだけの 1 つの操作、失効も 1 更新（AUDB-21）。
///
/// ```
/// use fandhe_auth_core::db_contract::{
///     PrincipalId, PrincipalSessionSummary, Recorded, SessionAuthentication, SessionId, SessionOriginRevocation,
///     SessionReauthentication,
///     SessionRevocation, SessionScopeAssignment, SessionStore, StoreError,
///     AuthenticatedSession, PresentedSession, SessionRecord, SessionTouchInterval, SessionTouchOutcome,
/// };
/// struct Unit;
/// impl SessionStore for Unit {
///     fn insert_session(
///         &self,
///         _record: Recorded<SessionRecord>,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
///     fn authenticate_session(
///         &self,
///         _presented: &PresentedSession,
///         _now_ms: i64,
///     ) -> impl std::future::Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
///     fn touch_session(
///         &self,
///         _id: &SessionId,
///         _now_ms: i64,
///         _interval: SessionTouchInterval,
///     ) -> impl std::future::Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
///     fn revoke_session(
///         &self,
///         _revocation: Recorded<SessionRevocation>,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Ok(()))
///     }
///     fn revoke_sessions_by_connection(
///         &self,
///         _revocation: Recorded<SessionOriginRevocation>,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Ok(()))
///     }
///     fn record_session_reauthentication(
///         &self,
///         _r: Recorded<SessionReauthentication>,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
///     fn session_authentication(
///         &self,
///         _id: &SessionId,
///         _now_ms: i64,
///     ) -> impl std::future::Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
///     fn assign_session_scope(
///         &self,
///         _a: Recorded<SessionScopeAssignment>,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
///     fn list_principal_sessions(
///         &self,
///         _principal: &PrincipalId,
///         _current: Option<&SessionId>,
///         _now_ms: i64,
///     ) -> impl std::future::Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
/// }
/// ```
///
/// 操作は必須で、本体の無い実装は通らない（既定の実装で緩めない。HOST-23）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::SessionStore;
/// struct Unit;
/// impl SessionStore for Unit {}
/// ```
// TODO(TASK-376): 失効の 2 操作（`revoke_session`・`revoke_sessions_by_connection`）を残すか畳むか、通知の義務を足すかは未決（決める人は利用者）。
// 通知の記録を伴う失効は `RevocationStore::revoke_session_with_notice`（AUDB-62）。それまで既存の 2 操作は通知の記録を約束しない。
pub trait SessionStore: Send + Sync {
    /// ログイン直後のセッション行を作って保存する（`SESS-2`・`SESS-13`・`HOST-11`）。
    ///
    /// - 受け取るもの: [`SessionRecord`]。セッション値はハッシュだけで、平文は型の上で入らない（`SESS-2`）。
    ///   個別失効の識別子は秘密値ではなく、そのまま持つ（下の「識別子」）。
    /// - 原子性: 行・本人の結び付き・[`Recorded`] の記録を 1 つの原子的な操作で書く。どれかが書けなければ全体を失敗にし、
    ///   「行だけ」「記録だけ」「本人なしの行」を残さない（`HOST-11`・`HOST-12`・`AUDB-2`）。型では縛れない実装の義務。
    /// - 本人: 同じ単位で結び付ける。作った行は `list_principal_sessions` と本人単位の失効の対象になる（`AUDB-47`）。
    /// - 重複: 値のハッシュ・系譜 ID・識別子（`SessionRecord::handle`）のどれかが既にある行と重なれば、保存も上書きもせず
    ///   [`StoreError::Rejected`]（[`Rejection::AlreadyRegistered`](super::Rejection::AlreadyRegistered)）を返す。どれが重なったかは区別しない。再試行しない（`AUDB-30`）。
    /// - 識別子: ある行は値をそのまま保存し（ハッシュにしない。`D-2026-12-26-4` の (3)(d)）、一覧で返して
    ///   `RevocationStore::revoke_own_session_with_notice` で引けるようにする（`SESS-29`）。
    /// - ログ: 保存先（DB）のログにも識別子を出さない（`SESS-29`）。一意制約などの違反の詳細に行の値が載る DB がある
    ///   （PostgreSQL の例: `log_error_verbosity = terse`。文のログを有効にするなら `log_parameter_max_length = 0`）。
    /// - 時刻: 記録の時刻を含め `record` の欄だけを使い、DB の時計を読まない（`AUDB-16`）。成否不明は `Unknown`（`AUDB-28`）。
    ///   DB の誤りコード・問い合わせ文を出さない（`AUDB-5`）。
    /// - 無操作の期限: `record.idle_timeout_ms()` を渡された値のまま保存し、後から設定で書き換えない（`SESS-24`）。
    ///   値の欠けた行を「無制限」と読まない。
    /// - 認証時刻なし: `record` の `auth_time` が `None` なら値なしのまま保存し、作成時刻などで埋めない（`IDLK-17`・`IDLK-24`）。
    ///
    /// 保存先の義務: 記録に `Issuance` が無い（0 件を含む）か未知の種別があれば、何も書かず [`StoreError::Unknown`]
    /// を返す（`HOST-11`・`HOST-12`）。この検査は値の重複の判定より先に行う。
    ///
    /// 呼び出し側の義務: 記録の種別に `ChangeKind::Issuance` を含める（型では縛れない）。スコープは保存しない
    /// （`assign_session_scope` で別に保存し、未保存は `session_authentication` が fail-closed で読む）。
    ///
    /// 時刻の検査: 期限が作成時刻以前・作成から 24 時間超・作成時刻が未来の行は、[`SessionRecord`] を作る関数が拒否する
    /// （`SessionRecordError`。`D-2026-12-25-5` の (3)(g)・`D-2026-12-26-1` の (3)(i)）。作る側が正しい現在の時刻を渡した場合に限る。
    ///
    /// 未決（決める人は利用者）: 名前、系譜 ID・`SessionId`・値の関係（`TASK-213`）。
    /// 保存先の側にも同じ期限の検査を足すこと（契約テストと PostgreSQL の表の制約）は #8050 で行う。今は無く、保存先での拒否は約束しない。
    /// この宣言だけで `SESS-2`・`SESS-13` を満たしたと読まない（`ACPT-7`）。
    ///
    /// 既定の実装は何も書かず未対応の誤り（`StoreError::unsupported()`）を返す（fail-closed。未対応を成功と読ませない。`HOST-23`）。
    /// 既存の実装を壊さずに足すための既定で、保存する実装は必ず上書きする。
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async move {
            let _ = record;
            Err(StoreError::unsupported())
        }
    }

    /// 提示された値の旧いセッションの失効と、新しいセッション行の保存を 1 つの操作で行う（`SESS-10`・`SESS-11`・`AUDB-2`）。
    ///
    /// - 原子性: 旧い行の失効・通知の記録・新しい行の保存・[`Recorded`] の記録を 1 つの原子的な操作で書く。
    ///   どれかを書けなければ全体を失敗にし、何も変えない。旧い行を読んでから失効・保存を別に書く形にしない（`AUDB-2`・`HOST-11`・`HOST-12`）。
    /// - 旧い行: 提示値に一致する未失効で `record.created_at_ms() < expires_at` の行。本人が新しい行と違っても失効させる。
    ///   失効の時刻は `record.created_at_ms()` で、DB の時計を読まない（`AUDB-16`）。
    /// - 失効の範囲: [`RevocationStore::revoke_session_with_notice`](super::RevocationStore::revoke_session_with_notice) と同じ
    ///   （outbox の通知と refresh の系列を含む。`AUDB-62`・`AUDB-18`）。
    /// - 一致なし（未知・失効済み・期限切れ）: 何も失効させず新しい行だけを保存し、`Revocation` の記録と通知は書かない。
    ///   一致の有無は戻り値で区別しない（`THRT-25`）。
    /// - 新しい行: [`SessionStore::insert_session`] と同じ条件。値のハッシュ・系譜 ID・識別子（`SessionRecord::handle`）のどれかの重複は
    ///   [`Rejection::AlreadyRegistered`](super::Rejection::AlreadyRegistered) で、旧い行も変えない。
    ///   識別子は渡された記録の値をそのまま保存する（一覧と個別失効がこの値を使う。`SESS-29`・`SESS-37`）。
    /// - 誤り: 成否不明は `Unknown` で、成功と読まず再試行しない（`AUDB-28`・`AUDB-30`）。DB の誤りコード・問い合わせ文を出さない（`AUDB-5`）。
    ///
    /// 呼び出し側の義務: 記録の種別に `ChangeKind::Issuance` と `ChangeKind::Revocation` を含める（型では縛れない）。
    /// 再認証では呼ばない（`SESS-12`。引き継ぐ形の回転は [`SessionStore::renew_session_value`]）。
    /// 新しい行の `auth_time` が `None` なら値なしのまま保存し、作成時刻や旧い行の値で埋めない（`IDLK-24`）。
    ///
    /// 原子性は実装の義務で、型では縛れない。契約テストのケースは `fandhe-auth-db-tests` の
    /// `session_rotation_cases`、試験専用の参照実装は `adapter-pg` にある（`TASK-218`）。
    ///
    /// 既定の実装は何も書かず未対応の誤り（`StoreError::unsupported()`）を返す（fail-closed。`HOST-23`）。
    fn rotate_session_with_notice(
        &self,
        presented: &PresentedSession,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async move {
            let _ = (presented, record);
            Err(StoreError::unsupported())
        }
    }

    /// 引き継ぐ再認証で、同じ行の値のハッシュと `auth_time` を 1 つの操作で替える（`SESS-12`。検討中）。
    ///
    /// - 対象: 提示値に一致する未失効で `at_ms < expires_at` かつ `at_ms < last_active_at + idle_timeout`（行の値。`SESS-19`）の、
    ///   保存済みのスコープが `Standard` の 1 行。提示値が条件なので、同じ旧い値での 2 回目は拒否する。
    /// - スコープ: 条件は入れ替えと同じ原子的な操作で判定し、先に読んで分けない（`SESS-12`・`LIFE-29`・`AUDB-2`）。
    ///   条件の形は人の確認待ち（`ACPT-7`）。
    /// - 変えるもの: 値のハッシュと `auth_time`（`max(auth_time, at_ms)`。無い行は `at_ms`）だけ。
    /// - 変えないもの: 行・系譜 ID・識別子・本人・作成時刻・絶対期限・`last_active_at`・スコープ。行を足さず、失効も通知もしない。
    ///   入れ替えの後も、同じ行を同じ識別子で一覧し、個別に失効できる（`SESS-29`・`SESS-37`）。
    /// - 持ち主: 入れ替えの後も refresh の系列と発行済みトークンはこのセッションに属し、入れ替えを理由に失効させない（`SESS-12`）。
    ///   契約テストは `fandhe-auth-db-tests` の `session_renewal_token_cases`・`session_renewal_notice_cases`。
    /// - 原子性: 状態と [`Recorded`] の記録を 1 つの原子的な操作で書く（`AUDB-2`・`HOST-11`・`HOST-12`）。型では縛れない実装の義務。
    /// - 拒否: 未知・失効済み・期限切れ（絶対期限と無操作の期限。ちょうどを含む）・復旧のスコープ・スコープ未保存は区別せず
    ///   [`Rejection::Expired`](super::Rejection::Expired) で、何も変えない（`THRT-25`・`AUDB-49`）。
    ///   新しいハッシュが他の行と重なれば [`Rejection::AlreadyRegistered`](super::Rejection::AlreadyRegistered) で、何も変えない。
    ///   提示値と同じハッシュも拒否して何も変えない（旧い値が残るため。拒否の種別は問わない。仮置き）。
    /// - 誤り: 成否不明は `Unknown` で、成功と読まず再試行しない（`AUDB-28`・`AUDB-30`）。DB の誤りコード・問い合わせ文を出さない（`AUDB-5`）。
    /// - 時刻: 引数の値だけを使い、DB の時計を読まない（`AUDB-16`）。
    ///
    /// 呼び出し側の義務: 記録の種別に `ChangeKind::Reauthentication` をちょうど 1 件含め、`ChangeKind::Revocation` を含めない
    /// （型では縛れない）。実装は渡された記録を 1 件ずつ残し、拒否・失敗では残さない（`AAUD-36`）。
    ///
    /// 未決（決める人は利用者）: 名前、値・`SessionId`・系譜 ID の関係（`TASK-213`）。
    /// `SessionId` を値から導く実装では入れ替えで `SessionId` も変わり、旧い値に結び付いた認可コードは交換できなくなる。
    /// 契約テストは `fandhe-auth-db-tests` の `session_renewal_cases`・`session_renewal_record_cases`・`session_renewal_count_cases`、参照実装は試験専用の PostgreSQL の crate。
    /// 既定の実装は何も書かず未対応の誤り（`StoreError::unsupported()`）を返す（fail-closed。`HOST-23`）。
    fn renew_session_value(
        &self,
        presented: &PresentedSession,
        renewal: Recorded<SessionRenewal>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async move {
            let _ = (presented, renewal);
            Err(StoreError::unsupported())
        }
    }

    /// 提示されたセッションの値から（セッション ID, 本人）を 1 回の操作で引く（`AUDB-59`。検討中）。
    ///
    /// - 読み取り専用: 行も記録も変えない。延長（`touch_session`）はしない。
    /// - 戻り値: 未失効で `now_ms < expires_at` かつ `now_ms < last_active_at + idle_timeout`（行の値。`SESS-19`）の
    ///   行に一致したときだけ `Some`。未知の値・失効済み・期限切れ（どちらの期限もちょうどを含む）は区別せず `None`
    ///   （THRT-25・SESS-21・AUDB-21）。本人を引けない行も `None`（fail-closed。本人の扱いは仮置き）。
    ///   和を `i64` のミリ秒で表せないときは `None` か保存先の誤りで、`Some` にしない（PostgreSQL の参照実装は、`bigint` で表せない行を `None` にする）。
    ///   今の設定は参照しない（`SESS-24`）。
    /// - 時刻: 引数の `now_ms` だけで判定し、DB・プロセスの時計を読まない（AUDB-16）。
    /// - 1 回: セッションと本人は 1 つの操作（1 文）で引き、行を読んでから本人を読む 2 往復に割らない（AUDB-2・AUDB-59）。
    ///   型では縛れない実装の義務で、確かめは TASK-625 の後続の段が持つ。
    /// - 誤り: 成否不明は `Unknown` で返し、認証済みとして扱わず再試行しない（AUDB-28・AUDB-30）。
    ///   DB の誤りコード・問い合わせ文を出さない（AUDB-5）。
    ///
    /// 呼び出し側の義務: 要求ごとに呼び、結果をキャッシュしない（SESS-9）。スコープは返さないので、復旧セッション（LIFE-29）を
    /// 通常として扱わず、重要な操作は `session_authentication` でスコープを確かめる。
    ///
    /// 未決（決める人は利用者）: 名前、入力の型とハッシュ化の置き場、返す組に `last_active_at`・スコープを含めるか、拒否の区別の形。
    /// この宣言だけで AUDB-59 を満たしたと読まない（ACPT-7）。
    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send;

    /// セッションを延長する（`last_active_at` の更新。`SESS-19`・`SESS-20`・`AUDB-21`）。
    ///
    /// 次の順に判定する。判定と書き込みは 1 つの原子的な操作で行い、読んでから別の操作で書かず、
    /// 行全体を書き戻さない（`AUDB-2`・`AUDB-3`・`DPOL-37`）。失効の commit の後に始まった延長は必ず拒否する。
    /// 行のロックを待った場合は、待った後の行の状態で判定する。
    ///
    /// 1. 有効でなければ拒否する。有効は、未失効、`now_ms < expires_at`、
    ///    `now_ms < last_active_at + idle_timeout`（どちらも行の値。ちょうどは期限切れ）の全て。
    /// 2. `now_ms < last_active_at + interval` なら何も書かず [`SessionTouchOutcome::Thinned`]。
    ///    `now_ms` が記録より前の場合もここに入り、値は小さくならない。
    /// 3. それ以外は `last_active_at = now_ms` だけを書いて [`SessionTouchOutcome::Recorded`]。
    ///
    /// - 不変: 絶対期限・作成時刻・`auth_time` は変えない（`SESS-18`）。
    /// - 時刻: 引数の `now_ms` だけで判定し、DB・プロセスの時計を読まない（`AUDB-16`）。和を `i64` のミリ秒で表せなければ成功にしない。
    /// - 拒否: 未知の ID・失効済み・絶対期限切れ・無操作の期限切れは区別せず同じ
    ///   [`StoreError::Rejected`]（[`Rejection::Expired`](super::Rejection::Expired)）で、どの行も変えない
    ///   （`SESS-21`・`THRT-25`・`D-2026-12-28-1`）。再試行しない（`AUDB-30`）。成否不明は `Unknown`（`AUDB-28`）。
    ///
    /// 呼び出し側の義務: 同じ `now_ms` で有効と判定した認証の後にだけ呼ぶ。`interval` は設定から作った値を渡し、
    /// 自分では間引かない。`Thinned` は成功として扱う。
    ///
    /// `interval` が行の `idle_timeout` 以上だと、操作を続けていても時刻が進まず期限で切れる（安全側）。設定全体の検査は
    /// 無操作の期限 > T_touch を求めるが、`SessionTouchInterval::from_config` はこの関係を見ず、設定を変えた後の古い行でも起こりうる。
    ///
    /// refresh の回転は、無操作の期限を見て、成立と同じ単位で `last_active_at` を進める（[`TokenStore::rotate_refresh`](super::TokenStore::rotate_refresh)）。
    /// 認可コードの交換、[`ActingSessionCondition`](super::ActingSessionCondition) を使う書き込み、他の端末の失効
    /// （[`RevocationStore::revoke_principal_sessions_with_notice`](super::RevocationStore::revoke_principal_sessions_with_notice)）の
    /// 残す行も、無操作の期限を見る。失効される側には期限の条件を足さない。
    /// 再認証の記録・スコープの割り当て・値の入れ替え・認証時刻の読み取り・本人の一覧も、無操作の期限を見る。
    /// 復旧の開始と完了は、まだ見ない（#8096）。
    /// passkey の削除（[`RevocationStore::revoke_credential_with_notice`](super::RevocationStore::revoke_credential_with_notice)）は、操作中のセッションの条件として無操作の期限を見る。
    fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
        interval: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send;

    /// セッションを失効させる（AUDB-21。失効は HOST-11 の同じ単位の記録の対象）。
    ///
    /// - 条件: `revoked_at` が無い行にだけ `revoked_at = at_ms` を立てる 1 文の条件付き更新。
    ///   既に立っている値は動かさない（最初の失効の時刻を保つ）。
    /// - 記録: 状態の変更と [`Recorded`] の記録を 1 つの原子的な操作で書く。記録を書けないときは操作ごと失敗にし、
    ///   状態を残さない（HOST-11・HOST-12）。呼び出し側は種別に `ChangeKind::Revocation` を含める（型では縛れない）。
    /// - 結果: 状態を変えたら `Ok(())`。未知の ID・失効済みは区別せず同じ
    ///   [`StoreError::Rejected`]（[`Rejection::AlreadyConsumed`](super::Rejection::AlreadyConsumed)）を返し、行も記録も変えない。
    ///   呼んだ後にその ID の未失効の行は残らない。
    /// - 誤り: DB の誤りコード・問い合わせ文・ロックを出さない（AUDB-5）。時刻は引数だけ（AUDB-16）。
    ///
    /// 未決（決める人は利用者。TASK-598 の計画で伺う）: 一様の拒否の種別。本書では `AlreadyConsumed` を仮置きするが、
    /// 決まるまで必須要件にせず、未知と失効済みで差が出ないこと（THRT-25）だけを要件とする。
    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 接続 ID で確立したセッションを失効させる（AUDB-78・IDLK-9・IDLK-10。HOST-11 の同じ単位の記録の対象）。
    ///
    /// - 対象: 引数の `origin` の接続 ID で確立した未失効のセッション。`principal` が `Some` ならその本人の分だけ。
    ///   他の接続・`OtherMethod`（passkey など）で確立したものは変えない（`Q-2026-10-30-11` の (a)）。
    /// - 系譜の資格情報（refresh など）: 同じ接続で確立したものも同じ単位で失効させるのが AUDB-78 の期待。
    ///   系譜の失効の確かめは db-tests の `lineage_revocation_cases`（`AUDB-78/lineage`）と変異 `A-C1` の検知の試験が持つ。
    ///   系譜の資格情報の契約の操作は TASK-594 で足す。この操作だけで満たしたと読まない。
    /// - 条件: `revoked_at` が無い行にだけ `revoked_at = at_ms` を立てる。既に立っている値は動かさず、戻さない。
    /// - 記録: 状態の変更と [`Recorded`] の記録を 1 つの原子的な操作で書く。記録を書けないときは操作ごと失敗にし、
    ///   状態を残さない（HOST-11・HOST-12・AUDB-47・AUDB-62）。呼び出し側は種別に `ChangeKind::Revocation` を含める。
    /// - 結果: 対象が 0 件（2 回目の呼び出しを含む）は `Ok(())` で、行も記録も変えない（通知の記録を二重にしない）。
    ///   0 件を `Ok` とする形は仮置きで人の確認待ち。連結の行は削除しない（IDLK-10）。
    /// - 誤り: DB の誤りコード・問い合わせ文を出さない（AUDB-5）。時刻は引数だけ（AUDB-16）。成否不明は `Unknown`（AUDB-28）、再試行しない（AUDB-30）。
    ///
    /// AUDB-78 は検討中で、この宣言だけで充足・確定にしない（ACPT-7）。
    fn revoke_sessions_by_connection(
        &self,
        revocation: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// セッションの再認証の時刻を記録する（AUDB-49・SESS-13。HOST-11 の同じ単位の記録の対象）。
    ///
    /// - 条件: 1 つの条件付き更新の 1 文で、未失効かつ `at_ms < expires_at` かつ `at_ms < last_active_at + idle_timeout`
    ///   （行の値。`SESS-19`）で保存済みのスコープが `Standard` の行にだけ `auth_time = max(auth_time, at_ms)` を書く。値は小さくしない（AUDB-2・AUDB-3）。`auth_time` の無い行には `at_ms` を書く。
    ///   復旧のスコープと未保存の行は書かない（LIFE-29・AUDB-49。条件の形は人の確認待ち）。
    /// - 不変: `created_at`・`expires_at`・`last_active_at` と保存済みのスコープは変えない。再認証は絶対期限を延ばさず
    ///   （SESS-13・SESS-18）、復旧セッションを通常のセッションへ広げない（LIFE-29）。
    /// - 記録: 状態の変更と [`Recorded`] の記録を 1 つの原子的な操作で書く。記録を書けないときは操作ごと失敗にし、
    ///   状態を残さない（HOST-11・HOST-12）。型では原子性を縛れず、実装（組込み先）の義務である。
    /// - 拒否: 未知・失効済み・期限切れ（`at_ms == expires_at` と無操作の期限を含む）・復旧のスコープ・スコープ未保存は区別せず同じ
    ///   [`StoreError::Rejected`]（[`Rejection::Expired`](super::Rejection::Expired)）を返し、行も記録も変えない（THRT-25・SESS-21）。
    ///   成否不明は `Unknown`（AUDB-28）、再試行しない（AUDB-30）。時刻は引数だけ（AUDB-16）。
    ///
    /// 呼び出し側の義務: UV を伴う assertion の検証の後にだけ呼ぶ。最初の passkey の登録（PKEY-42・IDLK-24）と
    /// 外部ログインの step-up（IDLK-5・IDLK-17）では呼ばない。再認証は本人の操作で、AI・自動処理が代わりに呼ぶ経路を作らない
    /// （SESS-38・HAPR-1・HAPR-3）。値の回転（SESS-10・SESS-12）はこの操作の範囲外（引き継ぐ形は `renew_session_value`）。
    ///
    /// 未決（決める人は利用者）: 拒否の種別（`Expired` は仮置き）、`Recorded` で受けるかと記録の種別。
    /// 鮮度の窓の判定は core の関門と TASK-237 で、ここでは行わない。AUDB-49 は検討中で、この宣言だけで充足にしない（ACPT-7）。
    fn record_session_reauthentication(
        &self,
        reauthentication: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// セッションの認証時刻とスコープを読む（AUDB-49・SESS-40）。読み取り専用で、行を変えない。
    ///
    /// - 戻り値: 未失効かつ `now_ms < expires_at` かつ `now_ms < last_active_at + idle_timeout`（行の値。`SESS-19`）のときだけ
    ///   `Some`。未知・失効済み・期限切れ（どちらの期限もちょうどを含む）は区別せず `None`（THRT-25）。`auth_time_ms` はログインの認証時刻と再認証の時刻のうち新しい方。
    /// - 認証時刻なし: 行に無ければ `auth_time_ms` は `None` を返し、作成時刻などで埋めない（IDLK-17・IDLK-24）。
    /// - 時刻: 引数の `now_ms` だけで判定する（AUDB-16）。鮮度の判定はしない（core の関門と TASK-237）。
    ///
    /// 呼び出し側の義務（fail-closed）: `scope` が `None`（未保存）のセッションを制限の無いセッションとして扱わない。
    /// 重要な操作には `Some(Standard)` を要求する。
    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send;

    /// セッションの通常のスコープを一度だけ保存する（AUDB-49・LIFE-29。HOST-11 の同じ単位の記録の対象）。
    /// 復旧のスコープは `RecoveryFlowStore::start_recovery` だけが作る（IDLK-16）。
    ///
    /// - 条件: スコープが未保存の、未失効かつ `at_ms < expires_at` かつ `at_ms < last_active_at + idle_timeout`
    ///   （行の値。`SESS-19`）の行にだけ書く 1 文の条件付き更新（AUDB-15）。上書きしない。
    /// - 拒否: 有効な行に既にスコープがあれば、同じ値でも [`Rejection::AlreadyRegistered`](super::Rejection::AlreadyRegistered)
    ///   を返し値を変えない（復旧のスコープを広げる経路を作らない。LIFE-29）。未知・失効済み・期限切れ（無操作の期限を含む）は区別せず
    ///   [`Rejection::Expired`](super::Rejection::Expired)（仮置き）。どちらも行も記録も変えない。成否不明は `Unknown`。
    /// - 記録: 状態の変更と [`Recorded`] の記録を 1 つの原子的な操作で書く（HOST-11・HOST-12）。型では縛れず、実装の義務である。
    /// - 時刻: 引数だけ（AUDB-16）。
    ///
    /// 未決（決める人は利用者）: スコープに別の期限を持つか（今はセッションの絶対期限で読む。LIFE-17）、値の集合。
    // 復旧セッションの発行は `RecoveryFlowStore::start_recovery`（TASK-621 2/6）が行う。一般のセッションの発行は TASK-257 の範囲で、
    // その間は保存が発行と別の操作で、間の窓は読み出しの fail-closed（未保存を制限なしと読まない）で守る。
    fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 本人の有効なセッションを一覧する（AUDB-47・SESS-28）。読み取り専用で、行も記録も変えない。
    /// 範囲の絞り込み（SESS-37）の契約ケースは db-tests の `session::session_list_cases`。
    ///
    /// - 戻り値: その本人の、未失効かつ `now_ms < expires_at` かつ `now_ms < last_active_at + idle_timeout`（行の値。`SESS-19`）の
    ///   行だけ（どちらの期限もちょうどは期限切れ。AUDB-16）。
    ///   未知の本人は `Ok(vec![])`（THRT-25）。並び順は保証しない（未決）。
    /// - 認証時刻の無い行は `auth_time_ms` を `None` にして返し、作成時刻などで埋めず、一覧を失敗にもしない。
    /// - `is_current`: `current` が返す行のどれかと一致したときだけ `true`。他の本人のセッションや無効なセッションを
    ///   渡してもどの行も `true` にならず、存在も分からない。照合は DB の条件の中で行う（`SessionId` は等値比較を持たない）。
    /// - 失効の入力にしない: 一覧を読んでから失効を書く 2 往復の形を作らない（AUDB-2。失効は
    ///   `RevocationStore::revoke_principal_sessions_with_notice`）。
    /// - 成否不明は `Unknown`（空と読まない。AUDB-28）。誤りに DB の誤りコード・問い合わせ文を出さない（AUDB-5）。
    /// - 識別子: 識別子を付けて保存した行（[`SessionRecord::handle`]）は、その値を返す
    ///   （[`PrincipalSessionSummary::with_handle`]。`None` にしない。`SESS-29`・`SESS-37`）。識別子の無い行は `None` とし、
    ///   別の値（ハッシュ・`SessionId`・行の番号）で埋めない。そのため識別子はハッシュにせずそのまま保存し
    ///   （`D-2026-12-26-4` の (3)(d)）、`RevocationStore::revoke_own_session_with_notice` にも対応する（案で、人の確認待ち）。
    /// - ログ: 保存先（DB）のログにも識別子を出さない（[`SessionStore::insert_session`] の同じ項）。
    /// - 形に合わない保存値: [`SessionHandle::new`](super::SessionHandle::new) が拒む値は、黙って `None` の行にせず
    ///   [`StoreError::Unknown`] を返す（案で、人の確認待ち）。1 件でもあると、その本人の一覧の全体が返らない。
    ///
    /// 一覧に出ない無操作の期限切れの行も、失効の操作には条件を足さないので、本人単位の失効と他の端末の失効の対象になる。
    /// 未決（決める人は利用者）: 欄・並び順。AUDB-47 は検討中。
    fn list_principal_sessions(
        &self,
        principal: &PrincipalId,
        current: Option<&SessionId>,
        now_ms: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send;
}
