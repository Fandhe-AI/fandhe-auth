//! 領域「認証セッション」の契約 trait（TASK-584 2/8・TASK-598 1/4。AUDB-1・AUDB-21）。
//!
//! 再認証の時刻とスコープの操作は TASK-610 3/8（AUDB-49）で足した。
//!
//! 名前・型・操作の形はすべて仮称で人の確認待ち（ACPT-7）。型を置いただけで AUDB-21 を満たしたことにはならず、
//! 満たすかは DB ごとの実装（組込み先）と契約テスト（#756・#757）で確かめる。

use std::fmt;
use std::future::Future;

use fandhe_auth_secret::SecretString;

use super::{
    Recorded, SessionAuthentication, SessionOriginRevocation, SessionReauthentication,
    SessionScopeAssignment, StoreError,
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

/// 認証セッションの永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// 破壊的変更（TASK-598 1/4・TASK-795 3/6）: `touch_session`・`revoke_session`・`revoke_sessions_by_connection` は
/// 既定の実装の無い必須メソッドで、既存の実装者は足さないとコンパイルできない（HOST-23）。失効の操作の形は TASK-602 で変わりうる。
/// TASK-610 3/8 で `record_session_reauthentication`・`session_authentication`・`assign_session_scope` も同じ形の必須メソッドとして足した。
///
/// 原子的な単位: 延長は未失効のときだけの 1 つの条件付きの更新、失効も 1 更新（AUDB-21）。
///
/// ```
/// use fandhe_auth_core::db_contract::{
///     Recorded, SessionAuthentication, SessionId, SessionOriginRevocation, SessionReauthentication,
///     SessionRevocation, SessionScopeAssignment, SessionStore, StoreError,
/// };
/// struct Unit;
/// impl SessionStore for Unit {
///     fn touch_session(
///         &self,
///         _id: &SessionId,
///         _now_ms: i64,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Ok(()))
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
    /// セッションを延長する（`last_active_at` の更新。SESS-20・AUDB-21）。
    ///
    /// - 条件: 1 つの条件付き更新の 1 文で、未失効かつ `now_ms < expires_at`（絶対期限）のときだけ
    ///   `last_active_at` を更新する。値は小さくしない（`now_ms` が記録より前なら変えない）。
    ///   読んでから書く 2 往復に割らず、行全体を書き戻さない（AUDB-2・AUDB-3・DPOL-37）。
    /// - 不変: 絶対期限・作成時刻・`auth_time` は変えない（SESS-18）。
    /// - 時刻: 引数の `now_ms` だけで判定し、DB・プロセスの時計を読まない（AUDB-16）。`now_ms == expires_at` は期限切れ。
    /// - 拒否: 失効済み・期限切れ・未知の ID は区別せず同じ
    ///   [`StoreError::Rejected`]（[`Rejection::Expired`](super::Rejection::Expired)）を返し、どの行も変えない
    ///   （SESS-21・THRT-25）。再試行しない（AUDB-30）。成否不明は `Unknown`（AUDB-28）。
    ///
    /// 呼び出し側の義務: 同じ `now_ms` で有効と判定した認証の後にだけ呼ぶ。間引き（`T_touch`。SESS-20）は
    /// 呼び出し側が読んだ `last_active_at` で行い、この操作の条件は変えない。
    ///
    /// 未決（決める人は利用者。TASK-598 の計画で伺う）: 無操作の期限（SESS-19）を条件に入れるか、
    /// 間引きの置き場（SESS-20 の置き場の追記との揃え方）。一様の拒否の種別（THRT-25 は種別を 1 つに揃えることだけを求める）は
    /// 本書では `Expired` を仮置きするが、決まるまで実装側が従うべき必須要件にしない。
    fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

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
    /// - 条件: 1 つの条件付き更新の 1 文で、未失効かつ `at_ms < expires_at` の行にだけ
    ///   `auth_time = max(auth_time, at_ms)` を書く。値は小さくしない（AUDB-2・AUDB-3）。
    /// - 不変: `created_at`・`expires_at`・`last_active_at` と保存済みのスコープは変えない。再認証は絶対期限を延ばさず
    ///   （SESS-13・SESS-18）、復旧セッションを通常のセッションへ広げない（LIFE-29）。
    /// - 記録: 状態の変更と [`Recorded`] の記録を 1 つの原子的な操作で書く。記録を書けないときは操作ごと失敗にし、
    ///   状態を残さない（HOST-11・HOST-12）。型では原子性を縛れず、実装（組込み先）の義務である。
    /// - 拒否: 未知・失効済み・期限切れ（`at_ms == expires_at` を含む）は区別せず同じ
    ///   [`StoreError::Rejected`]（[`Rejection::Expired`](super::Rejection::Expired)）を返し、行も記録も変えない（THRT-25・SESS-21）。
    ///   成否不明は `Unknown`（AUDB-28）、再試行しない（AUDB-30）。時刻は引数だけ（AUDB-16）。
    ///
    /// 呼び出し側の義務: UV を伴う assertion の検証の後にだけ呼ぶ。最初の passkey の登録（PKEY-42・IDLK-24）と
    /// 外部ログインの step-up（IDLK-5・IDLK-17）では呼ばない。再認証は本人の操作で、AI・自動処理が代わりに呼ぶ経路を作らない
    /// （SESS-38・HAPR-1・HAPR-3）。値の回転（SESS-10・SESS-12）はこの操作の範囲外。
    ///
    /// 未決（決める人は利用者）: 拒否の種別（`Expired` は仮置き）、`Recorded` で受けるかと記録の種別。
    /// 鮮度の窓の判定は TASK-236・TASK-237 で、ここでは行わない。AUDB-49 は検討中で、この宣言だけで充足にしない（ACPT-7）。
    fn record_session_reauthentication(
        &self,
        reauthentication: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// セッションの認証時刻とスコープを読む（AUDB-49・SESS-40）。読み取り専用で、行を変えない。
    ///
    /// - 戻り値: 未失効かつ `now_ms < expires_at` のときだけ `Some`。未知・失効済み・期限切れ（`now_ms == expires_at` を含む）は
    ///   区別せず `None`（THRT-25）。`auth_time_ms` はログインの認証時刻と再認証の時刻のうち新しい方。
    /// - 時刻: 引数の `now_ms` だけで判定する（AUDB-16）。鮮度の判定はしない（TASK-236・TASK-237）。
    ///
    /// 呼び出し側の義務（fail-closed）: `scope` が `None`（未保存）のセッションを制限の無いセッションとして扱わない。
    /// 重要な操作には `Some(Standard)` を要求する。
    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send;

    /// セッションのスコープを一度だけ保存する（AUDB-49・LIFE-29。HOST-11 の同じ単位の記録の対象）。
    ///
    /// - 条件: スコープが未保存の、未失効かつ `at_ms < expires_at` の行にだけ書く 1 文の条件付き更新（AUDB-15）。
    ///   上書きしない。
    /// - 拒否: 既にスコープがあれば、同じ値でも [`Rejection::AlreadyRegistered`](super::Rejection::AlreadyRegistered)
    ///   を返し値を変えない（復旧のスコープを広げる経路を作らない。LIFE-29）。未知・失効済み・期限切れは区別せず
    ///   [`Rejection::Expired`](super::Rejection::Expired)（仮置き）。どちらも行も記録も変えない。成否不明は `Unknown`。
    /// - 記録: 状態の変更と [`Recorded`] の記録を 1 つの原子的な操作で書く（HOST-11・HOST-12）。型では縛れず、実装の義務である。
    /// - 時刻: 引数だけ（AUDB-16）。
    ///
    /// 未決（決める人は利用者）: スコープに別の期限を持つか（今はセッションの絶対期限で読む。LIFE-17）、値の集合。
    // TODO(TASK-621): 復旧セッションの発行と同じ単位でスコープを書く形は TASK-257・TASK-621 で足す。
    // それまで保存は発行と別の操作で、間の窓は読み出しの fail-closed（未保存を制限なしと読まない）で守る。
    fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}
