//! 認証セッションの行の型と列の名前の表（TASK-213 1/8。SESS-2・SESS-13・AUDB-16）。
//!
//! 型・欄・列の名前はすべて仮称で人の確認待ち（LIB-15）。型を置いただけでは SESS-2・SESS-13 を満たさない（ACPT-7）。
//! 未決（決める人は利用者）: セッション値・`SessionId`・系譜 ID の関係（TASK-213）、ハッシュ化の置き場（SESS-2 の追記）。
//! 値の生成とハッシュ化は後続の段。作成・保存の操作もここには置かない。

use std::fmt;
use std::time::Duration;

use fandhe_auth_secret::SecretString;

use super::{PrincipalId, SessionHandle};
use crate::auth_config::{DEFAULT_SESSION_ABSOLUTE_LIFETIME, DEFAULT_SESSION_IDLE_TIMEOUT};

/// セッションの系譜 ID（不透明なバイト列。仮称）。
///
/// 空は作れない。`Debug` は値を出さず、`PartialEq`・`Display` は無い（AAUD-42）。外へ返す口は作らない。
pub struct SessionLineageId(Vec<u8>);

impl SessionLineageId {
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

impl fmt::Debug for SessionLineageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionLineageId(..)")
    }
}

/// セッション値のハッシュ（32 バイト。SESS-2。名前は仮称）。
///
/// ハッシュだけを運び、平文は持たない。値は `SecretString`（16 進）で持つ。生の値の取り出しは [`SessionValueHash::expose`]
/// だけ（SECR-10・SECR-16。秘密値扱いは暫定で、一覧に含めるかは人の確認待ち。SECR-15・SECR-31）。
/// 型を保ったまま移す口は `into_hex`（`db_contract` の中だけ）で、使うのは `SessionId::from_value_hash` の 1 か所。
/// 移した先の値は `SessionId::expose` で読める。`into_hex` の呼び出しは `expose` で始まらないので
/// `scripts/secret-expose-list.txt` には出ない。
/// `Debug` は固定の文字列で、`Display`・`PartialEq`・`Clone` は無い（SECR-11）。
///
/// ```compile_fail
/// let a = fandhe_auth_core::db_contract::SessionValueHash::new([0; 32]);
/// let b = fandhe_auth_core::db_contract::SessionValueHash::new([0; 32]);
/// let _ = a == b;
/// ```
///
/// ```compile_fail
/// let h = fandhe_auth_core::db_contract::SessionValueHash::new([0; 32]);
/// let _ = format!("{h}");
/// ```
pub struct SessionValueHash(SecretString);

impl SessionValueHash {
    /// ハッシュの出力から作る。
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(super::hex32::encode(bytes))
    }

    /// 小文字 16 進の値を、秘密値の型のまま取り出す（`expose` を呼ばない）。
    pub(super) fn into_hex(self) -> SecretString {
        self.0
    }

    /// 生の値を明示的に取り出す唯一の経路（SECR-16。型を保ったまま移す口は `into_hex`）。保存の列に入れる直前・比較の直前だけで呼ぶ。
    pub fn expose(&self) -> [u8; 32] {
        super::hex32::decode(&self.0)
    }
}

impl fmt::Debug for SessionValueHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionValueHash(..)")
    }
}

/// 認証セッションの行（仮称 `SessionRecord`。SESS-13）。
///
/// 系譜 ID・本人 ID・値のハッシュ・4 つの時刻（作成・`auth_time`〔無い場合がある〕・最後の操作・絶対期限）・無操作の期限の長さ・失効の時刻・識別子（任意）を持つ。
/// 時刻は UTC ミリ秒で、呼び出し側が渡す（AUDB-16）。欄は private で、作る関数が時刻の 3 条件と無操作の期限の長さを確かめる（[`SessionRecordError`]）。
/// `Debug` は固定の文字列で、`Clone`・`PartialEq` は無い。
pub struct SessionRecord {
    lineage: SessionLineageId,
    principal: PrincipalId,
    value_hash: SessionValueHash,
    created_at_ms: i64,
    auth_time_ms: Option<i64>,
    last_active_at_ms: i64,
    expires_at_ms: i64,
    idle_timeout_ms: i64,
    revoked_at_ms: Option<i64>,
    handle: Option<SessionHandle>,
}

/// 行を作れない理由。値を持たない（`SECR-23`）。名前は仮称で人の確認待ち（`LIB-15`）。
///
/// 外に出す失敗理由は分けない（`THRT-25`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionRecordError {
    /// 作成時刻が現在の時刻より後。
    CreatedInFuture,
    /// 絶対期限が作成時刻以前。
    ExpiresNotAfterCreation,
    /// 作成から絶対期限までが 24 時間を超える（差を表せない場合を含む）。
    LifetimeTooLong,
    /// 無操作の期限の長さが上限（1 時間）を超える（`SESS-19`）。
    IdleTimeoutTooLong,
    /// 無操作の期限の長さがミリ秒に切り捨てて 0。
    IdleTimeoutTooShort,
}

impl fmt::Display for SessionRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::CreatedInFuture => "session creation time is in the future",
            Self::ExpiresNotAfterCreation => "session expiry is not after its creation time",
            Self::LifetimeTooLong => "session lifetime exceeds the maximum",
            Self::IdleTimeoutTooLong => "session idle timeout exceeds the maximum",
            Self::IdleTimeoutTooShort => "session idle timeout is too short",
        })
    }
}

impl std::error::Error for SessionRecordError {}

/// 行の時刻の検査。上限は設定の検査と同じ定数（`SESS-18`・`HOST-17`）。
fn check_times(
    created_at_ms: i64,
    expires_at_ms: i64,
    now_ms: i64,
) -> Result<(), SessionRecordError> {
    if created_at_ms > now_ms {
        return Err(SessionRecordError::CreatedInFuture);
    }
    if expires_at_ms <= created_at_ms {
        return Err(SessionRecordError::ExpiresNotAfterCreation);
    }
    let length = expires_at_ms
        .checked_sub(created_at_ms)
        .and_then(|ms| u64::try_from(ms).ok())
        .map(Duration::from_millis)
        .ok_or(SessionRecordError::LifetimeTooLong)?;
    if length > DEFAULT_SESSION_ABSOLUTE_LIFETIME {
        return Err(SessionRecordError::LifetimeTooLong);
    }
    Ok(())
}

/// 無操作の期限の長さをミリ秒にする（1 ms 未満は切り捨て）。上限は設定の検査と同じ定数で、丸め・既定値での穴埋めはしない。
fn check_idle_timeout(idle_timeout: Duration) -> Result<i64, SessionRecordError> {
    if idle_timeout > DEFAULT_SESSION_IDLE_TIMEOUT {
        return Err(SessionRecordError::IdleTimeoutTooLong);
    }
    match i64::try_from(idle_timeout.as_millis()) {
        Ok(0) => Err(SessionRecordError::IdleTimeoutTooShort),
        Ok(ms) => Ok(ms),
        Err(_) => Err(SessionRecordError::IdleTimeoutTooLong),
    }
}

impl SessionRecord {
    /// ログイン直後の行。`auth_time`・最後の操作は作成時刻と同じで、失効はなし（SESS-13）。
    ///
    /// passkey の UV を伴う認証の直後だけに使う。無い確立（外部ログインだけなど）は [`Self::at_login_without_active_auth`]。
    /// 呼び出し側の義務: `now_ms` は、行を作る直前に組込み先の時計の口（`HOST-1`）から取り直した値を渡す。作成時刻を使い回さない
    /// （`D-2026-12-26-1` の (5)(i) への利用者の 2026-12-26 の一括の答え「推奨で」。個々の問いへの答えではない。`D-2026-12-26-3` の (3)(a)）。
    /// 許容幅は無いので、時計が進んだ別のインスタンスで取った作成時刻は拒否されうる。
    /// 両方に同じ誤った値を渡した行、保存先が自分で作る行、外から書き込まれた行は、この検査では止まらない。
    ///
    /// `idle_timeout` はその時点の設定の無操作の期限（`SESS-19`・`SESS-24`）。行に残し、後の設定の変更は当てない。
    /// T_touch との大小は設定の検査だけが見て、ここでは見ない。
    ///
    /// # Errors
    ///
    /// 作成時刻が `now_ms` より後、期限が作成時刻以前、作成から期限までが 24 時間超（ちょうどは通す）。
    /// `idle_timeout` が 1 時間超（ちょうどは通す）か、ミリ秒で 0。
    pub fn at_login(
        lineage: SessionLineageId,
        principal: PrincipalId,
        value_hash: SessionValueHash,
        created_at_ms: i64,
        expires_at_ms: i64,
        idle_timeout: Duration,
        now_ms: i64,
    ) -> Result<Self, SessionRecordError> {
        check_times(created_at_ms, expires_at_ms, now_ms)?;
        let idle_timeout_ms = check_idle_timeout(idle_timeout)?;
        Ok(Self {
            lineage,
            principal,
            value_hash,
            created_at_ms,
            auth_time_ms: Some(created_at_ms),
            last_active_at_ms: created_at_ms,
            expires_at_ms,
            idle_timeout_ms,
            revoked_at_ms: None,
            handle: None,
        })
    }

    /// 一覧と個別失効で行を指す識別子を付ける（`SESS-29`・`SESS-37`）。
    #[must_use]
    pub fn with_handle(mut self, handle: SessionHandle) -> Self {
        self.handle = Some(handle);
        self
    }

    /// passkey の UV を伴う認証が無いまま確立した直後の行（仮称。外部ログインだけなど。IDLK-17・IDLK-24）。
    ///
    /// `auth_time` は無く、ほかは（`now_ms` を取り直して渡す呼び出し側の義務を含めて）[`Self::at_login`] と同じ。
    /// 保存先は作成時刻などで埋めない。
    ///
    /// # Errors
    ///
    /// [`Self::at_login`] と同じ。
    pub fn at_login_without_active_auth(
        lineage: SessionLineageId,
        principal: PrincipalId,
        value_hash: SessionValueHash,
        created_at_ms: i64,
        expires_at_ms: i64,
        idle_timeout: Duration,
        now_ms: i64,
    ) -> Result<Self, SessionRecordError> {
        let record = Self::at_login(
            lineage,
            principal,
            value_hash,
            created_at_ms,
            expires_at_ms,
            idle_timeout,
            now_ms,
        )?;
        Ok(Self {
            auth_time_ms: None,
            ..record
        })
    }

    /// 系譜 ID。
    pub fn lineage(&self) -> &SessionLineageId {
        &self.lineage
    }

    /// 本人の ID。
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// 値のハッシュ。
    pub fn value_hash(&self) -> &SessionValueHash {
        &self.value_hash
    }

    /// 作成時刻（UTC ミリ秒）。
    pub fn created_at_ms(&self) -> i64 {
        self.created_at_ms
    }

    /// 本人が最後に認証した時刻（UTC ミリ秒）。能動的な認証が無ければ `None`。
    pub fn auth_time_ms(&self) -> Option<i64> {
        self.auth_time_ms
    }

    /// 最後の操作の時刻（UTC ミリ秒）。
    pub fn last_active_at_ms(&self) -> i64 {
        self.last_active_at_ms
    }

    /// 絶対期限（UTC ミリ秒）。作成時に決めた値。
    /// 保存先はこの値のまま持ち、設定が変わっても書き換えず、判定のときに計算し直さない（`SESS-24`）。
    pub fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }

    /// 無操作の期限の長さ（ミリ秒。1 以上）。作成時に決めた値。
    /// 保存先はこの値のまま持ち、設定が変わっても書き換えない（`SESS-24`）。
    pub fn idle_timeout_ms(&self) -> i64 {
        self.idle_timeout_ms
    }

    /// 失効の時刻。失効していなければ `None`。
    pub fn revoked_at_ms(&self) -> Option<i64> {
        self.revoked_at_ms
    }

    /// 行を指す識別子。`None` の行は個別失効の対象にならない（`SESS-29`）。
    pub fn handle(&self) -> Option<&SessionHandle> {
        self.handle.as_ref()
    }
}

impl fmt::Debug for SessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionRecord(..)")
    }
}

/// 行の列の論理名の表（案。SESS-13）。名前を持つのは [`SessionRecordColumn::name`] の 1 つの `match` だけ。
///
/// 操作の引数にしない（表・列を引数で選ぶ形を作らない。AUDB-1）。DB 固有の語を置かない（AUDB-3）。
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until publicity is decided by a human (LIB-15); callers land in later TASK-213 steps"
    )
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionRecordColumn {
    LineageId,
    PrincipalId,
    ValueHash,
    CreatedAt,
    AuthTime,
    LastActiveAt,
    ExpiresAt,
    IdleTimeout,
    RevokedAt,
    Handle,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until publicity is decided by a human (LIB-15); callers land in later TASK-213 steps"
    )
)]
impl SessionRecordColumn {
    /// 全ての列（行の定義順）。
    pub(crate) const ALL: [Self; 10] = [
        Self::LineageId,
        Self::PrincipalId,
        Self::ValueHash,
        Self::CreatedAt,
        Self::AuthTime,
        Self::LastActiveAt,
        Self::ExpiresAt,
        Self::IdleTimeout,
        Self::RevokedAt,
        Self::Handle,
    ];

    /// 論理名。
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::LineageId => "lineage_id",
            Self::PrincipalId => "principal_id",
            Self::ValueHash => "value_hash",
            Self::CreatedAt => "created_at",
            Self::AuthTime => "auth_time",
            Self::LastActiveAt => "last_active_at",
            Self::ExpiresAt => "expires_at",
            Self::IdleTimeout => "idle_timeout",
            Self::RevokedAt => "revoked_at",
            Self::Handle => "handle",
        }
    }
}

#[cfg(test)]
mod tests {
    //! 列の名前の表の単体試験。期待は実装から導かず、リテラルで持つ。

    use super::SessionRecordColumn;

    #[test]
    fn names_match_expected_literals_in_order() {
        let expected = [
            "lineage_id",
            "principal_id",
            "value_hash",
            "created_at",
            "auth_time",
            "last_active_at",
            "expires_at",
            "idle_timeout",
            "revoked_at",
            "handle",
        ];
        let got: Vec<&str> = SessionRecordColumn::ALL.iter().map(|c| c.name()).collect();
        assert_eq!(got, expected);
    }

    #[test]
    fn names_are_unique() {
        let mut names: Vec<&str> = SessionRecordColumn::ALL.iter().map(|c| c.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 10);
    }
}
