//! 認証セッションの行の型と列の名前の表（TASK-213 1/8。SESS-2・SESS-13・AUDB-16）。
//!
//! 型・欄・列の名前はすべて仮称で人の確認待ち（LIB-15）。型を置いただけでは SESS-2・SESS-13 を満たさない（ACPT-7）。
//! 未決（決める人は利用者）: セッション値・`SessionId`・系譜 ID の関係（TASK-213）、ハッシュ化の置き場（SESS-2 の追記）。
//! 値の生成とハッシュ化は後続の段。作成・保存の操作もここには置かない。

use std::fmt;

use fandhe_auth_secret::SecretString;

use super::{PrincipalId, SessionHandle};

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
/// ハッシュだけを運び、平文は持たない。値は `SecretString`（16 進）で持ち、取り出しは [`SessionValueHash::expose`]
/// だけ（SECR-10・SECR-16。秘密値扱いは暫定で、一覧に含めるかは人の確認待ち。SECR-15・SECR-31）。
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

    /// 値を明示的に取り出す唯一の経路（SECR-16）。保存の列に入れる直前・比較の直前だけで呼ぶ。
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
/// 系譜 ID・本人 ID・値のハッシュ・4 つの時刻（作成・`auth_time`〔無い場合がある〕・最後の操作・絶対期限）・失効の時刻・識別子（任意）を持つ。
/// 時刻は UTC ミリ秒で、呼び出し側が渡す（AUDB-16）。欄は private で、期限などの不変条件は足さない（判定は操作の側）。
/// `Debug` は固定の文字列で、`Clone`・`PartialEq` は無い。
pub struct SessionRecord {
    lineage: SessionLineageId,
    principal: PrincipalId,
    value_hash: SessionValueHash,
    created_at_ms: i64,
    auth_time_ms: Option<i64>,
    last_active_at_ms: i64,
    expires_at_ms: i64,
    revoked_at_ms: Option<i64>,
    handle: Option<SessionHandle>,
}

impl SessionRecord {
    /// ログイン直後の行。`auth_time`・最後の操作は作成時刻と同じで、失効はなし（SESS-13）。
    ///
    /// passkey の UV を伴う認証の直後だけに使う。無い確立（外部ログインだけなど）は [`Self::at_login_without_active_auth`]。
    pub fn at_login(
        lineage: SessionLineageId,
        principal: PrincipalId,
        value_hash: SessionValueHash,
        created_at_ms: i64,
        expires_at_ms: i64,
    ) -> Self {
        Self {
            lineage,
            principal,
            value_hash,
            created_at_ms,
            auth_time_ms: Some(created_at_ms),
            last_active_at_ms: created_at_ms,
            expires_at_ms,
            revoked_at_ms: None,
            handle: None,
        }
    }

    /// 一覧と個別失効で行を指す識別子を付ける（`SESS-29`・`SESS-37`）。
    #[must_use]
    pub fn with_handle(mut self, handle: SessionHandle) -> Self {
        self.handle = Some(handle);
        self
    }

    /// passkey の UV を伴う認証が無いまま確立した直後の行（仮称。外部ログインだけなど。IDLK-17・IDLK-24）。
    ///
    /// `auth_time` は無く、ほかは [`Self::at_login`] と同じ。保存先は作成時刻などで埋めない。
    pub fn at_login_without_active_auth(
        lineage: SessionLineageId,
        principal: PrincipalId,
        value_hash: SessionValueHash,
        created_at_ms: i64,
        expires_at_ms: i64,
    ) -> Self {
        Self {
            auth_time_ms: None,
            ..Self::at_login(lineage, principal, value_hash, created_at_ms, expires_at_ms)
        }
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
    pub(crate) const ALL: [Self; 9] = [
        Self::LineageId,
        Self::PrincipalId,
        Self::ValueHash,
        Self::CreatedAt,
        Self::AuthTime,
        Self::LastActiveAt,
        Self::ExpiresAt,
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
        assert_eq!(names.len(), 9);
    }
}
