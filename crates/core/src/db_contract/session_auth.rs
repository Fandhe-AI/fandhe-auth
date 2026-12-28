//! 認証セッションの再認証の時刻とスコープの型（TASK-610 3/8。AUDB-49）。
//!
//! PoC-8 が契約の外の表で補った 2 つ（再認証の時刻・セッションのスコープ）を、契約の操作の引数・戻り値として置く。
//! 名前・値の集合・置き場はすべて仮称で人の確認待ち。型を置いただけで AUDB-49（検討中）を満たしたことにはならない（ACPT-7）。
//! 鮮度の窓 W の判定と関門はここには置かない（crate 内の関門。窓の設定は TASK-237）。

use std::fmt;

use super::{SessionId, SessionValueHash};

/// セッションのスコープ（仮称。値の集合は未決で、決める人は利用者）。
///
/// 復旧セッションを通常のセッションへ広げる経路は置かない（LIFE-29）。`#[non_exhaustive]`。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::SessionScope;
/// fn f(s: SessionScope) {
///     match s {
///         SessionScope::Standard => {}
///         SessionScope::RecoveryPasskeyRegistration => {}
///     }
/// }
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionScope {
    /// 通常の認証セッション。
    Standard,
    /// 復旧セッション。新しい passkey の登録だけを許す（LIFE-29・IRUI-15）。
    RecoveryPasskeyRegistration,
}

/// 再認証の記録 1 件（仮称）。欄は private。
///
/// `at_ms` は、passkey の UV を伴う assertion をサーバーが検証し終えた時刻（UTC ミリ秒。SESS-13・PKEY-7）。
/// 時刻は呼び出し側が渡す（AUDB-16）。`Debug` はセッション ID の値を出さない（SECR-11）。
#[derive(Debug, Clone)]
pub struct SessionReauthentication {
    id: SessionId,
    at_ms: i64,
}

impl SessionReauthentication {
    /// 対象と再認証の時刻（UTC ミリ秒）から作る。
    pub fn new(id: SessionId, at_ms: i64) -> Self {
        Self { id, at_ms }
    }

    /// 対象のセッション。
    pub fn id(&self) -> &SessionId {
        &self.id
    }

    /// 再認証の時刻（UTC ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
}

/// 引き継ぐ再認証での値の入れ替え 1 件（仮称。`SESS-12`）。欄は private で、平文の値は持たない（`SESS-2`）。
///
/// `at_ms` は [`SessionReauthentication`] と同じく assertion の検証を終えた時刻（UTC ミリ秒）。`Debug` は固定の文字列（`SECR-11`）。
pub struct SessionRenewal {
    value_hash: SessionValueHash,
    at_ms: i64,
}

impl SessionRenewal {
    /// 新しい値のハッシュと再認証の時刻（UTC ミリ秒）から作る。
    pub fn new(value_hash: SessionValueHash, at_ms: i64) -> Self {
        Self { value_hash, at_ms }
    }

    /// 新しい値の保存の形。
    pub fn value_hash(&self) -> &SessionValueHash {
        &self.value_hash
    }

    /// 再認証の時刻（UTC ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
}

impl fmt::Debug for SessionRenewal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionRenewal(..)")
    }
}

/// セッションの通常のスコープの保存 1 件（仮称）。欄は private。`Debug` はセッション ID の値を出さない（SECR-11）。
///
/// 復旧のスコープは作れない（IDLK-16・LIFE-29）。復旧のセッションを作るのは
/// [`RecoveryFlowStore::start_recovery`](super::RecoveryFlowStore::start_recovery) だけ。
///
/// ```compile_fail,E0599
/// use fandhe_auth_core::db_contract::{SessionId, SessionScope, SessionScopeAssignment};
/// fn f(id: SessionId) {
///     let _ = SessionScopeAssignment::new(id, SessionScope::RecoveryPasskeyRegistration, 0);
/// }
/// ```
///
/// ```compile_fail,E0451
/// use fandhe_auth_core::db_contract::{SessionId, SessionScopeAssignment};
/// fn f(id: SessionId) {
///     let _ = SessionScopeAssignment { id, at_ms: 0 };
/// }
/// ```
#[derive(Debug, Clone)]
pub struct SessionScopeAssignment {
    id: SessionId,
    at_ms: i64,
}

impl SessionScopeAssignment {
    /// 対象と保存の時刻（UTC ミリ秒）から、通常のスコープの保存を作る。名前は仮称。
    pub fn standard(id: SessionId, at_ms: i64) -> Self {
        Self { id, at_ms }
    }

    /// 対象のセッション。
    pub fn id(&self) -> &SessionId {
        &self.id
    }

    /// 保存するスコープ。常に [`SessionScope::Standard`]。
    pub fn scope(&self) -> SessionScope {
        SessionScope::Standard
    }

    /// 保存の時刻（UTC ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
}

/// 読み出した再認証の時刻とスコープ（仮称）。欄は private。
///
/// `auth_time_ms` はログインの認証時刻と再認証の時刻のうち新しい方（SESS-40）。
/// passkey の UV を伴う認証が一度も無いセッションは `None`（IDLK-17・IDLK-24）。`None` を時刻で埋めず、重要な操作は拒否する。
/// `scope` が `None`（未保存）のセッションを制限の無いセッションとして扱わない（fail-closed）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::SessionAuthentication;
/// let _ = SessionAuthentication { auth_time_ms: None, scope: None };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionAuthentication {
    auth_time_ms: Option<i64>,
    scope: Option<SessionScope>,
}

impl SessionAuthentication {
    /// 認証時刻（UTC ミリ秒。無ければ `None`）と保存済みのスコープから作る。
    pub fn new(auth_time_ms: Option<i64>, scope: Option<SessionScope>) -> Self {
        Self {
            auth_time_ms,
            scope,
        }
    }

    /// 認証時刻（UTC ミリ秒）。能動的な認証が無ければ `None`。
    pub fn auth_time_ms(&self) -> Option<i64> {
        self.auth_time_ms
    }

    /// 保存済みのスコープ。未保存は `None`。
    pub fn scope(&self) -> Option<SessionScope> {
        self.scope
    }
}
