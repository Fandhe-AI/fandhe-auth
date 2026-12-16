//! 認証セッションの再認証の時刻とスコープの型（TASK-610 3/8。AUDB-49）。
//!
//! PoC-8 が契約の外の表で補った 2 つ（再認証の時刻・セッションのスコープ）を、契約の操作の引数・戻り値として置く。
//! 名前・値の集合・置き場はすべて仮称で人の確認待ち。型を置いただけで AUDB-49（検討中）を満たしたことにはならない（ACPT-7）。
//! 鮮度の窓 W の判定と関門は TASK-236・TASK-237 の担当で、ここには置かない。

use super::SessionId;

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

/// セッションのスコープの保存 1 件（仮称）。欄は private。`Debug` はセッション ID の値を出さない（SECR-11）。
#[derive(Debug, Clone)]
pub struct SessionScopeAssignment {
    id: SessionId,
    scope: SessionScope,
    at_ms: i64,
}

impl SessionScopeAssignment {
    /// 対象・スコープ・保存の時刻（UTC ミリ秒）から作る。
    pub fn new(id: SessionId, scope: SessionScope, at_ms: i64) -> Self {
        Self { id, scope, at_ms }
    }

    /// 対象のセッション。
    pub fn id(&self) -> &SessionId {
        &self.id
    }

    /// 保存するスコープ。
    pub fn scope(&self) -> SessionScope {
        self.scope
    }

    /// 保存の時刻（UTC ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
}

/// 読み出した再認証の時刻とスコープ（仮称）。欄は private。
///
/// `auth_time_ms` はログインの認証時刻と再認証の時刻のうち新しい方（SESS-40）。
/// `scope` が `None`（未保存）のセッションを制限の無いセッションとして扱わない（fail-closed）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::SessionAuthentication;
/// let _ = SessionAuthentication { auth_time_ms: 0, scope: None };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionAuthentication {
    auth_time_ms: i64,
    scope: Option<SessionScope>,
}

impl SessionAuthentication {
    /// 認証時刻（UTC ミリ秒）と保存済みのスコープから作る。
    pub fn new(auth_time_ms: i64, scope: Option<SessionScope>) -> Self {
        Self {
            auth_time_ms,
            scope,
        }
    }

    /// 認証時刻（UTC ミリ秒）。
    pub fn auth_time_ms(&self) -> i64 {
        self.auth_time_ms
    }

    /// 保存済みのスコープ。未保存は `None`。
    pub fn scope(&self) -> Option<SessionScope> {
        self.scope
    }
}
