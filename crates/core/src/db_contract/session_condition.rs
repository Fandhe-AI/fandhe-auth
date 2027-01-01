//! 操作中のセッションの条件（仮称。`SESS-38`・`D-2026-12-26-1` の (3)(l)）。置き場・名前は人の確認待ち（`LIB-15`・`ACPT-7`）。

use core::fmt;

use super::{AuthenticatedSession, PrincipalId, SessionId};

/// 書き込みの条件にする、操作中のセッション。欄は private。
///
/// 有効の条件（定義はここだけ）。書き込みの時に次を全部満たす。
/// - [`Self::session`] が指す行が、[`Self::principal`] と同じ本人の行である。
/// - 未失効で、期限内（`at_ms < 絶対期限`）である。
/// - 無操作の期限の内（`at_ms < last_active_at + 行の無操作の期限`。`SESS-19`）である。ちょうどは期限切れで、和を `i64` で表せない行は満たさない。
/// - スコープが [`SessionScope::Standard`](super::SessionScope::Standard) である。未保存と復旧は満たさない（`LIFE-29`）。
/// - 値の入れ替えで行を指さなくなった場合は満たさない。
///
/// 実装の義務: 条件は書き込みと同じ 1 つの原子的な操作の中で確かめ、先に読んでから書く 2 往復にしない（`AUDB-2`）。
/// 時刻は [`Self::at_ms`] だけを使う（`AUDB-16`）。不成立は理由を区別しない拒否で、行・記録・通知を変えない（`THRT-25`）。
/// 鮮度（再認証の窓）は見直さない。
///
/// 本人とセッションの組は呼び出し側が渡す照会の結果で、誤った組を作ることは型では防げない。
///
/// ```
/// use fandhe_auth_core::db_contract::{ActingSessionCondition, AuthenticatedSession};
/// fn f(current: AuthenticatedSession) {
///     let _ = ActingSessionCondition::new(current, 1);
/// }
/// ```
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{ActingSessionCondition, AuthenticatedSession};
/// fn f(current: AuthenticatedSession) {
///     let _ = ActingSessionCondition { current, at_ms: 1 };
/// }
/// ```
#[derive(Clone)]
pub struct ActingSessionCondition {
    current: AuthenticatedSession,
    at_ms: i64,
}

impl ActingSessionCondition {
    /// 照会で得たセッションと本人の組・判定の時刻（UTC ミリ秒）から作る。
    pub fn new(current: AuthenticatedSession, at_ms: i64) -> Self {
        Self { current, at_ms }
    }

    /// 操作を求めた本人。
    pub fn principal(&self) -> &PrincipalId {
        self.current.principal()
    }

    /// 操作中のセッション。
    pub fn session(&self) -> &SessionId {
        self.current.session()
    }

    /// 期限の判定に使う時刻（UTC ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
}

// SECR-23・AAUD-42: 本人の内部 ID とセッションの値を出さない固定の文字列。
impl fmt::Debug for ActingSessionCondition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ActingSessionCondition(..)")
    }
}
