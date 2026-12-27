//! 更新の誤りから、再ログインが要るかを種類で返す（TASK-325 7/8。OCL-56・AUDB-20）。
//! 型と対応は Claude の案で、人の確認待ち。利用者向けの文言・画面は持たない（組込み先の担当）。

use super::SessionRefreshError;

/// 更新の誤りが再ログインを要するかの種類。処理の分岐と計数に使う。
///
/// - `Refused`・`IfStillUnresolved` は、記録の世代が [`super::SessionRefresher::run`] に渡した
///   `observed` のままのときだけ根拠になる。進んでいれば読み直す。
/// - この 2 種類は、再ログインの前に、世代の一致を条件にした記録の失効と Provider の系列の失効が要る。
/// - `NoRecord` は失効させる記録が無い。Provider の系列の失効は、記録を失効させた側が行う。
/// - 束ねられず再ログインになるときは、組込み先がその旨を利用者へ示す（`OCL-56`・`AUDB-20`。
///   担当の分けは `docs/records/` の TASK-325 の記録）。
/// - 種類は理由として表示に出さない（根拠の ID は無い。Claude の案で、人の確認待ち）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReloginNeed {
    /// Provider が refresh を拒んだ。
    Refused,
    /// 保存中の refresh が無い（記録が無い・失効・ログアウト済み）。
    NoRecord,
    /// 結果が分からない。読み直し、回数を限って呼び直しても進まないときだけ要る。
    IfStillUnresolved,
    /// この誤りだけでは、再ログインが要るとは言えない。
    NotIndicated,
}

impl SessionRefreshError {
    /// この誤りの [`ReloginNeed`]。値を返すだけで、記録を失効させない。
    pub const fn relogin_need(&self) -> ReloginNeed {
        // `_` を置かない。列挙子を足したときに分類の漏れをコンパイルで止める。
        match self {
            SessionRefreshError::Rejected => ReloginNeed::Refused,
            SessionRefreshError::NoStoredRefresh => ReloginNeed::NoRecord,
            SessionRefreshError::Unavailable
            | SessionRefreshError::Unresolved
            | SessionRefreshError::StoreFailed => ReloginNeed::IfStillUnresolved,
            SessionRefreshError::Coalesce(_)
            | SessionRefreshError::LoadFailed
            | SessionRefreshError::NotConsumed
            | SessionRefreshError::Superseded
            | SessionRefreshError::SupersededUnrevoked => ReloginNeed::NotIndicated,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::refresh_coalesce::CoalesceError;

    #[test]
    fn each_error_has_a_fixed_kind() {
        use ReloginNeed::{IfStillUnresolved, NoRecord, NotIndicated, Refused};
        use SessionRefreshError as E;
        for (error, expected) in [
            (E::Coalesce(CoalesceError::LeaderAbandoned), NotIndicated),
            (E::Coalesce(CoalesceError::SharedLockFailed), NotIndicated),
            (E::LoadFailed, NotIndicated),
            (E::NoStoredRefresh, NoRecord),
            (E::Rejected, Refused),
            (E::NotConsumed, NotIndicated),
            (E::Unavailable, IfStillUnresolved),
            (E::Unresolved, IfStillUnresolved),
            (E::StoreFailed, IfStillUnresolved),
            (E::Superseded, NotIndicated),
            (E::SupersededUnrevoked, NotIndicated),
        ] {
            assert_eq!(error.relogin_need(), expected, "{error:?}");
        }
    }
}
