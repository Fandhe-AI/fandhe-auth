//! メモリ実装に入れる壊れ方。

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// 送らずに成功を返す。
    SucceedBeforeReceipt,
    /// 届かなくても成功を返す。
    SucceedOnTimeout,
    /// 届かないときに `Retryable` を返す。
    TimeoutAsRetryable,
    /// 届かないときに拒否を返す。
    TimeoutAsRejected,
    /// 後送りが 1 件を落とす。
    BackfillDropsOne,
    /// 保存先が止まっていても後送りが `Ok` を返す。
    BackfillOkWhileDown,
    /// commit の前に送る。
    SendBeforeCommit,
    /// 重複を確かめずに書く。
    WriteTwice,
    /// 自分の記録でなく「保存先の最大の位置 >= 業務の側の位置」で判定する。
    JudgeByPosition,
    /// 結果が不明だった値の再提示が成功する。
    SucceedOnReplayAfterUnknown,
    /// 保存先の停止中は、消費済みの拒否が `Unknown` に化ける。
    RejectionAsUnknownWhileDown,
}
