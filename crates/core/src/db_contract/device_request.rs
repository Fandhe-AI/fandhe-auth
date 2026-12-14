//! 領域「デバイスコード」の契約 trait（TASK-584 2/8。AUDB-1）。
//!
//! 名前は仮称で人の確認待ち。操作は後続の段（TASK-591）で足す。
//! 任意の別 crate へ移る予定（B-store）。`LIB-15` の判定の記録までは今の置き場で扱う。

/// デバイスコードの要求の状態（AUDB-13。名前は仮称で人の確認待ち）。
///
/// 集合は 5 つで閉じている。契約テストで網羅の `match` を使うため `non_exhaustive` にしない。
/// 秘密値を持たないので `Debug` は派生でよい。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceRequestState {
    /// 待機。
    Pending,
    /// 承認。
    Approved,
    /// 拒否。
    Denied,
    /// 交換済み。
    Exchanged,
    /// 期限切れ。
    Expired,
}

/// 状態を進める種類（AUDB-13）。`Expire` は渡した時刻で期限に達したことを表す（AUDB-16）。
///
/// 集合は 4 つで閉じている。契約テストで網羅の `match` を使うため `non_exhaustive` にしない。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceRequestStep {
    /// 承認する。
    Approve,
    /// 拒否する。
    Deny,
    /// 交換する。
    Exchange,
    /// 期限に達した。
    Expire,
}

impl DeviceRequestStep {
    /// 全ての種類。
    pub const ALL: [Self; 4] = [Self::Approve, Self::Deny, Self::Exchange, Self::Expire];
}

impl DeviceRequestState {
    /// 全ての状態。
    pub const ALL: [Self; 5] = [
        Self::Pending,
        Self::Approved,
        Self::Denied,
        Self::Exchanged,
        Self::Expired,
    ];

    /// 作られた直後の状態。
    pub const INITIAL: Self = Self::Pending;

    /// 遷移表。許さない組は `None`。
    ///
    /// | 今の状態 | Approve | Deny | Exchange | Expire |
    /// | --- | --- | --- | --- | --- |
    /// | Pending | Approved | Denied | - | Expired |
    /// | Approved | - | - | Exchanged | Expired |
    /// | Denied・Exchanged・Expired | - | - | - | - |
    ///
    /// 根拠は AUDB-13・DGRT-10。承認後に未交換のまま期限を過ぎた要求を期限切れとするのは
    /// DGRT-34 による。DGRT-10 の字句との緊張は Claude の読みで、決定ではない（決める人は利用者）。
    /// 期限切れを保存する状態にするか、時刻から導くかは未決（TASK-591 2/4 で扱う）。
    /// 型と表だけでは AUDB-13 を満たしたことにならず、原子性も縛らない（AUDB-2・AUDB-15）。
    ///
    /// ```
    /// use fandhe_auth_core::db_contract::{DeviceRequestState as S, DeviceRequestStep as T};
    /// assert_eq!(S::Pending.after(T::Approve), Some(S::Approved));
    /// assert_eq!(S::Denied.after(T::Exchange), None);
    /// ```
    #[must_use]
    pub const fn after(self, step: DeviceRequestStep) -> Option<Self> {
        use DeviceRequestStep as T;
        match (self, step) {
            (Self::Pending, T::Approve) => Some(Self::Approved),
            (Self::Pending, T::Deny) => Some(Self::Denied),
            (Self::Pending, T::Expire) => Some(Self::Expired),
            (Self::Approved, T::Exchange) => Some(Self::Exchanged),
            (Self::Approved, T::Expire) => Some(Self::Expired),
            (Self::Pending, T::Exchange)
            | (Self::Approved, T::Approve | T::Deny)
            | (Self::Denied | Self::Exchanged | Self::Expired, _) => None,
        }
    }

    /// 出ていく遷移を持たない状態か。
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Denied | Self::Exchanged | Self::Expired)
    }
}

// TODO(TASK-591): デバイスコードの操作を足す（状態の型と表は 1/4 で置いた。原子的な操作の名前は領域の意味で付ける）。
/// デバイスコードの永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// 原子的な単位: 承認・拒否・交換は一方向の遷移で、それぞれ 1 操作（AUDB-13）。
pub trait DeviceRequestStore: Send + Sync {}
