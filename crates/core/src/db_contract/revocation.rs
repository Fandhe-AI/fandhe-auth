//! 領域「失効と送信 outbox」の契約 trait（TASK-584 2/8・TASK-599 1/8。AUDB-1・AUDB-22）。
//!
//! 名前・型・操作の形はすべて仮称で人の確認待ち（ACPT-7）。型を置いただけで AUDB-22 を満たしたことにはならず、
//! 満たすかは DB ごとの実装（組込み先）と契約テスト（#787・#788・#789）で確かめる。
//! 1 領域として 1 つの trait にする。04 の仮称 `OutboxStore` の操作もここへ足す。

use std::fmt;
use std::future::Future;
use std::num::NonZeroU32;

use super::StoreError;
use crate::auth_config::AuthConfig;

macro_rules! opaque_id {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Clone, PartialEq, Eq, Hash)]
        pub struct $name(Vec<u8>);

        impl $name {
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

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    };
}

opaque_id!(
    /// outbox の 1 件の ID（不透明なバイト列。仮称）。比較は完全一致で、`Debug` は値を出さない。
    OutboxEntryId
);
opaque_id!(
    /// 通知の冪等キー `jti`（仮称）。受け側はこれで冪等にする（AUDB-22・AUDB-23）。`Debug` は値を出さない。
    OutboxJti
);
opaque_id!(
    /// 貸出を受ける送信者の識別（仮称）。`Debug` は値を出さない。
    OutboxSenderId
);

/// 貸出の結果（仮称）。欄は private。
///
/// 通知の本文は持たない。本文の形は失効の確定と通知の記録の側（TASK-602）が決め、欄を足すと
/// コンストラクタが変わりうる（申し送り）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeasedOutboxNotice {
    entry_id: OutboxEntryId,
    jti: OutboxJti,
    lease_expires_at_ms: i64,
}

impl LeasedOutboxNotice {
    /// 貸出の結果を作る。
    pub fn new(entry_id: OutboxEntryId, jti: OutboxJti, lease_expires_at_ms: i64) -> Self {
        Self {
            entry_id,
            jti,
            lease_expires_at_ms,
        }
    }

    /// 貸し出した 1 件の ID。
    pub fn entry_id(&self) -> &OutboxEntryId {
        &self.entry_id
    }

    /// 冪等キー。
    pub fn jti(&self) -> &OutboxJti {
        &self.jti
    }

    /// 貸出の期限（UNIX ミリ秒）。`now_ms` がこの値以上なら期限切れ。
    pub fn lease_expires_at_ms(&self) -> i64 {
        self.lease_expires_at_ms
    }
}

/// 貸出の期限 `now_ms + lease_ms` を求める（AUDB-16）。あふれたら `None`。
pub fn outbox_lease_expires_at_ms(now_ms: i64, lease_ms: NonZeroU32) -> Option<i64> {
    now_ms.checked_add(i64::from(lease_ms.get()))
}

/// 貸出の期限の設定の検査の拒否の理由（`AUDB-23`・`HOST-17`）。設定値は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutboxLeaseError {
    /// 未設定。
    Unset,
    /// ミリ秒に切り捨てると 0 になる（期限 0 は貸出を外す形になる。AUDB-22）。
    TooShort,
    /// 契約の引数（`u32` のミリ秒）で表せない。型の表現の限界で、要件の上限ではない。
    NotRepresentable,
}

impl fmt::Display for OutboxLeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::Unset => "unset",
            Self::TooShort => "too short",
            Self::NotRepresentable => "not representable",
        };
        write!(f, "invalid outbox_lease: {kind}")
    }
}

impl std::error::Error for OutboxLeaseError {}

/// 設定から貸出の期限のミリ秒を検査して作る。未設定は拒否し、既定値で埋めない（fail-closed。`HOST-17`）。
/// 切り捨ては期限を短くする向きで、重複は増えうるが取りこぼしは増えない。
///
/// TODO(#5294): `validate` から呼び、拒否された設定で起動しない。
/// TODO(#5295): 数値の下限・上限。
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no validate entry calls this yet (#5294); only tests call it"
    )
)]
pub(crate) fn outbox_lease_ms(config: &AuthConfig) -> Result<NonZeroU32, OutboxLeaseError> {
    let lease = config.outbox_lease().ok_or(OutboxLeaseError::Unset)?;
    let millis =
        u32::try_from(lease.as_millis()).map_err(|_| OutboxLeaseError::NotRepresentable)?;
    NonZeroU32::new(millis).ok_or(OutboxLeaseError::TooShort)
}

// TODO(TASK-602): 失効の確定と通知の記録を 1 操作にする（原子的な操作の名前は領域の意味で付ける）。
/// 失効と送信 outbox の永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// 原子的な単位: 失効の確定と通知の記録を 1 操作にする（AUDB-62）。取り出しは貸出の期限つきの 1 操作（AUDB-22）。
///
/// ```
/// use std::num::NonZeroU32;
/// use fandhe_auth_core::db_contract::{
///     LeasedOutboxNotice, OutboxEntryId, OutboxSenderId, RevocationStore, StoreError,
/// };
/// struct Unit;
/// impl RevocationStore for Unit {
///     fn lease_outbox_notice(
///         &self,
///         _sender: &OutboxSenderId,
///         _now_ms: i64,
///         _lease_ms: NonZeroU32,
///     ) -> impl std::future::Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
///         std::future::ready(Ok(None))
///     }
///     fn complete_outbox_notice(
///         &self,
///         _entry_id: &OutboxEntryId,
///         _now_ms: i64,
///     ) -> impl std::future::Future<Output = Result<bool, StoreError>> + Send {
///         std::future::ready(Ok(false))
///     }
/// }
/// ```
///
/// 操作は必須で、本体の無い実装は通らない（既定の実装で緩めない。HOST-23）。
///
/// 通知は at-least-once で、重複の送出はありうる。受け側は `jti` で冪等にする（`AUDB-23`）。
/// 失敗した送出の再送・試行の回数・打ち切りはこの trait に持たない（`AUDB-22` が `RVPG-28`〜`RVPG-37` へ分ける）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::RevocationStore;
/// struct Unit;
/// impl RevocationStore for Unit {}
/// ```
pub trait RevocationStore: Send + Sync {
    /// 未完了の 1 件を貸し出す（AUDB-22）。
    ///
    /// 契約:
    /// - 1 つの原子的な操作で、貸出の無い 1 件か、貸出の期限が切れた（`lease_expires_at_ms <= now_ms`）1 件を貸し出す。
    ///   期限切れの取り直しはこの操作の義務で、外した実装は取りこぼしになる。
    /// - 期限は `now_ms + lease_ms`（[`outbox_lease_expires_at_ms`]）で、送信者を記録する。
    ///   `lease_ms` は設定（`AuthConfig` の `outbox_lease`）から渡し、コードに直書きしない（AUDB-23）。
    ///   回復時間の最大値が期限以下に収まることは契約テスト側で確かめる（#788・#790）。
    /// - 期限内の貸出のある 1 件を別の送信者へ同時に貸さない。複数の送信者が同時に呼んでも、同じ 1 件を持つのは 1 者だけ。
    /// - 読んでから書く 2 往復に分けず、トランザクション・接続・ロックを外に出さない（AUDB-2・AUDB-3・DPOL-37）。
    ///   原子性は型で縛れず、実装（組込み先）の義務で、契約テストで確かめる。
    /// - 期限は引数の `now_ms` だけで判定し、DB・プロセスの時計を読まない（AUDB-16）。
    /// - 対象が無ければ `Ok(None)`。完了済みの 1 件は時刻によらず貸し出さない。取り出す順序は保証しない（未決）。
    /// - 期限の計算があふれるときは状態を変えず `Ok(None)`（取りこぼしにならない側）。
    /// - 成否不明は [`StoreError::Unknown`]。成功と読まず、貸出を受けていないものとして扱う（AUDB-28）。
    ///   反映されていても期限切れで取り直されるので、取りこぼしは出ない。
    /// - 誤りは DB の誤りコード・問い合わせ文・ロックの名前を運ばない（AUDB-5・LIB-3）。
    fn lease_outbox_notice(
        &self,
        sender: &OutboxSenderId,
        now_ms: i64,
        lease_ms: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send;

    /// 送出に成功した 1 件を完了済みにする（AUDB-22）。
    ///
    /// 契約:
    /// - 1 つの原子的な条件付き更新。完了済みの 1 件は以後どの時刻でも貸し出されない。
    /// - 未完了から完了へ移したら `Ok(true)`。既に完了済み、または保存されていない ID なら状態を変えず `Ok(false)`。
    ///   何度呼んでも結果の状態は同じ。`false` は at-least-once の重複した送出の材料になる。
    /// - `now_ms` は完了の時刻の記録に使い、DB の時計を読まない（AUDB-16）。
    /// - 成否不明は [`StoreError::Unknown`]。成功と読まない。反映されていなければ期限切れで取り直され再送になる。
    /// - 未決（仮称。決める人は利用者）: 貸出の期限が切れた後・別の送信者が取り直した後の完了を受け付けるか。
    ///   暫定は受け付ける（持ち主を照合しない）。受け付けても取りこぼしは増えず、拒むと送出済みの再送が増えるため。
    fn complete_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        now_ms: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;
}

#[cfg(test)]
mod outbox_lease_tests {
    use std::time::Duration;

    use super::*;

    // 試験の数値は要件の値ではない（AUDB-23）。
    fn ms(config: &AuthConfig) -> Result<u32, OutboxLeaseError> {
        outbox_lease_ms(config).map(NonZeroU32::get)
    }

    #[test]
    fn unset_is_rejected() {
        assert_eq!(ms(&AuthConfig::new()), Err(OutboxLeaseError::Unset));
    }

    #[test]
    fn sub_millisecond_is_too_short() {
        for d in [Duration::ZERO, Duration::from_nanos(999_999)] {
            assert_eq!(
                ms(&AuthConfig::new().with_outbox_lease(d)),
                Err(OutboxLeaseError::TooShort)
            );
        }
    }

    #[test]
    fn truncates_toward_shorter() {
        let c = AuthConfig::new().with_outbox_lease(Duration::from_millis(1));
        assert_eq!(ms(&c), Ok(1));
        let c = AuthConfig::new().with_outbox_lease(Duration::new(0, 1_999_999));
        assert_eq!(ms(&c), Ok(1));
    }

    #[test]
    fn representation_limit() {
        let max = Duration::from_millis(u64::from(u32::MAX));
        assert_eq!(ms(&AuthConfig::new().with_outbox_lease(max)), Ok(u32::MAX));
        let over = max + Duration::from_millis(1);
        assert_eq!(
            ms(&AuthConfig::new().with_outbox_lease(over)),
            Err(OutboxLeaseError::NotRepresentable)
        );
    }

    #[test]
    fn display_has_no_value() {
        for e in [
            OutboxLeaseError::Unset,
            OutboxLeaseError::TooShort,
            OutboxLeaseError::NotRepresentable,
        ] {
            let s = e.to_string();
            assert!(s.starts_with("invalid outbox_lease: "));
            assert!(!s.chars().any(|c| c.is_ascii_digit()));
        }
    }
}
