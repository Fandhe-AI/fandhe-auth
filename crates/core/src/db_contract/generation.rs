//! 復元の世代の契約（参照: `ORST-1`。名前と形は仮称で Claude の案。人の確認待ち）。
//!
//! DB の外の世代（[`GenerationStore`]）と業務の DB に記録した世代（[`AppliedGenerationStore`]）を分け、
//! DB だけの復元を不一致として見分けられるようにする。この型だけでは何も止まらず、判定と発行の停止は `TASK-565`。
//! DB の側を合わせる操作は置かない（`TASK-566`）。判断と残りは `docs/records` の TASK-558 の記録。

use super::StoreError;
use std::future::Future;

/// 復元の世代（1 以上）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RestoreGeneration(i64);

impl RestoreGeneration {
    /// 1 以上の値から作る。0・負は `None`。
    pub fn new(value: i64) -> Option<Self> {
        (value >= 1).then_some(Self(value))
    }

    /// 世代の値。
    pub fn get(self) -> i64 {
        self.0
    }
}

/// [`GenerationStore::advance_generation`] の結果。
///
/// non_exhaustive を付けない理由: 条件つきの 1 操作の結果は「進めた」「違うので書いていない」の 2 つで閉じる。
#[must_use = "only Advanced means the generation moved in this call"]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerationAdvance {
    /// 今回 1 進めた後の値。
    Advanced(RestoreGeneration),
    /// 渡した値と今の値が違う。何も書いていない。
    Unmatched {
        /// 操作の時点の今の値。
        current: RestoreGeneration,
    },
}

/// 業務の DB の外の世代の保存先。
///
/// - 業務の DB と別に置き、DB の復元で値が減らない（`ORST-1`。保存先の条件は `ORST-2`）。
/// - 本番の保存先は `TASK-559` で扱い、製品は組込み先が選ぶ。ローカルのディレクトリの開発用の実装を本番に使わない。
/// - 既定の実装を置かない（`HOST-23`）。
/// - 最初の値は、この契約の外の明示の準備の手順で作る（Claude の案。担当と追跡先は未定）。読み取りや進める操作の中で自動では作らない。
///   一度作った保存先を失った後に、初期値で作り直さない（`ORST-1`・`ORST-17`）。
///
/// ```
/// use fandhe_auth_core::db_contract::{GenerationAdvance, GenerationStore, RestoreGeneration, StoreError};
/// use std::future::{ready, Future};
/// struct Unit;
/// impl GenerationStore for Unit {
///     fn current_generation(&self) -> impl Future<Output = Result<RestoreGeneration, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
///     fn advance_generation(&self, _: RestoreGeneration) -> impl Future<Output = Result<GenerationAdvance, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
/// }
/// fn assert_store<T: GenerationStore>() {}
/// assert_store::<Unit>();
/// ```
///
/// 操作の欠けた実装は通らない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{GenerationAdvance, GenerationStore, RestoreGeneration, StoreError};
/// use std::future::{ready, Future};
/// struct Unit;
/// impl GenerationStore for Unit {
///     fn current_generation(&self) -> impl Future<Output = Result<RestoreGeneration, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
/// }
/// ```
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{GenerationAdvance, GenerationStore, RestoreGeneration, StoreError};
/// use std::future::{ready, Future};
/// struct Unit;
/// impl GenerationStore for Unit {
///     fn advance_generation(&self, _: RestoreGeneration) -> impl Future<Output = Result<GenerationAdvance, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
/// }
/// ```
pub trait GenerationStore: Send + Sync {
    /// 今の世代。
    ///
    /// - 記録が無い・壊れている・届かないは `Err`。初期値に倒さず、呼び出し元は発行を止める（`ORST-17`）。
    /// - 先に返した値・進めた値より小さい値を返さない（控えや遅れた複製を返さない）。
    fn current_generation(
        &self,
    ) -> impl Future<Output = Result<RestoreGeneration, StoreError>> + Send;

    /// 今の値が `from` と等しいときだけ、1 つの原子的な操作で 1 進める（`AUDB-2`・`ORST-19`）。
    ///
    /// - 前提: 復元の後の手順で運用が使う。本体は自動で呼ばない。
    /// - 同じ `from` の並行した呼び出しで [`GenerationAdvance::Advanced`] になるのは 1 つだけ。
    /// - エラー: 上限で進められないときは `Err`（折り返さない）。[`StoreError::Unknown`] は進んだと読まず、
    ///   そのまま繰り返さず読み直して比べる（`AUDB-28`）。
    fn advance_generation(
        &self,
        from: RestoreGeneration,
    ) -> impl Future<Output = Result<GenerationAdvance, StoreError>> + Send;
}

/// 業務の DB に記録した世代（復元で一緒に巻き戻る側）。
///
/// DB の外の世代と等しいときだけ一致で、大小どちらの違いも不一致。既定の実装を置かない（`HOST-23`）。
///
/// ```
/// use fandhe_auth_core::db_contract::{AppliedGenerationStore, RestoreGeneration, StoreError};
/// use std::future::{ready, Future};
/// struct Unit;
/// impl AppliedGenerationStore for Unit {
///     fn applied_generation(&self) -> impl Future<Output = Result<Option<RestoreGeneration>, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
/// }
/// fn assert_store<T: AppliedGenerationStore>() {}
/// assert_store::<Unit>();
/// ```
///
/// 操作の欠けた実装は通らない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{AppliedGenerationStore, RestoreGeneration, StoreError};
/// use std::future::{ready, Future};
/// struct Unit;
/// impl AppliedGenerationStore for Unit {}
/// ```
pub trait AppliedGenerationStore: Send + Sync {
    /// DB に記録した世代。
    ///
    /// - `None` は DB に記録が無いことで、一致と読まない。
    /// - エラー: 読めないときは `Err`（`None` に倒さない）。
    fn applied_generation(
        &self,
    ) -> impl Future<Output = Result<Option<RestoreGeneration>, StoreError>> + Send;
}
