//! 発行の記録の後送りの受け口（`AAUD-11`。名前は仮称で人の確認待ち）。
//!
//! 保存先を業務の DB と分ける構成では、commit の後・転送の前に記録が残りうる。その残りを、次の発行を
//! 待たずに送る口である。任意の受け口で、領域の trait ではない。本体は転送の方式も保存先も持たない
//! （`LIB-1`）。義務と限界は `docs/records/task-483-transfer-await.md` の 2/6。

use std::future::Future;

use super::StoreError;

/// 未到達かもしれない発行の記録を保存先へ送る受け口（`AAUD-11`・`AAUD-9`）。
///
/// - 対象は、応答の前の待ちが上限を超えた発行と、commit の後・転送の前に止まった発行の両方の記録。
/// - `Ok` は「呼び出しの前に commit された発行の記録が全て保存先にある」ときだけ返す。
/// - 呼ぶ時期と回数は組込み先が持つ。呼ばない間、残った記録は届かない。
/// - 転送元の記録は消さず、保存先は追記だけにする。何度呼んでも重複を作らない。
/// - 誤り: 保存先に届かないとき（応答が無いときを含み、実装が上限を持って返す）と、転送元の記録の読み取りが
///   一時的に失敗したときは `Retryable`（呼び直してよい）。中身の食い違い・分類できない失敗と、それらを
///   見つけた後の失敗は `Unknown`。
/// - 保存先の記録は、業務の DB が無くても、どの本人（内部の ID）・クライアント・トークンの系列の発行かを読めるようにする。
///   秘密値とそのハッシュは入れない（`SECR-23`）。系列の ID は、復元の後に別の系列で使い回されない値にする（案）。
/// - 契約テストは記録の中身を見ない。保存する期間と見てよい人の決まりは未決。
///
/// 既定の実装は置かない（`HOST-23`）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::IssuanceRecordTransfer;
/// struct Unit;
/// impl IssuanceRecordTransfer for Unit {}
/// ```
///
/// ```
/// use fandhe_auth_core::db_contract::{IssuanceRecordTransfer, StoreError};
/// struct Unit;
/// impl IssuanceRecordTransfer for Unit {
///     fn transfer_pending_issuance_records(
///         &self,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Err(StoreError::Retryable))
///     }
/// }
/// ```
pub trait IssuanceRecordTransfer: Send + Sync {
    /// 残っている発行の記録を保存先へ送る。
    fn transfer_pending_issuance_records(
        &self,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}
