//! 認証 DB 全体のダンプを走査の面にする（TASK-510 1/8。SECR-6・SECR-23）。
//!
//! 呼び出し元は結合試験の後処理（[`crate::RunningHarness::stop_with`]）。走査は呼び出し元が行う。
//! ダンプはメモリだけで扱い、ファイルに書かない。名前と置き場は仮称で、人の確認待ち（LIB-15）。

use super::{SecretString, Surface, SurfaceKind, SurfaceSource};
use crate::database::DumpHandle;

/// ダンプを取り、`DbDump` の面を返す。
///
/// - 前提: DB が起動中（停止の前）。
/// - エラー: 取れないとき（起動前・停止後・失敗・途切れ）は空の「集めきれなかった面」を返し、走査は
///   検査不能になる（一致 0 件にしない）。失敗の種類が要るときは [`DumpHandle::plain_dump`] を使う。
#[must_use]
pub fn collect_db_dump(handle: &DumpHandle) -> Surface {
    match handle.plain_dump() {
        Ok(bytes) => Surface::bytes(SurfaceKind::DbDump, bytes),
        Err(_) => Surface::new(
            SurfaceKind::DbDump,
            SurfaceSource::Incomplete(SecretString::new(String::new())),
        ),
    }
}
