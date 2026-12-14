//! イベント・監査の送出のポート `AuthEventSink` と、送出の失敗の種別 `SinkError`。
//!
//! 役割は `HOST-10`・`HOST-12` の口。呼ぶ側は本体と Plugin、実装する側は組込み先。
//! 本体は口と送る内容の型だけを持ち、実装・集約・保管・照会は持たない（`LIB-1`・`D-2026-10-30-1`）。
//!
//! 依存しないもの: ランタイム・I/O・ログ（`DPOL-1`・`HOST-22`）。形は `HOST-21` の追記（`D-2026-11-21-8`）に従い、
//! I/O を伴うポートは `async fn` 相当の trait とする。`dyn` の取り方は未決（`TASK-714`）。
//!
//! 失敗した試行の記録の失敗は [`record_attempt`] が戻り値で返す（`TASK-724` 3/10。`HOST-12`）。
//! 扱わないもの: `AuthEvent` の種別（`HOST-13`。#5277〜#5280）、代替アダプター（#5281）、契約テスト（`HOST-24`。#5282）、
//! `HostDeps`（`HOST-21`）。`AAUD-30` の走査（`HOST-10` の操作の後半）も作らない。
//! 契約の中で書く記録（`HOST-11`）は [`crate::db_contract::Recorded`] が受け持つ。
//! この module があっても `HOST-10`〜`HOST-13` を満たしたことにはならない。
//!
//! 名前・置き場・種別の集合・空の `AuthEvent` という形は提案で、人の確認待ち（ACPT-7）。

mod attempt;

use std::fmt;
use std::future::Future;

pub use attempt::{AttemptOutcome, RefusedOutcome, record_attempt};

/// 送る内容の型。本体が所有する（`HOST-10`）。
///
/// 本段では列挙子を置かない。種別の集合は #5277〜#5280 で、人の確認が要る集合の決定のため、仮の種別を作らない。
/// 各列挙子の欄は `HOST-13` の「含めてよい項目」に限る。秘密値の型（`SecretString` 等）と、
/// 任意の `String`・JSON の欄を持たない。識別子・理由コードは列挙された型で持つ（`SECR-23`）。
/// 直列化・表示は実装しない（種別を足す段で決める）。
///
/// 秘密値を載せるコードはコンパイルで失敗する。次は型の不一致の確認にとどまり、欄の走査（`AAUD-30`）ではない。
///
/// ```compile_fail
/// use fandhe_auth_core::auth_event_sink::AuthEventSink;
/// use fandhe_auth_secret::SecretString;
/// async fn send<S: AuthEventSink>(sink: &S, s: SecretString) {
///     let _ = sink.record(s).await;
/// }
/// ```
///
/// 陽性対照（`AuthEvent` を受ける関数は通る）。
///
/// ```
/// use fandhe_auth_core::auth_event_sink::{AuthEvent, AuthEventSink};
/// async fn send<S: AuthEventSink>(sink: &S, ev: AuthEvent) {
///     let _ = sink.record(ev).await;
/// }
/// ```
// TODO(#5277): 既存の種別を列挙子で足す（HOST-13）
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthEvent {}

/// 送出の失敗の種別（`HOST-5`・`HOST-12` の追記、`D-2026-11-21-8`）。種別の集合は提案。
///
/// 欄（文字列・原因・`source`）を持たない（`SECR-23`）。名前は `AUDB-5` の `StoreError` と
/// `OutboundError::Timeout` に揃える。この種別を利用者への応答に出さない（`THRT-25`。外向きの形は変えない）。
/// 種別は [`record_attempt`] が畳まず返す。操作別の拒否・継続の表と再送は組込み先の担当（`Q-2026-10-30-18`）。
/// `Timeout`・`Unknown` は記録されていないと断定しない。
///
/// 外の crate では網羅の `match` を書けない。
///
/// ```compile_fail
/// use fandhe_auth_core::auth_event_sink::SinkError;
/// fn f(e: SinkError) -> u8 {
///     match e {
///         SinkError::Retryable => 0,
///         SinkError::Unknown => 1,
///         SinkError::Timeout => 2,
///     }
/// }
/// ```
///
/// 陽性対照（`_` 付きは通る）。
///
/// ```
/// use fandhe_auth_core::auth_event_sink::SinkError;
/// fn f(e: SinkError) -> u8 {
///     match e {
///         SinkError::Retryable => 0,
///         _ => 1,
///     }
/// }
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkError {
    /// 再試行で解ける失敗（接続障害・一時的な保存の失敗など）。
    Retryable,
    /// 成否不明。
    Unknown,
    /// 組込み先が持つ期限の内に終わらなかった（`Q-2026-11-01-16` の (a)・`D-2026-11-01-3`）。
    Timeout,
}

impl fmt::Display for SinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // D-2026-11-20-13: 誤りの文言は固定の英文
        f.write_str(match self {
            Self::Retryable => "auth event sink failed; retry may succeed",
            Self::Unknown => "auth event sink outcome unknown",
            Self::Timeout => "auth event sink timed out",
        })
    }
}

impl std::error::Error for SinkError {}

/// イベント・監査の送出のポート（`HOST-10`）。
///
/// 受け持つのはストレージ契約の外の記録（失敗の試行・参照・診断）で、契約の中で書く記録は受け持たない
/// （`HOST-11`。[`crate::db_contract::Recorded`]）。`HOST-23` の追記（既定の実装を置くなら安全側に限る）に沿い、安全側の既定も置かない（この repo の選択）。
///
/// 実装側の義務:
/// - 記録できなかったときは必ず `Err` を返す。黙って捨てて `Ok` を返す経路を作らない。
/// - 受け取った内容を、`HOST-13` の「含めない項目」に当たる形に変えて残さない。
/// - `Send + Sync` を満たす（`HOST-25`）。
pub trait AuthEventSink: Send + Sync {
    /// イベントを 1 件記録する。
    ///
    /// # Errors
    ///
    /// 記録できなかったとき、[`SinkError`] の種別で返す。
    fn record(&self, ev: AuthEvent) -> impl Future<Output = Result<(), SinkError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_is_fixed_and_distinct() {
        let all = [SinkError::Retryable, SinkError::Unknown, SinkError::Timeout];
        for (i, a) in all.iter().enumerate() {
            assert!(!a.to_string().is_empty());
            for b in &all[i + 1..] {
                assert_ne!(a.to_string(), b.to_string());
            }
        }
    }
}
