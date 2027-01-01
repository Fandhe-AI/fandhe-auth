//! イベント・監査の送出のポート `AuthEventSink` と、送出の失敗の種別 `SinkError`。
//!
//! 役割は `HOST-10`・`HOST-12` の口。呼ぶ側は本体と Plugin、実装する側は組込み先。
//! 本体は口と送る内容の型だけを持ち、実装・集約・保管・照会は持たない（`LIB-1`・`D-2026-10-30-1`）。
//!
//! 依存しないもの: ランタイム・I/O・ログ（`DPOL-1`・`HOST-22`）。形は `HOST-21` の追記（`D-2026-11-21-8`）に従い、
//! I/O を伴うポートは `async fn` 相当の trait とする。`dyn` の取り方は未決（`TASK-714`）。
//!
//! 失敗した試行の記録の失敗は [`record_attempt`] が戻り値で返す（`TASK-724` 3/10。`HOST-12`）。
//! 外部ログインの種別は `TASK-724` 5/10、連結・解除の拒否の種別は 6/10 で足した（欄は `TASK-752` で足す）。
//! 連結・解除の成功は `HOST-11` により契約の中で記録する（`ChangeKind::Link`・`Unlink`）。
//! 認証方式の追加の種別は 7/10 で足した（欄は `TASK-768`）。API Key・TOTP の発行・失効・登録などの成功は `HOST-11` により契約の中で記録し、ここには置かない。
//! 代替アダプターは `fake`（`#[cfg(test)]`。試験ビルドだけで、公開 API にも feature にも出さない）。
//! 契約テストと記録の欠けの変異は `contract_tests`（`#[cfg(test)]`。`HOST-24`。TASK-724 9/10）。
//! 管理操作の拒否の種別（`AdminActionRejected`。`HOST-15`）は欄を持つ（名前と語は仮称）。
//! 扱わないもの: 発行の停止の 2 種・API Key の拒否と成功（`ApiKeyRejected`・`ApiKeyAccepted`）・`AdminActionRejected` 以外の `AuthEvent` の欄、`HostDeps`（`HOST-21`）。それらは `detail` 欄を持つ。`AAUD-30` の走査（`HOST-10` の操作の後半）も作らない。
//! 契約の中で書く記録（`HOST-11`）は [`crate::db_contract::Recorded`] が受け持つ。
//! この module があっても `HOST-10`〜`HOST-13` を満たしたことにはならない。
//!
//! 名前・置き場・種別の集合・`AuthEvent` の形（発行の停止の 2 種・API Key の拒否と成功・管理操作の拒否は `detail` 欄を持ち、ほかは欄が無い）は提案で、人の確認待ち（ACPT-7）。
//!
//! # 使い方（組込み先向け。#5283）
//!
//! 組込み先は [`AuthEventSink`] を実装する。記録できないときは必ず `Err(SinkError)` を返し、黙って捨てて `Ok` を返さない。`Send + Sync` を満たす。
//! 集約・保管・照会と、再送・期限・操作別の拒否／継続の表は組込み先の担当で、本体は持たない（`LIB-1`・`TASK-724`・`Q-2026-10-30-18`）。
//! 本体は拒否で終わる試行を [`record_attempt`] で 1 回送り、外向きの結果と記録の成否を `into_parts` で分けて返す（`THRT-25`・`HOST-12`）。
//! 状態を変える操作の記録は sink でなく [`crate::db_contract::Recorded`] で、操作と同じ単位で書く（`HOST-11`）。詳細は `docs/records/task-724-auth-event-sink.md`。
//!
//! `AuthEvent` は crate の外から作れないため、例は受け取った値を積む sink と、結果の分け方までを示す。
//!
//! ```
//! use std::sync::Mutex;
//! use fandhe_auth_core::auth_event_sink::{record_attempt, AuthEvent, AuthEventSink, SinkError};
//! use fandhe_auth_core::db_contract::{ChangeKind, Recorded};
//! use fandhe_auth_core::uniform_failure::UniformFailure;
//!
//! #[derive(Default)]
//! struct QueueSink(Mutex<Vec<AuthEvent>>);
//!
//! impl AuthEventSink for QueueSink {
//!     async fn record(&self, ev: AuthEvent) -> Result<(), SinkError> {
//!         // 積めないときは捨てずに Err を返す。
//!         self.0.lock().map_err(|_| SinkError::Unknown)?.push(ev);
//!         Ok(())
//!     }
//! }
//!
//! async fn on_refused<S: AuthEventSink>(sink: &S, ev: AuthEvent) -> UniformFailure {
//!     let (refused, recorded) = record_attempt(sink, ev, UniformFailure::new()).await.into_parts();
//!     if let Err(_kind) = recorded {
//!         // 再送・通知は組込み先が決める。利用者へは出さない。
//!     }
//!     refused
//! }
//! let _ = on_refused::<QueueSink>;
//!
//! let (_, recs) = Recorded::new((), ChangeKind::Link).into_parts();
//! assert_eq!(recs[0].kind(), ChangeKind::Link);
//! ```

mod attempt;
#[cfg(test)]
mod contract_tests;
#[cfg(test)]
pub(crate) mod fake;

use std::fmt;
use std::future::Future;

pub use crate::api_key::ApiKeyEventDetail;
pub use crate::host_authorizer::audit::AdminActionEventDetail;
pub use crate::status_observer::{HaltEventDetail, InstanceId};
pub use attempt::{AttemptOutcome, RefusedOutcome, record_attempt};

/// 送る内容の型。本体が所有する（`HOST-10`）。
///
/// 種別の集合は提案で、人の確認待ち（ACPT-7）。出典は各列挙子の doc。
/// `HOST-11` により契約の中で記録する本人の作成（`LIFE-15`）・連結・解除・方式の発行・失効・登録の成功は入れない。
/// 管理操作の拒否（`HOST-15`）は `AdminActionRejected` の 1 種類にまとめる（`D-2026-12-22-7` の (3)(n)。種別名は仮称）。
///
/// 発行の停止の 2 種は欄 `detail`（`HaltEventDetail`）、`ApiKeyRejected`・`ApiKeyAccepted` は欄 `detail`（`ApiKeyEventDetail`。`AMTH-22`・`AAUD-42`）、`AdminActionRejected` は欄 `detail`（`AdminActionEventDetail`）を持つ。ほかの列挙子は欄を持たない。どの列挙子も `#[non_exhaustive]` で crate の外から作れず、パターンは `..` が要るため、欄の追加は外の利用側のコードを壊さない（互換を保つ追加。`LIB-22`）。欄は追跡先の TASK で足す。
/// 欄は `HOST-13` の「含めてよい項目」に限り、秘密値の型・任意の `String`・JSON を持たない。識別子・理由コードは列挙された型で持つ（`SECR-23`）。
/// 直列化・表示は実装しない。`Debug`（手書き）は列挙子名だけを出す。
///
/// 外の crate では値を作れず、網羅の `match` も書けない。
///
/// ```compile_fail
/// use fandhe_auth_core::auth_event_sink::AuthEvent;
/// let _ = AuthEvent::Rejected {};
/// ```
///
/// ```compile_fail
/// use fandhe_auth_core::auth_event_sink::AuthEvent;
/// fn f(e: AuthEvent) -> u8 {
///     match e {
///         AuthEvent::Rejected { .. } => 0,
///         AuthEvent::CounterRegression { .. } => 1,
///         AuthEvent::NoticeDestinationUnresolved { .. } => 2,
///         AuthEvent::LedgerRecordWithoutActor { .. } => 3,
///         AuthEvent::IssuanceHaltStarted { .. } => 4,
///         AuthEvent::IssuanceHaltEnded { .. } => 5,
///         AuthEvent::ExternalLoginStarted { .. } => 6,
///         AuthEvent::ExternalLoginBeginRejected { .. } => 7,
///         AuthEvent::ExternalLoginSucceeded { .. } => 8,
///         AuthEvent::ExternalLoginCompletionRejected { .. } => 9,
///         AuthEvent::ExternalIdentityLinkRejected { .. } => 10,
///         AuthEvent::ExternalIdentityUnlinkRejected { .. } => 11,
///         AuthEvent::ApiKeyRejected { .. } => 12,
///         AuthEvent::TotpRejected { .. } => 13,
///         AuthEvent::DeliveredCodeSendRequested { .. } => 14,
///         AuthEvent::DeliveredCodeRejected { .. } => 15,
///         AuthEvent::ApiKeyAccepted { .. } => 16,
///         AuthEvent::AdminActionRejected { .. } => 17,
///     }
/// }
/// ```
///
/// 陽性対照（`{ .. }` と `_` 付きは通る）。
///
/// ```
/// use fandhe_auth_core::auth_event_sink::AuthEvent;
/// fn f(e: AuthEvent) -> u8 {
///     match e {
///         AuthEvent::Rejected { .. } => 0,
///         _ => 1,
///     }
/// }
/// ```
///
/// 発行の停止の 2 種の欄は外から作れず、読めるのはインスタンス ID と連番だけ。
///
/// ```compile_fail
/// use fandhe_auth_core::auth_event_sink::{AuthEvent, HaltEventDetail};
/// fn f(d: HaltEventDetail) -> AuthEvent {
///     AuthEvent::IssuanceHaltStarted { detail: d }
/// }
/// ```
///
/// ```compile_fail
/// use fandhe_auth_core::auth_event_sink::HaltEventDetail;
/// fn f(d: &HaltEventDetail) -> i64 {
///     d.at_ms()
/// }
/// ```
///
/// 陽性対照（重複除去に要る 2 つは読める）。
///
/// ```
/// use fandhe_auth_core::auth_event_sink::HaltEventDetail;
/// fn f(d: &HaltEventDetail) -> (String, u64) {
///     (d.instance_id().to_string(), d.sequence())
/// }
/// ```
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
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub enum AuthEvent {
    /// 受け付けなかった試行（`PKEY-36`・`D-2026-11-30-5` の (3)(b)(c)）。失敗の試行。
    // TODO(TASK-210): 理由の欄（`LoginFailureReason` の公開範囲は #6236）
    #[non_exhaustive]
    Rejected {},
    /// 署名カウンタの後退による拒否（`PKEY-31`。置き場の予定は別 crate で、規則 1 の記録までは今の行が有効）。失敗の試行。
    // TODO(TASK-205): 欄
    #[non_exhaustive]
    CounterRegression {},
    /// 通知の宛先を解決できなかった事実（`HOST-13` の 2026-10-31 追記・`RVPG-18`）。診断。
    // TODO(TASK-385): sector の ID・理由コードの欄
    #[non_exhaustive]
    NoticeDestinationUnresolved {},
    /// 実行者のいない台帳の記録（`HOST-13` の 2026-10-31 追記・`ORST-4`）。診断。
    // TODO(TASK-560): 台帳の通し番号・記録の種別の欄
    #[non_exhaustive]
    LedgerRecordWithoutActor {},
    /// 発行の停止の開始（`HOST-13` の 2026-10-31 追記・`AVLB-39`）。診断。
    #[non_exhaustive]
    IssuanceHaltStarted { detail: HaltEventDetail },
    /// 発行の停止の終了（同上）。診断。
    #[non_exhaustive]
    IssuanceHaltEnded { detail: HaltEventDetail },
    /// 外部ログインの開始（`HOST-13`・`PLG-1`）。参照。
    // TODO(TASK-752): 接続 ID・目的・要求 ID の欄
    #[non_exhaustive]
    ExternalLoginStarted {},
    /// 外部ログインの開始の拒否（`HOST-13`・`PLG-1`・`PLG-23`）。失敗の試行。
    // TODO(TASK-752): 理由コードの欄（`BeginRejectReason` の公開の範囲は人が決める）
    #[non_exhaustive]
    ExternalLoginBeginRejected {},
    /// 外部ログインの成功（`HOST-13`・`IDLK-7`）。参照。
    ///
    /// 発行の記録（`HOST-11`。`ChangeKind::Issuance`）と重なりうるが、その代わりにならない。重なりの扱いは人の確認待ち。
    // TODO(TASK-752): 本人の内部 ID・接続 ID・目的の欄
    #[non_exhaustive]
    ExternalLoginSucceeded {},
    /// 外部ログインの完了の拒否（`HOST-13`・`PLG-32`・`IDLK-7`）。失敗の試行。
    ///
    /// 開始の拒否と分ける案で、1 つに畳むかは人が決める。
    // TODO(TASK-752): 理由コードの欄（`CompleteRejectReason` の公開の範囲は人が決める）
    #[non_exhaustive]
    ExternalLoginCompletionRejected {},
    /// 外部 Identity の連結の拒否（`HOST-13`・`IDLK-7`。例は `IDLK-2`・`IDLK-5`・`IDLK-6`）。失敗の試行。
    ///
    /// 検証を通った後の連結の判定の段の拒否。完了の検証の段は [`Self::ExternalLoginCompletionRejected`]。
    /// 両者を畳むかは人が決める。
    // TODO(TASK-752): 本人の内部 ID・接続 ID・理由コードの欄（`IDLK-7` の「外部 Identity の内部 ID」と `HOST-13` の「含めてよい項目」の差は人に伺う）
    #[non_exhaustive]
    ExternalIdentityLinkRejected {},
    /// 外部 Identity の解除の拒否（`HOST-13`・`IDLK-7`。例は `IDLK-9`）。失敗の試行。
    // TODO(TASK-752): 本人の内部 ID・接続 ID・理由コードの欄
    #[non_exhaustive]
    ExternalIdentityUnlinkRejected {},
    /// API Key・PAT の発行・照合・失効の拒否（`HOST-13`・`AMTH-18`・`AMTH-22`）。失敗の試行。
    /// 欄は操作・理由コード・時刻・キーの内部 ID（分かるとき）。本人の内部 ID は置かない（`AAUD-42`。置き方は人の確認待ち）。
    #[non_exhaustive]
    ApiKeyRejected { detail: ApiKeyEventDetail },
    /// API Key・PAT の照合の成功（`HOST-13`・`AMTH-22`）。参照。
    ///
    /// 置き場（sink の参照か、最後の使用の記録〔`AMTH-20`〕か）は人の確認待ち。発行・失効の成功は `HOST-11` により契約の中で記録する。
    #[non_exhaustive]
    ApiKeyAccepted { detail: ApiKeyEventDetail },
    /// TOTP の検証の拒否（`AMTH-22`・`AMTH-3`・`AMTH-4`）。失敗の試行。登録時の最初のコード（`AMTH-2`）を含むかは人の確認待ち。
    // TODO(#7175): 本人の内部 ID・理由コードの欄
    #[non_exhaustive]
    TotpRejected {},
    /// メール・SMS の認証コードの送出要求（`HOST-13`・`AMTH-11`）。参照。コードの保存（`AMTH-9`）との重なりは人の確認待ち。
    // TODO(#7175): 本人の内部 ID・経路の欄（配送の口は TASK-765）
    #[non_exhaustive]
    DeliveredCodeSendRequested {},
    /// メール・SMS の認証コードの検証の拒否（`AMTH-22`・`AMTH-9`）。失敗の試行。
    // TODO(#7175): 本人の内部 ID・理由コードの欄
    #[non_exhaustive]
    DeliveredCodeRejected {},
    /// 管理者の操作の認可の拒否（公開の口から問うた API Key の操作を含む。`HOST-13`・`HOST-15`・`HOST-16`）。失敗の試行。
    ///
    /// 欄は操作・理由の語・時刻。操作者と対象の識別子は置かない（置き方は人の確認待ち）。種別名と語は仮称。
    #[non_exhaustive]
    AdminActionRejected { detail: AdminActionEventDetail },
}

/// `Debug` は列挙子名だけを出す（欄の値を出さない。`SECR-23`）。
impl fmt::Debug for AuthEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Rejected { .. } => "Rejected",
            Self::CounterRegression { .. } => "CounterRegression",
            Self::NoticeDestinationUnresolved { .. } => "NoticeDestinationUnresolved",
            Self::LedgerRecordWithoutActor { .. } => "LedgerRecordWithoutActor",
            Self::IssuanceHaltStarted { .. } => "IssuanceHaltStarted",
            Self::IssuanceHaltEnded { .. } => "IssuanceHaltEnded",
            Self::ExternalLoginStarted { .. } => "ExternalLoginStarted",
            Self::ExternalLoginBeginRejected { .. } => "ExternalLoginBeginRejected",
            Self::ExternalLoginSucceeded { .. } => "ExternalLoginSucceeded",
            Self::ExternalLoginCompletionRejected { .. } => "ExternalLoginCompletionRejected",
            Self::ExternalIdentityLinkRejected { .. } => "ExternalIdentityLinkRejected",
            Self::ExternalIdentityUnlinkRejected { .. } => "ExternalIdentityUnlinkRejected",
            Self::ApiKeyRejected { .. } => "ApiKeyRejected",
            Self::TotpRejected { .. } => "TotpRejected",
            Self::DeliveredCodeSendRequested { .. } => "DeliveredCodeSendRequested",
            Self::DeliveredCodeRejected { .. } => "DeliveredCodeRejected",
            Self::ApiKeyAccepted { .. } => "ApiKeyAccepted",
            Self::AdminActionRejected { .. } => "AdminActionRejected",
        })
    }
}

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

    fn all_events() -> [AuthEvent; 18] {
        [
            AuthEvent::Rejected {},
            AuthEvent::CounterRegression {},
            AuthEvent::NoticeDestinationUnresolved {},
            AuthEvent::LedgerRecordWithoutActor {},
            AuthEvent::IssuanceHaltStarted {
                detail: HaltEventDetail::sample(),
            },
            AuthEvent::IssuanceHaltEnded {
                detail: HaltEventDetail::sample(),
            },
            AuthEvent::ExternalLoginStarted {},
            AuthEvent::ExternalLoginBeginRejected {},
            AuthEvent::ExternalLoginSucceeded {},
            AuthEvent::ExternalLoginCompletionRejected {},
            AuthEvent::ExternalIdentityLinkRejected {},
            AuthEvent::ExternalIdentityUnlinkRejected {},
            AuthEvent::ApiKeyRejected {
                detail: ApiKeyEventDetail::sample(),
            },
            AuthEvent::TotpRejected {},
            AuthEvent::DeliveredCodeSendRequested {},
            AuthEvent::DeliveredCodeRejected {},
            AuthEvent::ApiKeyAccepted {
                detail: ApiKeyEventDetail::sample(),
            },
            AuthEvent::AdminActionRejected {
                detail: AdminActionEventDetail::sample(),
            },
        ]
    }

    /// 列挙子を足すとここがコンパイルで落ち、一覧の見直しを強いる。
    fn source_id(e: &AuthEvent) -> &'static str {
        match e {
            AuthEvent::Rejected {} => "PKEY-36",
            AuthEvent::CounterRegression {} => "PKEY-31",
            AuthEvent::NoticeDestinationUnresolved {} => "RVPG-18",
            AuthEvent::LedgerRecordWithoutActor {} => "ORST-4",
            AuthEvent::IssuanceHaltStarted { .. } | AuthEvent::IssuanceHaltEnded { .. } => {
                "AVLB-39"
            }
            AuthEvent::ExternalLoginStarted {} => "HOST-13/PLG-1",
            AuthEvent::ExternalLoginBeginRejected {} => "HOST-13/PLG-23",
            AuthEvent::ExternalLoginSucceeded {} => "HOST-13/IDLK-7",
            AuthEvent::ExternalLoginCompletionRejected {} => "HOST-13/PLG-32",
            AuthEvent::ExternalIdentityLinkRejected {}
            | AuthEvent::ExternalIdentityUnlinkRejected {} => "HOST-13/IDLK-7",
            AuthEvent::ApiKeyRejected { .. } => "HOST-13/AMTH-18",
            AuthEvent::ApiKeyAccepted { .. } => "HOST-13/AMTH-22",
            AuthEvent::TotpRejected {} => "AMTH-22/AMTH-3",
            AuthEvent::DeliveredCodeSendRequested {} => "HOST-13/AMTH-11",
            AuthEvent::DeliveredCodeRejected {} => "AMTH-22/AMTH-9",
            AuthEvent::AdminActionRejected { .. } => "HOST-13/HOST-15",
        }
    }

    #[test]
    fn kinds_are_distinct_and_have_sources() {
        let all = all_events();
        for (i, a) in all.iter().enumerate() {
            assert!(!source_id(a).is_empty());
            assert_eq!(a, &a.clone());
            for b in &all[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn debug_shows_only_the_variant_name() {
        for (e, name) in all_events().iter().zip([
            "Rejected",
            "CounterRegression",
            "NoticeDestinationUnresolved",
            "LedgerRecordWithoutActor",
            "IssuanceHaltStarted",
            "IssuanceHaltEnded",
            "ExternalLoginStarted",
            "ExternalLoginBeginRejected",
            "ExternalLoginSucceeded",
            "ExternalLoginCompletionRejected",
            "ExternalIdentityLinkRejected",
            "ExternalIdentityUnlinkRejected",
            "ApiKeyRejected",
            "TotpRejected",
            "DeliveredCodeSendRequested",
            "DeliveredCodeRejected",
            "ApiKeyAccepted",
            "AdminActionRejected",
        ]) {
            assert_eq!(format!("{e:?}"), name);
            assert_eq!(format!("{e:#?}"), name);
        }
    }

    #[test]
    fn link_and_unlink_successes_are_not_auth_events() {
        // HOST-11: 成功は契約の中で記録し、sink の種別に置かない。
        for e in all_events() {
            let n = format!("{e:?}");
            assert!(!n.ends_with("Linked") && !n.ends_with("Unlinked"), "{n}");
        }
    }

    #[test]
    fn method_state_changes_are_not_auth_events() {
        // HOST-11: 方式の発行・失効・登録・消費の成功は契約の中で記録し、sink の種別に置かない。
        for e in all_events() {
            let n = format!("{e:?}");
            for suffix in ["Issued", "Revoked", "Registered", "Enrolled", "Consumed"] {
                assert!(!n.ends_with(suffix), "{n}");
            }
        }
    }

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
