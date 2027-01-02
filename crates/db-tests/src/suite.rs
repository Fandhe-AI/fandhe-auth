//! 契約ごとにケースがある表を全部流す入口と、その報告（LIB-11・AUDB-6。名前は全て仮称）。
//!
//! 組込み先は、`factory` を `dev-dependencies` の試験から入口に渡す（通常の依存に入ると本番に入りうる）。
//! `<契約>` は合否を試験の失敗で返し、`<契約>_report` は件数の [`Report`] を返す。表は呼び出し側で選べない。
//! `client` の保存の口は別の形の入口 [`session_token_store`] で流す（報告も別の型）。ログアウトの保存の口
//! （`SessionLogoutStore`）を実装するなら、[`session_logout_store`] も流す。
//! 台帳の保存先の候補は、[`ledger_candidate`] で台帳の 2 つの契約をまとめて流せる。台帳の ID の表
//! （[`distinct_ledgers`]）は `ledger_candidate` には入らない。流さなければ、どの台帳も同じ ID の形は
//! 見つからない。適用の DB が台帳の ID を照らすことの表（[`ledger_identity`]）も `ledger_candidate` には入らない。
//! `factory` は、呼ぶたびに ID を登録していない新しい保存先を返す。
//!
//! 依存ポート（`auth_event_sink`・`clock`・`rng`・`secret_provider`・`host_authorizer`・`outbound_http`）も同じ形で流す。
//! ポートの流し忘れは、各 `_report` を [`HostPortReports`] に束ねると不合格になる。
//! 全ポートを束ねた並行は無い。`auth_event_sink` が見る事象の種別は 1 つだけ（[`crate::contract::auth_event_sink`]）。
//!
//! 試行の制限の口（`AttemptGate`）と通信の口は [`attempt_limit`]・[`jwks_fetch`]・[`refresh_request`]・
//! [`refresh_revocation`] で流す。報告は別の型（[`PortDutyReport`]）で [`HostPortReports`] に束ねられないので、
//! 流し忘れはどの入口でも不合格にならない。
//!
//! 見ない範囲: 表でない枠（[`crate::contract::consume_once`]・[`crate::contract::expiry_boundary`]・
//! [`crate::contract::token::concurrent`]・[`crate::contract::pairwise_id::race`]・outbox の送信者の枠）、
//! [`EMPTY_TABLES`]（0 件で実測が無い）、複数プロセスにまたがる原子性（AUDB-15）、
//! 流した実装が本番と同じであること（型では防げない）。
//!
//! 入口が合格しても、次は確かめていない。挙げたのは見つけた分で、全部ではない。
//!
//! - `principal`: 保存した時刻（AUDB-16）。連絡先の変種は大文字小文字の違いだけを見る（招待の発行を含むほかの変種は #1734）。
//! - `invitation`: 再送の照合の表は、照会の失敗を `None` に倒さず `Err` で返すこと
//!   （LIFE-11。失敗を起こす口が無い）、記録の同時の呼び出しと途中の失敗での原子性、
//!   応答時間の差（TASK-473）を見ない。再招待は、台帳の再適用で使えなくすることと、同じ対象の旧い再招待の
//!   失効（#2312）を見ない。
//! - `session`: 無操作の期限（`SESS-19`）は認証の照会と延長（refresh の回転とコードの交換は `token`、重要な操作は各領域の表）で確かめる。
//!   端末の失効の 2 操作の操作している側は、個別失効の表で確かめる。
//!   再認証の記録・スコープの保存・認証時刻の読み取り・値の入れ替え・本人の一覧は、認証セッションの表で確かめる。
//!   passkey の削除は `credential::delete_condition` と `ledger_backed` の操作中の拒否のケースで確かめる。
//!   復旧の開始と完了が切れた行を拒むかは見ない（#8096）。成立した書き込みが最後の操作の時刻を進めるかも見ない。
//! - `auth_code`: 期限の後・セッション無効の後の再提示の失効（契約の doc で未決）、セッション無効のコードへの不一致の提示、
//!   不一致で消費した後の再度の不一致。
//! - `token`: 交換で始まる系列の通知は数だけを見て、宛先と中身は見ない。セッションの失効での `jti` の記録は、
//!   交換したクライアント宛のセッションの通知とともに `exchange_notice_cases` が見る（見る操作の範囲はその module の説明）。
//!   回転と無操作の期限では、拒否・再利用のときの発行の記録と通知の件数を見ない。再利用が同じセッションの別の系列を失効させるかは
//!   見ない（契約の文が決めていない。#8304）。再提示と回転の同時は
//!   1 タスクからだけ出す。
//! - `auth_code`・`webauthn_state`: 同じ値・同じ ID の同時の保存は、1 プロセスの 1 タスクからだけ出す。
//!   追跡: TASK-718（`docs/records/task-718-rejection-cases.md`）。
//! - `plugin`: 模擬の外部 IdP だけを相手にする。開始と完了の本体の照合、SAML の方式の組は見ない
//!   （一覧は `docs/records/t718-plugin-suite.md`）。
//! - `tombstone_ledger`・`ledger_application`: 2 プロセスの追記と途中停止、台帳先行の順、複数プロセスからの同時の再適用、
//!   再適用した本人・資格情報・鍵の状態（`ledger_effects`）と未消費の招待（`ledger_invitations`）、
//!   記録が付いた通常の操作の義務（TASK-617。台帳の 2 つの番号は `ledger_backed` が見る）。欠番の記録と同じ番号の再適用・
//!   印を同時に出すことは `ledger_application` が見る（実際の DB では重なりが確率的）。
//! - `issuance_transfer`: 転送の完了を待つ構成だけが流す。実際の保存先・プロセスの強制終了・実際の復元・
//!   同時の発行は見ない。記録の中身の一致、中身の食い違いの扱い（`Unknown`・上書きしない）、記録を書いた後・
//!   commit の前の送信、設定した上限を超えた遅れも見ない。実装の側で試験する。
//! - `ledger_invitations`: 操作を順に呼ぶので、招待を使えなくすることが再適用と同じトランザクションか、
//!   招待の消費と再適用の同時、途中で失敗した再適用は見ない。実装の側で試験する。
//! - `ledger_raw_records`: 適用しなかったことは、番号と接続の 2 つの一覧で見る（本人・資格情報・鍵の状態は、
//!   読んだ記録を差し替える形で `ledger_effects` が見る）。警報の送出は見ない（#2132・#2135）。
//! - `ledger_effects`: 番号の順に届かない記録でどの記録の時刻にするか（契約は未定）、セッション・refresh の失効と通知（#8324）、
//!   対象の ID の型が無い 4 種類（#1583）、途中の状態、削除済みの本人の連絡先の再確認の印、
//!   削除の後の API Key のまとめての失効で番号が進むことは見ない。
//!   `ledger_effects`・`ledger_invitations`・`ledger_settlement` は `ledger_candidate` の後、`ledger_raw_records` の
//!   前に流す（`ledger_raw_records` は番号が止まった状態で終わる）。
//! - `ledger_backed`: passkey の削除と復旧の完了だけを流す。並行は欠番の記録と同時に出す組だけを見る。
//!   台帳の ID が未登録であることを前提にする 5 ケースは、`factory` が ID を登録していない新しい保存先を返すことが前提。
//!   登録した DB は記録を示さない削除と復旧の完了を拒む（`D-2026-12-31-2` の (3)(a)）ため、記録なしでこの 2 つを呼ぶ
//!   ほかの表も、ID を登録していない保存先を返すことが前提。ID を読めないときの扱いは
//!   [`ledger_backed::lineages::LedgerIdUnreadableSeed`] で 1 ケースだけが見る。
//!   ほかの並行・成否不明（確定したかもしれない `Unknown`）・再適用で済んだ番号でのやり直し・
//!   再適用によるセッションの失効と、番号を 2 つ以上飛ばして採る台帳で番号を進めない実装は見ない。
//!   記録を添えた削除・復旧の完了のセッション・系列・`jti` の失効と系列の通知の数は見るが、通知の宛先と中身、
//!   確定の後に系列だけを別に失効させる形（途中で止める口が届かない分。`RevocationStore` の doc）、失効と記録の時刻の値と記録の二重（追跡 #8304）、
//!   削除・復旧と回転の同時実行（追跡 #1563）、アクセストークンの `jti` は見ない。ログアウトなどの後の再利用の判定は `token` の表が見る。
//!   通常の切替で退役済みの署名鍵の時刻が再適用で動かないことは見ない（契約の義務なので、実装の側で試験する）。
//!
//! `SessionExpirySeed` の前提は表で違う。`session` の再認証の表はスコープ未保存を、`auth_code` と `token` の
//! 表は通常のスコープの行を置くこと（交換と回転はスコープを条件にする）を前提にする。
//! 復旧のスコープの行は [`crate::contract::session::SessionRecoveryScopeSeed`] で置く（IDLK-16）。
//! 契約ごとに別の包みの型を渡してよい。前提が食い違っても期待は緩めない（AUDB-6）。
//! [`crate::contract::grant_suite`]（AUDB-48。一部の表だけの照合）は、この入口の代わりではない。

use crate::contract::audit::copy::AuditCopyTamperProbe;
use crate::contract::audit::{
    AuditBusinessReadBack, AuditBusinessUnit, AuditReadBack, AuditTamperProbe,
};
use crate::contract::auth_code::injection::{AuthCodeInterruptedExchange, AuthCodeRecordReadBack};
use crate::contract::auth_code::{AuthCodeIssuedReadBack, AuthCodePausedExchange};
use crate::contract::auth_event_sink::AuthEventSinkProbe;
use crate::contract::credential::additional::CredentialInterleavedAddition;
use crate::contract::credential::delete_condition::CredentialInterleavedRevocation;
use crate::contract::credential::lifecycle::{
    CredentialLifecycleSeed, CredentialLifecycleWriteWatch,
};
use crate::contract::enrollment::EnrollmentSeed;
use crate::contract::enrollment::grant::GrantStore;
use crate::contract::enrollment::grant::injection::FirstPasskeyGrantInterrupted;
use crate::contract::host_authorizer::HostAuthorizerProbe;
use crate::contract::identity_link::boundary::{IdentityLinkInterrupted, IdentityLinkReadBack};
use crate::contract::identity_link::unlink::{
    IdentityLinkConditionSeed, IdentityLinkPasskeyRevocationSeed,
};
use crate::contract::invitation::issue::{
    InvitationInterleavedRevocation, InvitationInterruptedIssue, InvitationIssueReadBack,
};
use crate::contract::invitation::issuer::{
    InvitationInterleavedIssuerChange, InvitationIssuerChange, InvitationIssuerSeed,
    InvitationWithoutIssuerSeed,
};
use crate::contract::invitation::reinvite::{
    ReinvitationInterleaved, ReinvitationInterruptedIssue, ReinvitationIssueReadBack,
    ReinvitationWithoutIssuerSeed,
};
use crate::contract::invitation::revoke::{
    InvitationInterleavedInvitationRevocation, InvitationInterruptedInvitationRevocation,
};
use crate::contract::invitation::{
    InvitationContactSeed, InvitationInterruptedRedeem, InvitationReadBack, InvitationSeed,
    ReinvitationSeed,
};
use crate::contract::issuance::IssuanceStopSeed;
use crate::contract::issuance_transfer::IssuanceTransferProbe;
use crate::contract::ledger_backed::lineages::{
    AgentRevocationMarkSeed, LedgerIdUnreadableSeed, RefreshLineageNoticeReadBack,
    SessionRevocationMarkSeed,
};
use crate::contract::ledger_effects::{LedgerEffectReadBack, LedgerEffectSeed};
use crate::contract::ledger_invitations::LedgerInvitationSeed;
use crate::contract::ledger_raw_records::LedgerRawAppend;
use crate::contract::ledger_settlement::{LedgerSettlementReadBack, LedgerSettlementRecordFailure};
use crate::contract::outbound_http::OutboundHttpProbe;
use crate::contract::principal::profile::{PrincipalProfileReadBack, PrincipalWriteInterrupted};
use crate::contract::principal::{PrincipalContactProbe, PrincipalSeed};
use crate::contract::principal_state::PrincipalStateContract;
use crate::contract::recovery_code::{
    RecoveryCodeDelayedConsume, RecoveryCodeInterleavedReissue, RecoveryCodeRecordReadBack,
    RecoveryCodeSeed,
};
use crate::contract::recovery_flow::{
    RecoveryFlowInterleavedStart, RecoveryFlowInterruptedComplete, RecoveryFlowInterruptedStart,
    RecoveryFlowReadBack, RecoveryFlowReissueControl, RecoveryFlowSeed,
    RecoveryFlowUnscopedSessionSeed,
};
use crate::contract::revocation::OutboxNoticeSeed;
use crate::contract::revocation::credential_delete::{
    CredentialDeleteReadBack, CredentialDeleteSessionTimesReadBack,
};
use crate::contract::revocation::notice::{
    RevocationInterruptedRevoke, RevocationNoticeReadBack, RevocationNoticeSeed,
};
use crate::contract::revocation::principal_injection::PrincipalInterruptedRevoke;
use crate::contract::revocation::principal_notice::{PrincipalNoticeReadBack, PrincipalNoticeSeed};
use crate::contract::revocation::principal_scope::{PrincipalScopeReadBack, PrincipalScopeSeed};
use crate::contract::rng::RngProbe;
use crate::contract::secret_provider::SecretProviderProbe;
use crate::contract::session::ActingSessionSeed;
use crate::contract::session::{
    OwnRevocationInterleavedChange, SessionExpirySeed, SessionLineageSeed, SessionNoticeTargetSeed,
    SessionPausedTouch, SessionPresentedSeed, SessionReauthRecordReadBack, SessionRecordFailure,
    SessionRecoveryScopeSeed, SessionRevocationReadBack, SessionRotationFixture, SessionSeed,
    SessionStateReadBack, SessionValueHashSource,
};
use crate::contract::token::agent_reuse::injection::AgentReuseInterrupted;
use crate::contract::token::agent_reuse::{AgentLineageSeed, AgentReuseReadBack};
use crate::contract::token::exchange_lineage::notice::ExchangeNoticeReadBack;
use crate::contract::token::session_validity::SessionOwnedRefreshSeed;
use crate::contract::token::{RefreshInterruptedRotate, RefreshReuseReadBack, RefreshSeed};
use crate::contract::type_roundtrip::TypeRoundTrip;
use crate::contract::{
    audit, auth_code, auth_event_sink, clock, credential, device_request, enrollment, external,
    host_authorizer, identity_link, invitation, issuance, issuance_transfer, ledger_application,
    ledger_backed, ledger_effects, ledger_identity, ledger_invitations, ledger_raw_records,
    ledger_settlement, outbound_http, pending_authz, principal, principal_state, recovery_code,
    recovery_flow, revocation, rng, secret_provider, session, signing_key, token, tombstone_ledger,
    type_roundtrip, webauthn_state,
};
use crate::runner::{TableRun, run_cases};
use fandhe_auth_core::db_contract::{
    AuditCopyReconciler, AuditStore, AuthCodeStore, CredentialStore, DeviceRequestStore,
    EnrollmentStore, ExternalStore, IdentityLinkStore, InvitationStore, IssuanceStore,
    LedgerApplicationStore, PendingAuthzStore, PrincipalStore, RecoveryCodeStore,
    RecoveryFlowStore, RevocationStore, SessionStore, SigningKeyStore, TokenStore, TombstoneLedger,
    WebauthnStateStore,
};
use fandhe_auth_core::ports::Clock;

/// 表はあるがケースが 0 件で、入口が流さないもの（契約名、表の名前）。
///
/// これらの範囲は確かめていない。0 件を充足の根拠にしない（AUDB-6）。
pub const EMPTY_TABLES: &[(&str, &str)] = &[
    ("audit", "audit::cases"),
    ("plugin", "plugin::saml::saml_cases"),
    ("rate_limit", "rate_limit::cases"),
    ("revocation", "revocation::cases"),
    ("session", "session::cases"),
    ("token", "token::cases"),
];

/// 1 つの契約の表を 1 つの実装に全部流した報告。この module の入口だけが作る（欄は非公開）。
///
/// ```compile_fail
/// use fandhe_auth_db_tests::suite::Report;
/// let r = Report { contract: "external", implementation: "a", tables: Vec::new() };
/// ```
///
/// 型の参照だけなら通る（上の失敗が欄の非公開によることの対照）。
///
/// ```
/// use fandhe_auth_db_tests::suite::Report;
/// let r: Option<Report> = None;
/// ```
#[must_use = "read the counts or call assert_clean"]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    contract: &'static str,
    implementation: &'static str,
    tables: Vec<(&'static str, TableRun)>,
}

impl Report {
    /// 契約の名前。
    pub fn contract(&self) -> &'static str {
        self.contract
    }

    /// 呼び出し側が渡した実装の表示名。
    pub fn implementation(&self) -> &'static str {
        self.implementation
    }

    /// 表の名前と実行結果の組。
    pub fn tables(&self) -> &[(&'static str, TableRun)] {
        &self.tables
    }

    /// 全ての表で流したケースの件数。
    pub fn executed(&self) -> usize {
        self.tables.iter().map(|(_, run)| run.executed()).sum()
    }

    /// 全ての表の不合格の件数。
    pub fn failed(&self) -> usize {
        self.tables.iter().map(|(_, run)| run.failed()).sum()
    }

    /// 不合格か実測なしなら試験を失敗させる。合格を表す値は返さない（AUDB-6）。
    ///
    /// # Panics
    ///
    /// 表が 0、どれかの表の実行が 0 件、不合格が 1 件以上、のどれか。
    pub fn assert_clean(&self) {
        if let Some(problem) = self.problem() {
            panic!("{problem}");
        }
    }

    /// [`Report::assert_clean`] が失敗させる理由。合格なら `None`。
    fn problem(&self) -> Option<String> {
        let empty: Vec<&str> = self
            .tables
            .iter()
            .filter(|(_, run)| run.executed() == 0)
            .map(|(table, _)| *table)
            .collect();
        let failures: Vec<String> = self
            .tables
            .iter()
            .flat_map(|(table, run)| {
                run.outcomes().iter().filter_map(move |o| {
                    o.failure()
                        .map(|reason| format!("{table} {}: {reason}", o.id()))
                })
            })
            .collect();
        let clean = !self.tables.is_empty() && empty.is_empty() && failures.is_empty();
        (!clean).then(|| {
            format!(
                "contract {} failed for {}: tables={}, executed={}, failed={}, empty tables={:?}, failures={:#?}",
                self.contract,
                self.implementation,
                self.tables.len(),
                self.executed(),
                self.failed(),
                empty,
                failures,
            )
        })
    }
}

// 入口と `TABLES` を同じ宣言から作り、表の名前は関数の path から作る。
macro_rules! contracts {
    (listed [$($listed:expr),* $(,)?]
    $(
        fn $name:ident / $report:ident where [$($bound:tt)+] {
            $($head:ident $(:: $tail:ident)*),+ $(,)?
        }
    )+) => {
        $(
            #[doc = concat!("`", stringify!($name), "` のケースがある表を全て流し（[`EMPTY_TABLES`] は流さない）、件数を読める報告を返す。")]
            pub async fn $report<S>(implementation: &'static str, factory: impl Fn() -> S) -> Report
            where
                S: $($bound)+,
            {
                let mut tables = Vec::new();
                $(
                    let table = $head $(:: $tail)* ::<S>();
                    tables.push((
                        concat!(stringify!($head) $(, "::", stringify!($tail))*),
                        run_cases(implementation, &factory, &table).await,
                    ));
                )+
                Report {
                    contract: stringify!($name),
                    implementation,
                    tables,
                }
            }

            #[doc = concat!("`", stringify!($name), "` のケースがある表を全て流し（[`EMPTY_TABLES`] は流さない）、不合格か 0 件なら試験を失敗させる。")]
            ///
            /// # Panics
            ///
            /// [`Report::assert_clean`] の条件。
            pub async fn $name<S>(implementation: &'static str, factory: impl Fn() -> S)
            where
                S: $($bound)+,
            {
                $report(implementation, factory).await.assert_clean();
            }
        )+

        /// 入口が流す全ての表（契約名、表の名前）。
        pub const TABLES: &[(&str, &str)] = &[
            $($listed,)*
            $($(
                (stringify!($name), concat!(stringify!($head) $(, "::", stringify!($tail))*)),
            )+)+
        ];
    };
}

mod distinct_ledgers;
pub use distinct_ledgers::{distinct_ledgers, distinct_ledgers_report};

mod host_ports;
pub use host_ports::{HOST_PORTS, HOST_PORTS_WITHOUT_ENTRY, HostPortReports};

mod ledger;
pub use ledger::{LedgerCandidateReport, ledger_candidate, ledger_candidate_report};

mod pairwise_id;
pub use pairwise_id::{pairwise_id, pairwise_id_report};

mod pending_seal;
pub use crate::contract::pending_seal_port::PendingSealEnvironment;
#[cfg(test)]
pub(crate) use pending_seal::pending_seal_report;
pub use pending_seal::{PendingSealReport, pending_seal_port, pending_seal_port_report};

mod pending_start;
pub use crate::contract::pending_start_store::ExpiredRowDeletion;
pub use pending_start::{
    PendingStartFaultReport, PendingStartStoreReport, pending_start_store,
    pending_start_store_faults, pending_start_store_faults_report, pending_start_store_report,
};
#[cfg(test)]
pub(crate) use pending_start::{pending_fault_report, pending_report};

mod port_duty;
pub use crate::contract::attempt_limit::{AttemptFault, AttemptLimitEnvironment, AttemptReach};
pub use crate::contract::client_port::ProviderReply;
pub use crate::contract::jwks_fetch::JwksFetchUnderTest;
pub use crate::contract::refresh_request::RefreshRequestEnvironment;
pub use crate::contract::refresh_revocation::RefreshRevocationEnvironment;
pub use port_duty::{
    DutyVerdict, PortDutyReport, attempt_limit, attempt_limit_report, jwks_fetch,
    jwks_fetch_report, refresh_request, refresh_request_report, refresh_revocation,
    refresh_revocation_report,
};

mod plugin;
pub use plugin::{PluginReport, plugin, plugin_report};

mod session_token_store;
pub use crate::contract::session_token_store::{UnconfirmedReason, Verdict};
pub use session_token_store::{
    SessionTokenStoreReport, session_late_commit_store, session_late_commit_store_report,
    session_logout_store, session_logout_store_report, session_token_store,
    session_token_store_interleaved, session_token_store_interleaved_report,
    session_token_store_report,
};
#[cfg(test)]
pub(crate) use session_token_store::{
    empty_report, interleaved_report, late_report, logout_report, store_report,
};

contracts! {
    listed [
        ("tombstone_ledger", "tombstone_ledger::distinct::cases"),
        ("pairwise_id", "pairwise_id::cases"),
        ("pairwise_id", "pairwise_id::tamper::tamper_cases"),
        ("pairwise_id", "pairwise_id::use_order::use_order_cases"),
        ("plugin", "plugin::common::common_cases"),
        ("plugin", "plugin::oauth::oauth_cases"),
        ("plugin", "plugin::oidc::oidc_cases"),
    ]

    fn audit / audit_report where [
        AuditStore + AuditReadBack + AuditTamperProbe + AuditBusinessUnit + AuditBusinessReadBack
            + AuditCopyReconciler + AuditCopyTamperProbe
    ] {
        audit::append_cases,
        audit::sector_kinds_cases,
        audit::append_only_cases,
        audit::failure_cases,
        audit::copy::copy_cases,
    }

    fn auth_code / auth_code_report where [
        AuthCodeStore + SessionStore + SessionExpirySeed + AuthCodeIssuedReadBack
            + AuthCodePausedExchange + AuthCodeRecordReadBack + AuthCodeInterruptedExchange
            + SessionValueHashSource + SessionRecoveryScopeSeed
    ] {
        auth_code::cases,
        auth_code::session_validity_cases,
        auth_code::binding_mismatch_cases,
        auth_code::grant_reflection_cases,
        auth_code::injection::injection_cases,
        auth_code::rejection_cases,
        auth_code::session_scope_cases,
    }

    fn auth_event_sink / auth_event_sink_report where [AuthEventSinkProbe] {
        auth_event_sink::cases,
    }

    fn clock / clock_report where [Clock] {
        clock::cases,
    }

    fn credential / credential_report where [
        CredentialStore + WebauthnStateStore + RevocationStore + CredentialLifecycleSeed
            + CredentialLifecycleWriteWatch + SessionStore + SessionValueHashSource
            + EnrollmentStore + EnrollmentSeed + CredentialInterleavedAddition
            + CredentialInterleavedRevocation + SessionRecoveryScopeSeed
    ] {
        credential::cases,
        credential::additional::additional_cases,
        credential::counter_race::counter_race_cases,
        credential::delete_condition::delete_condition_cases,
        credential::deleted_login::deleted_login_cases,
        credential::lifecycle::lifecycle_cases,
    }

    fn device_request / device_request_report where [DeviceRequestStore] {
        device_request::cases,
        device_request::user_code_cases,
    }

    fn enrollment / enrollment_report where [
        GrantStore + EnrollmentStore + CredentialStore + RevocationStore + EnrollmentSeed
            + FirstPasskeyGrantInterrupted + ActingSessionSeed
    ] {
        enrollment::cases,
        enrollment::grant::grant_cases,
        enrollment::grant::injection::grant_injection_cases,
    }

    fn external / external_report where [ExternalStore] {
        external::cases,
    }

    fn host_authorizer / host_authorizer_report where [HostAuthorizerProbe] {
        host_authorizer::cases,
    }

    fn identity_link / identity_link_report where [
        IdentityLinkStore + IdentityLinkInterrupted + IdentityLinkReadBack
            + IdentityLinkConditionSeed + IdentityLinkPasskeyRevocationSeed
    ] {
        identity_link::cases,
        identity_link::boundary::boundary_cases,
        identity_link::boundary::unlink_boundary_cases,
        identity_link::summary::summary_cases,
        identity_link::unlink::unlink_cases,
        identity_link::unlink::unlink_revoked_passkey_cases,
    }

    fn invitation / invitation_report where [
        InvitationStore + InvitationSeed + InvitationContactSeed + InvitationInterruptedRedeem
            + InvitationReadBack + ReinvitationSeed + InvitationIssueReadBack + InvitationInterruptedIssue
            + InvitationInterleavedRevocation + SessionStore + SessionValueHashSource
            + SessionRecoveryScopeSeed
            + PrincipalStore + PrincipalSeed + PrincipalProfileReadBack
            + InvitationIssuerSeed + InvitationIssuerChange + InvitationInterleavedIssuerChange
            + InvitationWithoutIssuerSeed + InvitationInterleavedInvitationRevocation
            + InvitationInterruptedInvitationRevocation + ReinvitationIssueReadBack
            + ReinvitationInterruptedIssue + ReinvitationInterleaved + ReinvitationWithoutIssuerSeed
    ] {
        invitation::cases,
        invitation::issue::issue_cases,
        invitation::issue::issue_contact_cases,
        invitation::issue::issue_role_cases,
        invitation::reinvitation_cases,
        invitation::replay::replay_cases,
        invitation::lookup::lookup_cases,
        invitation::issuer::issuer_cases,
        invitation::revoke::revoke_cases,
        invitation::reinvite::reinvite_cases,
    }

    fn issuance / issuance_report where [IssuanceStore + RevocationStore + IssuanceStopSeed] {
        issuance::cases,
        issuance::stop_race_cases,
    }

    fn issuance_transfer / issuance_transfer_report where [IssuanceTransferProbe] {
        issuance_transfer::cases,
    }

    fn ledger_application / ledger_application_report where [
        TombstoneLedger + LedgerApplicationStore
    ] {
        ledger_application::cases,
    }

    fn ledger_backed / ledger_backed_report where [
        TombstoneLedger + LedgerApplicationStore + RevocationStore + RecoveryFlowStore
            + RecoveryFlowSeed + RecoveryFlowReadBack + RecoveryFlowInterruptedComplete
            + PrincipalInterruptedRevoke + TokenStore + SessionOwnedRefreshSeed
            + AgentLineageSeed + RefreshReuseReadBack + SessionRevocationMarkSeed + AgentRevocationMarkSeed + LedgerIdUnreadableSeed
            + RefreshLineageNoticeReadBack + LedgerEffectReadBack
            + ledger_backed::UnusableSessionSeed
            + CredentialDeleteSessionTimesReadBack
    ] {
        ledger_backed::cases,
        ledger_backed::effects::effect_cases,
        ledger_backed::lineages::lineage_cases,
    }

    fn ledger_effects / ledger_effects_report where [
        TombstoneLedger + LedgerApplicationStore + LedgerEffectSeed + LedgerEffectReadBack
    ] {
        ledger_effects::cases,
    }

    fn ledger_identity / ledger_identity_report where [
        TombstoneLedger + LedgerApplicationStore + LedgerEffectSeed + LedgerEffectReadBack
    ] {
        ledger_identity::cases,
    }

    fn principal_state / principal_state_report where [PrincipalStateContract] {
        principal_state::cases,
    }

    fn ledger_invitations / ledger_invitations_report where [
        TombstoneLedger + LedgerApplicationStore + InvitationStore + LedgerInvitationSeed
    ] {
        ledger_invitations::cases,
    }

    fn ledger_raw_records / ledger_raw_records_report where [
        TombstoneLedger + LedgerApplicationStore + LedgerRawAppend
    ] {
        ledger_raw_records::cases,
    }

    fn ledger_settlement / ledger_settlement_report where [
        TombstoneLedger + LedgerApplicationStore + LedgerSettlementReadBack
            + LedgerSettlementRecordFailure
    ] {
        ledger_settlement::cases,
    }

    fn outbound_http / outbound_http_report where [OutboundHttpProbe] {
        outbound_http::cases,
    }

    fn pending_authz / pending_authz_report where [PendingAuthzStore] {
        pending_authz::cases,
    }

    fn principal / principal_report where [
        PrincipalStore + PrincipalSeed + PrincipalContactProbe + PrincipalProfileReadBack
            + PrincipalWriteInterrupted
    ] {
        principal::cases,
        principal::profile::profile_cases,
    }

    fn recovery_code / recovery_code_report where [
        RecoveryCodeStore + RecoveryCodeSeed + RecoveryCodeDelayedConsume
            + SessionStore + SessionValueHashSource + RecoveryCodeRecordReadBack
            + RecoveryCodeInterleavedReissue
            + SessionRecoveryScopeSeed
    ] {
        recovery_code::cases,
        recovery_code::reissue_cases,
        recovery_code::reissue_condition_cases,
        recovery_code::rejection_cases,
    }

    fn recovery_flow / recovery_flow_report where [
        RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowInterruptedComplete
            + RecoveryFlowInterruptedStart + RecoveryFlowReadBack + RecoveryFlowUnscopedSessionSeed
            + SessionStore + RecoveryCodeStore + RecoveryFlowInterleavedStart
            + RecoveryFlowReissueControl
    ] {
        recovery_flow::cases,
        recovery_flow::rejection_cases,
        recovery_flow::race_cases,
        recovery_flow::session_condition_cases,
        recovery_flow::unscoped_session_cases,
        recovery_flow::started_session_scope_cases,
        recovery_flow::start_cases,
        recovery_flow::start_race_cases,
        recovery_flow::reissue_revocation_cases,
        recovery_flow::reissue_held_revocation_cases,
    }

    fn revocation / revocation_report where [
        RevocationStore + OutboxNoticeSeed + PrincipalScopeSeed + PrincipalScopeReadBack
            + PrincipalNoticeSeed + PrincipalNoticeReadBack + CredentialDeleteReadBack
            + CredentialDeleteSessionTimesReadBack
            + PrincipalInterruptedRevoke + RevocationNoticeSeed + RevocationInterruptedRevoke
            + RevocationNoticeReadBack
    ] {
        revocation::outbox_lease_cases,
        revocation::credential_delete::credential_delete_cases,
        revocation::notice::notice_cases,
        revocation::principal_injection::principal_injection_cases,
        revocation::principal_notice::principal_notice_cases,
        revocation::principal_notice_only::principal_notice_only_cases,
        revocation::principal_scope::principal_scope_cases,
    }

    fn rng / rng_report where [RngProbe] {
        rng::cases,
    }

    fn secret_provider / secret_provider_report where [SecretProviderProbe] {
        secret_provider::cases,
    }

    fn session / session_report where [
        SessionRotationFixture + SessionStore + SessionSeed + SessionLineageSeed
            + SessionPresentedSeed + SessionExpirySeed + SessionPausedTouch
            + SessionValueHashSource + SessionStateReadBack + RevocationStore
            + SessionNoticeTargetSeed + SessionRevocationReadBack + SessionReauthRecordReadBack
            + SessionRecordFailure + OwnRevocationInterleavedChange
            + SessionRecoveryScopeSeed
    ] {
        session::connection_revocation_cases,
        session::lineage_revocation_cases,
        session::connection_revocation_record_cases,
        session::revoked_authentication_cases,
        session::insertion_cases,
        session::session_lifetime_cases,
        session::revocation_race_cases,
        session::reauthentication_cases,
        session::session_list_cases,
        session::own_session_revocation_cases,
        session::own_session_revocation_effect_cases,
        session::session_renewal_cases,
        session::session_renewal_count_cases,
        session::session_renewal_notice_cases,
        session::session_renewal_record_cases,
        session::session_rotation_cases,
        session::session_times_cases,
        session::session_idle_cases,
        session::session_touch_cases,
        session::session_write_record_cases,
    }

    fn signing_key / signing_key_report where [SigningKeyStore] {
        signing_key::cases,
    }

    fn token / token_report where [
        TokenStore + RefreshSeed + RefreshReuseReadBack + RefreshInterruptedRotate
            + AgentLineageSeed + AgentReuseReadBack + AgentReuseInterrupted + SessionStore
            + SessionValueHashSource + SessionExpirySeed + SessionOwnedRefreshSeed
            + AuthCodeStore + AuthCodeIssuedReadBack + AuthCodeInterruptedExchange
            + SessionRecoveryScopeSeed + RevocationStore + CredentialStore + SessionSeed
            + ExchangeNoticeReadBack + RefreshLineageNoticeReadBack
            + RevocationInterruptedRevoke
    ] {
        token::rotation_cases,
        token::reuse_cases,
        token::lineage_revocation_cases,
        token::injection_cases,
        token::agent_reuse::agent_reuse_cases,
        token::agent_reuse::injection::agent_reuse_injection_cases,
        token::session_renewal::session_renewal_token_cases,
        token::session_validity::session_validity_cases,
        token::session_idle::session_idle_rotation_cases,
        token::session_idle::session_idle_exchange_cases,
        token::session_revoked_tokens::session_revoked_token_cases,
        token::session_scope::session_scope_cases,
        token::exchange_lineage::code_lineage_cases,
        token::client_binding::client_binding_cases,
        token::exchange_lineage::client_binding_exchange_cases,
        token::exchange_lineage::notice::exchange_notice_cases,
        token::client_binding::client_binding_agent_cases,
        token::revoked_reuse::revoked_reuse_cases,
        token::revoked_reuse::revoked_reuse_connection_cases,
        token::revoked_reuse::revoked_lineage_notice_cases,
        token::revoked_reuse::revoked_lineage_interrupted_cases,
        token::exchange_lineage::code_lineage_notice_cases,
    }

    fn tombstone_ledger / tombstone_ledger_report where [TombstoneLedger] {
        tombstone_ledger::cases,
    }

    fn type_roundtrip / type_roundtrip_report where [TypeRoundTrip + Sync] {
        type_roundtrip::cases,
    }

    fn webauthn_state / webauthn_state_report where [WebauthnStateStore] {
        webauthn_state::cases,
        webauthn_state::rejection_cases,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::Case;
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    struct Nothing;

    fn run(table: &[Case<Nothing>]) -> TableRun {
        let mut fut = std::pin::pin!(run_cases("a", || Nothing, table));
        match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("pending"),
        }
    }

    fn report(tables: Vec<(&'static str, TableRun)>) -> Report {
        Report {
            contract: "c",
            implementation: "a",
            tables,
        }
    }

    fn passing() -> TableRun {
        run(&[Case {
            id: "c1",
            run: |_| Box::pin(async { Ok(()) }),
        }])
    }

    #[test]
    fn assert_clean_accepts_only_executed_and_passing_tables() {
        report(vec![("t", passing())]).assert_clean();
    }

    #[test]
    #[should_panic(expected = "tables=0")]
    fn assert_clean_rejects_no_table() {
        report(Vec::new()).assert_clean();
    }

    #[test]
    #[should_panic(expected = "empty tables=[\"empty\"]")]
    fn assert_clean_rejects_an_empty_table_beside_a_passing_one() {
        report(vec![("t", passing()), ("empty", run(&[]))]).assert_clean();
    }

    #[test]
    #[should_panic(expected = "t c1: reason")]
    fn assert_clean_rejects_a_failure() {
        let bad = run(&[Case {
            id: "c1",
            run: |_| Box::pin(async { Err("reason".to_string()) }),
        }]);
        report(vec![("t", bad)]).assert_clean();
    }
}
