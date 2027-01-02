//! 認証 DB の契約の PostgreSQL 参照実装（試験専用。credential 登録は TASK-587 2/4〔AUDB-8〕、デバイスコードは TASK-591 2/4〔AUDB-13〕）。
//!
//! 本番のビルドには含めない。本番の DB 実装と migration は組込み先の担当で、ここでは作らない
//! （DPOL-38・LIB-14）。名前・置き場は仮称で、人の確認待ち。
//! WebAuthn の state の参照実装（TASK-588 2/4。AUDB-9）と、復旧コードの 1 コード 1 行の保存と消費（TASK-590 2/4。AUDB-12）、招待の消費・本人作成・初回 credential 登録（TASK-592 2/4。AUDB-14）も同じ crate に置く。
//! 冪等な発行（TASK-604 2/6。AUDB-28）と署名鍵（TASK-600 2/6。AUDB-24）の参照実装も同じ crate に置く。
//! `53300` の間隔を空けた再接続も同じ crate に置く（TASK-605 6/8。AUDB-31・AUDB-32。移管済み。既定値は TASK-605 7/8 の値）。
//! 発行の記録が保存先に届いてから成功を返す参照実装も同じ crate に置く（TASK-483 2/6。AAUD-11。検討中のまま）。
//! outbox の貸出の参照実装も同じ crate に置く（TASK-599 2/8。AUDB-22）。
//! 監査の追記の参照実装も同じ crate に置く（TASK-611 2/4。AUDB-50）。契約テストは #846、更新・削除の拒否は #847。
//! 認証セッションの延長・失効の参照実装も同じ crate に置く（TASK-598 2/4。AUDB-21）。
//! セッションの値から 1 回で引く参照実装も同じ crate に置く（TASK-625 2/6。AUDB-59）。
//! セッションの入れ替え（旧い行の失効・通知と新しい行の保存）の参照実装も同じ crate に置く（TASK-218。SESS-10・AUDB-62）。
//! 認可コードの発行の参照実装も同じ crate に置く（TASK-589 2/8。AUDB-10・AUDB-11）。交換・発行物の保存・再提示の失効・契約テストは実装済みで、結果は `docs/records/task-589-auth-code.md` にある。交換は同じトランザクションで refresh の系列を始め、再提示は系列も失効させる（TASK-594。通知の宛先と内容は未充足）。
//! refresh の回転の参照実装も同じ crate に置く（TASK-594 2/6。AUDB-17）。再利用の検知・系列の失効・失効の通知の記録（#780）と失敗の注入（3/6）は実装済み。再利用で持ち主の登録も同じトランザクションで失効する（TASK-622 2/6。AUDB-55）。ロックは登録の行、系列の順にそろえた（3/6）。通知の宛先と内容は未充足。
//! 追加した操作（復旧コードの所有者・失効・再発行、再招待、登録の冪等、再認証・スコープ、連絡先・role）の参照実装も同じ crate に置く（TASK-610 5/8。AUDB-49。検討中のまま）。契約テストは #840・#841、一連の流れの結果は `docs/records/task-610-profile-ops.md`（#842）。
//! 復旧の開始と完了の参照実装も同じ crate に置く（TASK-621 2/6。AUDB-54。検討中のまま）。
//! 認可要求の保留の参照実装も同じ crate に置く（TASK-609 3/8。AUDB-48）。
//! 再試行の扱いの分類も同じ crate に置く（TASK-605 1/8。AUDB-29。値は持たない）。
//! 上限つきで最初から再試行するループも同じ crate に置く（TASK-605 2/8。AUDB-29。既定値は TASK-605 7/8 の値）。
//! 外部ログインの進行中の状態の参照実装も同じ crate に置く（TASK-793 4/6。AUDB-73。core の trait にはまだつないでいない）。
//! 本人の登録状態の参照実装も同じ crate に置く（TASK-758 2/6。AUDB-79。credential を保存する文と同じ文で更新する）。
//! pairwise の `sub`・`sid` の保存の表と参照実装も同じ crate に置く（TASK-707 2/8・3/8。AUDB-72。
//! 6 通りの契約テストは `tests/pairwise_id_contract_pg.rs`・`tests/pairwise_id_multiprocess_pg.rs`）。
//! 墓標の台帳の参照実装（専用の関数の 1 文で採番して追記する）も同じ crate に置く（TASK-616 4/8。AUDB-68。検討中のまま）。
//! 台帳の適用済みの番号の記録と再適用の参照実装も同じ crate に置く（TASK-616 5/8。AUDB-68。検討中のまま）。
//! この実装の合格は組込み先の実装の合格に数えず、AUDB-8・AUDB-9・AUDB-10・AUDB-11・AUDB-12・AUDB-13・AUDB-14・AUDB-17・AUDB-18・AUDB-21・AUDB-22・AUDB-24・AUDB-28・AUDB-29・AUDB-48・AUDB-49・AUDB-50・AUDB-54・AUDB-55・AUDB-59・AUDB-68・AUDB-72・AUDB-73・AUDB-79 の確定にもならない（ACPT-7）。

#![forbid(unsafe_code)]

mod audit;
mod auth_code;
mod credential;
mod device_request;
mod enrollment;
mod flow_state;
mod invitation;
mod issuance;
mod issuance_transfer;
mod ledger_application;
mod pairwise_id;
mod pending_authz;
mod principal;
mod principal_state;
mod recovery_code;
mod recovery_flow;
mod reinvitation;
mod retry;
mod retry_class;
mod revocation;
mod session;
mod signing_key;
mod token;
mod tombstone_ledger;
mod webauthn_state;

pub use audit::{PgAuditStore, install_audit_schema};
#[cfg(feature = "fault-injection")]
pub use auth_code::AuthCodeFault;
pub use auth_code::{PgAuthCodeStore, install_auth_code_schema};
pub use credential::{PgCredentialStore, install_schema};
pub use device_request::{PgDeviceRequestStore, install_device_request_schema};
pub use enrollment::PgEnrollmentStore;
pub use flow_state::{
    PgConsumeOutcome, PgFlowKey, PgFlowPayload, PgFlowStateStore, PgFlowStoreError, PgPutOutcome,
    install_flow_state_schema,
};
#[cfg(feature = "fault-injection")]
pub use invitation::InvitationFault;
pub use invitation::{PgInvitationStore, install_invitation_schema};
pub use issuance::{PgIssuanceStore, install_issuance_schema};
pub use issuance_transfer::{
    IssuanceRecordCopy, IssuanceRecordSink, IssuanceRoute, IssuanceSinkError, PgTransferredIssuance,
};
pub use ledger_application::{PgLedgerApplicationStore, install_ledger_application_schema};
pub use pairwise_id::{PgPairwiseIdStore, install_pairwise_id_schema};
pub use pending_authz::{PgPendingAuthzStore, install_pending_authz_schema};
#[cfg(feature = "fault-injection")]
pub use principal::PrincipalFault;
pub use principal::{PgPrincipalStore, install_principal_schema};
pub use principal_state::PgPrincipalStateStore;
#[cfg(feature = "fault-injection")]
pub use recovery_code::ReissueFault;
pub use recovery_code::{
    PgRecoveryCodeStore, consume_recovery_code_in, install_recovery_code_schema,
};
pub use recovery_flow::{PgRecoveryFlowStore, install_recovery_flow_schema};
#[cfg(feature = "fault-injection")]
pub use recovery_flow::{RecoveryFault, RecoveryStartFault};
pub use retry::{
    AttemptError, ReconnectPolicy, ReconnectRun, RetryPolicy, RetryRun, TxIsolation,
    connect_with_backoff, run_from_start, run_tx_from_start, run_tx_reconnecting,
};
pub use retry_class::{RetryClass, reclassify_aborted, retry_class};
#[cfg(feature = "fault-injection")]
pub use revocation::RevocationFault;
pub use revocation::{PgRevocationStore, install_revocation_schema};
#[cfg(feature = "fault-injection")]
pub use session::SessionRotationFault;
pub use session::{PgSessionStore, install_session_schema};
pub use signing_key::{PgSigningKeyStore, install_signing_key_schema};
pub use token::{PgTokenStore, install_token_schema};
#[cfg(feature = "fault-injection")]
pub use token::{RefreshFault, ReuseFault};
pub use tombstone_ledger::{PgTombstoneLedger, install_tombstone_ledger_schema};
pub use webauthn_state::{PgWebauthnStateStore, install_webauthn_state_schema};

#[cfg(test)]
mod test_util {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};

    /// 単体試験用のランダムな秘密値（SECR-23）。
    pub(crate) fn rand_secret() -> String {
        (0..4)
            .map(|_| format!("{:016x}", RandomState::new().build_hasher().finish()))
            .collect()
    }
}

/// DDL の関数の実行権限の検査（AUDB-80。TASK-797）。
#[cfg(test)]
mod ddl_function_privilege;

/// DDL の時刻の列の型の検査（AUDB-36・ADB-21。TASK-593 7/8）。Docker 不要で、`make test` で常に流れる。
/// 発見的な走査で、PostgreSQL のカタログでの実測は `tests/type_roundtrip_pg.rs`。どちらも組込み先の実装の合格・AUDB-36 の確定に数えない（ACPT-7）。
#[cfg(test)]
mod ddl_time_columns {
    use super::*;

    // DDL の定数を足すたびにこの一覧へ足す（走査の対象から外れないようにする）。
    pub(crate) const ALL_DDL: &[&str] = &[
        audit::SCHEMA,
        auth_code::SCHEMA,
        auth_code::ISSUED_SCHEMA,
        auth_code::RECORDS_SCHEMA,
        credential::SCHEMA,
        credential::HANDLES_SCHEMA,
        device_request::SCHEMA,
        device_request::USER_CODE_COLUMN_SCHEMA,
        device_request::USER_CODE_INDEX_SCHEMA,
        enrollment::SCHEMA,
        flow_state::SCHEMA,
        invitation::REINVITATIONS_SCHEMA,
        invitation::ATTEMPTS_SCHEMA,
        invitation::INVITATIONS_SCHEMA,
        invitation::ISSUER_LOSS_SCHEMA,
        invitation::PRINCIPALS_SCHEMA,
        invitation::CHANGE_RECORDS_SCHEMA,
        issuance::SCHEMA,
        issuance::RECORD_SCHEMA,
        ledger_application::STATE_SCHEMA,
        ledger_application::APPLIED_SCHEMA,
        ledger_application::PRINCIPAL_SCHEMA,
        ledger_application::CONNECTION_SCHEMA,
        ledger_application::SIGNING_KEY_SCHEMA,
        ledger_application::SETTLEMENT_SCHEMA,
        pairwise_id::SUBS_SCHEMA,
        pairwise_id::SIDS_SCHEMA,
        pending_authz::SCHEMA,
        principal::CONTACTS_SCHEMA,
        principal::ROLES_SCHEMA,
        recovery_code::SCHEMA,
        recovery_code::RECORDS_SCHEMA,
        revocation::OUTBOX_SCHEMA,
        revocation::SCHEMA_SESSION_CLIENTS,
        revocation::SCHEMA_SESSION_CLIENTS_KEY,
        revocation::SCHEMA_CREDENTIAL_REVOCATIONS,
        revocation::SCHEMA_AGENT_REGISTRATIONS,
        revocation::SCHEMA_CHANGE_RECORDS,
        revocation::SCHEMA_NOTICE_TARGETS,
        revocation::SCHEMA_LINEAGE_OWNERS,
        session::SCHEMA_SESSIONS,
        session::SCHEMA_RECORDS,
        session::SCHEMA_SESSION_PRINCIPALS,
        signing_key::SCHEMA,
        signing_key::ACTIVE_INDEX_SCHEMA,
        token::LINEAGES_SCHEMA,
        token::TOKENS_SCHEMA,
        token::RECORDS_SCHEMA,
        token::NOTICE_TARGETS_SCHEMA,
        tombstone_ledger::COUNTER_SCHEMA,
        tombstone_ledger::RECORDS_SCHEMA,
        tombstone_ledger::APPEND_SCHEMA,
        tombstone_ledger::IDENTITY_SCHEMA,
        webauthn_state::SCHEMA,
    ];

    const SQL_TYPES: &[&str] = &[
        "bigint", "integer", "int", "smallint", "text", "bytea", "boolean", "uuid", "numeric",
        "real", "varchar",
    ];

    fn tokens(s: &str) -> Vec<String> {
        s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .filter(|t| !t.is_empty())
            .map(str::to_ascii_lowercase)
            .collect()
    }

    fn is_time_column(name: &str) -> bool {
        name.ends_with("_ms") || name.ends_with("_at") || name.contains("_at_")
    }

    // `ALL_DDL` への足し忘れを落とす（AUDB-36）。
    // `src/` 直下で数えるのは、名前に `SCHEMA` を含み、1 行の中に `const`・`static`（`pub`・`pub(..)` 付きも）と
    // `&str`・`&'static str` の型を書いた宣言。型が次の行に折れた宣言・`static mut`・他の型・マクロが作る定数は数えない。
    #[test]
    fn all_ddl_lists_every_schema_const() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut declared = 0;
        for entry in std::fs::read_dir(src).expect("read src") {
            let path = entry.expect("entry").path();
            // 下の階層ができたら、走査を広げるまで落とす。
            let text = std::fs::read_to_string(path).expect("read source file");
            declared += text.lines().filter(|l| declares_schema(l)).count();
        }
        // 件数が合っても中身が入れ替わっていないように、各要素が DDL であることを見る。
        // 関数を足すときは `REVOKE` を作成と同じ定数に書く。複数の文になる定数は `sqlx::raw_sql` で流す
        // （台帳の適用はこの形。`sqlx::query` は 1 文だけ）。別の定数が要るときは人に確かめて許可を足す。
        for ddl in ALL_DDL {
            assert!(
                ddl.starts_with("CREATE ") || ddl.starts_with("ALTER "),
                "not a DDL in ALL_DDL"
            );
        }
        let distinct: std::collections::HashSet<_> = ALL_DDL.iter().collect();
        assert_eq!(distinct.len(), ALL_DDL.len(), "duplicate in ALL_DDL");
        assert_eq!(
            declared,
            ALL_DDL.len(),
            "schema consts missing from ALL_DDL"
        );
    }

    fn declares_schema(line: &str) -> bool {
        let mut decl = line.trim_start();
        if let Some(rest) = decl.strip_prefix("pub") {
            decl = match rest.strip_prefix('(') {
                Some(r) => r.split_once(") ").map_or("", |(_, d)| d),
                None => rest.trim_start(),
            };
        }
        decl.strip_prefix("const ")
            .or_else(|| decl.strip_prefix("static "))
            .and_then(|d| d.split_once(": "))
            .is_some_and(|(name, ty)| {
                name.contains("SCHEMA")
                    && (ty.starts_with("&str") || ty.starts_with("&'static str"))
            })
    }

    #[test]
    fn time_columns_are_bigint_and_no_timestamp_types() {
        assert!(ALL_DDL.len() >= 30, "ddl collected: {}", ALL_DDL.len());
        let mut time_columns = 0;
        for ddl in ALL_DDL {
            let t = tokens(ddl);
            for banned in [
                "timestamptz",
                "timestamp",
                "timetz",
                "date",
                "time",
                "interval",
            ] {
                assert!(!t.iter().any(|x| x == banned), "banned type {banned}");
            }
            for w in t.windows(2) {
                // 列の宣言（名前の直後が型の語）だけを見る。CHECK 内の参照は対象外。
                if is_time_column(&w[0]) && SQL_TYPES.contains(&w[1].as_str()) {
                    time_columns += 1;
                    assert_eq!(w[1], "bigint", "time column {} is not bigint", w[0]);
                }
            }
        }
        assert!(time_columns >= 20, "time columns found: {time_columns}");
    }
}
