//! 領域「台帳の再適用が本人・資格情報・鍵に残す状態」の契約テストの本体（TASK-617。AUDB-68・ORST-5・ORST-13）。
//!
//! - 状態は試験専用の口 [`LedgerEffectSeed`]・[`LedgerEffectReadBack`] で置いて読む。契約 trait の操作ではない。
//! - 期待は適用した記録から作る。失効・退役の時刻は対象の最初の記録の `at_ms` と等しく、渡し直しで変わらないことを見る
//!   （`D-2026-12-31-3` の (3)(r)）。番号の順に届かない記録では、どの記録の時刻かを固定しない（契約は未定）。
//! - 記録の無い対照の本人・資格情報・鍵が変わらないことを毎回見る。
//! - 前提はケースの間にほかの書き手が追記・再適用をしないこと。追記の操作を通さない記録の表より先に流す。
//! - 不合格の理由は段・種類・件数・番号だけで、ID を出さない（SECR-23）。
//!
//! 合格は AUDB-68・ORST-5 の確定にならない（ACPT-7）。ID・名前は仮称で人の確認待ち。

mod cases;
mod combos;
mod model;

pub(super) use model::retrying;

use crate::runner::Case;
use fandhe_auth_core::db_contract::{
    CredentialId, LedgerApplicationStore, LedgerSeq, PrincipalId, SigningKeyId, StoreError,
    TombstoneLedger,
};
use std::future::Future;

/// 台帳の再適用が本人に残す状態（仮称）。
/// non_exhaustive を付けない理由: 組込み先が読み返しで全ての列挙子を組み立てる。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerPrincipalState {
    /// 停止も削除もされていない。
    Active,
    /// 停止中。
    Suspended,
    /// 削除済み。
    Deleted,
}

/// 本人 1 件の読み返し（仮称）。
/// non_exhaustive を付けない理由: 組込み先が全ての欄を組み立てる。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedgerPrincipalEffects {
    /// 停止・削除の状態。
    pub state: LedgerPrincipalState,
    /// API Key・PAT のまとめての失効を効かせた記録の最大の番号（停止・削除を含む。`D-2026-12-23-4`）。
    pub api_keys_revoked_through: Option<LedgerSeq>,
    /// 連絡先の再確認が要るか。
    pub contact_needs_reconfirmation: bool,
}

/// 再適用の前の有効な対象を置く、試験専用の口（仮称）。既定の実装は置かない（HOST-23）。本番の型に実装しない。
///
/// 台帳の記録を適用した状態は書き換えない。ID は呼び出しごとに新しい。
pub trait LedgerEffectSeed: Send + Sync {
    /// 停止も削除もされていない本人を 1 件置く。
    fn seed_active_principal(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// `owner` が持つ、失効していない credential を 1 件置く。
    fn seed_active_credential(
        &self,
        owner: &PrincipalId,
        credential: &CredentialId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 退役していない署名鍵を 1 件置く。現用でなくてよい（複数件を置けること）。
    fn seed_unretired_signing_key(
        &self,
        kid: &SigningKeyId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 再適用の後の状態を読む、試験専用の口（仮称）。既定の実装は置かない（HOST-23）。本番の型に実装しない。
///
/// 認証・発行が拒否の条件に読むのと同じ保存値を返す。読めないときは `Err` を返し、有効に倒さない。
pub trait LedgerEffectReadBack: Send + Sync {
    /// 本人の状態。
    fn read_ledger_principal_effects(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<LedgerPrincipalEffects, StoreError>> + Send;

    /// credential の失効の時刻（UTC の Unix ミリ秒）。`None` は有効。
    fn read_ledger_credential_revoked_at(
        &self,
        credential: &CredentialId,
    ) -> impl Future<Output = Result<Option<i64>, StoreError>> + Send;

    /// 署名鍵の退役の時刻（UTC の Unix ミリ秒）。`None` は退役していない。
    fn read_ledger_signing_key_retired_at(
        &self,
        kid: &SigningKeyId,
    ) -> impl Future<Output = Result<Option<i64>, StoreError>> + Send;
}

/// 台帳の再適用が残す状態の契約のケース表。
pub fn cases<
    S: TombstoneLedger + LedgerApplicationStore + LedgerEffectSeed + LedgerEffectReadBack,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-68/reapply-applies-each-kind",
            run: cases::applies_each_kind::<S>,
        },
        Case {
            id: "ORST-5/reapply-follows-latest-state",
            run: cases::follows_latest_state::<S>,
        },
        Case {
            id: "AUDB-68/reapply-again-keeps-state",
            run: cases::again_keeps_state::<S>,
        },
        Case {
            id: "AUDB-68/concurrent-reapply-keeps-state",
            run: cases::concurrent_keeps_state::<S>,
        },
        Case {
            id: "ORST-5/older-record-arriving-late",
            run: cases::older_record_late::<S>,
        },
        // 不合格の形では番号が止まりうるので、表の最後に置く。
        Case {
            id: "ORST-13/skipped-record-keeps-state",
            run: cases::skipped_keeps_state::<S>,
        },
    ]
}
