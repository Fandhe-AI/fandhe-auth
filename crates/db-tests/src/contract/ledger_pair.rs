//! 台帳の保存先と業務の DB の組（TASK-617 1/8。AUDB-68。名前は仮称）。
//!
//! 台帳の保存先の候補を差し替えて、同じ契約テストを流すための委譲だけの型。再試行・誤りの変換・記録の加工はしない。
//! 呼び出し側の義務:
//! - 1 つの候補の台帳と業務の DB は常に同じ組で使う。適用済みの番号は台帳ごとの値なので、業務の DB を候補の間で共有しない。
//! - ケースの間にほかの書き手を入れない。

use super::ledger_effects::{LedgerEffectReadBack, LedgerEffectSeed, LedgerPrincipalEffects};
use super::ledger_raw_records::LedgerRawAppend;
use super::ledger_settlement::{
    LedgerSettlementEntry, LedgerSettlementReadBack, LedgerSettlementRecordFailure,
};
use fandhe_auth_core::db_contract::{
    CredentialId, LedgerActor, LedgerApplicationStore, LedgerApplyError, LedgerChange,
    LedgerGapSettlement, LedgerHead, LedgerId, LedgerIdRegistration, LedgerPage,
    LedgerReapplyBatch, LedgerReapplyReport, LedgerReceipt, LedgerRecord, LedgerSeq,
    LedgerSeqMatch, LedgerTip, LedgerWriterId, NewLedgerEntry, PrincipalId, SigningKeyId,
    StoreError, TombstoneLedger,
};
use std::future::Future;
use std::num::NonZeroU32;

/// 台帳の保存先 `L` と業務の DB `A` の組。
pub struct LedgerPair<L, A> {
    ledger: L,
    application: A,
}

impl<L, A> LedgerPair<L, A> {
    /// 台帳の保存先と業務の DB を組にする。
    pub fn new(ledger: L, application: A) -> Self {
        Self {
            ledger,
            application,
        }
    }
}

/// 中身は出さない（ID・接続情報。SECR-11・SECR-23）。
impl<L, A> std::fmt::Debug for LedgerPair<L, A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LedgerPair")
    }
}

impl<L: TombstoneLedger, A: Send + Sync> TombstoneLedger for LedgerPair<L, A> {
    fn append_ledger_entry(
        &self,
        entry: &NewLedgerEntry,
    ) -> impl Future<Output = Result<LedgerReceipt, StoreError>> + Send {
        self.ledger.append_ledger_entry(entry)
    }

    fn ledger_head(&self) -> impl Future<Output = Result<LedgerHead, StoreError>> + Send {
        self.ledger.ledger_head()
    }

    fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> impl Future<Output = Result<LedgerPage, StoreError>> + Send {
        self.ledger.read_ledger_records_after(after, limit)
    }
}

// 試験専用の口。台帳の側へ渡す。
impl<L: LedgerRawAppend, A: Send + Sync> LedgerRawAppend for LedgerPair<L, A> {
    fn append_raw_ledger_record(
        &self,
        change: &LedgerChange,
        actor: Option<&LedgerActor>,
        at_ms: i64,
        writer: Option<LedgerWriterId>,
    ) -> impl Future<Output = Result<LedgerSeq, StoreError>> + Send {
        self.ledger
            .append_raw_ledger_record(change, actor, at_ms, writer)
    }
}

impl<L: Send + Sync, A: LedgerApplicationStore> LedgerApplicationStore for LedgerPair<L, A> {
    fn register_ledger_id(
        &self,
        id: LedgerId,
    ) -> impl Future<Output = Result<LedgerIdRegistration, StoreError>> + Send {
        self.application.register_ledger_id(id)
    }

    fn registered_ledger_id(
        &self,
    ) -> impl Future<Output = Result<Option<LedgerId>, StoreError>> + Send {
        self.application.registered_ledger_id()
    }

    fn applied_ledger_seq(
        &self,
    ) -> impl Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send {
        self.application.applied_ledger_seq()
    }

    fn reapply_ledger_records(
        &self,
        batch: &LedgerReapplyBatch,
    ) -> impl Future<Output = Result<LedgerReapplyReport, LedgerApplyError>> + Send {
        self.application.reapply_ledger_records(batch)
    }

    // 必須の操作（既定の実装は無い）。適用側の実装へ渡す。
    fn apply_ledger_mark(
        &self,
        mark: &LedgerRecord,
    ) -> impl Future<Output = Result<(), LedgerApplyError>> + Send {
        self.application.apply_ledger_mark(mark)
    }

    fn settle_ledger_gaps(
        &self,
        settlement: &LedgerGapSettlement,
    ) -> impl Future<Output = Result<(), LedgerApplyError>> + Send {
        self.application.settle_ledger_gaps(settlement)
    }

    fn confirmed_ledger_seq(
        &self,
    ) -> impl Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send {
        self.application.confirmed_ledger_seq()
    }

    fn advance_confirmed_ledger_seq(
        &self,
        tip: LedgerTip,
    ) -> impl Future<Output = Result<LedgerSeqMatch, StoreError>> + Send {
        self.application.advance_confirmed_ledger_seq(tip)
    }
}

// 試験専用の口。適用側へ渡す。
impl<L: Send + Sync, A: LedgerEffectSeed> LedgerEffectSeed for LedgerPair<L, A> {
    fn seed_active_principal(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.application.seed_active_principal(principal)
    }

    fn seed_active_credential(
        &self,
        owner: &PrincipalId,
        credential: &CredentialId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.application.seed_active_credential(owner, credential)
    }

    fn seed_unretired_signing_key(
        &self,
        kid: &SigningKeyId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.application.seed_unretired_signing_key(kid)
    }
}

impl<L: Send + Sync, A: LedgerEffectReadBack> LedgerEffectReadBack for LedgerPair<L, A> {
    fn read_ledger_principal_effects(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<LedgerPrincipalEffects, StoreError>> + Send {
        self.application.read_ledger_principal_effects(principal)
    }

    fn read_ledger_credential_revoked_at(
        &self,
        credential: &CredentialId,
    ) -> impl Future<Output = Result<Option<i64>, StoreError>> + Send {
        self.application
            .read_ledger_credential_revoked_at(credential)
    }

    fn read_ledger_signing_key_retired_at(
        &self,
        kid: &SigningKeyId,
    ) -> impl Future<Output = Result<Option<i64>, StoreError>> + Send {
        self.application.read_ledger_signing_key_retired_at(kid)
    }
}

impl<L: Send + Sync, A: LedgerSettlementReadBack> LedgerSettlementReadBack for LedgerPair<L, A> {
    fn read_ledger_settlements(
        &self,
    ) -> impl Future<Output = Result<Vec<LedgerSettlementEntry>, StoreError>> + Send {
        self.application.read_ledger_settlements()
    }
}

impl<L: Send + Sync, A: LedgerSettlementRecordFailure> LedgerSettlementRecordFailure
    for LedgerPair<L, A>
{
    fn settle_ledger_gaps_failing_record(
        &self,
        settlement: &LedgerGapSettlement,
    ) -> impl Future<Output = Result<(), LedgerApplyError>> + Send {
        self.application
            .settle_ledger_gaps_failing_record(settlement)
    }
}
