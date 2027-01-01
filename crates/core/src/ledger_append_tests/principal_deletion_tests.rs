//! 本人の削除の判定の試験（`LIFE-49`）。台帳と保存先は〔モック〕で、充足や確定を示さない（`ACPT-7`・`CG-2`）。

use super::*;
use crate::db_contract::{
    ActingSessionCondition, PrincipalDeletion, PrincipalResumption, PrincipalState,
    PrincipalStateSnapshot, PrincipalStateStore, PrincipalSuspension,
};

/// 1 回目の読みは有効、2 回目からは `later` を返す保存先。
struct ChangingStates {
    later: PrincipalState,
    reads: Mutex<u32>,
    deletions: Mutex<u32>,
}

#[cfg(test)]
impl PrincipalStateStore for ChangingStates {
    async fn principal_state(
        &self,
        _: &PrincipalId,
    ) -> Result<Option<PrincipalStateSnapshot>, StoreError> {
        let mut reads = self.reads.lock().unwrap();
        *reads += 1;
        let state = match *reads {
            1 => PrincipalState::Active,
            _ => self.later,
        };
        Ok(Some(PrincipalStateSnapshot::new(state, None)))
    }

    async fn suspend_principal(&self, _: Recorded<PrincipalSuspension>) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn resume_principal(&self, _: Recorded<PrincipalResumption>) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn delete_principal(&self, _: Recorded<PrincipalDeletion>) -> Result<(), StoreError> {
        *self.deletions.lock().unwrap() += 1;
        Ok(())
    }
}

fn delete_own(later: PrincipalState) -> (Result<(), LedgerWriteError<EntranceRefusal>>, u32, u32) {
    let (ledger, marks) = (CountingLedger::default(), Marks::default());
    let world = World::new(&[], SessionScope::Standard);
    let states = ChangingStates {
        later,
        reads: Mutex::default(),
        deletions: Mutex::default(),
    };
    let write = LedgerWrite {
        ledger: &ledger,
        application: &marks,
        at_ms: 5,
        writer: writer(),
    };
    let acting = ActingSessionCondition::new(holder(), 5);
    let got = block_on(delete_principal_ledger_first(
        write,
        &world,
        &states,
        acting,
        principal(),
    ));
    let deletions = *states.deletions.lock().unwrap();
    (got, ledger.calls(), deletions)
}

// LIFE-49: 2 回の読みの間に停止された本人の削除は、表の「停止→削除」で通さない。
#[test]
fn life_49_a_principal_suspended_between_the_reads_cannot_delete_itself() {
    let refused = delete_own(PrincipalState::Suspended);
    assert_eq!(refused, (Err(REFUSED), 0, 0));
    // 陽性対照: 有効なままなら、台帳に 1 件書いて削除する。
    assert_eq!(delete_own(PrincipalState::Active), (Ok(()), 1, 1));
}
