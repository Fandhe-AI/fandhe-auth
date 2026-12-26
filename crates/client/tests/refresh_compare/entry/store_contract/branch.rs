//! 有効な記録か失効した記録の、片方でだけ誤る模擬（TASK-325 3/8）。正しい操作の後で、記録の 1 つの欄か
//! 戻り値を壊す。操作・枝・壊し方の組を機械的に全部作る。

use super::super::*;
use super::cases::RecordProbe;
use super::subject::{Guard, Subject};
use crate::shared::Peek;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Target {
    Begin,
    Store,
    Release,
    Revoke,
    Login,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Wrong {
    KeepGeneration,
    ExtraGeneration,
    KeepRefresh,
    OtherRefresh,
    KeepMark,
    FlipMark,
    KeepPresence,
    FlipPresence,
    /// 開始と保存の戻り値を取り違える。
    Return,
}

pub(super) const TARGETS: [Target; 5] = [
    Target::Begin,
    Target::Store,
    Target::Release,
    Target::Revoke,
    Target::Login,
];

pub(super) const WRONGS: [Wrong; 9] = [
    Wrong::KeepGeneration,
    Wrong::ExtraGeneration,
    Wrong::KeepRefresh,
    Wrong::OtherRefresh,
    Wrong::KeepMark,
    Wrong::FlipMark,
    Wrong::KeepPresence,
    Wrong::FlipPresence,
    Wrong::Return,
];

pub(super) struct Branch {
    inner: Subject,
    target: Target,
    /// 失効した記録への呼び出しでだけ誤る。
    revoked: bool,
    wrong: Wrong,
    /// 一度でも正しい向きと違う記録か戻り値にした（`fresh`・別の口と共有する）。
    changed: Arc<AtomicBool>,
}

impl Branch {
    pub(super) fn new(target: Target, revoked: bool, wrong: Wrong) -> Self {
        Branch {
            inner: Subject::new(None),
            target,
            revoked,
            wrong,
            changed: Arc::default(),
        }
    }

    pub(super) fn changed(&self) -> bool {
        self.changed.load(Ordering::SeqCst)
    }

    fn before(&self, key: u32) -> Peek {
        self.inner.record().peek(key)
    }

    /// この呼び出しが誤る対象なら記録を壊し、`true` を返す。
    fn skew(&self, target: Target, key: u32, before: Peek) -> bool {
        if target != self.target || before.present == self.revoked {
            return false;
        }
        let correct = self.inner.record().peek(key);
        let mut after = correct;
        match self.wrong {
            Wrong::KeepGeneration => after.generation = before.generation,
            Wrong::ExtraGeneration => after.generation += 1,
            Wrong::KeepRefresh => after.refresh = before.refresh,
            Wrong::OtherRefresh => after.refresh = RefreshId::from_secret(&secret(777)),
            Wrong::KeepMark => after.mark = before.mark,
            Wrong::FlipMark => after.mark = after.mark.xor(Some(99)),
            Wrong::KeepPresence => after.present = before.present,
            Wrong::FlipPresence => after.present = !after.present,
            Wrong::Return => {}
        }
        if after != correct || self.wrong == Wrong::Return {
            self.changed.store(true, Ordering::SeqCst);
        }
        self.inner.record().poke(key, after);
        true
    }
}

impl RecordProbe for Branch {
    fn revoke(&self, key: u32) {
        let before = self.before(key);
        self.inner.revoke(key);
        self.skew(Target::Revoke, key, before);
    }

    fn login_again(&self, key: u32) {
        let before = self.before(key);
        self.inner.login_again(key);
        self.skew(Target::Login, key, before);
    }

    fn pass_time(&self) {
        self.inner.pass_time();
    }

    fn second_instance(&self) -> Self {
        Branch {
            inner: self.inner.second_instance(),
            target: self.target,
            revoked: self.revoked,
            wrong: self.wrong,
            changed: Arc::clone(&self.changed),
        }
    }

    fn fresh(&self) -> Self {
        Branch {
            changed: Arc::clone(&self.changed),
            ..Branch::new(self.target, self.revoked, self.wrong)
        }
    }

    fn snapshot(&self, key: u32) -> (u64, u64, bool) {
        self.inner.snapshot(key)
    }
}

impl SessionLock<u32> for Branch {
    type Guard = Guard;
    type Error = MockError;

    fn generation(&self, key: &u32) -> impl Future<Output = Result<u64, MockError>> {
        self.inner.generation(key)
    }

    fn acquire(&self, key: &u32) -> impl Future<Output = Result<(Guard, u64), MockError>> {
        self.inner.acquire(key)
    }
}

impl SessionTokenStore<u32> for Branch {
    async fn begin_refresh(&self, key: &u32, observed: u64) -> Result<StoredRefresh, MockError> {
        let before = self.before(*key);
        let result = self.inner.begin_refresh(key, observed).await?;
        if !self.skew(Target::Begin, *key, before) || self.wrong != Wrong::Return {
            return Ok(result);
        }
        Ok(match result {
            StoredRefresh::Current { .. } => StoredRefresh::Unresolved,
            StoredRefresh::Unresolved => StoredRefresh::Current {
                refresh: before.refresh.to_secret(),
                mark: SendMark::new(99),
            },
            StoredRefresh::Missing => StoredRefresh::Superseded,
            _ => StoredRefresh::Missing,
        })
    }

    async fn release_mark(
        &self,
        key: &u32,
        observed: u64,
        mark: SendMark,
    ) -> Result<(), MockError> {
        let before = self.before(*key);
        self.inner.release_mark(key, observed, mark).await?;
        self.skew(Target::Release, *key, before);
        Ok(())
    }

    async fn store_renewed(
        &self,
        key: &u32,
        observed: u64,
        tokens: &RenewedTokens,
    ) -> Result<StoreRenewed, MockError> {
        let before = self.before(*key);
        let result = self.inner.store_renewed(key, observed, tokens).await?;
        if !self.skew(Target::Store, *key, before) || self.wrong != Wrong::Return {
            return Ok(result);
        }
        Ok(match result {
            StoreRenewed::Stored => StoreRenewed::Superseded,
            _ => StoreRenewed::Stored,
        })
    }
}
