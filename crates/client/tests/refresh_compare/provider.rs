//! RP から見た Provider の模擬と、RP が保存する「今の refresh」（AUDB-19）。
//! 値は連番の数値 ID で表す。更新の入口の試験に渡すときだけ、その 10 進を合成の秘密値にする（SECR-23〜SECR-27）。

use std::collections::HashSet;
use std::sync::Mutex;

use fandhe_auth_secret::SecretString;

use crate::frame::yield_once;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RefreshId(u64);

impl RefreshId {
    pub fn to_secret(self) -> SecretString {
        SecretString::new(self.0.to_string())
    }

    pub fn from_secret(secret: &SecretString) -> Self {
        RefreshId(secret.expose().parse().expect("synthetic refresh id"))
    }

    pub fn number(self) -> u64 {
        self.0
    }
}

/// 更新の結果。拒否の理由は一様で、区別を持たない。
#[derive(Debug, PartialEq, Eq)]
pub enum Exchange {
    Renewed { next: RefreshId },
    Rejected,
    Transient,
}

struct State {
    current: RefreshId,
    consumed: HashSet<RefreshId>,
    revoked: bool,
    next_id: u64,
    arrivals: usize,
    in_flight: usize,
    max_in_flight: usize,
    fail_next: bool,
    revoke_on_reuse: bool,
    /// 失効の要求で、消費済みの値でも系列を失効する。
    revoke_consumed: bool,
    revocations: usize,
}

/// 最初の提示だけ回転に成功し、消費済みの値の再提示で系列を失効する（AUDB-19）。
pub struct FakeProvider(Mutex<State>);

impl FakeProvider {
    pub fn new() -> Self {
        Self::build(true)
    }

    /// 陰性対照: 再提示を拒否するが系列を失効しない（AUDB-19 に反する形）。
    pub fn without_reuse_revocation() -> Self {
        Self::build(false)
    }

    /// 陰性対照: 失効の要求に消費済みの値を渡しても、系列を失効しない。
    pub fn without_consumed_revocation() -> Self {
        let provider = Self::new();
        provider.0.lock().expect("provider lock").revoke_consumed = false;
        provider
    }

    fn build(revoke_on_reuse: bool) -> Self {
        FakeProvider(Mutex::new(State {
            current: RefreshId(1),
            consumed: HashSet::new(),
            revoked: false,
            next_id: 2,
            arrivals: 0,
            in_flight: 0,
            max_in_flight: 0,
            fail_next: false,
            revoke_on_reuse,
            revoke_consumed: true,
            revocations: 0,
        }))
    }

    pub fn initial(&self) -> RefreshId {
        self.0.lock().expect("provider lock").current
    }

    /// 処理中を 1 回ずつ譲る。重なった提示が同時に処理中として数えられる。
    pub async fn exchange(&self, presented: RefreshId) -> Exchange {
        {
            let mut s = self.0.lock().expect("provider lock");
            s.arrivals += 1;
            s.in_flight += 1;
            s.max_in_flight = s.max_in_flight.max(s.in_flight);
        }
        yield_once().await;
        let mut s = self.0.lock().expect("provider lock");
        s.in_flight -= 1;
        if std::mem::take(&mut s.fail_next) {
            return Exchange::Transient;
        }
        if s.revoked {
            return Exchange::Rejected;
        }
        if presented == s.current {
            let next = RefreshId(s.next_id);
            s.next_id += 1;
            let old = std::mem::replace(&mut s.current, next);
            s.consumed.insert(old);
            return Exchange::Renewed { next };
        }
        if s.revoke_on_reuse && s.consumed.contains(&presented) {
            s.revoked = true;
        }
        Exchange::Rejected
    }

    /// refresh の失効（RFC 7009）。今の値か消費済みの値なら系列を失効し、ほかは何も変えない。
    /// どちらも成功の扱いで、`arrivals` には数えない。
    pub fn revoke(&self, presented: RefreshId) {
        let mut s = self.0.lock().expect("provider lock");
        s.revocations += 1;
        if presented == s.current || (s.revoke_consumed && s.consumed.contains(&presented)) {
            s.revoked = true;
        }
    }

    /// 系列が失効されていないか（有効な refresh が残っているか）。
    pub fn is_live(&self) -> bool {
        !self.0.lock().expect("provider lock").revoked
    }

    pub fn revocations(&self) -> usize {
        self.0.lock().expect("provider lock").revocations
    }

    /// 次の提示を一時的な失敗にする（判定不能の経路の確認用）。
    pub fn fail_next_exchange(&self) {
        self.0.lock().expect("provider lock").fail_next = true;
    }

    /// 系列が生きていて、`refresh` が今の値であるか。
    pub fn is_valid(&self, refresh: RefreshId) -> bool {
        let s = self.0.lock().expect("provider lock");
        !s.revoked && s.current == refresh
    }

    pub fn arrivals(&self) -> usize {
        self.0.lock().expect("provider lock").arrivals
    }

    pub fn max_in_flight(&self) -> usize {
        self.0.lock().expect("provider lock").max_in_flight
    }
}

/// RP が保存するセッションの「今の refresh」。
pub struct SessionRecord(Mutex<RefreshId>);

impl SessionRecord {
    pub fn new(initial: RefreshId) -> Self {
        SessionRecord(Mutex::new(initial))
    }

    pub fn read(&self) -> RefreshId {
        *self.0.lock().expect("record lock")
    }

    pub fn write(&self, refresh: RefreshId) {
        *self.0.lock().expect("record lock") = refresh;
    }
}
