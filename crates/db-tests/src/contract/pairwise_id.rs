//! 領域「pairwise の `sub`・`sid` の保存」の契約テストの本体（TASK-707 5/8。AUDB-72）。
//!
//! - 6 通り: (a) 同時の初回と (d) 保存済みに別の候補と (e) 別の組は別の行（[`cases`]）、
//!   (b) 複数プロセスの同時呼び出し（枠は [`race`]）、(c) 保存と使用の順（[`use_order`]）、(f) 更新・削除の拒否（[`tamper`]）。
//! - 系譜は認証セッションとエージェントの登録の両方を通す（[`PairwiseTarget`]）。
//! - 名前・置き場は仮称で人の確認待ち（ACPT-7）。`grant_suite` には結線しない。
//! - 鍵と値は試験の目印の文字列で、実在の値を置かない。失敗の理由は段の名前・番号・件数だけ（SECR-23〜27）。
//! - 合格は `AUDB-72` の確定にも組込み先の合格にも数えない（AUDB-6・ACPT-7）。

pub mod race;
pub mod tamper;
pub mod use_order;

use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AgentRegistrationId, ObtainOutcome, PairwiseIdStore, PairwiseSector, PairwiseSid,
    PairwiseSidKey, PairwiseSub, PairwiseSubKey, PrincipalId, SessionLineageId, SidClientId,
    SidLineage, StoreError,
};
use std::future::Future;

/// 同時の初回の並列の数（試験の値。AUDB-23）。
const PARALLEL: usize = 64;
/// 同時の初回の試行の回数（試験の値）。
const ATTEMPTS: usize = 100;
/// 保存済みの組に別の候補を渡す回数（試験の値）。
const REPEATS: usize = 10;
/// 固定の時刻（AUDB-16）。
const NOW: i64 = 1_000;

/// 試験専用の読み返し（仮称・観測専用）。既定の実装は置かない（HOST-23）。
///
/// - 返すのは組の行数だけ。値・鍵の一覧・逆引きは返さない（AAUD-42・CLM-41）。
/// - 実装する側は、書き込みとは別の接続で数える。未 commit の行を保存済みと数えないため。
pub trait PairwiseIdReadBack: Send + Sync {
    /// `sub` の組の行数。
    fn count_sub_rows(
        &self,
        key: &PairwiseSubKey,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// `sid` の組の行数。
    fn count_sid_rows(
        &self,
        key: &PairwiseSidKey,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;
}

/// 対象の種類（仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PairwiseTarget {
    /// 登録された sector の `sub`。
    SubRegistered,
    /// `client_id` を sector とみなす `sub`。
    SubClientIdDeemed,
    /// 認証セッションの系譜の `sid`。
    SidSession,
    /// エージェントの登録の系譜の `sid`。
    SidAgentRegistration,
}

impl PairwiseTarget {
    /// 対象の全て。
    pub const ALL: [Self; 4] = [
        Self::SubRegistered,
        Self::SubClientIdDeemed,
        Self::SidSession,
        Self::SidAgentRegistration,
    ];

    /// 短い ASCII の名前。
    pub const fn label(self) -> &'static str {
        match self {
            Self::SubRegistered => "sub-registered",
            Self::SubClientIdDeemed => "sub-deemed",
            Self::SidSession => "sid-session",
            Self::SidAgentRegistration => "sid-agent",
        }
    }

    /// [`Self::label`] の逆。
    pub fn from_label(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.label() == s)
    }

    /// 番号 `n` の組の鍵。同じ対象と番号は同じ組になる。
    pub fn key(self, n: u64) -> PairwiseKey {
        match self {
            Self::SubRegistered => sub_key(n, registered(n)),
            Self::SubClientIdDeemed => sub_key(n, deemed(n)),
            Self::SidSession | Self::SidAgentRegistration => self.sid_key_of(n, "client-a"),
        }
    }

    /// 系譜の対象の、`client_id` を指定した鍵。`sub` の対象では呼ばない。
    fn sid_key_of(self, n: u64, client: &str) -> PairwiseKey {
        let lineage = match self {
            Self::SidAgentRegistration => agent(n),
            _ => session(n),
        };
        sid_key(lineage, client)
    }
}

/// 2 つの表の組の鍵（仮称）。
///
/// non_exhaustive を付けない理由: 表は `sub` と `sid` の 2 つで、足すときは実装する側が気付けるようにする。
#[derive(Debug)]
pub enum PairwiseKey {
    /// `sub` の組。
    Sub(PairwiseSubKey),
    /// `sid` の組。
    Sid(PairwiseSidKey),
}

fn id_bytes(n: u64) -> Vec<u8> {
    let mut v = vec![0xD7; 8];
    v.extend_from_slice(&n.to_be_bytes());
    v
}

fn registered(n: u64) -> PairwiseSector {
    PairwiseSector::from_registered_sector(format!("sector-{n}.example")).expect("sector")
}

fn deemed(n: u64) -> PairwiseSector {
    PairwiseSector::client_id_deemed(format!("sector-{n}.example")).expect("sector")
}

fn session(n: u64) -> SidLineage {
    SidLineage::session(SessionLineageId::new(id_bytes(n)).expect("lineage"))
}

fn agent(n: u64) -> SidLineage {
    SidLineage::agent_registration(AgentRegistrationId::new(id_bytes(n)).expect("lineage"))
}

fn sub_key(principal: u64, sector: PairwiseSector) -> PairwiseKey {
    let principal = PrincipalId::new(id_bytes(principal)).expect("principal");
    PairwiseKey::Sub(PairwiseSubKey::new(principal, sector))
}

fn sid_key(lineage: SidLineage, client: &str) -> PairwiseKey {
    let client = SidClientId::new(client.to_owned()).expect("client");
    PairwiseKey::Sid(PairwiseSidKey::new(lineage, client))
}

/// 組に保存済みの値があればそれを、無ければ候補を保存して返す（`sub`・`sid` 共通の呼び方）。
async fn obtain<S: PairwiseIdStore>(
    store: &S,
    key: &PairwiseKey,
    candidate: String,
    at_ms: i64,
) -> Result<(String, ObtainOutcome), StoreError> {
    match key {
        PairwiseKey::Sub(key) => {
            let candidate = PairwiseSub::new(candidate).ok_or(StoreError::Unknown)?;
            let got = store.obtain_pairwise_sub(key, &candidate, at_ms).await?;
            Ok((got.sub().as_str().to_owned(), got.outcome()))
        }
        PairwiseKey::Sid(key) => {
            let candidate = PairwiseSid::new(candidate).ok_or(StoreError::Unknown)?;
            let got = store.obtain_pairwise_sid(key, &candidate, at_ms).await?;
            Ok((got.sid().as_str().to_owned(), got.outcome()))
        }
    }
}

async fn find<S: PairwiseIdStore>(
    store: &S,
    key: &PairwiseKey,
) -> Result<Option<String>, StoreError> {
    match key {
        PairwiseKey::Sub(key) => Ok(store
            .find_pairwise_sub(key)
            .await?
            .map(|v| v.as_str().to_owned())),
        PairwiseKey::Sid(key) => Ok(store
            .find_pairwise_sid(key)
            .await?
            .map(|v| v.as_str().to_owned())),
    }
}

async fn count<S: PairwiseIdReadBack>(store: &S, key: &PairwiseKey) -> Result<u64, StoreError> {
    match key {
        PairwiseKey::Sub(key) => store.count_sub_rows(key).await,
        PairwiseKey::Sid(key) => store.count_sid_rows(key).await,
    }
}

/// 保存値が `value` で行が 1 つであることを確かめる。`at` は失敗の文言の場所。
async fn expect_stored<S: PairwiseIdStore + PairwiseIdReadBack>(
    store: &S,
    key: &PairwiseKey,
    value: &str,
    at: &str,
) -> Result<(), String> {
    match find(store, key).await {
        Ok(Some(found)) if found == value => {}
        Ok(Some(_)) => return Err(format!("{at}: stored value changed")),
        Ok(None) => return Err(format!("{at}: stored value is absent")),
        Err(_) => return Err(format!("{at}: find failed")),
    }
    match count(store, key).await {
        Ok(1) => Ok(()),
        Ok(rows) => Err(format!("{at}: rows={rows} (want 1)")),
        Err(_) => Err(format!("{at}: read back failed")),
    }
}

/// 呼び出しの結果が `value` と `outcome` であることを確かめる。
async fn expect_obtain<S: PairwiseIdStore>(
    store: &S,
    key: &PairwiseKey,
    candidate: &str,
    at_ms: i64,
    (value, outcome): (&str, ObtainOutcome),
    at: &str,
) -> Result<(), String> {
    match obtain(store, key, candidate.to_owned(), at_ms).await {
        Ok((v, o)) if v == value && o == outcome => Ok(()),
        Ok((v, o)) => Err(format!(
            "{at}: outcome={o:?} (want {outcome:?}), value matches={}",
            v == value
        )),
        Err(_) => Err(format!("{at}: obtain failed")),
    }
}

/// 番号の名前空間をケース・対象・試行で分ける（同じ DB で続けて流しても組が重ならない）。
fn number(case: u64, target: PairwiseTarget, i: usize) -> u64 {
    (case << 48) | ((target as u64) << 32) | i as u64
}

/// (a)(d)(e) のケース表。
pub fn cases<S: PairwiseIdStore + PairwiseIdReadBack>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-72/concurrent-first",
            run: concurrent_first::<S>,
        },
        Case {
            id: "AUDB-72/keeps-first-value",
            run: keeps_first_value::<S>,
        },
        Case {
            id: "AUDB-72/distinct-keys",
            run: distinct_keys::<S>,
        },
    ]
}

fn concurrent_first<S: PairwiseIdStore + PairwiseIdReadBack>(store: &S) -> CaseFuture<'_> {
    Box::pin(concurrent_first_run(store))
}

/// (a)。候補の配り方は試行ごとに、2 値（2 つのインスタンス相当）・全て別・全て同じを回す。
async fn concurrent_first_run<S: PairwiseIdStore + PairwiseIdReadBack>(
    store: &S,
) -> Result<(), String> {
    for target in PairwiseTarget::ALL {
        for i in 0..ATTEMPTS {
            let n = number(1, target, i);
            let key = target.key(n);
            let candidate = |_: usize, conn: usize| match i % 3 {
                0 => race::candidate_of(n, 0, conn % 2),
                1 => race::candidate_of(n, 0, conn),
                _ => race::candidate_of(n, 0, 0),
            };
            let tally = race::race_obtain(&[store], PARALLEL, &key, 0, candidate, NOW).await;
            let at = format!("{} trial {i}", target.label());
            race::judge_single_insert(&tally, 1, PARALLEL).map_err(|e| format!("{at}: {e}"))?;
            match count(store, &key).await {
                Ok(1) => {}
                Ok(rows) => return Err(format!("{at}: rows={rows} (want 1)")),
                Err(_) => return Err(format!("{at}: read back failed")),
            }
        }
    }
    Ok(())
}

fn keeps_first_value<S: PairwiseIdStore + PairwiseIdReadBack>(store: &S) -> CaseFuture<'_> {
    Box::pin(keeps_first_value_run(store))
}

/// (d)。別の候補・別の時刻で呼び直しても、最初の値が返り続ける。
async fn keeps_first_value_run<S: PairwiseIdStore + PairwiseIdReadBack>(
    store: &S,
) -> Result<(), String> {
    for target in PairwiseTarget::ALL {
        let n = number(2, target, 0);
        let key = target.key(n);
        let first = race::candidate_of(n, 0, 0);
        let at = target.label();
        let inserted = (first.as_str(), ObtainOutcome::Inserted);
        expect_obtain(store, &key, &first, NOW, inserted, at).await?;
        for i in 1..=REPEATS {
            let at = format!("{} repeat {i}", target.label());
            let other = race::candidate_of(n, 0, i);
            let kept = (first.as_str(), ObtainOutcome::AlreadyStored);
            expect_obtain(store, &key, &other, NOW + i as i64, kept, &at).await?;
            expect_stored(store, &key, &first, &at).await?;
        }
    }
    Ok(())
}

fn distinct_keys<S: PairwiseIdStore + PairwiseIdReadBack>(store: &S) -> CaseFuture<'_> {
    Box::pin(distinct_keys_run(store))
}

/// (e)。鍵の要素が 1 つでも違えば別の行になる（本人・sector・系譜・`client_id`・区分）。
async fn distinct_keys_run<S: PairwiseIdStore + PairwiseIdReadBack>(
    store: &S,
) -> Result<(), String> {
    let base = number(3, PairwiseTarget::SubRegistered, 0);
    let (other_principal, other_sector) = (base + 1, base + 2);
    let keys = [
        sub_key(base, registered(base)),
        sub_key(other_principal, registered(base)),
        sub_key(base, registered(other_sector)),
        // 同じ文字列で区分だけ違う。
        sub_key(base, deemed(base)),
        sid_key(session(base), "client-a"),
        sid_key(session(other_principal), "client-a"),
        sid_key(session(base), "client-b"),
        // 同じバイト列で系譜の区分だけ違う。
        sid_key(agent(base), "client-a"),
    ];
    let values: Vec<String> = (0..keys.len())
        .map(|i| race::candidate_of(base, 0, i))
        .collect();
    for (i, (key, value)) in keys.iter().zip(&values).enumerate() {
        let at = format!("key {i}");
        let inserted = (value.as_str(), ObtainOutcome::Inserted);
        expect_obtain(store, key, value, NOW, inserted, &at).await?;
    }
    for (i, (key, value)) in keys.iter().zip(&values).enumerate() {
        expect_stored(store, key, value, &format!("key {i} after all")).await?;
    }
    Ok(())
}
