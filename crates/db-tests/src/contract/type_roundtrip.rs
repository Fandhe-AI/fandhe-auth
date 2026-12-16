//! DB の型の往復の試験の枠（AUDB-36・ADB-21。TASK-593 7/8）。
//!
//! - `uuid`・`bytea`・UTC ミリ秒の整数・`text` を各 [`ROUNDTRIP_COUNT`] 件書いて読み戻し、不一致 0 件を判定する。
//! - 値は試験の値で、暗号ではない決定的な生成器で作る。要件の値ではない。
//! - 枠が動いたことは AUDB-36 の充足・確定の根拠にしない（AUDB-6・ACPT-7）。名前は仮称。
//! - `Case<S>` 表への登録は [`cases`] で済み（TASK-593 8/8）。変異 M21-2（ミリ秒を秒に丸める）の検知は `tests/mutation/type_roundtrip_m21_2.rs` が置き場。
//! - 結果は件数だけで、値を持たない（SECR-23〜27）。

use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::StoreError;
use std::future::Future;

/// 表のケースが使う値の種（試験の値。要件の値ではない）。
pub const CASE_SEED: u64 = 0x5EED_0593;

/// 種ごとの往復の件数。減らす口は作らない（DPOL-30〜32）。
pub const ROUNDTRIP_COUNT: usize = 10_000;

/// 往復させる型の種類。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoundTripKind {
    Uuid,
    Bytea,
    MillisInt,
    Text,
}

impl RoundTripKind {
    pub const ALL: [Self; 4] = [Self::Uuid, Self::Bytea, Self::MillisInt, Self::Text];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Uuid => "uuid",
            Self::Bytea => "bytea",
            Self::MillisInt => "millis",
            Self::Text => "text",
        }
    }

    /// 根拠の行を引くケース id（ADB-21 は AUDB-36 の項目）。
    pub const fn case_id(self) -> &'static str {
        match self {
            Self::Uuid => "ADB-21/uuid",
            Self::Bytea => "ADB-21/bytea",
            Self::MillisInt => "ADB-21/millis",
            Self::Text => "ADB-21/text",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Uuid => 0,
            Self::Bytea => 1,
            Self::MillisInt => 2,
            Self::Text => 3,
        }
    }
}

/// 往復させる値の組。
pub struct RoundTripSamples {
    pub uuids: Vec<[u8; 16]>,
    pub byteas: Vec<Vec<u8>>,
    pub millis: Vec<i64>,
    pub texts: Vec<String>,
}

/// 試験の値の生成器（xorshift64。暗号ではない）。
struct Gen(u64);

impl Gen {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

const FIXED_MILLIS: [i64; 12] = [
    0,
    -1,
    1,
    i64::MIN,
    i64::MAX,
    -86_400_001,
    4_102_444_799_999,
    4_102_444_800_000,
    4_102_444_800_001,
    1_999,
    1_800_000_000_123,
    -1_234_567_890_123,
];

impl RoundTripSamples {
    /// 同じ `seed` なら同じ値を返す。
    pub fn generate(seed: u64) -> Self {
        let mut g = Gen(seed | 1);
        let n = ROUNDTRIP_COUNT;
        let mut uuids: Vec<[u8; 16]> = vec![[0; 16], [0xFF; 16]];
        while uuids.len() < n {
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&g.next().to_le_bytes());
            b[8..].copy_from_slice(&g.next().to_le_bytes());
            uuids.push(b);
        }
        let mut byteas: Vec<Vec<u8>> = vec![Vec::new(), (0..=255u8).collect(), vec![0; 64]];
        while byteas.len() < n {
            let len = (g.next() % 65) as usize;
            byteas.push((0..len).map(|_| g.next() as u8).collect());
        }
        let mut millis: Vec<i64> = FIXED_MILLIS.to_vec();
        while millis.len() < n {
            let v = g.next() as i64;
            // 現実的な範囲（1970 年の前後 ±約 3 万年）へ畳み、秒に丸めると変わる値を多くする。
            millis.push(v % 1_000_000_000_000_000);
        }
        let mut texts: Vec<String> = vec![String::new(), "a".repeat(600)];
        while texts.len() < n {
            let len = (g.next() % 24) as usize;
            let s: String = (0..len).map(|_| pick_char(&mut g)).collect();
            texts.push(s);
        }
        Self {
            uuids,
            byteas,
            millis,
            texts,
        }
    }
}

/// U+0000 は PostgreSQL の text が受けないので作らない。2〜4 バイトの UTF-8 を混ぜる。
fn pick_char(g: &mut Gen) -> char {
    let (lo, span) = match g.next() % 4 {
        0 => (0x20u32, 0x5Fu64),
        1 => (0x80, 0x700),
        2 => (0x3040, 0x60),
        _ => (0x1F300, 0x100),
    };
    char::from_u32(lo + (g.next() % span) as u32).unwrap_or('x')
}

/// 往復の継ぎ目。書いた後に読み戻した値を、送った順で返す。
pub trait TypeRoundTrip {
    fn round_trip_uuid(
        &self,
        values: &[[u8; 16]],
    ) -> impl Future<Output = Result<Vec<[u8; 16]>, StoreError>> + Send;
    fn round_trip_bytea(
        &self,
        values: &[Vec<u8>],
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, StoreError>> + Send;
    fn round_trip_millis(
        &self,
        values: &[i64],
    ) -> impl Future<Output = Result<Vec<i64>, StoreError>> + Send;
    fn round_trip_text(
        &self,
        values: &[String],
    ) -> impl Future<Output = Result<Vec<String>, StoreError>> + Send;
}

/// 種ごとの件数。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KindTally {
    pub sent: usize,
    pub returned: usize,
    pub mismatches: usize,
    pub errored: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RoundTripTally {
    kinds: [KindTally; 4],
}

impl RoundTripTally {
    pub fn of(&self, kind: RoundTripKind) -> KindTally {
        self.kinds[kind.index()]
    }
}

fn tally<T: PartialEq>(sent: &[T], got: Result<Vec<T>, StoreError>) -> KindTally {
    match got {
        Err(_) => KindTally {
            sent: sent.len(),
            returned: 0,
            mismatches: 0,
            errored: 1,
        },
        Ok(back) => {
            let differing = sent.iter().zip(back.iter()).filter(|(a, b)| a != b).count();
            let missing = sent.len().abs_diff(back.len());
            KindTally {
                sent: sent.len(),
                returned: back.len(),
                mismatches: differing + missing,
                errored: 0,
            }
        }
    }
}

/// 1 種を往復させて数える。
pub async fn run_kind<S: TypeRoundTrip>(
    store: &S,
    samples: &RoundTripSamples,
    kind: RoundTripKind,
) -> KindTally {
    match kind {
        RoundTripKind::Uuid => tally(&samples.uuids, store.round_trip_uuid(&samples.uuids).await),
        RoundTripKind::Bytea => tally(
            &samples.byteas,
            store.round_trip_bytea(&samples.byteas).await,
        ),
        RoundTripKind::MillisInt => tally(
            &samples.millis,
            store.round_trip_millis(&samples.millis).await,
        ),
        RoundTripKind::Text => tally(&samples.texts, store.round_trip_text(&samples.texts).await),
    }
}

/// 4 種を往復させて数える。
pub async fn run_type_roundtrip<S: TypeRoundTrip>(
    store: &S,
    samples: &RoundTripSamples,
) -> RoundTripTally {
    let mut t = RoundTripTally::default();
    for kind in RoundTripKind::ALL {
        t.kinds[kind.index()] = run_kind(store, samples, kind).await;
    }
    t
}

/// 1 種が `ROUNDTRIP_COUNT` 件を送り、全件が戻り、不一致も誤りも 0 件のときだけ合格（AUDB-6）。理由は件数だけ。
pub fn judge_kind(kind: RoundTripKind, k: &KindTally) -> Result<(), String> {
    if k.sent != ROUNDTRIP_COUNT || k.returned != k.sent || k.mismatches != 0 || k.errored != 0 {
        Err(format!(
            "{}: sent={} returned={} mismatches={} errored={}",
            kind.case_id(),
            k.sent,
            k.returned,
            k.mismatches,
            k.errored
        ))
    } else {
        Ok(())
    }
}

/// 4 種とも `ROUNDTRIP_COUNT` 件を送り、全件が戻り、不一致も誤りも 0 件のときだけ合格（AUDB-6）。
pub fn judge_roundtrip(tally: &RoundTripTally) -> Result<(), String> {
    let bad: Vec<String> = RoundTripKind::ALL
        .iter()
        .filter_map(|&kind| judge_kind(kind, &tally.of(kind)).err())
        .collect();
    if bad.is_empty() {
        Ok(())
    } else {
        Err(bad.join("; "))
    }
}

fn run_one<S: TypeRoundTrip + Sync>(s: &S, kind: RoundTripKind) -> CaseFuture<'_> {
    Box::pin(async move {
        let samples = RoundTripSamples::generate(CASE_SEED);
        let t = run_kind(s, &samples, kind).await;
        judge_kind(kind, &t)
    })
}

fn run_uuid<S: TypeRoundTrip + Sync>(s: &S) -> CaseFuture<'_> {
    run_one(s, RoundTripKind::Uuid)
}
fn run_bytea<S: TypeRoundTrip + Sync>(s: &S) -> CaseFuture<'_> {
    run_one(s, RoundTripKind::Bytea)
}
fn run_millis<S: TypeRoundTrip + Sync>(s: &S) -> CaseFuture<'_> {
    run_one(s, RoundTripKind::MillisInt)
}
fn run_text<S: TypeRoundTrip + Sync>(s: &S) -> CaseFuture<'_> {
    run_one(s, RoundTripKind::Text)
}

/// 型の往復のケース表（`RoundTripKind::ALL` の順に 4 件。AUDB-36）。
///
/// 変更記録（LIB-12。契約テストの追加）: 本関数のケース表の追加・`run_type_roundtrip` の実装差し替え・
/// `Shape` への variant 追加は、公開される契約テストの追加で、互換を保つ追加の免除に当てない。
/// 影響範囲は `db-tests` を使う実装（契約テストの利用側）で、変異 M21-2 の置き場は
/// `tests/mutation/type_roundtrip_m21_2.rs`。
pub fn cases<S: TypeRoundTrip + Sync>() -> Vec<Case<S>> {
    vec![
        Case {
            id: RoundTripKind::Uuid.case_id(),
            run: run_uuid::<S>,
        },
        Case {
            id: RoundTripKind::Bytea.case_id(),
            run: run_bytea::<S>,
        },
        Case {
            id: RoundTripKind::MillisInt.case_id(),
            run: run_millis::<S>,
        },
        Case {
            id: RoundTripKind::Text.case_id(),
            run: run_text::<S>,
        },
    ]
}
