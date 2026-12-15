//! 渡す時刻だけで期限を判定する契約の試験の枠（AUDB-16・ADB-8。TASK-593 4/8）。
//!
//! - 期限のある 6 契約に、渡す時刻と期限の置き方（[`TimePlacement`]）と境界の 3 点（[`BoundaryPoint`]）を組み合わせて流す。
//! - 時計は読まない。現在時刻は呼び出し側が [`TimePlacement::check_against`] に渡し、置き方の向きが崩れた実行を不合格にする（AUDB-6）。
//! - 合否は [`judge_boundary`]（TASK-593 5/8）、各契約の実行は [`runners`]。変異は 6/8。
//! - 値は試験の値で要件の値ではない（AUDB-23）。結果は件数だけで、ID・秘密値を持たない（SECR-23〜27）。
//! - 枠が動いたことは AUDB-16 の充足・確定の根拠にしない（AUDB-6・ACPT-7）。名前は仮称で人の確認待ち。

use fandhe_auth_core::db_contract::{RefreshRotationOutcome, Rejection, StoreError};
use std::future::Future;
use std::pin::Pin;

use super::join_all;

pub mod runners;
pub use runners::{
    run_auth_code_expiry, run_device_code_expiry, run_invitation_expiry, run_refresh_expiry,
    run_state_expiry,
};

/// 1 つの組を流す回数の既定（試験の値）。
pub const REPEATS: usize = 5;

const MS_PER_YEAR: i64 = 365 * 24 * 60 * 60 * 1000;

/// 期限のある契約の対象（AUDB-16 の 6 つ）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExpiryTarget {
    /// WebAuthn の state。
    State,
    /// 認可コード（結び付くセッションの期限は別に渡す）。
    AuthCode,
    /// 復旧コード。
    RecoveryCode,
    /// デバイスコード。
    DeviceCode,
    /// 招待。
    Invitation,
    /// refresh。
    Refresh,
}

/// 契約が時刻を受ける口を持つか。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeInput {
    /// 呼び出し元が `now_ms` を渡す。
    PassedNow,
    /// 今の契約に時刻を渡す口が無い。表せない対象として数え、合格に数えない（AUDB-6）。
    NotInContract,
}

impl ExpiryTarget {
    /// 対象の全て。
    pub const ALL: [Self; 6] = [
        Self::State,
        Self::AuthCode,
        Self::RecoveryCode,
        Self::DeviceCode,
        Self::Invitation,
        Self::Refresh,
    ];

    /// 短い ASCII の名前。
    pub const fn label(self) -> &'static str {
        match self {
            Self::State => "state",
            Self::AuthCode => "auth-code",
            Self::RecoveryCode => "recovery-code",
            Self::DeviceCode => "device-code",
            Self::Invitation => "invitation",
            Self::Refresh => "refresh",
        }
    }

    /// [`Self::label`] の逆。
    pub fn from_label(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.label() == s)
    }

    /// ケースの ID（`ADB-8/<名前>`）。
    pub const fn case_id(self) -> &'static str {
        match self {
            Self::State => "ADB-8/state",
            Self::AuthCode => "ADB-8/auth-code",
            Self::RecoveryCode => "ADB-8/recovery-code",
            Self::DeviceCode => "ADB-8/device-code",
            Self::Invitation => "ADB-8/invitation",
            Self::Refresh => "ADB-8/refresh",
        }
    }

    /// 契約が時刻を受けるか。復旧コードの契約は時刻を受けない。
    pub const fn time_input(self) -> TimeInput {
        match self {
            Self::RecoveryCode => TimeInput::NotInContract,
            _ => TimeInput::PassedNow,
        }
    }
}

/// DB の現在時刻から見てどちら側か。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// 現在時刻より前。
    Before,
    /// 現在時刻より後。
    After,
}

/// 渡す時刻と期限の置き方（AUDB-16）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimePlacement {
    /// 1970 年の中（過去側）。
    Past1970,
    /// 現在時刻の約 3 年前（近傍）。
    NearPast,
    /// 2100 年（未来側）。
    Future2100,
}

impl TimePlacement {
    /// 置き方の全て。
    pub const ALL: [Self; 3] = [Self::Past1970, Self::NearPast, Self::Future2100];

    /// 短い ASCII の名前。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Past1970 => "past-1970",
            Self::NearPast => "near-past",
            Self::Future2100 => "future-2100",
        }
    }

    /// 期限（エポックからのミリ秒。試験の値）。
    pub const fn expires_at_ms(self) -> i64 {
        match self {
            Self::Past1970 => 1_000_000_000,
            Self::NearPast => 1_700_000_000_000,
            // 2100-01-01T00:00:00Z
            Self::Future2100 => 4_102_444_800_000,
        }
    }

    /// DB の現在時刻から見てどちら側に置くか。
    pub const fn reference_side(self) -> Side {
        match self {
            Self::Past1970 | Self::NearPast => Side::Before,
            Self::Future2100 => Side::After,
        }
    }

    /// 渡された現在時刻に対して置き方の向きが保たれるか（時計は読まない）。
    ///
    /// 近傍は現在時刻の 1 年以上 5 年以内の過去（試験の幅）。崩れていれば不合格にする（AUDB-6）。
    pub fn check_against(self, reference_now_ms: i64) -> Result<(), String> {
        let exp = self.expires_at_ms();
        let ok = match self {
            Self::Past1970 => exp < reference_now_ms,
            Self::NearPast => reference_now_ms
                .checked_sub(exp)
                .is_some_and(|d| (MS_PER_YEAR..=5 * MS_PER_YEAR).contains(&d)),
            Self::Future2100 => exp > reference_now_ms,
        };
        if ok {
            Ok(())
        } else {
            Err(format!(
                "{}: placement does not hold for reference time",
                self.label()
            ))
        }
    }
}

/// 期限に対する境界の 3 点。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BoundaryPoint {
    /// 期限の 1 ms 前。
    BeforeOneMs,
    /// 期限ちょうど。
    Exactly,
    /// 期限の 1 ms 後。
    AfterOneMs,
}

/// 渡した時刻での期待される有効性。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Validity {
    /// 有効。
    Valid,
    /// 期限切れ。
    Expired,
}

impl BoundaryPoint {
    /// 3 点の全て。
    pub const ALL: [Self; 3] = [Self::BeforeOneMs, Self::Exactly, Self::AfterOneMs];

    /// 短い ASCII の名前。
    pub const fn label(self) -> &'static str {
        match self {
            Self::BeforeOneMs => "before-1ms",
            Self::Exactly => "exactly",
            Self::AfterOneMs => "after-1ms",
        }
    }

    /// 期限に対して渡す時刻。あふれるなら `None`。
    pub fn now_ms(self, expires_at_ms: i64) -> Option<i64> {
        match self {
            Self::BeforeOneMs => expires_at_ms.checked_sub(1),
            Self::Exactly => Some(expires_at_ms),
            Self::AfterOneMs => expires_at_ms.checked_add(1),
        }
    }

    /// 期待。有効なのは `now < expires_at` のときだけで、ちょうどは期限切れ。
    pub const fn expected(self) -> Validity {
        match self {
            Self::BeforeOneMs => Validity::Valid,
            Self::Exactly | Self::AfterOneMs => Validity::Expired,
        }
    }
}

/// 1 回の呼び出しの入力。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpiryProbe {
    /// 対象。
    pub target: ExpiryTarget,
    /// 置き方。
    pub placement: TimePlacement,
    /// 境界の点。
    pub point: BoundaryPoint,
    /// 期限。
    pub expires_at_ms: i64,
    /// 契約に渡す時刻。
    pub now_ms: i64,
    /// 従属する行（結び付くセッション・新しい値）の期限に使う、`now_ms` より後の時刻。
    pub later_ms: i64,
    /// 発行の時刻に使う、期限より前で 0 以上の時刻。
    pub earlier_ms: i64,
}

/// 対象の 9 件（置き方 3 × 点 3）を作る。時刻があふれる組は含めない。
pub fn probes(target: ExpiryTarget) -> Vec<ExpiryProbe> {
    let mut v = Vec::new();
    for placement in TimePlacement::ALL {
        let exp = placement.expires_at_ms();
        for point in BoundaryPoint::ALL {
            let (Some(now_ms), Some(later_ms)) = (point.now_ms(exp), exp.checked_add(MS_PER_YEAR))
            else {
                continue;
            };
            v.push(ExpiryProbe {
                target,
                placement,
                point,
                expires_at_ms: exp,
                now_ms,
                later_ms,
                earlier_ms: exp / 2,
            });
        }
    }
    v
}

/// 1 回の呼び出しの判定。`Other` は成功とも期限切れとも読まない（AUDB-6・AUDB-28）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiryVerdict {
    /// 有効として受理された。
    Valid,
    /// 期限切れとして拒否された。
    Expired,
    /// 分類外・再試行・成否不明・保存なし。
    Other,
}

/// 保存の有無を `Option` で返す契約（state）の戻り値から分類する。`Ok(None)` は `Other`。
pub fn classify_state_expiry<T>(r: &Result<Option<T>, StoreError>) -> ExpiryVerdict {
    match r {
        Ok(Some(_)) => ExpiryVerdict::Valid,
        Ok(None) => ExpiryVerdict::Other,
        Err(e) => classify_err(e),
    }
}

/// `Ok` が受理を表す契約（認可コード・デバイスコード・招待）の戻り値から分類する。
pub fn classify_expiry_ok<T>(r: &Result<T, StoreError>) -> ExpiryVerdict {
    match r {
        Ok(_) => ExpiryVerdict::Valid,
        Err(e) => classify_err(e),
    }
}

fn classify_err(e: &StoreError) -> ExpiryVerdict {
    match e {
        StoreError::Rejected(Rejection::Expired) => ExpiryVerdict::Expired,
        _ => ExpiryVerdict::Other,
    }
}

/// 組の判定の future。
pub type ProbeFuture<'a> = Pin<Box<dyn Future<Output = ExpiryVerdict> + Send + 'a>>;

/// 置き方 × 点ごとの件数。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CellCount {
    /// 有効と判定された数。
    pub valid: usize,
    /// 期限切れと判定された数。
    pub expired: usize,
    /// 分類外の数。
    pub other: usize,
}

/// 流した結果の件数（秘密値・ID を持たない）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExpiryTally {
    cells: Vec<(TimePlacement, BoundaryPoint, CellCount)>,
    sets: usize,
    aligned_sets: usize,
    not_expressible: usize,
    failed: usize,
}

impl ExpiryTally {
    fn cell_mut(&mut self, p: TimePlacement, b: BoundaryPoint) -> &mut CellCount {
        if let Some(i) = self.cells.iter().position(|(a, c, _)| *a == p && *c == b) {
            return &mut self.cells[i].2;
        }
        self.cells.push((p, b, CellCount::default()));
        let last = self.cells.len() - 1;
        &mut self.cells[last].2
    }

    /// 置き方 × 点の件数。
    pub fn cell(&self, p: TimePlacement, b: BoundaryPoint) -> CellCount {
        self.cells
            .iter()
            .find(|(a, c, _)| *a == p && *c == b)
            .map_or_else(CellCount::default, |x| x.2)
    }

    /// 流した組（境界 3 点 1 セット）の数。
    pub fn sets(&self) -> usize {
        self.sets
    }

    /// 「有効・期限切れ・期限切れ」に揃った組の数。
    pub fn aligned_sets(&self) -> usize {
        self.aligned_sets
    }

    /// 契約に時刻の口が無く、流さなかった対象の数。合格に数えない（AUDB-6）。
    pub fn not_expressible(&self) -> usize {
        self.not_expressible
    }

    /// 実行できなかった数（繰り返し 0・置き方の確認なし・時刻のあふれ）。空の合格にしない（AUDB-6）。
    pub fn failed(&self) -> usize {
        self.failed
    }
}

/// 実行前の検査。流せない形は件数だけを持つ集計で返す（空の合格にしない。AUDB-6）。
fn prepare(target: ExpiryTarget, repeats: usize) -> Result<Vec<ExpiryProbe>, ExpiryTally> {
    let mut tally = ExpiryTally::default();
    if target.time_input() == TimeInput::NotInContract {
        tally.not_expressible = 1;
        return Err(tally);
    }
    if repeats == 0 {
        tally.failed = 1;
        return Err(tally);
    }
    let all = probes(target);
    if all.len() != TimePlacement::ALL.len() * BoundaryPoint::ALL.len() {
        tally.failed += 1;
    }
    Ok(all)
}

/// 置き方が基準時刻に対して保たれるか。崩れていれば `failed` に数えて流さない。
fn placement_holds(
    tally: &mut ExpiryTally,
    placement: TimePlacement,
    reference_now_ms: i64,
) -> bool {
    let ok = placement.check_against(reference_now_ms).is_ok();
    if !ok {
        tally.failed += 1;
    }
    ok
}

/// 1 セット（境界 3 点）の判定を数える。
fn record_set(tally: &mut ExpiryTally, set: &[&ExpiryProbe], verdicts: &[ExpiryVerdict]) {
    let mut aligned = verdicts.len() == BoundaryPoint::ALL.len();
    for (p, v) in set.iter().zip(verdicts) {
        let c = tally.cell_mut(p.placement, p.point);
        match v {
            ExpiryVerdict::Valid => c.valid += 1,
            ExpiryVerdict::Expired => c.expired += 1,
            ExpiryVerdict::Other => c.other += 1,
        }
        let want = match p.point.expected() {
            Validity::Valid => ExpiryVerdict::Valid,
            Validity::Expired => ExpiryVerdict::Expired,
        };
        aligned &= *v == want;
    }
    tally.sets += 1;
    tally.aligned_sets += usize::from(aligned);
}

/// 対象を 3 置き方 × 境界 3 点で `repeats` 回ずつ流して数える。
///
/// `reference_now_ms` は呼び出し側が渡す現在時刻で、置き方の向きが崩れた置き方は流さず `failed` に数える。
/// `repeats == 0` と時刻のあふれも `failed`。時刻の口が無い対象は `probe` を呼ばず `not_expressible` に数える。
pub async fn run_expiry_probes(
    target: ExpiryTarget,
    repeats: usize,
    reference_now_ms: i64,
    probe: impl for<'a> Fn(&'a ExpiryProbe) -> ProbeFuture<'a>,
) -> ExpiryTally {
    let all = match prepare(target, repeats) {
        Ok(a) => a,
        Err(t) => return t,
    };
    let mut tally = ExpiryTally::default();
    if all.len() != TimePlacement::ALL.len() * BoundaryPoint::ALL.len() {
        tally.failed += 1;
    }
    for placement in TimePlacement::ALL {
        if !placement_holds(&mut tally, placement, reference_now_ms) {
            continue;
        }
        let set: Vec<&ExpiryProbe> = all.iter().filter(|p| p.placement == placement).collect();
        for _ in 0..repeats {
            let futs: Vec<_> = set.iter().map(|p| probe(p)).collect();
            let verdicts = join_all(futs).await;
            record_set(&mut tally, &set, &verdicts);
        }
    }
    tally
}

/// [`run_expiry_probes`] の、組を値で渡す変種。future が呼び出し側の借用（`&'s` のストア）を持てる。
pub async fn run_expiry_probes_by_value<'s>(
    target: ExpiryTarget,
    repeats: usize,
    reference_now_ms: i64,
    probe: impl Fn(ExpiryProbe) -> ProbeFuture<'s>,
) -> ExpiryTally {
    let all = match prepare(target, repeats) {
        Ok(a) => a,
        Err(t) => return t,
    };
    let mut tally = ExpiryTally::default();
    if all.len() != TimePlacement::ALL.len() * BoundaryPoint::ALL.len() {
        tally.failed += 1;
    }
    for placement in TimePlacement::ALL {
        if !placement_holds(&mut tally, placement, reference_now_ms) {
            continue;
        }
        let set: Vec<&ExpiryProbe> = all.iter().filter(|p| p.placement == placement).collect();
        for _ in 0..repeats {
            let futs: Vec<_> = set.iter().map(|p| probe(**p)).collect();
            let verdicts = join_all(futs).await;
            record_set(&mut tally, &set, &verdicts);
        }
    }
    tally
}

/// refresh の回転の戻り値から分類する。有効は `Rotated`、期限切れは一様の拒否（`Expired`）。
/// `ReuseDetected`・ほかの拒否・再試行・成否不明は `Other`（AUDB-6・AUDB-28）。
pub fn classify_refresh_expiry(r: &Result<RefreshRotationOutcome, StoreError>) -> ExpiryVerdict {
    match r {
        Ok(RefreshRotationOutcome::Rotated) => ExpiryVerdict::Valid,
        Ok(_) => ExpiryVerdict::Other,
        Err(e) => classify_err(e),
    }
}

/// 合否を決める。`repeats` 回ずつ流した結果が、全ての置き方で「有効・期限切れ・期限切れ」に揃ったときだけ `Ok`。
///
/// - 時刻の口が無い対象・繰り返し 0・実行できなかった組・分類外が 1 件でもあれば `Err`（AUDB-6）。
/// - 「表せない」は合格と区別できる固定の文言で返す。
/// - 文言は対象の名前・置き方・点・件数だけで、ID・値を出さない（SECR-23〜27）。
pub fn judge_boundary(
    target: ExpiryTarget,
    tally: &ExpiryTally,
    repeats: usize,
) -> Result<(), String> {
    let label = target.label();
    if target.time_input() == TimeInput::NotInContract {
        return Err(format!("{label}: not expressible in contract"));
    }
    if repeats == 0 {
        return Err(format!("{label}: zero repeats"));
    }
    if tally.failed() != 0 || tally.not_expressible() != 0 {
        return Err(format!(
            "{label}: run incomplete (failed={}, not_expressible={})",
            tally.failed(),
            tally.not_expressible()
        ));
    }
    let want_sets = TimePlacement::ALL.len() * repeats;
    if tally.sets() != want_sets || tally.aligned_sets() != tally.sets() {
        return Err(format!(
            "{label}: aligned {} of {} sets (expected {want_sets})",
            tally.aligned_sets(),
            tally.sets()
        ));
    }
    for placement in TimePlacement::ALL {
        for point in BoundaryPoint::ALL {
            let c = tally.cell(placement, point);
            let ok = c.other == 0
                && match point.expected() {
                    Validity::Valid => c.valid == repeats && c.expired == 0,
                    Validity::Expired => c.expired == repeats && c.valid == 0,
                };
            if !ok {
                return Err(format!(
                    "{label}: {} {}: valid={} expired={} other={} (repeats={repeats})",
                    placement.label(),
                    point.label(),
                    c.valid,
                    c.expired,
                    c.other
                ));
            }
        }
    }
    Ok(())
}
