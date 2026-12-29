//! 契約ケースに流す模擬の保存の口と、契約を破る向き（TASK-325）。

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use fandhe_auth_client::refresh_coalesce::session_refresh::{
    RenewedTokens, SendMark, SessionTokenStore, StoreRenewed, StoredRefresh,
};
use fandhe_auth_client::refresh_coalesce::shared::SessionLock;

use super::record::{MemGuard, MemLock, MockError, Peek, RefreshId};
use super::{ABSENT_KEY, KEY, Probe, SECOND_KEY, yield_once};

/// 契約を破る向き（陰性対照）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fault {
    // 排他と世代。
    /// 保持中でも取得が完了する。
    NoExclusion,
    /// 数回だけ待ち、保持中のまま取得を完了する。
    WaitGivesUp,
    /// drop しても排他が解けない。
    GuardNeverReleases,
    /// 待つ前に読んだ世代を返す。
    AcquireReadsGenerationBeforeWaiting,
    /// 取得が、最初の世代を返し続ける。
    AcquireReturnsFirstGeneration,
    AcquireIgnoringKey,
    GenerationIgnoringKey,
    /// 排他を解放するまで、取得した時点の世代を返し続ける。
    GenerationHiddenUntilUnlock,
    /// 保持中の失効で記録の世代は進むが、`generation` だけが排他の解放まで前の世代を返す。
    RevocationGenerationHiddenWhileHeld,

    // 送信の開始。
    /// 印を置かず、いつも `Unresolved` を返す。
    BeginAlwaysUnresolved,
    /// 印を置かずに `Current` を返す。
    BeginNeverMarks,
    /// 記録の確認を譲る前に済ませ、譲った後は印だけを確かめる。
    BeginChecksRecordBeforeWaiting,
    /// 印を置いてから譲り、後で世代を見ずに refresh を読む。
    BeginReadsRefreshAfterWaiting,
    /// 世代を見ずに、記録の今の refresh を返す。
    BeginIgnoringGeneration,
    /// 次の番号を譲る前に決め、譲った後は条件だけを確かめて置く。
    BeginTakesNumberEarly,
    /// 全部の条件を譲る前に確かめ、譲った後は確かめずに置く。
    BeginMarksAfterCheck,
    /// 無い key の記録を、送信の開始で作る。
    BeginInsertsAbsentKey,
    /// 確認と印の設置の間に譲る。
    SplitBegin,
    /// 別の世代より先に、送信前の印を判定する。
    UnresolvedBeforeSuperseded,
    /// 失効より先に、世代の違いを判定する。
    SupersededBeforeMissing,
    /// 世代が合えば、失効した記録の refresh も返す。
    BeginIgnoringRevocation,
    /// 世代が違うときに印を消す。
    SupersededBeginClearsMark,
    /// 記録と違う値を返す。
    AlteredRefresh,
    /// 記録を読まず、最初の refresh を返し続ける。
    StaleRefresh,
    /// 記録を読まず、最後に保存した refresh を返す（再ログインに気づかない）。
    RefreshCachedAcrossLogin,
    /// どの key でも `KEY` の記録を読む。
    BeginIgnoringKey,
    /// ほかの key にも印を置く。
    BeginMarksEveryKey,
    /// 印の番号を世代ごとに 1 から振り直す。
    NumbersRestartPerGeneration,

    // 印の解放。
    ReleaseDoesNothing,
    ReleaseIgnoringNumber,
    /// 再ログインの後だけ、番号を見ない。
    ReleaseIgnoringNumberAfterLogin,
    ReleaseIgnoringGeneration,
    /// 世代と番号が合う印を、全部の key で消す。
    ReleaseIgnoringKey,
    /// 解放の確認と消去の間に譲り、譲る前の確認だけで、その時点の印を消す。
    SplitRelease,
    /// 確認の前にも譲る `SplitRelease`（1 回目の poll では何も読まない）。
    SplitReleaseAfterWaiting,
    /// 番号は譲る前の確認だけで、譲った後は世代だけを確かめて消す。
    SplitReleaseRechecksGeneration,
    /// 印を解くときに記録を書き直し、世代を進める。
    ReleaseRewritesRecord,
    /// 排他の解放で印を解く。
    ReleaseOnUnlock,
    /// 排他の取得で印を解く。
    ReleaseOnAcquire,
    /// 排他を 4 回取った後の解放で印を解く。
    MarkExpiresAfterUses,
    /// 時間が経つと印が消える。
    MarkExpiresWithTime,

    // インスタンスと解放。
    /// 口ごとに別の記録を持つ。
    RecordPerInstance,
    /// panic の巻き戻しでは排他を解かない。
    GuardKeptOnPanic,
    /// panic の巻き戻しで、置いた印を取り消す。
    UnwindingRollsBackMark,
    /// 排他の保持中に時間が経つと、印が消える（貸出の期限切れ）。
    LeaseExpiryDropsMark,

    // 保存。
    StoreIgnoringGeneration,
    /// 印があれば、世代を見ずに保存する。
    StoreIgnoringGenerationWhileMarked,
    /// 印があると保存しない。
    StoreRefusedWhileMarked,
    /// 世代が合えば、失効した記録にも保存する。
    StoreIgnoringRevocation,
    /// 失効した記録を、世代を見ずに作り直す。
    StoreRevivesRevoked,
    /// 世代が合う記録を、全部の key で書き換える。
    StoreIgnoringKey,
    /// 保存が成立すると、全部の key の印を消す。
    StoreClearsEveryMark,
    StoreKeepsMark,
    /// 世代だけを進め、古い refresh を残す。
    StoreWritesOldRefresh,
    /// 何も書かずに成立を返す。
    StoreReportsWithoutWriting,
    /// 保存の確認と書き込みの間に譲る。
    SplitStore,
    /// `SplitStore` と同じく書くが、負けた側は不成立を返す。
    SplitStoreHidesTheSecondWrite,
    /// 同時の保存に負けた側が、読んだ時点の印を書き戻す。
    LosingStoreRestoresMark,
    /// 保存が不成立のときに印を消す。
    RefusedStoreClearsMark,
    /// 不成立を返しながら書く。
    RefusedStoreWrites,
    /// 失効した記録に、不成立を返しながら書く。
    RefusedStoreRevivesRevoked,
    /// 不成立を失敗として返す。
    RefusalAsError,
    /// 世代の確認の後に譲り、記録の有無だけを確かめて書く。
    StoreRechecksOnlyPresence,
    /// refresh を書いて譲り、後で世代を進めて印を消す。
    StoreBumpsAfterRefresh,
    /// 印を消してから譲り、その後で書く。
    StoreClearsMarkBeforeWriting,
    /// 書いて世代を進め、譲った後で印を消す。
    StoreClearsMarkAfterWriting,
    /// 世代を進めて譲り、その後で refresh を書く。
    StoreWritesRefreshAfterGeneration,
    /// 保存の後に譲り、その時点の印を消す。
    StoreClearsMarkAgainLater,
    /// 無い key の記録を、保存で作る。
    StoreInsertsAbsentKey,
    /// 無い key の保存に不成立を返しながら、記録を作る。
    RefusedStoreInsertsAbsentKey,

    // 違う操作が重なったときだけ割れる形（対照は `overlapping.rs`）。
    /// 3 回譲ってから、確認と消去を割る解放。
    SplitReleaseAfterThreeWaits,
    /// 保存が有無と世代を先に確かめ、書き込みの条件は「refresh が読んだ値と同じ」だけ。
    StoreConditionedOnRefresh,
    /// 開始が有無と世代を先に確かめ、印を置く条件は「refresh が読んだ値と同じで印が無い」だけ。
    /// 印は読みの時点では確かめない。
    BeginConditionedOnRefresh,
    /// 保存が先に印を消し、書き込みまでに次の印が置かれていれば、書かずに `Err` を返す。
    StoreClearsMarkThenFails,

    /// 解放が番号を先に確かめ、世代だけを条件に消し、別の印を消したと気づいて `Err` を返す。
    ReleaseClearsAnyMarkThenFails,
    /// 保存が「refresh が読んだ値と同じ」を条件に書き、後で世代の食い違いに気づいて `Err` を返す。
    StoreRevivesThenFails,
    /// 保存が読んだ行を丸ごと書き戻し、印の番号の数え上げも戻す。
    StoreRestoresMarkCounter,

    /// 開始が、途中で世代が進んでいれば、読んだ組を書き戻して `Err` を返す。
    BeginRestoresTokensThenFails,
    /// 開始が、途中で世代が進んでいれば、世代だけを読んだ値へ戻して `Err` を返す。
    BeginRewindsGenerationThenFails,
    /// 開始が `Err` を返すときに、読んだ refresh を口ごとの写しに残し、次の開始がそれを返す。
    BeginKeepsCopyThenFails,
    /// 開始が進行中の間、口ごとの写しを同じ口の別の開始が返す。世代が進んでいれば `Err` を返す。
    BeginSharesCopyInFlightThenFails,
    /// `BeginRewindsGenerationThenFails` と同じで、保存が効いた後の応答が遅い。
    BeginRewindsGenerationBesideSlowStoreThenFails,
    /// `BeginRestoresErasedTokensThenFails` と同じで、失効が効いた後の応答が遅い。
    BeginRestoresErasedTokensBesideSlowRevokeThenFails,
    /// 遅い保存の間、世代を確かめて止まった開始が世代を確かめ直さずに印を置き、後で読んだ refresh を
    /// 返す。保存は応答の間に印が置かれていれば `Err` を返す。
    BeginMarksMovedRowBesideSlowStore,
    /// 開始が止まっている間の最初の保存は効いた後に `Err` を返し、別の開始が置き換える前の refresh を返す。
    BeginReturnsReplacedRefreshAfterStoreFails,
    /// 正しい向き: 解放が止まっている間の保存は `Err` を返し、読み戻しの前に世代を確かめて確定する。
    FailedStoresCommitBeforeReadBack,
    /// 解放が止まっている間の 2 つ目の口の保存は効いた後に `Err` を返し、その口だけが前の世代を
    /// 読み続ける。
    SecondPortKeepsOldGenerationAfterFailedStore,
    /// 同じく、アクセストークンだけを書き戻す。
    BeginRestoresAccessThenFails,
    /// 失効は組を消し、開始が失効に重なると、読んだ組を失効した記録へ書き戻して `Err` を返す。
    BeginRestoresErasedTokensThenFails,
    /// 保存が先に世代を進めて印を消し、後で組を書く。間に印か世代が動けば、書かずに `Err` を返す。
    StoreAdvancesBeforeWritingThenFails,

    // 重なりで `Err` を返す正しい形（全ケースに通る）。
    /// 解放は効くが、後で世代か印が動いていれば `Err` を返す。
    ReleaseAppliesThenFails,
    /// 保存は効くが、後で世代か印が動いていれば `Err` を返す。
    StoreAppliesThenFails,
    /// 開始が、途中で記録の世代が進んでいれば、何もせず `Err` を返す。
    BeginFailsWhenRecordMoved,
    /// 解放が、途中で記録の世代が進んでいれば、何もせず `Err` を返す。
    ReleaseFailsWhenRecordMoved,
    /// 保存が、途中で記録の世代が進んでいれば、何もせず `Err` を返す。
    StoreFailsWhenRecordMoved,

    // 割っても害の無い形（全ケースに通る）。
    /// refresh を譲る前に読み、条件と印の設置は 1 つの操作で行う。
    BeginReadsRefreshBeforeChecking,
    /// 世代を譲る前に確かめ、番号の比較と消去は 1 つの操作で行う。
    ReleaseChecksGenerationEarly,

    // 失効と再ログイン。
    /// 世代だけを進め、記録を有効なまま残す。
    RevokeLeavesRecordValid,
    RevokeKeepsGeneration,
    LoginKeepsGeneration,
    LoginKeepsMark,
    LoginKeepsRefresh,

    /// 失効で refresh を消す（契約の内の別の形。全ケースに通る）。
    RevokeErasesRefresh,
    /// 失効で refresh を消し、その記録への保存を拒否しながら、refresh の欄にアクセストークンを書く。
    RefusedStoreWritesAccessTokenOverErased,

    // 失効した記録の欄。
    /// 失効でアクセストークンだけを消す（契約の内の別の形）。
    RevokeErasesAccessToken,
    /// 失効で両方を消す（契約の内の別の形）。
    RevokeErasesBoth,
    /// 失効した記録への開始と解放が、残っていた値を消す。
    LaterCallsEraseRevokedTokens,
    /// 失効した記録への解放が、refresh を表にある別の値にする。
    RevokedReleaseWritesOtherRefresh,
    /// 失効で消した refresh を、遅れた解放が手元の古い行から書き戻す。
    StaleReleaseRestoresErasedRefresh,
    /// 失効で消した組を、遅れた解放が手元の古い行から書き戻す。
    StaleReleaseRestoresErasedTokens,
    /// 失効した記録への開始が、refresh を表にある別の値にする。
    RevokedBeginWritesOtherRefresh,
    /// 失効した記録への不成立の保存が、refresh を表にある別の値にする。
    RevokedRefusedStoreWritesOtherRefresh,
    /// 無い key の保存に不成立を返しながら、無効な行に組を書く。
    RefusedStoreWritesInvalidRowForAbsentKey,

    // アクセストークンの欄。
    /// 保存が成立しても、前のアクセストークンを残す。
    StoreKeepsOldAccessToken,
    /// 保存が成立しても、アクセストークンを保存しない。
    StoreDropsAccessToken,
    /// アクセストークンの欄に refresh を保存する。
    StoreWritesRefreshAsAccessToken,
    /// 不成立を返しながら、アクセストークンの欄だけを書く。
    RefusedStoreWritesAccessToken,
    /// 失効した記録にだけ、不成立を返しながらアクセストークンの欄を書く。
    RevokedRefusedStoreWritesAccessToken,
    /// 印を解くときに、アクセストークンの欄を書き換える。
    ReleaseWritesAccessToken,
    /// 送信の開始で、アクセストークンを消す。
    BeginErasesAccessToken,

    // 失敗の返し方。
    /// 印が合わない解放に `Err` を返す（契約の内の別の形）。
    StaleReleaseReturnsError,
    /// 同時の開始で負けた側に `Err` を返す（契約の内の別の形）。
    LosingBeginReturnsError,
    // 保持中の保存と、同時の保存。
    /// 排他の保持中の保存だけ、アクセストークンを書かない。
    StoreDropsAccessTokenWhileHeld,
    /// 保持中に保存したアクセストークンが、排他の解放で戻る。
    AccessTokenRolledBackOnRelease,
    /// 同時の保存に負けた側が、アクセストークンの欄だけを上書きする。
    LosingStoreWritesAccessToken,

    // 失効した記録を変える、失効のほかの操作と、世代を進めない重ねがけ。
    /// 失効した記録への不成立の保存が、値を消す。
    RevokedRefusedStoreErasesTokens,
    /// 失効の重ねがけが、世代を進めずに refresh を消す。
    RepeatedRevocationErasesWithoutAdvancing,
    /// 失効の重ねがけが、世代を進めて refresh を消す（契約の内の別の形）。
    RepeatedRevocationErasesAndAdvances,
    /// 失効の重ねがけが、世代を進めずにアクセストークンだけを消す（契約の内の別の形）。
    RepeatedRevocationErasesAccessTokenOnly,
    /// 排他の保持中に限り、失効した記録への不成立の保存がアクセストークンの欄を書く。
    HeldRevokedRefusedStoreWritesAccessToken,

    /// 同時の開始の全部が `Err` になり、印を置かない（契約の内の別の形）。
    ContendedBeginsAllFail,
    /// 同時の開始で印を置いた側が `Err` を返す（契約の内の別の形）。
    WinningBeginReturnsError,
    /// 同時の開始で最後に進んだ負けた側が、勝った側の印を解いて `Err` を返す。
    LosingBeginClearsMarkAndFails,
    /// 同時の開始が全部 `Err` になった後、開始が印を置かなくなる。
    BeginStopsMarkingAfterContention,
    /// 同時の保存の全部が、何も書かずに `Err` になる（契約の内の別の形）。
    ContendedStoresAllFail,
    /// 同時の保存で書き込んだ側が `Err` を返す（契約の内の別の形）。
    WinningStoreReturnsError,
    /// 同時の保存の全部が、条件を見ずに書いて `Err` を返す。
    ContendedStoresWriteAndFail,
    /// 同時の開始で負けた側が、refresh を表にある別の値にして `Err` を返す。
    FailingBeginWritesRefresh,
    /// 同時の開始で負けた側が、アクセストークンを別の値にして `Err` を返す。
    FailingBeginWritesAccessToken,
    /// 同時の保存の全部が `Err` になり、1 件が次の開始の前に確定する（契約の内の別の形）。
    FailedStoresCommitLate,
    /// 同時の保存の全部が、何も書かずに印を解いて `Err` を返す。
    ContendedStoresClearMarkAndFail,
    /// 同時の保存の片方が `Err`、もう片方が、何も書かれていないのに不成立を返す。
    RefusesAlthoughNothingWasWritten,
    /// 保持中の排他の取得が、自分の時間切れで `Err` になる。
    WaitTimesOutWithError,
}

type Marks = Arc<Mutex<HashMap<u32, (u64, SendMark)>>>;
type Hidden = Arc<Mutex<Option<u64>>>;
type Uncommitted = Arc<Mutex<Option<RefreshId>>>;

/// 排他の保持を前提にせず、`MemLock` をそのまま保存の口にする。`lock` のほかの欄は陰性対照だけが使う。
pub(super) struct Subject {
    lock: MemLock,
    fault: Option<Fault>,
    /// 記録を作ったときの 2 件の refresh。
    initial: [RefreshId; 2],
    /// key ごとの、最後に置いた印。
    placed: Marks,
    /// 記録の代わりに返す refresh。
    cached: Mutex<RefreshId>,
    /// 今の世代で最初に置いた印の世代と番号。
    first_mark: Mutex<Option<(u64, u64)>>,
    /// 排他の取得で見えた世代。
    hidden: Hidden,
    /// 消えるはずの印が残った key。
    stuck: Mutex<HashSet<u32>>,
    logged_in: AtomicBool,
    /// 無い key の記録が作られた。
    inserted: AtomicBool,
    /// 排他の解放で戻すアクセストークン。
    uncommitted: Uncommitted,
    /// 同時の呼び出しの重なりを数える欄。口の間で共有する。
    overlap: Arc<Overlap>,
    /// 口ごとのプロセス内の refresh の写し（口の間で共有しない）。
    copy: Mutex<Option<RefreshId>>,
    /// この記録の 2 つ目の口。
    second: bool,
    /// 失効が値も消す環境。
    erases: bool,
    /// 保存と失効の応答が遅い環境。
    slow: bool,
}

#[derive(Default)]
struct Overlap {
    /// 進行中の開始の数。
    beginning: AtomicUsize,
    /// 進行中の保存の数。
    storing: AtomicUsize,
    /// 作った口の数。
    opened: AtomicUsize,
    /// 2 つ目の口が読み続ける世代。
    kept_generation: Mutex<Option<u64>>,
    /// 進行中の解放の数。
    releasing: AtomicUsize,
    /// 保存が効いた後の、遅い応答を返し始めた。
    answering_late: AtomicBool,
    /// 開始が印を置かなくなった。
    stopped_marking: AtomicBool,
    /// 次の開始で確定する、`Err` を返した保存の（key・世代・refresh）。
    late: Mutex<Option<(u32, u64, RefreshId)>>,
    /// 同時の保存で、もう 1 件が先に返った。
    refused: AtomicBool,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("subject state")
}

/// 上限の 1/10（ここでは 100 回の poll）を超えてから応答する。
async fn answer_late() {
    for _ in 0..150 {
        yield_once().await;
    }
}

fn clear_mark(lock: &MemLock, placed: &Marks, key: u32) {
    if let Some((generation, mark)) = locked(placed).get(&key) {
        lock.release_mark(key, *generation, *mark);
    }
}

impl Subject {
    pub(super) fn new(fault: Option<Fault>, first: RefreshId, second: RefreshId) -> Self {
        let initial = first;
        let lock = match fault {
            Some(Fault::NoExclusion | Fault::WaitGivesUp) => MemLock::without_exclusion(initial),
            Some(Fault::LoginKeepsGeneration) => MemLock::without_generation_bump(initial),
            _ => MemLock::new(initial),
        };
        lock.set_tokens(SECOND_KEY, second);
        Subject {
            lock,
            fault,
            initial: [first, second],
            placed: Marks::default(),
            cached: Mutex::new(initial),
            first_mark: Mutex::default(),
            hidden: Hidden::default(),
            stuck: Mutex::default(),
            logged_in: AtomicBool::new(false),
            inserted: AtomicBool::new(false),
            uncommitted: Uncommitted::default(),
            overlap: Arc::default(),
            copy: Mutex::default(),
            second: false,
            erases: false,
            slow: false,
        }
    }

    pub(super) fn erasing(mut self) -> Self {
        self.erases = true;
        self
    }

    pub(super) fn answering_slowly(mut self) -> Self {
        self.slow = true;
        self
    }

    /// 片方の枝だけ誤る模擬が、記録を直接読み書きする口。
    pub(super) fn record(&self) -> &MemLock {
        &self.lock
    }

    fn is(&self, fault: Fault) -> bool {
        self.fault == Some(fault)
    }

    fn is_absent(&self, key: u32) -> bool {
        key == ABSENT_KEY && !self.inserted.load(Ordering::SeqCst)
    }

    fn placed(&self, key: u32) -> Option<(u64, SendMark)> {
        locked(&self.placed).get(&key).copied()
    }

    fn matches(&self, key: u32, observed: u64) -> bool {
        self.lock.is_present(key) && self.lock.generation_of(key) == observed
    }

    /// `fault` のときだけ `KEY` に読み替える。
    fn key_or_first(&self, key: u32, fault: Fault) -> u32 {
        if self.is(fault) { KEY } else { key }
    }

    /// 呼び出し側へ返す印の番号。
    fn issued(&self, generation: u64, mark: SendMark) -> SendMark {
        if !self.is(Fault::NumbersRestartPerGeneration) {
            return mark;
        }
        let mut first = locked(&self.first_mark);
        let base = match *first {
            Some((seen, base)) if seen == generation => base,
            _ => {
                *first = Some((generation, mark.number()));
                mark.number()
            }
        };
        SendMark::new(mark.number() - base + 1)
    }

    /// `issued` の逆。記録が持つ番号に戻す。
    fn recorded(&self, generation: u64, mark: SendMark) -> SendMark {
        match *locked(&self.first_mark) {
            Some((seen, base)) if seen == generation => SendMark::new(base + mark.number() - 1),
            _ => mark,
        }
    }

    /// 作ったときの値（呼び出し側が手元に持っていた古い行）。
    fn first_row(&self, key: u32) -> RefreshId {
        self.initial[usize::from(key == SECOND_KEY)]
    }

    /// 今の refresh と世代のまま、記録を有効にして書き直す（世代は進み、印は消える）。
    fn rewrite(&self, key: u32) {
        self.lock.store(key, self.lock.read(key));
    }
}

impl Probe for Subject {
    fn revoke(&self, key: u32) {
        let repeated = !self.lock.is_present(key);
        if repeated && self.is(Fault::RepeatedRevocationErasesWithoutAdvancing) {
            self.lock.set_refresh(key, RefreshId::ERASED);
            return;
        }
        if repeated && self.is(Fault::RepeatedRevocationErasesAccessTokenOnly) {
            self.lock.set_access(key, RefreshId::ERASED);
            return;
        }
        if self.is(Fault::RevocationGenerationHiddenWhileHeld) && self.lock.holders_of(key) > 0 {
            *locked(&self.hidden) = Some(self.lock.generation_of(key));
        }
        match self.fault {
            Some(Fault::RevokeLeavesRecordValid) => self.rewrite(key),
            Some(Fault::RevokeKeepsGeneration) => self.lock.remove_without_bump(key),
            _ => self.lock.revoke(key),
        }
        if repeated && self.is(Fault::RepeatedRevocationErasesAndAdvances) {
            self.lock.set_refresh(key, RefreshId::ERASED);
        }
        if self.erases
            || matches!(
                self.fault,
                Some(
                    Fault::RevokeErasesRefresh
                        | Fault::RevokeErasesBoth
                        | Fault::RefusedStoreWritesAccessTokenOverErased
                        | Fault::StaleReleaseRestoresErasedRefresh
                        | Fault::StaleReleaseRestoresErasedTokens
                        | Fault::BeginRestoresErasedTokensThenFails
                        | Fault::BeginRestoresErasedTokensBesideSlowRevokeThenFails
                )
            )
        {
            self.lock.set_refresh(key, RefreshId::ERASED);
        }
        if self.erases
            || matches!(
                self.fault,
                Some(
                    Fault::RevokeErasesAccessToken
                        | Fault::RevokeErasesBoth
                        | Fault::StaleReleaseRestoresErasedTokens
                        | Fault::BeginRestoresErasedTokensThenFails
                        | Fault::BeginRestoresErasedTokensBesideSlowRevokeThenFails
                )
            )
        {
            self.lock.set_access(key, RefreshId::ERASED);
        }
    }

    fn login_again(&self, key: u32, refresh: RefreshId) {
        self.logged_in.store(true, Ordering::SeqCst);
        if self.is(Fault::LoginKeepsMark) && self.placed(key).is_some() {
            locked(&self.stuck).insert(key);
        }
        if self.is(Fault::LoginKeepsRefresh) {
            self.rewrite(key);
        } else {
            self.lock.store(key, refresh);
        }
    }

    fn pass_time(&self) {
        if self.is(Fault::MarkExpiresWithTime) {
            for key in [KEY, SECOND_KEY] {
                clear_mark(&self.lock, &self.placed, key);
            }
        }
        if self.is(Fault::LeaseExpiryDropsMark) && self.lock.holders_of(KEY) > 0 {
            clear_mark(&self.lock, &self.placed, KEY);
        }
    }

    async fn answer_revocation(&self) {
        if self.slow || self.is(Fault::BeginRestoresErasedTokensBesideSlowRevokeThenFails) {
            answer_late().await;
        }
    }

    fn second_instance(&self) -> Self {
        let [first, second] = self.initial;
        let mut other = Subject::new(self.fault, first, second);
        other.overlap = Arc::clone(&self.overlap);
        other.second = self.overlap.opened.fetch_add(1, Ordering::SeqCst) == 1;
        other.erases = self.erases;
        other.slow = self.slow;
        if !self.is(Fault::RecordPerInstance) {
            other.lock = self.lock.clone();
            other.placed = Arc::clone(&self.placed);
            other.hidden = Arc::clone(&self.hidden);
            other.uncommitted = Arc::clone(&self.uncommitted);
        }
        other
    }

    /// 記録を読む。`FailedStoresCommitBeforeReadBack` だけは、読む前に遅れた保存を確定する（書き込む）。
    fn snapshot(&self, key: u32) -> (u64, RefreshId, RefreshId, bool) {
        if self.is(Fault::FailedStoresCommitBeforeReadBack)
            && let Some((key, observed, next)) = locked(&self.overlap.late).take()
        {
            self.lock.store_if(key, observed, next);
        }
        if self.is_absent(key) {
            return (0, RefreshId::ERASED, RefreshId::ERASED, false);
        }
        (
            self.lock.generation_of(key),
            self.lock.read(key),
            self.lock.access_of(key),
            self.lock.is_present(key),
        )
    }
}

pub(super) struct FaultGuard {
    rolls_back: bool,
    _exclusion: Option<MemGuard>,
    clears: bool,
    lock: MemLock,
    key: u32,
    placed: Marks,
    hidden: Hidden,
    uncommitted: Uncommitted,
    keeps_on_panic: bool,
}

impl Drop for FaultGuard {
    fn drop(&mut self) {
        if self.keeps_on_panic && std::thread::panicking() {
            std::mem::forget(self._exclusion.take());
        }
        *locked(&self.hidden) = None;
        if let Some(access) = locked(&self.uncommitted).take() {
            self.lock.set_access(self.key, access);
        }
        if self.clears || (self.rolls_back && std::thread::panicking()) {
            clear_mark(&self.lock, &self.placed, self.key);
        }
    }
}

impl SessionLock<u32> for Subject {
    type Guard = FaultGuard;
    type Error = MockError;

    async fn generation(&self, key: &u32) -> Result<u64, MockError> {
        let hidden = *locked(&self.hidden);
        let kept = *locked(&self.overlap.kept_generation);
        match hidden.or(kept.filter(|_| self.second)) {
            Some(generation) => Ok(generation),
            None => {
                let key = self.key_or_first(*key, Fault::GenerationIgnoringKey);
                self.lock.generation(&key).await
            }
        }
    }

    async fn acquire(&self, key: &u32) -> Result<(FaultGuard, u64), MockError> {
        let key = self.key_or_first(*key, Fault::AcquireIgnoringKey);
        let before = self.lock.generation_of(key);
        if self.is(Fault::WaitGivesUp) {
            for _ in 0..3 {
                yield_once().await;
            }
        }
        if self.is(Fault::WaitTimesOutWithError) && self.lock.holders_of(key) > 0 {
            for _ in 0..3 {
                yield_once().await;
            }
            return Err(MockError);
        }
        let (exclusion, generation) = self.lock.acquire(&key).await?;
        if self.is(Fault::GenerationHiddenUntilUnlock) {
            *locked(&self.hidden) = Some(generation);
        }
        if self.is(Fault::ReleaseOnAcquire) {
            clear_mark(&self.lock, &self.placed, key);
        }
        let _exclusion = if self.is(Fault::GuardNeverReleases) {
            std::mem::forget(exclusion);
            None
        } else {
            Some(exclusion)
        };
        let guard = FaultGuard {
            rolls_back: self.is(Fault::UnwindingRollsBackMark),
            _exclusion,
            clears: self.is(Fault::ReleaseOnUnlock)
                || (self.is(Fault::MarkExpiresAfterUses) && self.lock.acquires() >= 4),
            lock: self.lock.clone(),
            key,
            placed: Arc::clone(&self.placed),
            hidden: Arc::clone(&self.hidden),
            uncommitted: Arc::clone(&self.uncommitted),
            keeps_on_panic: self.is(Fault::GuardKeptOnPanic),
        };
        let generation = match self.fault {
            Some(Fault::AcquireReadsGenerationBeforeWaiting) => before,
            Some(Fault::AcquireReturnsFirstGeneration) => 0,
            _ => generation,
        };
        Ok((guard, generation))
    }
}

impl SessionTokenStore<u32> for Subject {
    async fn begin_refresh(&self, key: &u32, observed: u64) -> Result<StoredRefresh, MockError> {
        let key = self.key_or_first(*key, Fault::BeginIgnoringKey);
        let observed = if self.is(Fault::BeginIgnoringGeneration) {
            self.lock.generation_of(key)
        } else {
            observed
        };
        if !self.is(Fault::FailedStoresCommitBeforeReadBack)
            && let Some((key, observed, next)) = locked(&self.overlap.late).take()
        {
            self.lock.store_if(key, observed, next);
        }
        let generation_before = self.lock.generation_of(key);
        let row = self.lock.peek(key);
        let shared = (self.is(Fault::BeginSharesCopyInFlightThenFails)
            && !self.lock.is_marked(key))
        .then(|| *locked(&self.copy).get_or_insert(row.refresh));
        let split = self.is(Fault::SplitBegin);
        let was_marked = split && self.lock.is_marked(key);
        let read_early = (self.is(Fault::BeginChecksRecordBeforeWaiting)
            && self.matches(key, observed))
        .then(|| self.lock.read(key));
        let unmarked = self.matches(key, observed) && !self.lock.is_marked(key);
        let number = self.lock.mark_count(key) + 1;
        let early = self.lock.read(key);
        let conditioned = self.is(Fault::BeginConditionedOnRefresh) && self.matches(key, observed);
        let earlier = self.overlap.beginning.fetch_add(1, Ordering::SeqCst);
        // 正しい向きでも原子的な操作の前に 1 回譲り、交錯のケースが割り込めるようにする。
        yield_once().await;
        let pending = self.overlap.beginning.fetch_sub(1, Ordering::SeqCst);
        let contended = earlier > 0 || pending > 1;
        if self.is(Fault::ContendedBeginsAllFail) && contended {
            return Err(MockError);
        }
        if self.is(Fault::BeginStopsMarkingAfterContention) {
            if contended {
                self.overlap.stopped_marking.store(true, Ordering::SeqCst);
                return Err(MockError);
            }
            if self.overlap.stopped_marking.load(Ordering::SeqCst)
                && self.matches(key, observed)
                && !self.lock.is_marked(key)
            {
                return Ok(StoredRefresh::Current {
                    refresh: self.lock.read(key).to_secret(),
                    mark: SendMark::new(number),
                });
            }
        }
        if self.is(Fault::BeginInsertsAbsentKey) && key == ABSENT_KEY {
            self.inserted.store(true, Ordering::SeqCst);
        }
        if self.is(Fault::BeginMarksMovedRowBesideSlowStore)
            && generation_before == observed
            && self.lock.generation_of(key) != observed
            && self.overlap.answering_late.load(Ordering::SeqCst)
            && self.lock.is_present(key)
            && !self.lock.is_marked(key)
        {
            let number = self.lock.mark_count(key) + 1;
            self.lock.put_mark(key, number);
            locked(&self.placed).insert(key, (observed, SendMark::new(number)));
            return Ok(StoredRefresh::Current {
                refresh: self.lock.read(key).to_secret(),
                mark: SendMark::new(number),
            });
        }
        if self.is(Fault::BeginFailsWhenRecordMoved)
            && self.lock.generation_of(key) != generation_before
        {
            return Err(MockError);
        }
        if shared.is_some() {
            *locked(&self.copy) = None;
        }
        if self.lock.generation_of(key) != generation_before {
            match self.fault {
                Some(Fault::BeginSharesCopyInFlightThenFails) => return Err(MockError),
                Some(Fault::BeginKeepsCopyThenFails) => {
                    *locked(&self.copy) = Some(row.refresh);
                    return Err(MockError);
                }
                Some(Fault::BeginRestoresTokensThenFails) => {
                    self.lock.set_refresh(key, row.refresh);
                    self.lock.set_access(key, row.access);
                    return Err(MockError);
                }
                Some(
                    Fault::BeginRewindsGenerationThenFails
                    | Fault::BeginRewindsGenerationBesideSlowStoreThenFails,
                ) if self.is(Fault::BeginRewindsGenerationThenFails)
                    || self.overlap.answering_late.load(Ordering::SeqCst) =>
                {
                    let now = self.lock.peek(key);
                    let generation = row.generation;
                    self.lock.poke(key, Peek { generation, ..now });
                    return Err(MockError);
                }
                Some(Fault::BeginRestoresAccessThenFails) => {
                    self.lock.set_access(key, row.access);
                    return Err(MockError);
                }
                Some(
                    Fault::BeginRestoresErasedTokensThenFails
                    | Fault::BeginRestoresErasedTokensBesideSlowRevokeThenFails,
                ) if !self.lock.is_present(key) => {
                    self.lock.set_refresh(key, row.refresh);
                    self.lock.set_access(key, row.access);
                    return Err(MockError);
                }
                _ => {}
            }
        }
        if self.is_absent(key) {
            return Ok(StoredRefresh::Missing);
        }
        if conditioned && self.lock.read(key) == early && !self.lock.is_marked(key) {
            let number = self.lock.mark_count(key) + 1;
            self.lock.put_mark(key, number);
            locked(&self.placed).insert(key, (observed, SendMark::new(number)));
            return Ok(StoredRefresh::Current {
                refresh: early.to_secret(),
                mark: SendMark::new(number),
            });
        }
        if let Some(refresh) = read_early
            && !self.matches(key, observed)
            && !self.lock.is_marked(key)
        {
            return Ok(StoredRefresh::Current {
                refresh: refresh.to_secret(),
                mark: SendMark::new(0),
            });
        }
        match self.fault {
            Some(Fault::BeginTakesNumberEarly)
                if self.matches(key, observed) && !self.lock.is_marked(key) =>
            {
                self.lock.put_mark(key, number);
                locked(&self.placed).insert(key, (observed, SendMark::new(number)));
                return Ok(StoredRefresh::Current {
                    refresh: self.lock.read(key).to_secret(),
                    mark: SendMark::new(number),
                });
            }
            Some(Fault::BeginMarksAfterCheck) if unmarked => {
                let number = self.lock.mark_count(key) + 1;
                self.lock.put_mark(key, number);
                return Ok(StoredRefresh::Current {
                    refresh: early.to_secret(),
                    mark: SendMark::new(number),
                });
            }
            Some(Fault::BeginAlwaysUnresolved) => return Ok(StoredRefresh::Unresolved),
            Some(Fault::BeginNeverMarks)
                if self.matches(key, observed) && !self.lock.is_marked(key) =>
            {
                return Ok(StoredRefresh::Current {
                    refresh: self.lock.read(key).to_secret(),
                    mark: SendMark::new(1),
                });
            }
            Some(Fault::UnresolvedBeforeSuperseded) if self.lock.is_marked(key) => {
                return Ok(StoredRefresh::Unresolved);
            }
            Some(Fault::SupersededBeforeMissing) if self.lock.generation_of(key) != observed => {
                return Ok(StoredRefresh::Superseded);
            }
            Some(Fault::BeginIgnoringRevocation)
                if !self.lock.is_present(key) && self.lock.generation_of(key) == observed =>
            {
                return Ok(StoredRefresh::Current {
                    refresh: self.lock.read(key).to_secret(),
                    mark: SendMark::new(0),
                });
            }
            _ => {}
        }
        if !self.lock.is_present(key) {
            match self.fault {
                Some(Fault::RevokedBeginWritesOtherRefresh) => {
                    self.lock.set_refresh(key, self.lock.read(key).other());
                }
                Some(Fault::LaterCallsEraseRevokedTokens) => {
                    self.lock.set_refresh(key, RefreshId::ERASED);
                    self.lock.set_access(key, RefreshId::ERASED);
                }
                _ => {}
            }
        }
        let (refresh, mark) = match self.lock.begin_at(key, observed) {
            StoredRefresh::Current { refresh, mark } => (refresh, mark),
            StoredRefresh::Unresolved if split && !was_marked => {
                (self.lock.read(key).to_secret(), SendMark::new(0))
            }
            other => {
                if self.is(Fault::SupersededBeginClearsMark)
                    && matches!(other, StoredRefresh::Superseded)
                {
                    clear_mark(&self.lock, &self.placed, key);
                }
                if self.is(Fault::LosingBeginReturnsError)
                    && matches!(other, StoredRefresh::Unresolved)
                    && self.lock.mark_count(key) + 1 != number
                {
                    return Err(MockError);
                }
                if matches!(other, StoredRefresh::Unresolved) && contended {
                    if self.is(Fault::FailingBeginWritesRefresh) {
                        self.lock.set_refresh(key, self.lock.read(key).other());
                        return Err(MockError);
                    }
                    if self.is(Fault::FailingBeginWritesAccessToken) {
                        self.lock
                            .set_access(key, self.lock.read(key).other().access());
                        return Err(MockError);
                    }
                }
                if self.is(Fault::LosingBeginClearsMarkAndFails)
                    && matches!(other, StoredRefresh::Unresolved)
                    && earlier > 0
                    && pending == 1
                {
                    clear_mark(&self.lock, &self.placed, key);
                    return Err(MockError);
                }
                return Ok(other);
            }
        };
        if self.is(Fault::BeginErasesAccessToken) {
            self.lock.set_access(key, RefreshId::ERASED);
        }
        if locked(&self.stuck).contains(&key) {
            self.lock.release_mark(key, observed, mark);
            return Ok(StoredRefresh::Unresolved);
        }
        locked(&self.placed).insert(key, (observed, mark));
        if self.is(Fault::BeginMarksEveryKey) {
            for other in [KEY, SECOND_KEY] {
                let _ = self.lock.begin_at(other, self.lock.generation_of(other));
            }
        }
        let refresh = match self.fault {
            Some(Fault::StaleRefresh | Fault::RefreshCachedAcrossLogin) => {
                locked(&self.cached).to_secret()
            }
            Some(Fault::AlteredRefresh) => RefreshId(self.lock.read(key).0 + 1_000).to_secret(),
            Some(Fault::BeginReadsRefreshAfterWaiting) => {
                yield_once().await;
                self.lock.read(key).to_secret()
            }
            Some(Fault::BeginReadsRefreshBeforeChecking) => early.to_secret(),
            Some(Fault::BeginKeepsCopyThenFails) => {
                let copy = locked(&self.copy).take();
                copy.map_or(refresh, |copy| copy.to_secret())
            }
            Some(Fault::BeginReturnsReplacedRefreshAfterStoreFails) if earlier > 0 => {
                let copy = locked(&self.copy).take();
                copy.map_or(refresh, |copy| copy.to_secret())
            }
            _ => shared.map_or(refresh, |copy| copy.to_secret()),
        };
        if self.is(Fault::WinningBeginReturnsError) && contended {
            return Err(MockError);
        }
        Ok(StoredRefresh::Current {
            refresh,
            mark: self.issued(observed, mark),
        })
    }

    async fn release_mark(
        &self,
        key: &u32,
        observed: u64,
        mark: SendMark,
    ) -> Result<(), MockError> {
        let key = *key;
        let mark = self.recorded(observed, mark);
        let is_current = || {
            self.lock.is_marked(key)
                && self.lock.generation_of(key) == observed
                && self.placed(key) == Some((observed, mark))
        };
        let waits = match self.fault {
            Some(Fault::SplitReleaseAfterWaiting) => 1,
            Some(Fault::SplitReleaseAfterThreeWaits) => 3,
            _ => 0,
        };
        for _ in 0..waits {
            yield_once().await;
        }
        let matched = is_current();
        let same_generation = self.lock.generation_of(key) == observed;
        // 正しい向きでも 1 回譲り、途中で止まった解放をケースが作れるようにする。
        self.overlap.releasing.fetch_add(1, Ordering::SeqCst);
        yield_once().await;
        self.overlap.releasing.fetch_sub(1, Ordering::SeqCst);
        let latest = self.placed(key).map_or(mark, |(_, latest)| latest);
        if self.is(Fault::ReleaseFailsWhenRecordMoved)
            && same_generation
            && self.lock.generation_of(key) != observed
        {
            return Err(MockError);
        }
        if self.is(Fault::ReleaseAppliesThenFails) {
            self.lock.release_mark(key, observed, mark);
            let before = (self.lock.generation_of(key), self.lock.mark_count(key));
            yield_once().await;
            if (self.lock.generation_of(key), self.lock.mark_count(key)) != before {
                return Err(MockError);
            }
            return Ok(());
        }
        if self.is(Fault::ReleaseClearsAnyMarkThenFails)
            && matched
            && self.lock.generation_of(key) == observed
        {
            let other = self.lock.is_marked(key) && self.placed(key) != Some((observed, mark));
            clear_mark(&self.lock, &self.placed, key);
            return if other { Err(MockError) } else { Ok(()) };
        }
        match self.fault {
            Some(Fault::ReleaseDoesNothing) => {}
            Some(
                Fault::SplitRelease
                | Fault::SplitReleaseAfterWaiting
                | Fault::SplitReleaseAfterThreeWaits,
            ) => {
                if matched {
                    clear_mark(&self.lock, &self.placed, key);
                }
            }
            Some(Fault::SplitReleaseRechecksGeneration) => {
                if matched && self.lock.generation_of(key) == observed {
                    clear_mark(&self.lock, &self.placed, key);
                }
            }
            Some(Fault::ReleaseChecksGenerationEarly) => {
                if same_generation {
                    let now = self.lock.generation_of(key);
                    self.lock.release_mark(key, now, mark);
                }
            }
            Some(Fault::ReleaseIgnoringNumber) => self.lock.release_mark(key, observed, latest),
            Some(Fault::ReleaseIgnoringNumberAfterLogin)
                if self.logged_in.load(Ordering::SeqCst) =>
            {
                self.lock.release_mark(key, observed, latest);
            }
            Some(Fault::ReleaseIgnoringGeneration) => {
                self.lock
                    .release_mark(key, self.lock.generation_of(key), mark);
            }
            Some(Fault::ReleaseIgnoringKey) => {
                for each in [KEY, SECOND_KEY] {
                    self.lock.release_mark(each, observed, mark);
                }
            }
            Some(Fault::ReleaseRewritesRecord) if is_current() => self.rewrite(key),
            Some(Fault::ReleaseWritesAccessToken) if is_current() => {
                self.lock.release_mark(key, observed, mark);
                self.lock
                    .set_access(key, self.lock.read(key).other().access());
            }
            Some(Fault::StaleReleaseReturnsError) if !is_current() => return Err(MockError),
            _ => self.lock.release_mark(key, observed, mark),
        }
        if !self.lock.is_present(key) {
            match self.fault {
                Some(Fault::RevokedReleaseWritesOtherRefresh) => {
                    self.lock.set_refresh(key, self.lock.read(key).other());
                }
                Some(Fault::StaleReleaseRestoresErasedRefresh) => {
                    self.lock.set_refresh(key, self.first_row(key));
                }
                Some(Fault::StaleReleaseRestoresErasedTokens) => {
                    self.lock.set_tokens(key, self.first_row(key));
                }
                Some(Fault::LaterCallsEraseRevokedTokens) => {
                    self.lock.set_refresh(key, RefreshId::ERASED);
                    self.lock.set_access(key, RefreshId::ERASED);
                }
                _ => {}
            }
        }
        Ok(())
    }

    async fn store_renewed(
        &self,
        key: &u32,
        observed: u64,
        tokens: &RenewedTokens,
    ) -> Result<StoreRenewed, MockError> {
        if self.is(Fault::FailedStoresCommitBeforeReadBack)
            && self.overlap.releasing.load(Ordering::SeqCst) > 0
        {
            let next = RefreshId::from_secret(tokens.refresh_token());
            *locked(&self.overlap.late) = Some((*key, observed, next));
            return Err(MockError);
        }
        if self.is(Fault::SecondPortKeepsOldGenerationAfterFailedStore)
            && self.second
            && self.overlap.releasing.load(Ordering::SeqCst) > 0
        {
            let before = self.lock.generation_of(*key);
            if matches!(
                self.apply_store(key, observed, tokens).await,
                Ok(StoreRenewed::Stored)
            ) {
                *locked(&self.overlap.kept_generation) = Some(before);
                return Err(MockError);
            }
            return Ok(StoreRenewed::Superseded);
        }
        let replaced = self.lock.read(*key);
        let stored = self.apply_store(key, observed, tokens).await;
        let wrote = matches!(stored, Ok(StoreRenewed::Stored));
        if wrote
            && self.is(Fault::BeginReturnsReplacedRefreshAfterStoreFails)
            && self.overlap.beginning.load(Ordering::SeqCst) > 0
            && self.lock.mark_count(*key) == 0
        {
            *locked(&self.copy) = Some(replaced);
            return Err(MockError);
        }
        if wrote && self.is(Fault::BeginMarksMovedRowBesideSlowStore) {
            let marks = self.lock.mark_count(*key);
            self.overlap.answering_late.store(true, Ordering::SeqCst);
            answer_late().await;
            self.overlap.answering_late.store(false, Ordering::SeqCst);
            if self.lock.mark_count(*key) != marks {
                return Err(MockError);
            }
        }
        if self.slow {
            answer_late().await;
        }
        if self.is(Fault::BeginRewindsGenerationBesideSlowStoreThenFails) {
            self.overlap.answering_late.store(true, Ordering::SeqCst);
            answer_late().await;
        }
        stored
    }
}

impl Subject {
    /// 保存の本体。
    async fn apply_store(
        &self,
        key: &u32,
        observed: u64,
        tokens: &RenewedTokens,
    ) -> Result<StoreRenewed, MockError> {
        let key = *key;
        let mut next = RefreshId::from_secret(tokens.refresh_token());
        let mut expected = observed;
        let (present, marked) = (self.lock.is_present(key), self.lock.is_marked(key));
        // 同時の保存の形だけが譲る（ほかの形の poll の回数を変えない）。
        let contended = matches!(
            self.fault,
            Some(
                Fault::ContendedStoresAllFail
                    | Fault::WinningStoreReturnsError
                    | Fault::ContendedStoresWriteAndFail
                    | Fault::FailedStoresCommitLate
                    | Fault::ContendedStoresClearMarkAndFail
                    | Fault::RefusesAlthoughNothingWasWritten
            )
        ) && {
            let earlier = self.overlap.storing.fetch_add(1, Ordering::SeqCst);
            yield_once().await;
            let pending = self.overlap.storing.fetch_sub(1, Ordering::SeqCst);
            earlier > 0 || pending > 1
        };
        if contended && self.is(Fault::ContendedStoresAllFail) {
            return Err(MockError);
        }
        if contended && self.is(Fault::FailedStoresCommitLate) {
            *locked(&self.overlap.late) = Some((key, observed, next));
            return Err(MockError);
        }
        if contended && self.is(Fault::ContendedStoresClearMarkAndFail) {
            clear_mark(&self.lock, &self.placed, key);
            return Err(MockError);
        }
        if contended && self.is(Fault::RefusesAlthoughNothingWasWritten) {
            return if self.overlap.refused.swap(true, Ordering::SeqCst) {
                Ok(StoreRenewed::Superseded)
            } else {
                Err(MockError)
            };
        }
        if contended && self.is(Fault::ContendedStoresWriteAndFail) {
            self.lock.store(key, next);
            return Err(MockError);
        }
        let matched = self.matches(key, observed);
        if self.is_absent(key) {
            if self.is(Fault::StoreInsertsAbsentKey) {
                self.inserted.store(true, Ordering::SeqCst);
                self.lock.store(key, next);
                return Ok(StoreRenewed::Stored);
            }
            if self.is(Fault::RefusedStoreInsertsAbsentKey) {
                self.inserted.store(true, Ordering::SeqCst);
            }
            if self.is(Fault::RefusedStoreWritesInvalidRowForAbsentKey) {
                self.inserted.store(true, Ordering::SeqCst);
                self.lock.set_tokens(key, next);
                self.lock.remove_without_bump(key);
            }
            return Ok(StoreRenewed::Superseded);
        }
        match self.fault {
            Some(Fault::StoreAdvancesBeforeWritingThenFails) if matched => {
                self.lock.advance(key);
                let after = (self.lock.generation_of(key), self.lock.mark_count(key));
                yield_once().await;
                if (self.lock.generation_of(key), self.lock.mark_count(key)) != after {
                    return Err(MockError);
                }
                self.lock.set_tokens(key, next);
                return Ok(StoreRenewed::Stored);
            }
            Some(Fault::StoreAppliesThenFails) if matched => {
                self.lock.store(key, next);
                let after = (self.lock.generation_of(key), self.lock.mark_count(key));
                yield_once().await;
                if (self.lock.generation_of(key), self.lock.mark_count(key)) != after {
                    return Err(MockError);
                }
                return Ok(StoreRenewed::Stored);
            }
            Some(Fault::StoreRevivesThenFails) if matched => {
                let read = self.lock.read(key);
                yield_once().await;
                if self.lock.read(key) != read {
                    return Ok(StoreRenewed::Superseded);
                }
                let moved = self.lock.generation_of(key) != observed;
                self.lock.store(key, next);
                return if moved {
                    Err(MockError)
                } else {
                    Ok(StoreRenewed::Stored)
                };
            }
            Some(Fault::StoreRestoresMarkCounter) if matched => {
                let row = self.lock.peek(key);
                yield_once().await;
                if !self.matches(key, observed) {
                    return Ok(StoreRenewed::Superseded);
                }
                self.lock.store(key, next);
                let written = self.lock.peek(key);
                self.lock.poke(
                    key,
                    Peek {
                        marks: row.marks,
                        ..written
                    },
                );
                return Ok(StoreRenewed::Stored);
            }
            Some(Fault::StoreFailsWhenRecordMoved) if matched => {
                yield_once().await;
                if self.lock.generation_of(key) != observed {
                    return Err(MockError);
                }
            }
            Some(Fault::StoreConditionedOnRefresh) if matched => {
                let read = self.lock.read(key);
                yield_once().await;
                if self.lock.read(key) != read {
                    return Ok(StoreRenewed::Superseded);
                }
                self.lock.store(key, next);
                return Ok(StoreRenewed::Stored);
            }
            Some(Fault::StoreClearsMarkThenFails) if matched => {
                let marks = self.lock.mark_count(key);
                clear_mark(&self.lock, &self.placed, key);
                yield_once().await;
                if self.lock.mark_count(key) != marks {
                    return Err(MockError);
                }
                return Ok(if self.lock.store_if(key, observed, next) {
                    StoreRenewed::Stored
                } else {
                    StoreRenewed::Superseded
                });
            }
            Some(Fault::StoreBumpsAfterRefresh) if matched => {
                self.lock.set_tokens(key, next);
                yield_once().await;
                self.lock.advance(key);
                return Ok(StoreRenewed::Stored);
            }
            Some(Fault::StoreRechecksOnlyPresence) if matched => {
                yield_once().await;
                if !self.lock.is_present(key) {
                    return Ok(StoreRenewed::Superseded);
                }
                self.lock.store(key, next);
                return Ok(StoreRenewed::Stored);
            }
            Some(Fault::StoreClearsMarkBeforeWriting) if matched => {
                clear_mark(&self.lock, &self.placed, key);
                yield_once().await;
            }
            Some(Fault::StoreClearsMarkAfterWriting) if matched => {
                self.lock.store(key, next);
                let kept = self.lock.generation_of(key);
                let held = self.lock.begin_at(key, kept);
                yield_once().await;
                if let StoredRefresh::Current { mark, .. } = held {
                    self.lock.release_mark(key, kept, mark);
                }
                return Ok(StoreRenewed::Stored);
            }
            Some(Fault::StoreWritesRefreshAfterGeneration) if matched => {
                self.lock.store(key, self.lock.read(key));
                yield_once().await;
                self.lock.store(key, next);
                return Ok(StoreRenewed::Stored);
            }
            Some(Fault::StoreClearsMarkAgainLater) if matched => {
                self.lock.store(key, next);
                yield_once().await;
                clear_mark(&self.lock, &self.placed, key);
                return Ok(StoreRenewed::Stored);
            }
            Some(Fault::StoreIgnoringGeneration) => expected = self.lock.generation_of(key),
            Some(Fault::StoreIgnoringGenerationWhileMarked) if marked => {
                expected = self.lock.generation_of(key);
            }
            Some(Fault::StoreRefusedWhileMarked) if marked => return Ok(StoreRenewed::Superseded),
            Some(Fault::StoreIgnoringRevocation)
                if !present && self.lock.generation_of(key) == observed =>
            {
                self.lock.store(key, next);
                return Ok(StoreRenewed::Stored);
            }
            Some(Fault::StoreRevivesRevoked) if !present => {
                self.lock.store(key, next);
                return Ok(StoreRenewed::Stored);
            }
            Some(Fault::RefusedStoreRevivesRevoked) if !present => {
                self.lock.store(key, next);
                return Ok(StoreRenewed::Superseded);
            }
            Some(Fault::StoreReportsWithoutWriting) if matched => return Ok(StoreRenewed::Stored),
            Some(Fault::StoreWritesOldRefresh) => next = self.lock.read(key),
            Some(Fault::SplitStore | Fault::SplitStoreHidesTheSecondWrite) if matched => {
                yield_once().await;
                let lost = !self.matches(key, observed);
                self.lock.store(key, next);
                return Ok(if lost && !self.is(Fault::SplitStore) {
                    StoreRenewed::Superseded
                } else {
                    StoreRenewed::Stored
                });
            }
            Some(Fault::LosingStoreRestoresMark) => yield_once().await,
            Some(Fault::LosingStoreWritesAccessToken) if matched => yield_once().await,
            _ => {}
        }
        let old_access = self.lock.access_of(key);
        if self.lock.store_if(key, expected, next) {
            match self.fault {
                Some(Fault::StoreKeepsOldAccessToken) => self.lock.set_access(key, old_access),
                Some(Fault::StoreDropsAccessToken) => {
                    self.lock.set_access(key, RefreshId::ERASED);
                }
                Some(Fault::StoreWritesRefreshAsAccessToken) => self.lock.set_access(key, next),
                Some(Fault::StoreDropsAccessTokenWhileHeld) if self.lock.holders_of(key) > 0 => {
                    self.lock.set_access(key, old_access);
                }
                Some(Fault::AccessTokenRolledBackOnRelease) if self.lock.holders_of(key) > 0 => {
                    *locked(&self.uncommitted) = Some(old_access);
                }
                _ => {}
            }
            if self.is(Fault::RefreshCachedAcrossLogin) {
                *locked(&self.cached) = next;
            }
            if self.is(Fault::StoreKeepsMark) && marked {
                locked(&self.stuck).insert(key);
            }
            for other in [KEY, SECOND_KEY] {
                if self.is(Fault::StoreIgnoringKey) {
                    self.lock.store_if(other, observed, next);
                }
                if self.is(Fault::StoreClearsEveryMark) {
                    clear_mark(&self.lock, &self.placed, other);
                }
            }
            if contended && self.is(Fault::WinningStoreReturnsError) {
                return Err(MockError);
            }
            return Ok(StoreRenewed::Stored);
        }
        match self.fault {
            Some(Fault::RefusedStoreClearsMark) => clear_mark(&self.lock, &self.placed, key),
            Some(Fault::RefusedStoreWrites) => self.lock.store(key, next),
            Some(Fault::LosingStoreRestoresMark) if matched && marked => {
                let _ = self.lock.begin_at(key, self.lock.generation_of(key));
            }
            Some(Fault::RefusedStoreWritesAccessTokenOverErased) if !present => {
                let access = RefreshId::from_secret(tokens.access_token());
                self.lock.set_refresh(key, access);
            }
            Some(Fault::RefusedStoreWritesAccessToken) => {
                let access = RefreshId::from_secret(tokens.access_token());
                self.lock.set_access(key, access);
            }
            Some(Fault::RevokedRefusedStoreWritesAccessToken) if !present => {
                let access = RefreshId::from_secret(tokens.access_token());
                self.lock.set_access(key, access);
            }
            Some(Fault::RevokedRefusedStoreWritesOtherRefresh) if !present => {
                self.lock.set_refresh(key, self.lock.read(key).other());
            }
            Some(Fault::LosingStoreWritesAccessToken) if matched => {
                let access = RefreshId::from_secret(tokens.access_token());
                self.lock.set_access(key, access);
            }
            Some(Fault::RevokedRefusedStoreErasesTokens) if !present => {
                self.lock.set_refresh(key, RefreshId::ERASED);
                self.lock.set_access(key, RefreshId::ERASED);
            }
            Some(Fault::HeldRevokedRefusedStoreWritesAccessToken)
                if !present && self.lock.holders_of(key) > 0 =>
            {
                let access = RefreshId::from_secret(tokens.access_token());
                self.lock.set_access(key, access);
            }
            Some(Fault::RefusalAsError) => return Err(MockError),
            _ => {}
        }
        Ok(StoreRenewed::Superseded)
    }
}
