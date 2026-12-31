//! 台帳の最後の番号と DB の番号の比較（`AUDB-70`・`ORST-21`。名前・置き場は仮称で人の確認待ち。crate 内）。
//!
//! 起動時と定期は同じ [`LedgerComparator::compare`] を呼ぶ（`ORST-15`）。起動時は作りたての状態から始め、
//! 周期は呼び出し元が回す。台帳の適用はしない。
//!
//! - 番号を比べる前に、台帳の ID を DB に登録した ID と照らす（`D-2026-12-30-4`・`D-2026-12-30-6`）。違えば
//!   固定する。未登録と読めない場合は固定せず、登録・回復の後の比較で、番号の条件を満たせば一致に戻る。
//! - 未登録か DB の ID を読めない間も台帳を読み、前に見た番号と差の起点を残すので、復元の検知は省かない。
//!   登録した ID と照らす前に見た台帳の番号は、台帳の ID ごとに分けて持ち（[`MAX_PARKED`] 件を超えると古い方を
//!   捨てる）、その間の巻き戻りと猶予を超えた差は固定せずに覚える。照らせた比較で、同じ ID の分だけを
//!   引き継ぎ、覚えた停止があれば固定する。ほかの ID の分は捨てる。適用済みの番号の戻りは、ID と
//!   関係なく固定する。
//! - 照らした後で、台帳の ID が変わるか、登録した ID が別の値に読めたら固定する（後者は Claude の案）。
//! - 戻り値の [`LedgerVerdict::Matched`] のときだけ発行してよい。発行の経路はまだこの結果を読まない
//!   （TASK-549・TASK-565）。
//! - 見つけた差の固定はプロセスの中だけ。解く口は無い。DB の外へ残すのは TASK-564・TASK-565。
//! - 番号の一致は中身の一致を示さない。印の周期の内や一部の表だけの復元は見つからない。
//! - 結果は呼んだ時点のもので、古さを持たない。古い許可を使い続けない規則は呼び出し元が持つ。
//! - 猶予は [`Clock`]（UTC ミリ秒の壁時計）で測る。起点からの経過より小さい巻き戻しはその分だけ猶予を
//!   延ばし、猶予を超える前進と起点より前への逆行は処理中の差を固定する。単調な時計の口は `ports` に無い。
//! - 起点はその番号を台帳から読んだ後の時刻、判定は適用済みの番号を読む前の時刻を使い、保存先の
//!   待ち時間を経過に数えない側に倒す。
//! - 台帳が先だと見た番号は、DB の失敗で停止した比較でも起点を残す。起点があるだけでは固定せず、
//!   DB を読めた比較で未適用のまま猶予を超えていれば固定する。
//! - [`LedgerStopReason::InFlight`] は判定の結果ではない。判定か運用担当の記録を DB の外へ固定するまで、
//!   再適用を呼ばない（`ORST-13`）。

use crate::db_contract::{
    LedgerApplicationStore, LedgerId, LedgerSeq, LedgerSeqMatch, LedgerTip, TombstoneLedger,
};
use crate::ports::Clock;
use std::collections::VecDeque;

/// 台帳が先の差を固定せずに待つ上限。ちょうどは猶予の内（`ORST-13` の `D-2026-12-12-17` の追記の読み）。
/// 緩める設定を置かない。
const GRACE_MS: i64 = 60_000;
/// 1 回の比較で確かめる操作を呼ぶ上限。
const MAX_ATTEMPTS: u32 = 3;
/// 起点を別々に持つ差の上限。超えるときは最も古い 2 件をまとめ、古い方の起点を残す（止まる側）。
/// 追記から 1 分たたずに固定し得るのは、上限の件数が 1 分以内にたまった場合だけ。
const MAX_UNSETTLED: usize = 64;
/// 照らす前に見た台帳の番号を、今の台帳のほかに持つ ID の数の上限。超えると古い方を捨てる。
const MAX_PARKED: usize = 4;

/// 比較の結果。
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LedgerVerdict {
    /// この番号で一致した。
    Matched(LedgerSeq),
    /// 発行を止める。
    Stopped(LedgerStop),
}

impl LedgerVerdict {
    /// 発行してよいか。
    pub(crate) fn permits_issuance(&self) -> bool {
        match self {
            Self::Matched(_) => true,
            Self::Stopped(_) => false,
        }
    }
}

/// 停止の理由と、見た番号。ID と保存先の誤りは持たない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LedgerStop {
    pub(crate) reason: LedgerStopReason,
    pub(crate) ledger: Option<LedgerSeq>,
    pub(crate) applied: Option<LedgerSeq>,
    /// 確かめた番号の巻き戻りの停止では読んだ値、ほかは前に見た値。
    pub(crate) confirmed: Option<LedgerSeq>,
}

/// 停止の理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LedgerStopReason {
    /// 台帳が先で、猶予の内。
    InFlight,
    /// 台帳が先のまま猶予を超えた（時計の逆行を含む）。
    LedgerAhead,
    /// 台帳の番号が、DB の番号か前に見た番号より小さい。
    LedgerBehind,
    /// 適用済みか確かめた番号が、前に見た番号より小さい（適用済みが確かめた番号より小さい形を含む）。
    DbBehind,
    /// 台帳も DB も番号が無い。
    EmptyLedger,
    /// 書き込みが続き、上限回数の内に一致しなかった。
    Unsteady,
    /// 読み取りか確かめる操作の失敗（台帳の ID か DB の ID を読めない場合を含む。固定しない）。
    Unreadable,
    /// 台帳の ID が、DB に登録した ID と違う。起動し直すまで固定する。
    OtherLedger,
    /// DB に台帳の ID が登録されていない。固定しない。
    UnregisteredLedger,
}

impl LedgerStopReason {
    /// 後の比較で解かない理由か。
    fn latches(self) -> bool {
        match self {
            Self::LedgerAhead | Self::LedgerBehind | Self::DbBehind | Self::OtherLedger => true,
            Self::InFlight
            | Self::EmptyLedger
            | Self::Unsteady
            | Self::Unreadable
            | Self::UnregisteredLedger => false,
        }
    }
}

/// 猶予を測っている差。`since_ms` は差を最初に見た比較で台帳を読んだ後の時刻、`target` はその時の
/// 台帳の番号（DB の失敗で適用済みを読めなかった場合を含む）。上限でまとめた差は、古い方の起点を持つ。
#[derive(Debug)]
struct Unsettled {
    target: LedgerSeq,
    since_ms: i64,
}

/// 照らす前に見た台帳が入れ替わったときに、控えておく 1 つの ID の分。
#[derive(Debug)]
struct Parked {
    id: LedgerId,
    seen_ledger: Option<LedgerSeq>,
    unsettled: VecDeque<Unsettled>,
    unchecked_stop: Option<LedgerStop>,
}

/// 比較の状態。1 つの台帳と DB の組に 1 つ持ち、`&mut` で直列に呼ぶ。
#[derive(Debug)]
pub(crate) struct LedgerComparator {
    latched: Option<LedgerStop>,
    /// 見た順の差。[`MAX_UNSETTLED`] 件まで。先頭が猶予を超えれば固定する。
    unsettled: VecDeque<Unsettled>,
    seen_ledger: Option<LedgerSeq>,
    seen_applied: Option<LedgerSeq>,
    seen_confirmed: Option<LedgerSeq>,
    /// `seen_ledger` と `unsettled` が属する台帳の ID。`true` は登録した ID として読めた値、
    /// `false` は照らせない間に台帳から見ただけの値。
    seen_id: Option<(LedgerId, bool)>,
    /// 照らす前の台帳で見た、固定すべき最初の停止（巻き戻りか猶予を超えた差）。同じ ID が登録として
    /// 読めたら固定する。
    unchecked_stop: Option<LedgerStop>,
    /// 照らす前に見た、ほかの ID の分。照らした後は空。
    parked: Vec<Parked>,
}

impl LedgerComparator {
    /// まだ比べていない状態。
    pub(crate) fn new() -> Self {
        Self {
            latched: None,
            unsettled: VecDeque::new(),
            seen_ledger: None,
            seen_applied: None,
            seen_confirmed: None,
            seen_id: None,
            unchecked_stop: None,
            parked: Vec::new(),
        }
    }

    /// 台帳と DB の番号を比べる。差を固定した後は、保存先を呼ばず同じ停止を返す。
    ///
    /// - 前提: `ledger` は台帳の主の保存先、`application` は業務の DB の主を読む。
    /// - 副作用: 確かめる操作が一致したときだけ、DB の確かめた番号が進む。その後に適用済みの巻き戻りと
    ///   分かり、停止を返す場合を含む。
    pub(crate) async fn compare<L, A, C>(
        &mut self,
        ledger: &L,
        application: &A,
        clock: &C,
    ) -> LedgerVerdict
    where
        L: TombstoneLedger,
        A: LedgerApplicationStore,
        C: Clock + ?Sized,
    {
        if let Some(stop) = self.latched {
            return LedgerVerdict::Stopped(stop);
        }
        match self.check(ledger, application, clock).await {
            Ok(seq) => LedgerVerdict::Matched(seq),
            Err(stop) => {
                if stop.reason.latches() {
                    self.latched = Some(stop);
                }
                LedgerVerdict::Stopped(stop)
            }
        }
    }

    async fn check<L: TombstoneLedger, A: LedgerApplicationStore, C: Clock + ?Sized>(
        &mut self,
        ledger: &L,
        application: &A,
        clock: &C,
    ) -> Result<LedgerSeq, LedgerStop> {
        // 台帳より先に読むので、正常時には台帳の番号が確かめた番号より小さく見えない。
        let confirmed = application.confirmed_ledger_seq().await;
        if let Ok(confirmed) = confirmed {
            // 再適用は確かめた番号を進めないので、判定より先に再適用された復元もここに出る。
            if confirmed < self.seen_confirmed {
                return Err(LedgerStop {
                    confirmed,
                    ..self.stop(LedgerStopReason::DbBehind)
                });
            }
            self.seen_confirmed = confirmed;
        }
        // 台帳の番号を判定に使う前に、登録した ID を読む。空の台帳でも ID の理由を先に返す。
        let id = match application.registered_ledger_id().await {
            Ok(Some(id)) => {
                self.accept_registered(id)?;
                id
            }
            Ok(None) => {
                let reason = LedgerStopReason::UnregisteredLedger;
                return Err(self
                    .watch_unchecked(ledger, application, clock, reason, None)
                    .await);
            }
            Err(_) => {
                let reason = LedgerStopReason::Unreadable;
                return Err(self
                    .watch_unchecked(ledger, application, clock, reason, None)
                    .await);
            }
        };
        let first = self.read_ledger(ledger, id).await?;
        let first_at = clock.now();
        // 今回読めなくても、前に見た確かめた番号と比べる。
        if first < self.seen_confirmed {
            return Err(self.stop(LedgerStopReason::LedgerBehind));
        }
        let (mut last, mut last_at) = match first {
            Some(last) => (last, first_at),
            None => {
                let confirmed_read = confirmed.is_ok();
                self.reread_empty_ledger(ledger, application, clock, id, confirmed_read)
                    .await?
            }
        };
        // 前に見た適用済みの番号より小さい台帳は、確かめる操作（DB に書く）の前に止める。
        if Some(last) < self.seen_applied {
            // DB も戻っていれば `DbBehind`。DB を読めなくても、台帳の側の差は残す。
            return Err(match self.read_applied(application).await {
                Err(stop) if stop.reason == LedgerStopReason::DbBehind => stop,
                _ => self.stop(LedgerStopReason::LedgerBehind),
            });
        }
        if confirmed.is_err() {
            return Err(self.unreadable(last, last_at));
        }
        // 確かめる操作は適用済みの番号を追い付かせるので、戻った DB は呼ぶ前にも見る。
        // この読みは台帳より後なので、`last` より大きいことは正常な並行でも起きる。
        if let Err(stop) = self.read_applied(application).await {
            if stop.reason == LedgerStopReason::DbBehind {
                return Err(stop);
            }
            return Err(self.unreadable(last, last_at));
        }
        for _ in 0..MAX_ATTEMPTS {
            // 渡すのは台帳から読んだ番号だけ。DB の番号を渡すと常に一致する。
            // `id` は直前の台帳の読みと一致した値。DB は同じトランザクションでもう 1 回照らす。
            match application
                .advance_confirmed_ledger_seq(LedgerTip::new(id, last))
                .await
            {
                Err(_) => return Err(self.unreadable(last, last_at)),
                Ok(LedgerSeqMatch::DifferentLedger) => {
                    return Err(self.stop(LedgerStopReason::OtherLedger));
                }
                Ok(LedgerSeqMatch::UnregisteredLedger) => {
                    let reason = LedgerStopReason::UnregisteredLedger;
                    let seen = Some((last, last_at));
                    return Err(self
                        .watch_unchecked(ledger, application, clock, reason, seen)
                        .await);
                }
                Ok(LedgerSeqMatch::Matched) => {
                    // 一致は適用済みが `last` だったことを示す。前に見た値より小さければ戻っている。
                    if Some(last) < self.seen_applied {
                        return Err(LedgerStop {
                            applied: Some(last),
                            ..self.stop(LedgerStopReason::DbBehind)
                        });
                    }
                    self.unsettled.clear();
                    self.seen_applied = Some(last);
                    self.seen_confirmed = self.seen_confirmed.max(Some(last));
                    return Ok(last);
                }
                Ok(LedgerSeqMatch::Unmatched { confirmed }) => {
                    if confirmed < self.seen_confirmed {
                        return Err(LedgerStop {
                            confirmed,
                            ..self.stop(LedgerStopReason::DbBehind)
                        });
                    }
                    self.seen_confirmed = confirmed;
                }
            }
            let judged_at = clock.now();
            // 適用は追記の後なので、DB を先に読めば正常時に台帳が小さくは見えない。
            let applied = match self.read_applied(application).await {
                Err(stop) if stop.reason == LedgerStopReason::DbBehind => return Err(stop),
                applied => applied,
            };
            let reread = match self.read_ledger(ledger, id).await {
                Ok(reread) => reread,
                Err(stop) => {
                    self.note_gap(last, last_at);
                    return Err(stop);
                }
            };
            let reread_at = clock.now();
            if reread < self.seen_confirmed {
                return Err(self.stop(LedgerStopReason::LedgerBehind));
            }
            let Ok(applied) = applied else {
                self.note_gap(last, last_at);
                return Err(self.unreadable(reread.unwrap_or(last), reread_at));
            };
            match reread {
                Some(seq) if Some(seq) == applied => (last, last_at) = (seq, reread_at),
                Some(seq) if Some(seq) > applied => {
                    let stop = self.ledger_is_ahead(applied, judged_at);
                    // 判定の後で足す。先に足すと、読み直しの後の起点が判定の時刻より後になる。
                    self.note_gap(last, last_at);
                    self.note_gap(seq, reread_at);
                    return Err(stop);
                }
                _ => return Err(self.stop(LedgerStopReason::LedgerBehind)),
            }
        }
        Err(self.stop(LedgerStopReason::Unsteady))
    }

    /// 登録した ID を受け取る。照らす前に見た分は、同じ ID の分だけを引き継ぐ。
    ///
    /// - エラー: 前に照らした ID と違えば `OtherLedger`。引き継いだ分に固定すべき停止があればそれを返す
    ///   （`LedgerBehind` か `LedgerAhead`）。
    fn accept_registered(&mut self, id: LedgerId) -> Result<(), LedgerStop> {
        match self.seen_id {
            // 登録した ID は書き換わらないので、変わったら DB か台帳の組が替わっている。
            Some((seen, true)) if seen != id => {
                return Err(self.stop(LedgerStopReason::OtherLedger));
            }
            Some((seen, false)) if seen != id => self.switch_unchecked(id),
            _ => {}
        }
        self.seen_id = Some((id, true));
        self.parked.clear();
        match self.unchecked_stop.take() {
            Some(stop) => Err(stop),
            None => Ok(()),
        }
    }

    /// 照らす前の台帳が `id` に替わった。今の分を控え、`id` の控えがあれば戻す。
    fn switch_unchecked(&mut self, id: LedgerId) {
        let next = self.parked.iter().position(|p| p.id == id);
        let next = next.map(|i| self.parked.remove(i));
        if let Some((previous, _)) = self.seen_id {
            if self.parked.len() >= MAX_PARKED {
                self.parked.remove(0);
            }
            self.parked.push(Parked {
                id: previous,
                seen_ledger: self.seen_ledger.take(),
                unsettled: std::mem::take(&mut self.unsettled),
                unchecked_stop: self.unchecked_stop.take(),
            });
        }
        if let Some(next) = next {
            self.seen_ledger = next.seen_ledger;
            self.unsettled = next.unsettled;
            self.unchecked_stop = next.unchecked_stop;
        }
    }

    /// 登録した ID と照らせない間も、確かめる操作を除いて同じ番号の条件を見る。戻り値は停止で、発行を許さない。
    ///
    /// - 適用済みの番号を台帳より先に読む。台帳がそれより小さければ巻き戻り。読めなければ前に見た値で比べる。
    /// - 固定すべき停止（DB の番号の戻り・巻き戻り・猶予を超えた差）は、DB の番号の戻りと照らし終えた台帳の
    ///   ものはその場で返し、照らす前の台帳のものは覚えて `reason` を返す。
    /// - `seen`: この比較で先に台帳から読んだ番号と時刻。判定の後で起点に足し、この呼び出しでは判定しない。
    async fn watch_unchecked<L, A, C>(
        &mut self,
        ledger: &L,
        application: &A,
        clock: &C,
        reason: LedgerStopReason,
        seen: Option<(LedgerSeq, i64)>,
    ) -> LedgerStop
    where
        L: TombstoneLedger,
        A: LedgerApplicationStore,
        C: Clock + ?Sized,
    {
        let judged_at = clock.now();
        let applied = match self.read_applied(application).await {
            Err(stop) if stop.reason == LedgerStopReason::DbBehind => return stop,
            applied => applied.ok(),
        };
        let Ok(head) = ledger.ledger_head().await else {
            if let Some((seq, at)) = seen {
                self.note_gap(seq, at);
            }
            return self.stop(reason);
        };
        let seen_at = clock.now();
        let checked = match self.seen_id {
            Some((id, checked)) if id == head.ledger() => checked,
            Some((_, true)) => return self.stop(LedgerStopReason::OtherLedger),
            _ => {
                self.switch_unchecked(head.ledger());
                self.seen_id = Some((head.ledger(), false));
                false
            }
        };
        let last = head.last();
        // 追記は適用と確定より先なので、先に読んだどの番号より小さくても巻き戻り。
        let fixed = if last
            < self
                .seen_ledger
                .max(self.seen_applied)
                .max(self.seen_confirmed)
        {
            Some(LedgerStop {
                ledger: last,
                ..self.stop(LedgerStopReason::LedgerBehind)
            })
        } else {
            self.seen_ledger = last;
            // この比較で見た差は、判定の後で足す。
            let ahead = match applied {
                Some(applied) if last > applied => Some(self.ledger_is_ahead(applied, judged_at)),
                _ => None,
            };
            for (seq, at) in seen.into_iter().chain(last.map(|seq| (seq, seen_at))) {
                self.note_gap(seq, at);
            }
            ahead.filter(|stop| stop.reason == LedgerStopReason::LedgerAhead)
        };
        match fixed {
            Some(stop) if checked => stop,
            Some(stop) => {
                // 照らしていない台帳では固定せず、覚えておく。
                self.unchecked_stop.get_or_insert(stop);
                self.stop(reason)
            }
            None => self.stop(reason),
        }
    }

    /// 台帳の最後の番号を読む。台帳の ID が `id` と違うか、前に見た番号より小さい（空を含む）と停止。
    /// 違う台帳の番号は、前に見た番号として残さない。
    async fn read_ledger<L: TombstoneLedger>(
        &mut self,
        ledger: &L,
        id: LedgerId,
    ) -> Result<Option<LedgerSeq>, LedgerStop> {
        let Ok(head) = ledger.ledger_head().await else {
            return Err(self.stop(LedgerStopReason::Unreadable));
        };
        if head.ledger() != id {
            return Err(self.stop(LedgerStopReason::OtherLedger));
        }
        let last = head.last();
        if last < self.seen_ledger {
            return Err(LedgerStop {
                ledger: last,
                ..self.stop(LedgerStopReason::LedgerBehind)
            });
        }
        self.seen_ledger = last;
        Ok(last)
    }

    /// 適用済みの番号を読む。前に見た適用済みか確かめた番号より小さい（空を含む）と停止。
    ///
    /// 確かめた番号は適用済みを越えず（`AUDB-70`）、どちらも減らないので、先に見た確かめた番号より
    /// 小さい適用済みは、他の呼び出し元が進めている間でも起きない。
    async fn read_applied<A: LedgerApplicationStore>(
        &mut self,
        application: &A,
    ) -> Result<Option<LedgerSeq>, LedgerStop> {
        let Ok(applied) = application.applied_ledger_seq().await else {
            return Err(self.stop(LedgerStopReason::Unreadable));
        };
        if applied < self.seen_applied || applied < self.seen_confirmed {
            return Err(LedgerStop {
                applied,
                ..self.stop(LedgerStopReason::DbBehind)
            });
        }
        self.seen_applied = applied;
        Ok(applied)
    }

    /// 台帳を空と読み、確かめた番号が無いか読めないとき。適用済みの番号があれば台帳を読み直す。
    ///
    /// - 戻り値: 読み直しが適用済み以上なら、その番号と読んだ後の時刻（通常の比較へ進む）。
    /// - エラー: 適用済みも無ければ `EmptyLedger`（確かめた番号を読めていなければ `Unreadable`）、
    ///   読み直しが空か適用済みより小さければ `LedgerBehind`。
    async fn reread_empty_ledger<L, A, C>(
        &mut self,
        ledger: &L,
        application: &A,
        clock: &C,
        id: LedgerId,
        confirmed_read: bool,
    ) -> Result<(LedgerSeq, i64), LedgerStop>
    where
        L: TombstoneLedger,
        A: LedgerApplicationStore,
        C: Clock + ?Sized,
    {
        let applied = self.read_applied(application).await?;
        if applied.is_none() {
            // 確かめた番号を読めたうえで両方とも無いときだけ、空と分かる。
            return Err(self.stop(if confirmed_read {
                LedgerStopReason::EmptyLedger
            } else {
                LedgerStopReason::Unreadable
            }));
        }
        // 追記は適用より先なので、DB の後に読む台帳は正常時には DB の番号以上になる。
        match self.read_ledger(ledger, id).await? {
            Some(seq) if Some(seq) >= applied => Ok((seq, clock.now())),
            _ => Err(self.stop(LedgerStopReason::LedgerBehind)),
        }
    }

    /// 台帳の番号 `last` が前に見た適用済みの番号より大きければ、差の起点 `seen_at` を残す。
    ///
    /// - `seen_at`: `last` を台帳から読んだ後の時刻。
    /// - 上限を超えるときは、最も古い 2 件を古い方の起点の 1 件にまとめる。
    fn note_gap(&mut self, last: LedgerSeq, seen_at: i64) {
        if Some(last) <= self.seen_applied {
            return;
        }
        if self.unsettled.back().is_some_and(|u| u.target >= last) {
            return;
        }
        if self.unsettled.len() >= MAX_UNSETTLED
            && let Some(oldest) = self.unsettled.pop_front()
            && let Some(next) = self.unsettled.front_mut()
        {
            next.since_ms = oldest.since_ms;
        }
        self.unsettled.push_back(Unsettled {
            target: last,
            since_ms: seen_at,
        });
    }

    /// DB の失敗で `last` を比べられないときの停止。固定はしない。
    fn unreadable(&mut self, last: LedgerSeq, seen_at: i64) -> LedgerStop {
        self.note_gap(last, seen_at);
        self.stop(LedgerStopReason::Unreadable)
    }

    /// 台帳が先の差を、猶予の内か超えたかに分ける。この比較で見た差は、呼び出し元が後で足す。
    ///
    /// - `judged_at`: 適用済みの番号を読む前の時刻。
    /// - 起点は番号ごとに最初に見た時刻で、前の差が済んでも後の番号の起点は後ろへずらさない。
    fn ledger_is_ahead(&mut self, applied: Option<LedgerSeq>, judged_at: i64) -> LedgerStop {
        while self
            .unsettled
            .front()
            .is_some_and(|u| applied >= Some(u.target))
        {
            self.unsettled.pop_front();
        }
        let expired = self.unsettled.front().is_some_and(|u| {
            judged_at
                .checked_sub(u.since_ms)
                .is_none_or(|elapsed| !(0..=GRACE_MS).contains(&elapsed))
        });
        self.stop(if expired {
            LedgerStopReason::LedgerAhead
        } else {
            LedgerStopReason::InFlight
        })
    }

    /// 今見えている番号を添えた停止。
    fn stop(&self, reason: LedgerStopReason) -> LedgerStop {
        LedgerStop {
            reason,
            ledger: self.seen_ledger,
            applied: self.seen_applied,
            confirmed: self.seen_confirmed,
        }
    }
}

#[cfg(test)]
mod tests;
