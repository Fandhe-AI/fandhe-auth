//! 台帳の最後の番号と DB の番号の比較（`AUDB-70`・`ORST-21`。名前・置き場は仮称で人の確認待ち。crate 内）。
//!
//! 起動時と定期は同じ [`LedgerComparator::compare`] を呼ぶ（`ORST-15`）。起動時は作りたての状態から始め、
//! 周期は呼び出し元が回す。台帳の適用はしない。
//!
//! - 戻り値の [`LedgerVerdict::Matched`] のときだけ発行してよい。発行の経路はまだこの結果を読まない
//!   （TASK-549・TASK-565）。
//! - 見つけた差の固定はプロセスの中だけ。解く口は無い。DB の外へ残すのは TASK-564・TASK-565。
//! - 番号の一致は中身の一致を示さない。印の周期の内や一部の表だけの復元は見つからない。
//! - 結果は呼んだ時点のもので、古さを持たない。古い許可を使い続けない規則は呼び出し元が持つ。

use crate::db_contract::{LedgerApplicationStore, LedgerSeq, LedgerSeqMatch, TombstoneLedger};
use crate::ports::Clock;
use std::collections::VecDeque;

/// 台帳が先の差を固定せずに待つ上限（`ORST-13` の `D-2026-12-12-17` の追記の読み）。緩める設定を置かない。
const GRACE_MS: i64 = 60_000;
/// 1 回の比較で確かめる操作を呼ぶ上限。
const MAX_ATTEMPTS: u32 = 3;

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
    /// 適用済みの番号が、前に見た番号より小さい。
    DbBehind,
    /// 台帳も DB も番号が無い。
    EmptyLedger,
    /// 書き込みが続き、上限回数の内に一致しなかった。
    Unsteady,
    /// 読み取りか確かめる操作の失敗。
    Unreadable,
}

impl LedgerStopReason {
    /// 後の比較で解かない理由か。
    fn latches(self) -> bool {
        match self {
            Self::LedgerAhead | Self::LedgerBehind | Self::DbBehind => true,
            Self::InFlight | Self::EmptyLedger | Self::Unsteady | Self::Unreadable => false,
        }
    }
}

/// 猶予を測っている差。`target` は差を最初に見た時の台帳の番号。
#[derive(Debug)]
struct Unsettled {
    target: LedgerSeq,
    since_ms: i64,
}

/// 比較の状態。1 つの台帳と DB の組に 1 つ持ち、`&mut` で直列に呼ぶ。
#[derive(Debug)]
pub(crate) struct LedgerComparator {
    latched: Option<LedgerStop>,
    /// 見た順の差。1 回の比較で増えるのは 1 件まで。先頭が猶予を超えれば固定する。
    unsettled: VecDeque<Unsettled>,
    seen_ledger: Option<LedgerSeq>,
    seen_applied: Option<LedgerSeq>,
}

impl LedgerComparator {
    /// まだ比べていない状態。
    pub(crate) fn new() -> Self {
        Self {
            latched: None,
            unsettled: VecDeque::new(),
            seen_ledger: None,
            seen_applied: None,
        }
    }

    /// 台帳と DB の番号を比べる。差を固定した後は、保存先を呼ばず同じ停止を返す。
    ///
    /// - 前提: `ledger` は台帳の主の保存先、`application` は業務の DB の主を読む。
    /// - 副作用: 一致したときだけ、DB の確かめた番号が進む。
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
        match self.check(ledger, application, clock.now()).await {
            Ok(seq) => LedgerVerdict::Matched(seq),
            Err(stop) => {
                if stop.reason.latches() {
                    self.latched = Some(stop);
                }
                LedgerVerdict::Stopped(stop)
            }
        }
    }

    async fn check<L: TombstoneLedger, A: LedgerApplicationStore>(
        &mut self,
        ledger: &L,
        application: &A,
        now_ms: i64,
    ) -> Result<LedgerSeq, LedgerStop> {
        let mut last = match self.read_ledger(ledger).await? {
            Some(last) => last,
            None => self.reread_empty_ledger(ledger, application).await?,
        };
        // 前に見た適用済みの番号より小さい台帳は、確かめる操作（DB に書く）の前に止める。
        if Some(last) < self.seen_applied {
            // DB も戻っていれば、ここが `DbBehind` を返す。
            self.read_applied(application).await?;
            return Err(self.stop(LedgerStopReason::LedgerBehind));
        }
        for _ in 0..MAX_ATTEMPTS {
            // 渡すのは台帳から読んだ番号だけ。DB の番号を渡すと常に一致する。
            match application.advance_confirmed_ledger_seq(last).await {
                Err(_) => return Err(self.stop(LedgerStopReason::Unreadable)),
                Ok(LedgerSeqMatch::Matched) => {
                    self.unsettled.clear();
                    self.seen_applied = Some(last);
                    return Ok(last);
                }
                Ok(LedgerSeqMatch::Unmatched { .. }) => {}
            }
            // 適用は追記の後なので、DB を先に読めば正常時に台帳が小さくは見えない。
            let applied = self.read_applied(application).await?;
            let reread = self.read_ledger(ledger).await?;
            match reread {
                Some(seq) if Some(seq) == applied => last = seq,
                Some(seq) if Some(seq) > applied => {
                    return Err(self.ledger_is_ahead(seq, applied, now_ms));
                }
                _ => return Err(self.stop(LedgerStopReason::LedgerBehind)),
            }
        }
        Err(self.stop(LedgerStopReason::Unsteady))
    }

    /// 台帳の最後の番号を読む。前に見た番号より小さい（空を含む）と停止。
    async fn read_ledger<L: TombstoneLedger>(
        &mut self,
        ledger: &L,
    ) -> Result<Option<LedgerSeq>, LedgerStop> {
        let Ok(last) = ledger.last_ledger_seq().await else {
            return Err(self.stop(LedgerStopReason::Unreadable));
        };
        if last < self.seen_ledger {
            return Err(LedgerStop {
                ledger: last,
                ..self.stop(LedgerStopReason::LedgerBehind)
            });
        }
        self.seen_ledger = last;
        Ok(last)
    }

    /// 適用済みの番号を読む。前に見た番号より小さい（空を含む）と停止。
    async fn read_applied<A: LedgerApplicationStore>(
        &mut self,
        application: &A,
    ) -> Result<Option<LedgerSeq>, LedgerStop> {
        let Ok(applied) = application.applied_ledger_seq().await else {
            return Err(self.stop(LedgerStopReason::Unreadable));
        };
        if applied < self.seen_applied {
            return Err(LedgerStop {
                applied,
                ..self.stop(LedgerStopReason::DbBehind)
            });
        }
        self.seen_applied = applied;
        Ok(applied)
    }

    /// 台帳を空と読んだとき。DB に番号があれば、その後で台帳を読み直す。
    ///
    /// - 戻り値: 読み直しが DB の番号以上ならその番号（通常の比較へ進む）。
    /// - エラー: DB にも番号が無ければ `EmptyLedger`、読み直しが空か DB より小さければ `LedgerBehind`。
    async fn reread_empty_ledger<L: TombstoneLedger, A: LedgerApplicationStore>(
        &mut self,
        ledger: &L,
        application: &A,
    ) -> Result<LedgerSeq, LedgerStop> {
        let applied = self.read_applied(application).await?;
        let Ok(confirmed) = application.confirmed_ledger_seq().await else {
            return Err(self.stop(LedgerStopReason::Unreadable));
        };
        let db = applied.max(confirmed);
        if db.is_none() {
            return Err(self.stop(LedgerStopReason::EmptyLedger));
        }
        // 追記は適用より先なので、DB の後に読む台帳は正常時には DB の番号以上になる。
        match self.read_ledger(ledger).await? {
            Some(seq) if Some(seq) >= db => Ok(seq),
            _ => Err(self.stop(LedgerStopReason::LedgerBehind)),
        }
    }

    /// 台帳が先の差を、猶予の内か超えたかに分ける。
    ///
    /// 起点は番号ごとに最初に見た時刻で、前の差が済んでも後の番号の起点は後ろへずらさない。
    fn ledger_is_ahead(
        &mut self,
        last: LedgerSeq,
        applied: Option<LedgerSeq>,
        now_ms: i64,
    ) -> LedgerStop {
        if self.unsettled.back().is_none_or(|u| u.target < last) {
            self.unsettled.push_back(Unsettled {
                target: last,
                since_ms: now_ms,
            });
        }
        while self
            .unsettled
            .front()
            .is_some_and(|u| applied >= Some(u.target))
        {
            self.unsettled.pop_front();
        }
        let expired = self.unsettled.front().is_some_and(|u| {
            now_ms
                .checked_sub(u.since_ms)
                .is_none_or(|elapsed| !(0..GRACE_MS).contains(&elapsed))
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
        }
    }
}

#[cfg(test)]
mod tests;
