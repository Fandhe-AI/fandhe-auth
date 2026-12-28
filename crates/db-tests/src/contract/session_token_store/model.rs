//! 型の doc の文だけから書いた記録の模型（TASK-325。OCL-56・AUDB-20）。口の実装の記録は使わない。
//! 世代の値は比べず、進んだか同じかを見て、口の値を引き継ぐ。印の番号は重複だけを見る。
//!
//! 失効した記録の値の欄は、失効の直後に読んだものを引き継ぐ。開始・解放・保存はどの欄も変えない。
//! 失効の重ねがけだけは値を消してよいが、refresh を消すなら世代も進む。
//!
//! doc から決まらないので比べないもの: 解放の戻り値、失効の直後に値の欄が何であるか（表にある値か
//! なし）、失効した記録をもう一度失効させたときに世代が進むか。

use fandhe_auth_client::refresh_coalesce::session_refresh::SendMark;

use super::harness::{OTHER, Seen};
use super::interleave::{Call, Res};

pub(super) struct Model {
    record: Seen,
    mark: Option<SendMark>,
    issued: Vec<SendMark>,
}

/// 世代の進み方。
enum Advance {
    Must,
    Same,
    May,
}

impl Model {
    /// 有効で印の無い記録から始める。
    pub(super) fn new(record: Seen) -> Self {
        Model {
            record,
            mark: None,
            issued: Vec::new(),
        }
    }

    /// 呼び出しと戻り値、その後の記録が契約と合うか。`released` は解放に渡した世代と印、`placed` は
    /// この呼び出しが返した印。
    pub(super) fn accepts(
        &mut self,
        call: Call,
        released: Option<(u64, SendMark)>,
        result: &Res,
        placed: Option<SendMark>,
        after: Seen,
    ) -> bool {
        let now = self.record;
        let (returned, advance) = match call {
            Call::Begin { observed } => (self.begin(observed, result, placed), Advance::Same),
            Call::Store { observed, number } => {
                if now.present && now.generation == observed {
                    self.record.refresh = Some(number);
                    self.record.access = Some(number);
                    self.mark = None;
                    (*result == Res::Stored, Advance::Must)
                } else {
                    (*result == Res::Refused, Advance::Same)
                }
            }
            Call::Release { .. } => {
                if let Some((observed, mark)) = released
                    && observed == now.generation
                    && self.mark == Some(mark)
                {
                    self.mark = None;
                }
                (true, Advance::Same)
            }
            Call::Revoke => {
                self.record.present = false;
                self.mark = None;
                let advance = if now.present {
                    Advance::Must
                } else {
                    Advance::May
                };
                (true, advance)
            }
            Call::Login => {
                self.record.present = true;
                self.record.refresh = Some(OTHER);
                self.record.access = Some(OTHER);
                self.mark = None;
                (true, Advance::Must)
            }
        };
        let advanced = match advance {
            Advance::Must => after.generation > now.generation,
            Advance::Same => after.generation == now.generation,
            Advance::May => after.generation >= now.generation,
        };
        self.record.generation = after.generation;
        let tokens = if after.present {
            (after.refresh, after.access) == (self.record.refresh, self.record.access)
        } else {
            let allowed = match call {
                // この呼び出しで失効したなら、読んだ値を引き継ぐ。
                Call::Revoke if now.present => true,
                Call::Revoke => {
                    after.kept_or_erased(&self.record)
                        && (after.refresh == self.record.refresh
                            || after.generation > now.generation)
                }
                _ => (after.refresh, after.access) == (self.record.refresh, self.record.access),
            };
            (self.record.refresh, self.record.access) = (after.refresh, after.access);
            allowed
        };
        returned && advanced && after.present == self.record.present && tokens
    }

    fn begin(&mut self, observed: u64, result: &Res, placed: Option<SendMark>) -> bool {
        if !self.record.present {
            *result == Res::Missing
        } else if self.record.generation != observed {
            *result == Res::Superseded
        } else if self.mark.is_some() {
            *result == Res::Unresolved
        } else {
            let Some(mark) = placed else { return false };
            let fresh = !self.issued.contains(&mark);
            self.issued.push(mark);
            self.mark = Some(mark);
            let known = self.record.refresh.is_some();
            fresh && known && *result == Res::Current(self.record.refresh)
        }
    }
}
