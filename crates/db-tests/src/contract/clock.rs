//! `Clock` の契約テスト（`HOST-1`・`HOST-24`・`HOST-25`）。名前は全て仮称。
//!
//! 見るのは値が減らないことと panic しないことだけ。時刻の単位・実時刻との一致・時間の経過に合わせて進むことは見ない。
//! **この合格だけで本番に使わない。** 固定値を返す時計も合格するので、単位（UTC ミリ秒）と進みは組込み先が別に確かめる。
//! 足さない理由: `Clock` は値を返すだけで、基準の時刻を読まずには単位を、実時間を待たずには進みを確かめられない。
//! 期限切れ・遅延の注入はしない（`Clock` は失敗を返さない形。`D-2026-12-24-10`）。
//! 回数は試験の値で、要件の値ではない。戻らない呼び出しは中断できない。

use std::sync::Barrier;
use std::sync::atomic::{AtomicI64, Ordering};
use std::thread;

use fandhe_auth_core::ports::Clock;

use crate::contract::port::{Broken, guard};
use crate::runner::Case;

const SEQ_READS: usize = 1_000;
const THREADS: usize = 64;
const PER_THREAD: usize = 100;
const DECREASED: &str = "clock: value decreased";

/// `Clock` のケース表。
pub fn cases<S: Clock>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "HOST-1/non-decreasing",
            run: |c| Box::pin(async move { sequential(c) }),
        },
        Case {
            id: "HOST-25/non-decreasing-concurrent",
            run: |c| Box::pin(async move { concurrent(c) }),
        },
    ]
}

fn read(c: &impl Clock) -> Result<i64, String> {
    guard(|| c.now()).map_err(|b| b.reason("clock"))
}

fn sequential(c: &impl Clock) -> Result<(), String> {
    let mut prev = read(c)?;
    for _ in 1..SEQ_READS {
        let v = read(c)?;
        if v < prev {
            return Err(DECREASED.to_string());
        }
        prev = v;
    }
    Ok(())
}

/// 先に終わった読み取りより、後から始めた読み取りが小さくない。重なった読み取りの順序は問わない。
fn concurrent(c: &impl Clock) -> Result<(), String> {
    let max = AtomicI64::new(i64::MIN);
    let step = || -> Result<(), String> {
        let floor = max.load(Ordering::SeqCst);
        let v = read(c)?;
        max.fetch_max(v, Ordering::SeqCst);
        if v < floor {
            return Err(DECREASED.to_string());
        }
        Ok(())
    };
    let barrier = Barrier::new(THREADS);
    thread::scope(|s| {
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                s.spawn(|| {
                    barrier.wait();
                    (0..PER_THREAD).try_for_each(|_| step())
                })
            })
            .collect();
        handles.into_iter().try_for_each(|h| {
            h.join()
                .unwrap_or_else(|_| Err(Broken::Panicked.reason("clock")))
        })
    })?;
    // 全スレッドの終了後に、呼び出し元でもう 1 回確かめる。
    step()
}
