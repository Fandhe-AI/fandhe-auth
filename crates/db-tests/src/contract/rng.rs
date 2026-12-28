//! `Rng` の契約テスト（`HOST-2`・`HOST-24`・`HOST-25`）。名前は全て仮称。
//!
//! 見つけるのは明らかな欠陥（未充填・定数・反復・並行の重複・インスタンス間の一致・失敗の種別）だけで、暗号論的な強さは示さない。
//! 別のインスタンスが同じ列を返す実装（同じ固定の種など）は `HOST-25/distinct-instances` で不合格になる。
//! 回数は試験の値で、要件の値ではない。戻らない呼び出しは中断できない。理由にバイト列を入れない。

use std::collections::HashSet;
use std::sync::Barrier;
use std::thread;

use fandhe_auth_core::ports::{Rng, RngError};

use crate::contract::port::{Broken, ProbeFailed, guard, setup};
use crate::runner::Case;

const THREADS: usize = 64;
const PER_THREAD: usize = 100;
const FILL_LENS: [usize; 8] = [1, 7, 8, 9, 16, 32, 33, 64];
/// 64 バイトより長い長さ。末尾まで埋まることを見る。
const LONG_LENS: [usize; 3] = [65, 257, 1024];
const FILL_ROUNDS: usize = 64;
const PREFILL: u8 = 0xAA;

/// `Rng` の実装に、契約テストが失敗を注入する口と、別のインスタンスを作る口を足したもの。
///
/// OS の乱数をそのまま呼ぶ実装など、自分では失敗を作れない実装は、供給元を差し替えられる形にして流す。
pub trait RngProbe: Rng + Sized {
    /// **この対象自身**の供給元を `fault` の状態にする。別の型を返して対象の経路を通らない形にしない。
    /// 次の呼び出しから、その失敗が結果に現れる状態にする（内部に溜めた値がある実装は、それを使い切った状態にする）。
    ///
    /// # Errors
    /// 注入できないときは [`ProbeFailed`]（不合格になる）。
    fn inject(&self, fault: RngError) -> Result<(), ProbeFailed>;

    /// 本番と同じ作り方で、別のインスタンスを作る。
    fn another(&self) -> Self;
}

/// `Rng` のケース表。
pub fn cases<S: RngProbe>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "HOST-2/fills-whole-buffer",
            run: |r| Box::pin(async move { fill_check(r, &FILL_LENS) }),
        },
        Case {
            id: "HOST-2/fills-long-buffer",
            run: |r| Box::pin(async move { fill_check(r, &LONG_LENS) }),
        },
        Case {
            id: "HOST-25/unique-concurrent",
            run: |r| Box::pin(async move { concurrent(r) }),
        },
        Case {
            id: "HOST-25/distinct-instances",
            run: |r| Box::pin(async move { distinct(r) }),
        },
        Case {
            id: "HOST-24/timeout",
            run: |r| Box::pin(async move { failure(r, RngError::Timeout) }),
        },
        Case {
            id: "HOST-2/unavailable",
            run: |r| Box::pin(async move { failure(r, RngError::Unavailable) }),
        },
    ]
}

fn fill(r: &(impl Rng + ?Sized), buf: &mut [u8]) -> Result<(), String> {
    guard(|| r.fill(buf))
        .map_err(|b| b.reason("rng"))?
        .map_err(|_| "rng: fill failed".to_string())
}

fn fill_check(r: &impl Rng, lens: &[usize]) -> Result<(), String> {
    fill(r, &mut [])?;
    for &len in lens {
        let mut outs: Vec<Vec<u8>> = Vec::with_capacity(FILL_ROUNDS);
        for _ in 0..FILL_ROUNDS {
            let mut buf = vec![PREFILL; len];
            fill(r, &mut buf)?;
            outs.push(buf);
        }
        // 全ての位置が 2 種以上の値を取る（未充填・0 埋め・定数を見つける）。
        for pos in 0..len {
            if outs.iter().all(|o| o[pos] == outs[0][pos]) {
                return Err("rng: a position never changes".to_string());
            }
        }
        // 短い長さは正しい乱数でも重複しうるので、16 以上だけ見る。
        if len >= 16 && outs.iter().collect::<HashSet<_>>().len() != outs.len() {
            return Err("rng: output repeated between calls".to_string());
        }
        if len >= 32 {
            for o in &outs {
                let (chunks, _) = o.as_chunks::<16>();
                if chunks.iter().collect::<HashSet<_>>().len() != chunks.len() {
                    return Err("rng: output repeated within a call".to_string());
                }
            }
        }
    }
    Ok(())
}

fn concurrent(r: &impl Rng) -> Result<(), String> {
    let barrier = Barrier::new(THREADS);
    let outs: Vec<Result<Vec<[u8; 16]>, String>> = thread::scope(|s| {
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                s.spawn(|| {
                    barrier.wait();
                    (0..PER_THREAD)
                        .map(|_| {
                            let mut b = [PREFILL; 16];
                            fill(r, &mut b).map(|()| b)
                        })
                        .collect()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err(Broken::Panicked.reason("rng")))
            })
            .collect()
    });
    let mut seen = HashSet::new();
    for per_thread in outs {
        for b in per_thread? {
            if !seen.insert(b) {
                return Err("rng: output repeated under concurrency".to_string());
            }
        }
    }
    Ok(())
}

/// 別々に作った 2 つの出力が違う。固定の種を使う実装を見つける。
fn distinct<S: RngProbe>(r: &S) -> Result<(), String> {
    let other = guard(|| r.another()).map_err(|b| b.reason("rng"))?;
    let mut seen = HashSet::new();
    for _ in 0..8 {
        for target in [r, &other] {
            let mut buf = [PREFILL; 32];
            fill(target, &mut buf)?;
            if !seen.insert(buf) {
                return Err("rng: instances produced the same output".to_string());
            }
        }
    }
    Ok(())
}

/// 成功した後に注入した失敗が、同じ種別の `Err` になる（0 埋めや固定の種で成功にしない）。
fn failure<S: RngProbe>(r: &S, want: RngError) -> Result<(), String> {
    fill(r, &mut [0u8; 16])?;
    setup(guard(|| r.inject(want)).map_err(|b| b.reason("rng"))?)?;
    for len in [1, 16, 65, 16] {
        match guard(|| r.fill(&mut vec![0u8; len])).map_err(|b| b.reason("rng"))? {
            Err(e) if e == want => {}
            Err(_) => return Err("rng: failed source reported another kind".to_string()),
            Ok(()) => return Err("rng: failed source reported success".to_string()),
        }
    }
    Ok(())
}
