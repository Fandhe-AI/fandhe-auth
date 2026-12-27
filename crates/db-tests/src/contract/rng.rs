//! `Rng` の契約テスト（`HOST-2`・`HOST-24`・`HOST-25`）。名前は全て仮称。
//!
//! 見つけるのは明らかな欠陥（未充填・定数・反復・並行の重複・期限切れの種別）だけで、暗号論的な強さは示さない。
//! 回数は試験の値で、要件の値ではない。戻らない呼び出しは中断できない。理由にバイト列を入れない。

use std::collections::HashSet;
use std::sync::Barrier;
use std::thread;

use fandhe_auth_core::ports::{Rng, RngError};

use crate::contract::port::{Broken, guard};
use crate::runner::Case;

const THREADS: usize = 64;
const PER_THREAD: usize = 100;
const FILL_LENS: [usize; 8] = [1, 7, 8, 9, 16, 32, 33, 64];
const FILL_ROUNDS: usize = 64;
const PREFILL: u8 = 0xAA;

/// 期限切れを注入した実装を作る、試験側の口。
pub trait RngTimeoutProbe: Rng {
    /// 供給元が期限内に応えない状態の乱数を作る。
    fn timed_out(&self) -> Box<dyn Rng>;
}

/// `Rng` のケース表。
pub fn cases<S: RngTimeoutProbe>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "HOST-2/fills-whole-buffer",
            run: |r| Box::pin(async move { fill_check(r) }),
        },
        Case {
            id: "HOST-25/unique-concurrent",
            run: |r| Box::pin(async move { concurrent(r) }),
        },
        Case {
            id: "HOST-24/timeout",
            run: |r| Box::pin(async move { timeout(r) }),
        },
    ]
}

fn fill(r: &(impl Rng + ?Sized), buf: &mut [u8]) -> Result<(), String> {
    guard(|| r.fill(buf))
        .map_err(|b| b.reason("rng"))?
        .map_err(|_| "rng: fill failed".to_string())
}

fn fill_check(r: &impl Rng) -> Result<(), String> {
    fill(r, &mut [])?;
    for len in FILL_LENS {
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

fn timeout(r: &impl RngTimeoutProbe) -> Result<(), String> {
    let timed_out = guard(|| r.timed_out()).map_err(|b| b.reason("rng"))?;
    match guard(|| timed_out.fill(&mut [0u8; 16])).map_err(|b| b.reason("rng"))? {
        Err(RngError::Timeout) => Ok(()),
        Err(_) => Err("rng: expired source reported another kind".to_string()),
        Ok(()) => Err("rng: expired source reported success".to_string()),
    }
}
