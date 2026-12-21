//! 試験専用の決定的な時計と乱数（`HOST-1`・`HOST-2`・`LIB-7`）。
//!
//! 置き場は試験ビルドだけの module で、通常のビルドにも公開 API にも入らない（試験用 feature は作らない。`DPOL-28`）。
//! `FixedRng` は予測できる値を返す。暗号論的な乱数ではなく、本番で使わない。
//! 契約テストと変異（巻き戻る時計・定数埋め）は `contract_tests` が持つ。

use super::{Clock, Rng, RngError};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// 常に同じ UTC ミリ秒を返す時計。値は変わらないので非減少（`HOST-1`）。
pub(crate) struct FixedClock(i64);

impl FixedClock {
    pub(crate) fn new(now_ms: i64) -> Self {
        Self(now_ms)
    }
}

impl Clock for FixedClock {
    fn now(&self) -> i64 {
        self.0
    }
}

/// 同じ初期値から同じ列を返し、呼ぶたびに値が変わる乱数。
///
/// 予測できる値で、暗号論的な乱数ではない。本番で使わない。1 回の出力の中も位置ごとにずらす。
pub(crate) struct FixedRng(AtomicU64);

impl FixedRng {
    pub(crate) fn new(seed: u64) -> Self {
        Self(AtomicU64::new(seed))
    }
}

impl Rng for FixedRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        let n = self.0.fetch_add(1, Ordering::Relaxed);
        // 奇数を掛けるので n が違えば 8 バイトの並びも違う。
        let block = n.wrapping_mul(0x0101_0101_0101_0101).to_le_bytes();
        for ((b, v), i) in buf
            .iter_mut()
            .zip(block.iter().cycle())
            .zip((0..=u8::MAX).cycle())
        {
            // 位置ごとに奇数の倍数をずらし、1 回の呼び出しの中の反復を避ける。
            *b = v.wrapping_add(i.wrapping_mul(0x9D));
        }
        Ok(())
    }
}

/// 与えたバイト列を先頭から順に返す乱数。足りなくなったら `Err(Unavailable)`。
///
/// 生成した任意のバイト列を「乱数の出力」として入力に入れる property test 用（`DPOL-3`）。
/// 予測できる値で、暗号論的な乱数ではない。本番で使わない。
pub(crate) struct ScriptedRng {
    bytes: Vec<u8>,
    pos: AtomicUsize,
}

impl ScriptedRng {
    pub(crate) fn new(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.to_vec(),
            pos: AtomicUsize::new(0),
        }
    }
}

impl Rng for ScriptedRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        // 範囲の予約を 1 回の原子操作で行い、並行しても同じバイトを返さない（`HOST-2`）。
        let len = self.bytes.len();
        let start = self
            .pos
            .try_update(Ordering::AcqRel, Ordering::Acquire, |s| {
                s.checked_add(buf.len()).filter(|e| *e <= len)
            })
            .map_err(|_| RngError::Unavailable)?;
        buf.copy_from_slice(&self.bytes[start..start + buf.len()]);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn host1_fixed_clock_returns_given_value() {
        let c = FixedClock::new(1_700_000_000_123);
        let first = c.now();
        for _ in 0..1_000 {
            assert!(c.now() >= first);
            assert_eq!(c.now(), 1_700_000_000_123);
        }
    }

    #[test]
    fn host2_fixed_rng_is_reproducible() {
        let (a, b) = (FixedRng::new(7), FixedRng::new(7));
        for len in [1usize, 8, 16, 3, 32] {
            let (mut x, mut y) = (vec![0u8; len], vec![0u8; len]);
            a.fill(&mut x).unwrap();
            b.fill(&mut y).unwrap();
            assert_eq!(x, y);
        }
    }

    #[test]
    fn host2_fixed_rng_fills_whole_buffer_and_varies() {
        let r = FixedRng::new(1);
        for len in [1usize, 7, 8, 9, 32] {
            let (mut x, mut y) = (vec![0u8; len], vec![0u8; len]);
            r.fill(&mut x).unwrap();
            r.fill(&mut y).unwrap();
            assert!(x.iter().zip(&y).all(|(p, q)| p != q), "len {len}");
        }
        assert_eq!(r.fill(&mut []), Ok(()));
    }

    #[test]
    fn host25_fixed_rng_does_not_repeat_under_concurrency() {
        let r = FixedRng::new(1);
        let out: Vec<[u8; 16]> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..8)
                .map(|_| {
                    s.spawn(|| {
                        (0..64)
                            .map(|_| {
                                let mut b = [0u8; 16];
                                r.fill(&mut b).unwrap();
                                b
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
        });
        let uniq: HashSet<_> = out.iter().collect();
        assert_eq!(uniq.len(), out.len());
    }

    #[test]
    fn fixed_adapters_plug_into_port_checks() {
        fn check(c: &dyn Clock, r: &dyn Rng) -> (i64, Result<(), RngError>) {
            (c.now(), r.fill(&mut [0u8; 4]))
        }
        assert_eq!(check(&FixedClock::new(5), &FixedRng::new(1)), (5, Ok(())));
    }

    #[test]
    fn scripted_rng_replays_bytes_in_order_and_fails_when_short() {
        let r = ScriptedRng::new(&[1, 2, 3, 4, 5]);
        let (mut a, mut b) = ([0u8; 2], [0u8; 3]);
        assert_eq!(r.fill(&mut a), Ok(()));
        assert_eq!(r.fill(&mut b), Ok(()));
        assert_eq!((a, b), ([1, 2], [3, 4, 5]));
        assert_eq!(r.fill(&mut [0u8; 1]), Err(RngError::Unavailable));
        assert_eq!(r.fill(&mut []), Ok(()));
    }
}
