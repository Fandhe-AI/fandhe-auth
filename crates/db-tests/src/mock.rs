//! 依存ポートの模擬の部品（固定の時計・乱数・秘密）。組込み先の試験が使う。名前は全て仮称。
//!
//! 予測できる値を返す試験の部品で、本番では使わない。この crate を通常の依存に入れない。
//! どれも `Default` を持たず、値は呼ぶ側が明示して渡す。

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};

use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_core::ports::{Clock, Rng, RngError};
use fandhe_auth_core::secret_provider::{ConnectionSecrets, SecretError, SecretProvider};
use fandhe_auth_secret::SecretString;

use crate::contract::plugin::inspect::same;

/// 常に同じ UTC ミリ秒を返す時計。
#[derive(Debug)]
pub struct FixedClock(i64);

impl FixedClock {
    /// `now_ms` を返し続ける時計を作る。
    #[must_use]
    pub fn new(now_ms: i64) -> Self {
        Self(now_ms)
    }
}

impl Clock for FixedClock {
    fn now(&self) -> i64 {
        self.0
    }
}

/// 同じ種から同じ列を返し、呼ぶたびに値が変わる乱数。暗号論的な乱数ではない。
#[derive(Debug)]
pub struct FixedRng(AtomicU64);

impl FixedRng {
    /// `seed` から始まる列を作る。
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self(AtomicU64::new(seed))
    }
}

impl Rng for FixedRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        let n = self.0.fetch_add(1, Ordering::Relaxed);
        // 奇数を掛けるので n が違えば 8 バイトの並びも違う。位置ごとのずらしで 1 回の中の反復も避ける。
        let block = n.wrapping_mul(0x0101_0101_0101_0101).to_le_bytes();
        for ((b, v), i) in buf
            .iter_mut()
            .zip(block.iter().cycle())
            .zip((0..=u8::MAX).cycle())
        {
            *b = v.wrapping_add(i.wrapping_mul(0x9D));
        }
        Ok(())
    }
}

/// 登録した接続の秘密だけを返す。未登録と空の秘密は `Missing`。`Debug` は持たない。
pub struct FixedSecrets(Vec<(ConnectionId, SecretString)>);

impl FixedSecrets {
    /// 接続と秘密の組を登録する。
    #[must_use]
    pub fn new(rows: Vec<(ConnectionId, SecretString)>) -> Self {
        Self(rows)
    }
}

impl SecretProvider for FixedSecrets {
    fn connection_secrets(
        &self,
        conn: &ConnectionId,
    ) -> impl Future<Output = Result<ConnectionSecrets, SecretError>> + Send {
        let empty = SecretString::new(String::new());
        let found = self
            .0
            .iter()
            .find(|(c, s)| c == conn && !same(s, &empty))
            .map(|(c, s)| ConnectionSecrets::new(c.clone(), s.clone()))
            .ok_or(SecretError::Missing);
        std::future::ready(found)
    }
}
