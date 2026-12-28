//! 依存ポートの模擬の部品（固定の時計・乱数・秘密）。組込み先の試験が使う。名前は全て仮称。
//!
//! 予測できる値を返す試験の部品で、本番では使わない。この crate を通常の依存に入れない。
//! どれも `Default` を持たず、値は呼ぶ側が明示して渡す。

use std::future::Future;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};

use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_core::ports::{Clock, Rng, RngError};
use fandhe_auth_core::secret_provider::{ConnectionSecrets, SecretError, SecretProvider};
use fandhe_auth_secret::SecretString;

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
///
/// 値は std の `DefaultHasher` で種・呼び出し・ブロックの番号を混ぜて作る（同じ toolchain の中で再現し、Rust の版をまたぐ一致は保証しない）。
/// 種を知れば値を予測できる。**契約の表に合格しても暗号論的な乱数ではないので本番に使わない。**
/// 同じ種の別インスタンスは同じ列を返すので、別のインスタンスには別の種を渡す。
#[derive(Debug)]
pub struct FixedRng {
    seed: u64,
    calls: AtomicU64,
}

impl FixedRng {
    /// `seed` から始まる列を作る。
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            calls: AtomicU64::new(0),
        }
    }
}

impl Rng for FixedRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        let call = self.calls.fetch_add(1, Ordering::Relaxed);
        for (block, chunk) in (0_u64..).zip(buf.chunks_mut(8)) {
            let mut mixer = DefaultHasher::new();
            (self.seed, call, block).hash(&mut mixer);
            let value = mixer.finish().to_le_bytes();
            chunk.copy_from_slice(&value[..chunk.len()]);
        }
        Ok(())
    }
}

/// 登録した接続の秘密だけを返す。未登録と空の秘密は `Missing`。`Debug` は持たない。
pub struct FixedSecrets(Vec<(ConnectionId, SecretString)>);

impl FixedSecrets {
    /// 接続と秘密の組を登録する。空の秘密の行は登録しない。
    ///
    /// 空かどうかを秘密値の型から取り出さずに判定するため、型に包む前の文字列で受ける（試験の値だけを渡す）。
    #[must_use]
    pub fn new(rows: Vec<(ConnectionId, String)>) -> Self {
        Self(
            rows.into_iter()
                .filter(|(_, s)| !s.is_empty())
                .map(|(c, s)| (c, SecretString::new(s)))
                .collect(),
        )
    }
}

impl SecretProvider for FixedSecrets {
    fn connection_secrets(
        &self,
        conn: &ConnectionId,
    ) -> impl Future<Output = Result<ConnectionSecrets, SecretError>> + Send {
        let found = self
            .0
            .iter()
            .find(|(c, _)| c == conn)
            .map(|(c, s)| ConnectionSecrets::new(c.clone(), s.clone()))
            .ok_or(SecretError::Missing);
        std::future::ready(found)
    }
}
