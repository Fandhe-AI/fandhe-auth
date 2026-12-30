//! crate の外から、公開の口だけで 2 つの trait を実装できることを確かめる（`D-2026-12-30-10` の (3)(b)）。
//! 偽の実装で、原子性も暗号の強さも示さない（`ACPT-7`）。

use std::hash::{BuildHasher, RandomState};
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_client::pending_port::{
    PendingConsume, PendingContext, PendingPeek, PendingPut, PendingSealFailed, PendingSealPort,
    PendingStartKey, PendingStartStore, PendingStoreFailed, SealedPending,
};
use fandhe_auth_secret::SecretString;

/// 1 行だけの偽の保存。鍵は比べない。
#[derive(Default)]
struct OneRow(Mutex<Option<(PendingStartKey, Option<SealedPending>, i64)>>);

impl PendingStartStore for OneRow {
    async fn put(
        &self,
        key: PendingStartKey,
        sealed: SealedPending,
        expires_at_unix_secs: i64,
    ) -> Result<PendingPut, PendingStoreFailed> {
        let mut row = self.0.lock().map_err(|_| PendingStoreFailed)?;
        if row.is_some() {
            return Ok(PendingPut::AlreadyExists);
        }
        *row = Some((key, Some(sealed), expires_at_unix_secs));
        Ok(PendingPut::Stored)
    }

    async fn peek(&self, _key: &PendingStartKey) -> Result<PendingPeek, PendingStoreFailed> {
        let row = self.0.lock().map_err(|_| PendingStoreFailed)?;
        Ok(match row.as_ref() {
            Some((_, Some(sealed), _)) => PendingPeek::Pending(sealed.clone()),
            Some(_) => PendingPeek::Consumed,
            None => PendingPeek::NotFound,
        })
    }

    async fn consume_once(
        &self,
        _key: &PendingStartKey,
        now_unix_secs: i64,
    ) -> Result<PendingConsume, PendingStoreFailed> {
        let mut row = self.0.lock().map_err(|_| PendingStoreFailed)?;
        let Some((_, value, expires_at)) = row.as_mut() else {
            return Ok(PendingConsume::NotFound);
        };
        Ok(match value.take() {
            Some(_) if now_unix_secs >= *expires_at => PendingConsume::Expired,
            Some(sealed) => PendingConsume::Consumed(sealed),
            None => PendingConsume::AlreadyConsumed,
        })
    }

    async fn purge_expired(&self, now_unix_secs: i64) -> Result<u64, PendingStoreFailed> {
        let mut row = self.0.lock().map_err(|_| PendingStoreFailed)?;
        let expired = row
            .as_ref()
            .is_some_and(|(_, _, expires_at)| *expires_at <= now_unix_secs);
        if expired {
            *row = None;
        }
        Ok(u64::from(expired))
    }
}

/// 暗号を持たない偽の口。
struct Refusing;

impl PendingSealPort for Refusing {
    fn seal(
        &self,
        _context: &PendingContext,
        _plaintext: &SecretString,
    ) -> Result<SealedPending, PendingSealFailed> {
        Err(PendingSealFailed)
    }

    fn open(
        &self,
        _context: &PendingContext,
        _sealed: &SealedPending,
    ) -> Result<SecretString, PendingSealFailed> {
        Err(PendingSealFailed)
    }
}

/// 待たない future だけを駆動する。
fn ready<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("pending"),
    }
}

/// 実行ごとに違う値。
fn fresh() -> SecretString {
    SecretString::new(format!("{:016x}", RandomState::new().hash_one(0u8)))
}

#[test]
fn a_store_and_a_seal_port_can_be_implemented_outside_the_crate() {
    let store = OneRow::default();
    let key = || PendingStartKey::new(fresh());
    let sealed = SealedPending::new(fresh());
    assert_eq!(
        ready(store.put(key(), sealed.clone(), 10)),
        Ok(PendingPut::Stored)
    );
    assert_eq!(
        ready(store.put(key(), sealed.clone(), 10)),
        Ok(PendingPut::AlreadyExists)
    );
    assert!(matches!(
        ready(store.peek(&key())),
        Ok(PendingPeek::Pending(_))
    ));
    assert!(matches!(
        ready(store.consume_once(&key(), 9)),
        Ok(PendingConsume::Consumed(_))
    ));
    assert_eq!(ready(store.purge_expired(10)), Ok(1));
    let context = PendingContext::from_secret(fresh());
    assert!(Refusing.seal(&context, &fresh()).is_err());
    assert!(Refusing.open(&context, &sealed).is_err());
}
