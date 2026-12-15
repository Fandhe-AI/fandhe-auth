//! 領域「認可要求の保留」の契約テストの本体（TASK-609 3/8。AUDB-48・OPRV-17・OPRV-23・OPRV-24）。
//!
//! 戻り値だけで合否を決める。失敗の理由は件数と段の名前だけで、鍵・nonce・state の値を出さない（SECR-23〜27）。
//! `Unknown`・`Retryable`・想定外の拒否は合格に数えない（AUDB-6・AUDB-28・AUDB-30）。
//!
//! - `capacity` は store を占有する前提（全体の件数を数えるため）。最初に `purge_expired_pending_authz(EXPIRES)` で、
//!   このスイートが残した行（期限が `EXPIRES` 以下）だけを消す。期限がそれより後の他者の行は消さず、残っていれば件数の期待が崩れて不合格になる。
//! - 上限 C は試験のパラメータで N ではない。実際の N での上限の試験の代わりにならない（OPRV-24。N の決定の後に流す）。

use super::join_all;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AuthCodeClientId, AuthCodeRedirectUri, AuthCodeScope, HeldPendingAuthz, NewPendingAuthz,
    PendingAuthzCapacity, PendingAuthzKey, PendingAuthzNonce, PendingAuthzPrompt,
    PendingAuthzRequest, PendingAuthzState, PendingAuthzStore, PkceS256Challenge, Rejection,
    SecretString, StoreError,
};
use std::future::Future;
use std::num::NonZeroU32;
use std::pin::Pin;

const PARALLEL: usize = 64;
const ATTEMPTS: usize = 100;
/// 容量のケースの試験用の上限 C。
const CAP: u32 = 8;
const CREATED: i64 = 1_700_000_000_000;
const EXPIRES: i64 = CREATED + 300_000;

type HeldResult = Result<Option<HeldPendingAuthz>, StoreError>;
type HeldFuture<'a> = Pin<Box<dyn Future<Output = HeldResult> + Send + 'a>>;
type HoldFuture<'a> = Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + 'a>>;

/// 認可要求の保留の契約のケース表（5 件）。
pub fn cases<S: PendingAuthzStore>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-48/pending_roundtrip",
            run: roundtrip::<S>,
        },
        Case {
            id: "AUDB-48/pending_find_then_resume_once",
            run: find_then_resume_once::<S>,
        },
        Case {
            id: "AUDB-48/pending_expiry_boundary",
            run: expiry_boundary::<S>,
        },
        Case {
            id: "AUDB-48/pending_capacity",
            run: capacity::<S>,
        },
        Case {
            id: "AUDB-48/pending_purge",
            run: purge::<S>,
        },
    ]
}

/// 実行ごとに変わる接尾辞。固定の値を試験に置かない。
fn salt() -> String {
    use std::hash::{BuildHasher, Hasher};
    format!(
        "{:016x}",
        std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish()
    )
}

fn key(salt: &str, tag: &str, i: usize) -> Result<PendingAuthzKey, String> {
    PendingAuthzKey::new(SecretString::new(format!("{salt}-{tag}-{i:04}")))
        .ok_or_else(|| "key".into())
}

fn request(full: bool, salt: &str) -> Result<PendingAuthzRequest, String> {
    let client = AuthCodeClientId::new(vec![9, 8, 7]).ok_or("client")?;
    let uri = AuthCodeRedirectUri::new("https://rp.example/cb".to_owned()).ok_or("uri")?;
    let pkce = PkceS256Challenge::new(&[5; 32]).ok_or("pkce")?;
    let scope = AuthCodeScope::new(["openid".to_owned(), "profile".to_owned()]).ok_or("scope")?;
    Ok(if full {
        PendingAuthzRequest::new(
            client,
            uri,
            pkce,
            scope,
            PendingAuthzNonce::new(SecretString::new(format!("n-{salt}"))),
            PendingAuthzState::new(SecretString::new(format!("s-{salt}"))),
            Some(300),
            PendingAuthzPrompt::new(["login".to_owned(), "consent".to_owned()]),
        )
    } else {
        PendingAuthzRequest::new(client, uri, pkce, scope, None, None, None, None)
    })
}

fn new_pending(
    salt: &str,
    tag: &str,
    i: usize,
    full: bool,
    created: i64,
    exp: i64,
) -> Result<NewPendingAuthz, String> {
    NewPendingAuthz::new(key(salt, tag, i)?, request(full, salt)?, created, exp)
        .ok_or_else(|| "new".into())
}

/// 保存した項目と全部一致するか（値は出さず真偽だけ）。
fn same(h: &HeldPendingAuthz, full: bool, salt: &str, created: i64, exp: i64) -> bool {
    let r = h.request();
    let base = r.client().as_bytes() == [9, 8, 7]
        && r.redirect_uri().as_str() == "https://rp.example/cb"
        && r.pkce().as_bytes() == &[5; 32]
        && r.scope().iter().eq(["openid", "profile"])
        && h.created_at_ms() == created
        && h.expires_at_ms() == exp;
    if !base {
        return false;
    }
    if full {
        r.nonce().map(|n| n.expose().to_owned()) == Some(format!("n-{salt}"))
            && r.state().map(|n| n.expose().to_owned()) == Some(format!("s-{salt}"))
            && r.max_age_s() == Some(300)
            && r.prompt()
                .is_some_and(|p| p.iter().eq(["consent", "login"]))
    } else {
        r.nonce().is_none()
            && r.state().is_none()
            && r.max_age_s().is_none()
            && r.prompt().is_none()
    }
}

fn cap(n: u32) -> PendingAuthzCapacity {
    PendingAuthzCapacity::new(NonZeroU32::new(n).expect("nonzero"))
}

fn is_rej(r: &Result<(), StoreError>, k: Rejection) -> bool {
    matches!(r, Err(StoreError::Rejected(x)) if *x == k)
}

/// OPRV-17: 全項目あり・任意の項目なしの 2 通りで、`find`・`resume` が保存した値を落とさず返す。
fn roundtrip<S: PendingAuthzStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let salt = salt();
        for (i, full) in [true, false].into_iter().enumerate() {
            let p = new_pending(&salt, "rt", i, full, CREATED, EXPIRES)?;
            let k = key(&salt, "rt", i)?;
            if store.hold_pending_authz(&p, cap(1_000_000)).await.is_err() {
                return Err(format!("full={full}: hold failed"));
            }
            let found = store.find_pending_authz(&k, CREATED + 1).await;
            if !matches!(&found, Ok(Some(h)) if same(h, full, &salt, CREATED, EXPIRES)) {
                return Err(format!("full={full}: find differs from saved"));
            }
            let resumed = store.resume_pending_authz(&k, CREATED + 1).await;
            if !matches!(&resumed, Ok(Some(h)) if same(h, full, &salt, CREATED, EXPIRES)) {
                return Err(format!("full={full}: resume differs from saved"));
            }
        }
        Ok(())
    })
}

/// OPRV-23: `find` は状態を変えない。64 本の同時の `resume` で成功はちょうど 1 件、残りは `Ok(None)`。再開の後は `find`・`resume` とも `Ok(None)`。
fn find_then_resume_once<S: PendingAuthzStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let salt = salt();
        for attempt in 0..ATTEMPTS {
            let p = new_pending(&salt, "once", attempt, true, CREATED, EXPIRES)?;
            let k = key(&salt, "once", attempt)?;
            if store.hold_pending_authz(&p, cap(1_000_000)).await.is_err() {
                return Err(format!("attempt {attempt}: hold failed"));
            }
            for n in 0..3 {
                let f = store.find_pending_authz(&k, CREATED + 1).await;
                if !matches!(&f, Ok(Some(_))) {
                    return Err(format!("attempt {attempt}: find #{n} changed state"));
                }
            }
            let futs: Vec<HeldFuture<'_>> = (0..PARALLEL)
                .map(|_| -> HeldFuture<'_> {
                    Box::pin(store.resume_pending_authz(&k, CREATED + 1))
                })
                .collect();
            let rs = join_all(futs).await;
            let ok = rs.iter().filter(|r| matches!(r, Ok(Some(_)))).count();
            let none = rs.iter().filter(|r| matches!(r, Ok(None))).count();
            if ok != 1 || none != PARALLEL - 1 {
                return Err(format!(
                    "attempt {attempt}: success={ok} none={none} of {PARALLEL}"
                ));
            }
            let a = store.find_pending_authz(&k, CREATED + 1).await;
            let b = store.resume_pending_authz(&k, CREATED + 1).await;
            if !matches!(a, Ok(None)) || !matches!(b, Ok(None)) {
                return Err(format!("attempt {attempt}: usable after resume"));
            }
        }
        Ok(())
    })
}

/// AUDB-16・OPRV-24: `exp-1` は `find`・`resume` とも成功。`exp`・`exp+1` は `Expired` で、行は変わらず同じ時刻の 2 回目も `Expired`。
fn expiry_boundary<S: PendingAuthzStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let salt = salt();
        let expired = |r: &HeldResult| matches!(r, Err(StoreError::Rejected(Rejection::Expired)));
        for (i, (label, now)) in [
            ("exp-1", EXPIRES - 1),
            ("exp", EXPIRES),
            ("exp+1", EXPIRES + 1),
        ]
        .into_iter()
        .enumerate()
        {
            let p = new_pending(&salt, "bd", i, false, CREATED, EXPIRES)?;
            let k = key(&salt, "bd", i)?;
            if store.hold_pending_authz(&p, cap(1_000_000)).await.is_err() {
                return Err(format!("{label}: hold failed"));
            }
            let f = store.find_pending_authz(&k, now).await;
            let r = store.resume_pending_authz(&k, now).await;
            if i == 0 {
                if !matches!(&f, Ok(Some(_))) || !matches!(&r, Ok(Some(_))) {
                    return Err(format!("{label}: expected valid"));
                }
            } else {
                if !expired(&f) || !expired(&r) {
                    return Err(format!("{label}: expected expired"));
                }
                let again = store.resume_pending_authz(&k, now).await;
                if !expired(&again) || !expired(&store.find_pending_authz(&k, now).await) {
                    return Err(format!("{label}: expected expired on retry"));
                }
            }
        }
        Ok(())
    })
}

/// OPRV-24: 全体の上限 C まで保存でき、C+1 件目は `CapacityReached` で行が増えない。再開で枠が空く。
/// 上限到達中の同じ鍵は `AlreadyRegistered`。
/// 64 本の同時の保存を上限 C で流すと、成功はちょうど C 件、残りは `CapacityReached`。
fn capacity<S: PendingAuthzStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let salt = salt();
        if store.purge_expired_pending_authz(EXPIRES).await.is_err() {
            return Err("purge before capacity failed".to_owned());
        }
        let c = CAP as usize;
        for i in 0..c {
            let p = new_pending(&salt, "cap", i, false, CREATED, EXPIRES)?;
            if store.hold_pending_authz(&p, cap(CAP)).await.is_err() {
                return Err(format!("hold {i} within capacity failed"));
            }
        }
        let over = new_pending(&salt, "cap", c, false, CREATED, EXPIRES)?;
        let r = store.hold_pending_authz(&over, cap(CAP)).await;
        if !is_rej(&r, Rejection::CapacityReached) {
            return Err("over capacity not rejected as CapacityReached".to_owned());
        }
        if !matches!(
            store
                .find_pending_authz(&key(&salt, "cap", c)?, CREATED + 1)
                .await,
            Ok(None)
        ) {
            return Err("rejected hold left a row".to_owned());
        }
        // 上限に達している間の同じ鍵は、上限でなく AlreadyRegistered（同じ鍵の判定が先）。
        let dup = new_pending(&salt, "cap", 0, false, CREATED, EXPIRES)?;
        let r = store.hold_pending_authz(&dup, cap(CAP)).await;
        if !is_rej(&r, Rejection::AlreadyRegistered) {
            return Err("same key at capacity not rejected as AlreadyRegistered".to_owned());
        }
        if !matches!(
            store
                .resume_pending_authz(&key(&salt, "cap", 0)?, CREATED + 1)
                .await,
            Ok(Some(_))
        ) {
            return Err("resume to free a slot failed".to_owned());
        }
        if store.hold_pending_authz(&over, cap(CAP)).await.is_err() {
            return Err("hold after freeing a slot failed".to_owned());
        }
        if store.purge_expired_pending_authz(EXPIRES).await.is_err() {
            return Err("purge before parallel failed".to_owned());
        }
        let pendings: Vec<NewPendingAuthz> = (0..PARALLEL)
            .map(|i| new_pending(&salt, "par", i, false, CREATED, EXPIRES))
            .collect::<Result<_, _>>()?;
        let futs: Vec<HoldFuture<'_>> = pendings
            .iter()
            .map(|p| -> HoldFuture<'_> { Box::pin(store.hold_pending_authz(p, cap(CAP))) })
            .collect();
        let rs = join_all(futs).await;
        let ok = rs.iter().filter(|r| r.is_ok()).count();
        let full = rs
            .iter()
            .filter(|r| is_rej(r, Rejection::CapacityReached))
            .count();
        if ok != c || full != PARALLEL - c {
            return Err(format!(
                "parallel: success={ok} capacity_reached={full} of {PARALLEL}"
            ));
        }
        for (i, r) in rs.iter().enumerate() {
            let found = store
                .find_pending_authz(&key(&salt, "par", i)?, CREATED + 1)
                .await;
            // 保存成功は Ok(Some)、拒否は Ok(None) だけ。読み取りの失敗は不合格（AUDB-6・AUDB-28）。
            let ok = matches!((r.is_ok(), &found), (true, Ok(Some(_))) | (false, Ok(None)));
            if !ok {
                return Err(format!("parallel #{i}: row presence differs from result"));
            }
        }
        Ok(())
    })
}

/// OPRV-24: 期限が `now-1`・`now`・`now+1` の行のうち、`purge(now)` で消えるのは前の 2 件で件数が返る。期限内の行は残る。
fn purge<S: PendingAuthzStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let salt = salt();
        let now = EXPIRES;
        if store.purge_expired_pending_authz(EXPIRES).await.is_err() {
            return Err("purge before purge case failed".to_owned());
        }
        for (i, exp) in [now - 1, now, now + 1].into_iter().enumerate() {
            let p = new_pending(&salt, "pg", i, false, CREATED, exp)?;
            if store.hold_pending_authz(&p, cap(1_000_000)).await.is_err() {
                return Err(format!("hold {i} failed"));
            }
        }
        match store.purge_expired_pending_authz(now).await {
            Ok(2) => {}
            _ => return Err("purge did not remove exactly the two expired rows".to_owned()),
        }
        let alive = store.find_pending_authz(&key(&salt, "pg", 2)?, now).await;
        if !matches!(alive, Ok(Some(_))) {
            return Err("unexpired row was removed".to_owned());
        }
        for i in 0..2 {
            let gone = store
                .find_pending_authz(&key(&salt, "pg", i)?, CREATED + 1)
                .await;
            if !matches!(gone, Ok(None)) {
                return Err(format!("expired row {i} still present"));
            }
        }
        // 期限内の行を残すと、後続の capacity の件数の期待を崩す。自分の行だけを再開で片付ける。
        if !matches!(
            store.resume_pending_authz(&key(&salt, "pg", 2)?, now).await,
            Ok(Some(_))
        ) {
            return Err("cleanup of unexpired row failed".to_owned());
        }
        Ok(())
    })
}
