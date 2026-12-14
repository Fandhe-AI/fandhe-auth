//! 領域「署名鍵」の契約テストの本体（TASK-600。ADB-17 の登録は 2/6、退役した kid の拒否は 3/6、同時の切替は 5/6）。
//!
//! 戻り値だけで判定する。行そのものと退役時刻の鎖は参照実装の試験が持つ。変異 M17-1・M17-2 は `tests/mutation/signing_key_m17.rs`。

use super::{StoreFuture, join_all};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    NewSigningKey, Rejection, SigningKeyId, SigningKeyStore, StoreError,
};
use fandhe_auth_core::signing_alg::SigningAlg;

/// 退役した kid の登録・同時の切替を試す回数（ADB-17）。
const ATTEMPTS: usize = 100;
/// 同時に出す切替の本数（ADB-17）。
const PARALLEL: usize = 64;

/// 署名鍵の契約のケース表。
pub fn cases<S: SigningKeyStore>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "ADB-17/register",
            run: register_unique_kid::<S>,
        },
        Case {
            id: "ADB-17/retired",
            run: retired_kid_registration_fails::<S>,
        },
        Case {
            id: "ADB-17/concurrent-switch",
            run: concurrent_switch_keeps_one_active::<S>,
        },
    ]
}

fn key(kid: &str, alg: SigningAlg) -> Result<NewSigningKey, String> {
    let kid = SigningKeyId::new(kid.to_owned()).ok_or("kid")?;
    Ok(NewSigningKey::new(kid, alg))
}

/// ADB-17（AUDB-24）の登録の部分: 新しい kid は登録でき、同じ kid は方式によらず「登録済み」になる。
/// 待機の kid への切替も「登録済み」で、有効な鍵にならない。
/// `Retryable`・`Unknown`・ほかの拒否は不合格にする（AUDB-6・AUDB-28・AUDB-30）。
fn register_unique_kid<S: SigningKeyStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        const ALREADY: Result<(), StoreError> =
            Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        let first = key("adb17-register-a", SigningAlg::Es256)?;
        let other_alg = key("adb17-register-a", SigningAlg::Rs256)?;
        if store.register_signing_key(&first).await != Ok(()) {
            return Err("first registration was not accepted".into());
        }
        if store.register_signing_key(&first).await != ALREADY {
            return Err("same kid and alg was not AlreadyRegistered".into());
        }
        if store.register_signing_key(&other_alg).await != ALREADY {
            return Err("same kid with another alg was not AlreadyRegistered".into());
        }
        if store.switch_active_signing_key(&first, 1).await != ALREADY {
            return Err("switch to a standby kid was not AlreadyRegistered".into());
        }
        match store.active_signing_keys(SigningAlg::Es256).await {
            Ok(v) if !v.contains(first.kid()) => Ok(()),
            Ok(_) => Err("standby kid became active".into()),
            Err(_) => Err("active_signing_keys failed".into()),
        }
    })
}

/// ADB-17（AUDB-24・SIGN-23）: 退役した kid の登録は 100 回中 100 回「登録済み」で拒否され、拒否は行を変えない。
/// 退役した行が消えていれば登録が通るので、行が残ることを戻り値から間接に示す（行そのものの確認は参照実装の試験）。
/// 時刻は引数で渡す（AUDB-16）。`Ok`・`Retryable`・`Unknown`・ほかの拒否は全て不合格（AUDB-6・AUDB-28・AUDB-30）。
fn retired_kid_registration_fails<S: SigningKeyStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        const ALREADY: Result<(), StoreError> =
            Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        let mut olds = Vec::with_capacity(ATTEMPTS);
        for i in 0..ATTEMPTS {
            let old = key(&format!("adb17-retired-old-{i}"), SigningAlg::Es256)?;
            let new = key(&format!("adb17-retired-new-{i}"), SigningAlg::Es256)?;
            let now = 1_000 + (i as i64) * 10;
            if store.switch_active_signing_key(&old, now).await != Ok(()) {
                return Err(format!("attempt {i}: first switch was not accepted"));
            }
            if store.switch_active_signing_key(&new, now + 1).await != Ok(()) {
                return Err(format!("attempt {i}: second switch was not accepted"));
            }
            let other_alg = key(&format!("adb17-retired-old-{i}"), SigningAlg::Rs256)?;
            if store.register_signing_key(&old).await != ALREADY {
                return Err(format!(
                    "attempt {i}: retired kid registration was not AlreadyRegistered"
                ));
            }
            if store.register_signing_key(&other_alg).await != ALREADY {
                return Err(format!(
                    "attempt {i}: retired kid with another alg was not AlreadyRegistered"
                ));
            }
            if store.switch_active_signing_key(&old, now + 2).await != ALREADY {
                return Err(format!(
                    "attempt {i}: switch to a retired kid was not AlreadyRegistered"
                ));
            }
            match store.active_signing_keys(SigningAlg::Es256).await {
                Ok(v) if v.len() == 1 && v[0] == *new.kid() => {}
                _ => return Err(format!("attempt {i}: active keys changed")),
            }
            olds.push(old);
        }
        // 後から古い退役行が消えていないこと。
        for (i, old) in olds.iter().enumerate() {
            if store.register_signing_key(old).await != ALREADY {
                return Err(format!("recheck {i}: retired kid was registrable"));
            }
        }
        Ok(())
    })
}

/// ADB-17（AUDB-24）: 同じ方式への 64 本の切替を同時に出す試行を 100 回行う。
/// - 各結果は `Ok` か「登録済み」だけで、成功は 1 件以上（AUDB-6・AUDB-28・AUDB-30）。
/// - 方式ごとの有効な鍵はちょうど 1 つで、成功した走者のどれか。他方式の鍵は変わらない。
/// - 成功が k 本なら k 回の直列の切替として読める。基準の鍵と有効でない成功 kid は退役行が残り（再登録が「登録済み」）、
///   負けた kid は行を残さない（再登録が通る）。接続を分けた実際の並行は実装側の接続プールが担う。
fn concurrent_switch_keeps_one_active<S: SigningKeyStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        const ALREADY: Result<(), StoreError> =
            Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        for i in 0..ATTEMPTS {
            let alg = SigningAlg::ALL[i % 2];
            let other = SigningAlg::ALL[(i + 1) % 2];
            let before_other = store
                .active_signing_keys(other)
                .await
                .map_err(|_| format!("attempt {i}: active_signing_keys failed"))?;
            let t0 = 1_000_000 + (i as i64) * 1_000;
            let base = key(&format!("adb17-concurrent-{i}-base"), alg)?;
            if store.switch_active_signing_key(&base, t0).await != Ok(()) {
                return Err(format!("attempt {i}: base switch was not accepted"));
            }
            let runners = (0..PARALLEL)
                .map(|j| key(&format!("adb17-concurrent-{i}-{j}"), alg))
                .collect::<Result<Vec<_>, _>>()?;
            let futs: Vec<StoreFuture<'_>> = runners
                .iter()
                .enumerate()
                .map(|(j, k)| -> StoreFuture<'_> {
                    Box::pin(store.switch_active_signing_key(k, t0 + 1 + j as i64))
                })
                .collect();
            let results = join_all(futs).await;
            let mut won = Vec::new();
            let mut lost = Vec::new();
            for (k, r) in runners.iter().zip(&results) {
                match r {
                    Ok(()) => won.push(k),
                    r if *r == ALREADY => lost.push(k),
                    _ => return Err(format!("attempt {i}: unexpected switch result")),
                }
            }
            if won.is_empty() {
                return Err(format!("attempt {i}: no switch succeeded"));
            }
            let active = store
                .active_signing_keys(alg)
                .await
                .map_err(|_| format!("attempt {i}: active_signing_keys failed"))?;
            let [only] = active.as_slice() else {
                return Err(format!("attempt {i}: {} active keys", active.len()));
            };
            if !won.iter().any(|k| k.kid() == only) {
                return Err(format!(
                    "attempt {i}: active key is not a successful runner"
                ));
            }
            if store.active_signing_keys(other).await != Ok(before_other) {
                return Err(format!("attempt {i}: another alg's active keys changed"));
            }
            for k in won.iter().filter(|k| k.kid() != only).chain([&&base]) {
                if store.register_signing_key(k).await != ALREADY {
                    return Err(format!("attempt {i}: retired kid was registrable"));
                }
            }
            for k in &lost {
                if store.register_signing_key(k).await != Ok(()) {
                    return Err(format!("attempt {i}: a losing switch left a row"));
                }
            }
        }
        Ok(())
    })
}
