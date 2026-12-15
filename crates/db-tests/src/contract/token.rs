//! 領域「refresh とアクセストークン」の契約テストの本体（TASK-594。回転は 2/6、再利用のケースは #781 で足す）。
//!
//! 判定は戻り値だけで行う。行の確認は参照実装の試験が持つ。不合格の理由は段の名前だけで、値・jti を出さない（SECR-23〜27）。

use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, NewRefresh, PresentedRefresh, Recorded, RefreshJti, RefreshRotation,
    RefreshRotationOutcome, Rejection, StoreError, TokenStore,
};
use fandhe_auth_secret::SecretString;
use std::future::Future;

/// 回転のケースごとの jti の印。同じ表を使うケースどうしで衝突させない。
const TAG_ROTATE: u8 = 0xC1;
const TAG_REJECT: u8 = 0xC2;

/// 試験の準備専用の登録（仮称・人の確認待ち）。
///
/// 新しい系列を始め、未消費の refresh を 1 件置く。契約の操作ではない（最初の発行は TASK-589）。既定の実装は置かない（HOST-23）。
pub trait RefreshSeed: Send + Sync {
    /// 新しい系列を始め、未消費の refresh を 1 件保存する。
    fn seed_refresh(
        &self,
        first: &NewRefresh,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

// TODO(TASK-594): 再利用のケース（#781）を足すまで 0 件。回転のケースは `rotation_cases`。
/// refresh とアクセストークンの契約のケース表。0 件の間は実測なしで、契約の充足の根拠にならない（AUDB-6）。
pub fn cases<S: TokenStore>() -> Vec<Case<S>> {
    Vec::new()
}

/// refresh の回転の契約のケース表。[0] 正常系の回転、[1] 一様の拒否と境界（どちらも AUDB-17）。
pub fn rotation_cases<S: TokenStore + RefreshSeed>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "ADB-9/rotate",
            run: rotate_twice::<S>,
        },
        Case {
            id: "ADB-9/reject-uniform",
            run: reject_uniform::<S>,
        },
    ]
}

/// 実行時に生成する値（SECR-26・SECR-27）。ソースにコミットしない。
/// 印・番号とプロセス内の乱数鍵（`RandomState`）から決まる疑似の値で、暗号用の乱数ではない（試験専用）。
fn runtime_secret(tag: u8, n: u8) -> SecretString {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = |salt: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_u8(tag);
        h.write_u8(n);
        h.write_u64(salt);
        h.finish()
    };
    SecretString::new(format!("{:016x}{:016x}", part(1), part(2)))
}

/// 値と jti の組。`n` ごとに別の値・別の jti。
struct Refresh {
    plain: SecretString,
    jti: Vec<u8>,
}

impl Refresh {
    fn new(tag: u8, n: u8) -> Self {
        Self {
            plain: runtime_secret(tag, n),
            jti: vec![tag, n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
        }
    }

    fn issue(&self, expires_at_ms: i64) -> Result<NewRefresh, String> {
        let jti = RefreshJti::new(self.jti.clone()).ok_or("jti")?;
        NewRefresh::new(
            jti,
            SecretString::new(self.plain.expose().to_owned()),
            expires_at_ms,
        )
        .ok_or_else(|| "new refresh".to_owned())
    }

    fn present(&self) -> Result<PresentedRefresh, String> {
        PresentedRefresh::new(SecretString::new(self.plain.expose().to_owned()))
            .ok_or_else(|| "presented refresh".to_owned())
    }
}

/// 回転 1 件を、発行と失効の両方の種別を付けて渡す（`TokenStore::rotate_refresh` の記録の規約）。
fn rotate<'a, S: TokenStore>(
    store: &'a S,
    from: &Refresh,
    to: &Refresh,
    to_expires_at_ms: i64,
    now_ms: i64,
) -> Result<impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send + 'a, String> {
    let rotation = RefreshRotation::new(from.present()?, to.issue(to_expires_at_ms)?, now_ms)
        .ok_or("rotation")?;
    Ok(store.rotate_refresh(
        Recorded::new(rotation, ChangeKind::Issuance).with_kind(ChangeKind::Revocation),
    ))
}

const T: i64 = 1_000_000;

/// 正常系（AUDB-17）: R0 から R1、R1 から R2 の回転が `Rotated`。R0 の再提示は `Rotated` でない（消費済み）。
/// 再提示の厳密な期待（`ReuseDetected`）は #781 で締める。`Retryable`・`Unknown`・`Rotated` は合格に数えない（AUDB-6・AUDB-30）。
fn rotate_twice<S: TokenStore + RefreshSeed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let (r0, r1, r2, r3) = (
            Refresh::new(TAG_ROTATE, 0),
            Refresh::new(TAG_ROTATE, 1),
            Refresh::new(TAG_ROTATE, 2),
            Refresh::new(TAG_ROTATE, 3),
        );
        if store.seed_refresh(&r0.issue(T + 10_000)?).await.is_err() {
            return Err("seed failed".to_owned());
        }
        let first = rotate(store, &r0, &r1, T + 10_000, T)?.await;
        if first != Ok(RefreshRotationOutcome::Rotated) {
            return Err("first rotation was not Rotated".to_owned());
        }
        // 発行が実際に残ったことを、新しい値での回転が通ることで示す。
        let second = rotate(store, &r1, &r2, T + 10_000, T + 1)?.await;
        if second != Ok(RefreshRotationOutcome::Rotated) {
            return Err("rotation of the newly issued value was not Rotated".to_owned());
        }
        // TODO(TASK-594): 厳密な期待（ReuseDetected）は #781 で締める。
        let replay = rotate(store, &r0, &r3, T + 10_000, T + 2)?.await;
        // 許容は再利用の検知（ReuseDetected）か一様の拒否だけ。Rotated・Retryable・Unknown では消費の確認が完了しない（AUDB-6・AUDB-28・AUDB-30）。
        if !matches!(
            replay,
            Ok(RefreshRotationOutcome::ReuseDetected) | Err(StoreError::Rejected(_))
        ) {
            return Err("replay of a consumed value was not ReuseDetected or rejected".to_owned());
        }
        Ok(())
    })
}

/// 一様の拒否と境界（AUDB-17・AUDB-16・THRT-25）: 未知の値の提示は拒否で、そのとき渡した新しい値は発行されない。
/// 期限 E の値は `now == E`・`now == E + 1` で同じ拒否になり、その後も `now == E - 1` で回転できる（拒否が行を変えない）。
fn reject_uniform<S: TokenStore + RefreshSeed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let (unknown, issued, r, n1, n2, n3) = (
            Refresh::new(TAG_REJECT, 0),
            Refresh::new(TAG_REJECT, 1),
            Refresh::new(TAG_REJECT, 2),
            Refresh::new(TAG_REJECT, 3),
            Refresh::new(TAG_REJECT, 4),
            Refresh::new(TAG_REJECT, 5),
        );
        let expiry = T + 100;
        if store.seed_refresh(&r.issue(expiry)?).await.is_err() {
            return Err("seed failed".to_owned());
        }
        let rejected = |x: Result<RefreshRotationOutcome, StoreError>| match x {
            Err(StoreError::Rejected(rej)) => Some(rej),
            _ => None,
        };
        let by_unknown: Option<Rejection> =
            rejected(rotate(store, &unknown, &issued, T + 10_000, T)?.await);
        let Some(uniform) = by_unknown else {
            return Err("unknown value was not rejected".to_owned());
        };
        // 拒否で発行していないこと: そのとき渡した新しい値の提示は拒否になる。
        if rejected(rotate(store, &issued, &n3, T + 10_000, T)?.await) != Some(uniform) {
            return Err("a rejected rotation issued its next value".to_owned());
        }
        for (step, now) in [("at expiry", expiry), ("after expiry", expiry + 1)] {
            let got = rejected(rotate(store, &r, &n1, expiry + 10_000, now)?.await);
            if got != Some(uniform) {
                return Err(format!("{step}: not the same rejection as unknown"));
            }
        }
        let last = rotate(store, &r, &n2, expiry + 10_000, expiry - 1)?.await;
        if last != Ok(RefreshRotationOutcome::Rotated) {
            return Err("rotation just before expiry was not Rotated".to_owned());
        }
        Ok(())
    })
}
