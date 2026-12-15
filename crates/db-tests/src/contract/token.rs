//! 領域「refresh とアクセストークン」の契約テストの本体（TASK-594。回転は 2/6、失敗の注入と連鎖は 3/6、再利用のケースは #781 で足す）。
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
/// 失敗の注入の印（注入点ごと）と、5 回の連鎖の印。
const TAG_CHAIN: u8 = 0xC6;
/// 注入の試行回数（点ごと。AUDB-17）。
const ATTEMPTS: u32 = 100;
/// 連鎖の回数（AUDB-17）。
const CHAIN_LEN: u8 = 5;

/// 失敗を注入する位置（仮称・人の確認待ち）。位置は文の番号でなく契約の意味で決める。
///
/// 注入点を足したとき、実装する側が網羅の誤りで気付けるよう `non_exhaustive` にしない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotateInjection {
    /// 旧いものの消費の後。
    AfterConsume,
    /// 新しいものの発行の後。
    AfterIssue,
    /// 全部を書いた後、commit の直前。
    BeforeCommit,
}

const POINTS: [(RotateInjection, u8); 3] = [
    (RotateInjection::AfterConsume, 0xC3),
    (RotateInjection::AfterIssue, 0xC4),
    (RotateInjection::BeforeCommit, 0xC5),
];

/// 試験専用の注入つきの回転（仮称）。契約の操作と同じ文の並びを同じトランザクションで流し、
/// `at` の位置で失敗させて commit しない。文を写した別の経路で代えない。既定の実装は置かない（HOST-23）。
/// 注入は回転の成立の経路だけに掛かる（再利用の経路の契約テストは #781）。
pub trait RefreshInterruptedRotate: Send + Sync {
    /// `at` で失敗させる回転。成功を返さず、全てを無かったことにする。
    fn rotate_refresh_interrupted(
        &self,
        rotation: Recorded<RefreshRotation>,
        at: RotateInjection,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send;
}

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

/// refresh の失敗の注入と連鎖の契約のケース表。[0] 注入 3 点を各 100 回、[1] 5 回の連鎖（どちらも AUDB-17）。
/// 0 件を合格と読まない（AUDB-6）。再利用の契約テストは #781、変異の検知は #782 の範囲。
pub fn injection_cases<S: TokenStore + RefreshSeed + RefreshInterruptedRotate>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "ADB-9/injection",
            run: failure_injection::<S>,
        },
        Case {
            id: "ADB-9/chain",
            run: chain_five::<S>,
        },
    ]
}

/// 実行時に生成する値（SECR-26・SECR-27）。ソースにコミットしない。
/// 印・番号とプロセス内の乱数鍵（`RandomState`）から決まる疑似の値で、暗号用の乱数ではない（試験専用）。
fn runtime_secret(tag: u8, n: u8, attempt: u32) -> SecretString {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = |salt: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_u8(tag);
        h.write_u8(n);
        h.write_u32(attempt);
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
            plain: runtime_secret(tag, n, 0),
            jti: vec![tag, n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
        }
    }

    /// 試行番号つき。同じ DB で試行どうし・ケースどうしの jti が重ならない。
    fn numbered(tag: u8, role: u8, attempt: u32) -> Self {
        let mut jti = vec![tag, role, 0, 0];
        jti.extend_from_slice(&attempt.to_be_bytes());
        jti.extend_from_slice(&[0; 8]);
        Self {
            plain: runtime_secret(tag, role, attempt),
            jti,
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
fn recorded(
    from: &Refresh,
    to: &Refresh,
    to_expires_at_ms: i64,
    now_ms: i64,
) -> Result<Recorded<RefreshRotation>, String> {
    let rotation = RefreshRotation::new(from.present()?, to.issue(to_expires_at_ms)?, now_ms)
        .ok_or("rotation")?;
    Ok(Recorded::new(rotation, ChangeKind::Issuance).with_kind(ChangeKind::Revocation))
}

fn rotate<'a, S: TokenStore>(
    store: &'a S,
    from: &Refresh,
    to: &Refresh,
    to_expires_at_ms: i64,
    now_ms: i64,
) -> Result<impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send + 'a, String> {
    Ok(store.rotate_refresh(recorded(from, to, to_expires_at_ms, now_ms)?))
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

/// 失敗の注入（AUDB-17・ADB-9）: 注入点ごとに 100 回、注入つきの回転の後で、新しいものが残らず、旧いものが消費されていない。
/// 注入が効かない（成功・拒否）、新しいものの提示が基準の拒否にならない、同じ値での再回転が `Rotated` でない、を不合格にする。
/// 再回転の失敗は `ReuseDetected`・`Retryable`・`Unknown` も含めて不合格（AUDB-6・AUDB-28・AUDB-30）。
fn failure_injection<S: TokenStore + RefreshSeed + RefreshInterruptedRotate>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        // 未知の値の提示から一様の拒否の基準を取る。
        let (u, un) = (
            Refresh::numbered(TAG_REJECT, 0xF0, 0),
            Refresh::numbered(TAG_REJECT, 0xF1, 0),
        );
        let Err(StoreError::Rejected(base)) = rotate(store, &u, &un, T + 10_000, T)?.await else {
            return Err("baseline: unknown value was not rejected".to_owned());
        };
        for (at, tag) in POINTS {
            for n in 0..ATTEMPTS {
                let (o, new, probe, again) = (
                    Refresh::numbered(tag, 0, n),
                    Refresh::numbered(tag, 1, n),
                    Refresh::numbered(tag, 2, n),
                    Refresh::numbered(tag, 3, n),
                );
                let ctx = |what: &str| format!("{at:?} attempt {n}: {what}");
                if store.seed_refresh(&o.issue(T + 10_000)?).await.is_err() {
                    return Err(ctx("seed failed"));
                }
                let cut = store
                    .rotate_refresh_interrupted(recorded(&o, &new, T + 10_000, T)?, at)
                    .await;
                if matches!(cut, Ok(_) | Err(StoreError::Rejected(_))) {
                    return Err(ctx("injection not effective"));
                }
                // 新しいものが残っていないこと。
                let leaked = rotate(store, &new, &probe, T + 10_000, T)?.await;
                if leaked != Err(StoreError::Rejected(base)) {
                    return Err(ctx("interrupted next value was issued"));
                }
                // 旧いものが消費されていないこと: 同じ値・同じ jti で回せる。
                let retry = rotate(store, &o, &new, T + 10_000, T)?.await;
                if retry != Ok(RefreshRotationOutcome::Rotated) {
                    return Err(ctx("retry with the same values was not Rotated"));
                }
                let next = rotate(store, &new, &again, T + 10_000, T + 1)?.await;
                if next != Ok(RefreshRotationOutcome::Rotated) {
                    return Err(ctx("value issued by the retry was not usable"));
                }
            }
        }
        Ok(())
    })
}

/// 5 回の連鎖（AUDB-17）: R0 から R5 まで 5 回の回転がすべて `Rotated`。再提示は流さない（#781）。
fn chain_five<S: TokenStore + RefreshSeed + RefreshInterruptedRotate>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let chain: Vec<Refresh> = (0..=CHAIN_LEN)
            .map(|i| Refresh::numbered(TAG_CHAIN, i, 0))
            .collect();
        if store
            .seed_refresh(&chain[0].issue(T + 10_000)?)
            .await
            .is_err()
        {
            return Err("seed failed".to_owned());
        }
        let mut rotated = 0;
        for (i, pair) in chain.windows(2).enumerate() {
            let now = T + i as i64;
            let out = rotate(store, &pair[0], &pair[1], T + 10_000, now)?.await;
            if out == Ok(RefreshRotationOutcome::Rotated) {
                rotated += 1;
            }
        }
        if rotated != CHAIN_LEN {
            return Err(format!("chain: {rotated}/{CHAIN_LEN} rotated"));
        }
        Ok(())
    })
}
