//! 領域「認可コード」の契約テストの本体（TASK-589 5/8。ADB-3・AUDB-10）。
//!
//! 同時交換と再提示のケースは戻り値と、試験専用の読み出し（[`AuthCodeIssuedReadBack`]）で判定する。
//! 範囲外（#773・#774）: セッション失効後の交換、書き込みの直前で止める競合、変異。
//! 未決（契約の doc のとおり）: 期限の後・セッション無効の後の再提示での失効と、拒否の種類。合否に入れない。
//! 同時交換で負けた側が勝った側の発行物を失効させるかは人の確認待ちで、同時交換の合否に使わない。
//! 失敗の理由は段の名前・試行の番号・件数だけで、値・jti・セッション値を出さない（SECR-23〜27）。

use super::join_all;
use super::session::SessionExpirySeed;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AccessTokenJti, AuthCodeGrantId, AuthCodeStore, AuthCodeValue, IssuedTokenSet, NewAuthCode,
    Rejection, SessionId, StoreError,
};
use fandhe_auth_secret::SecretString;
use std::future::Future;

/// 同じコードに同時に出す交換の本数（試験の値で、要件の値ではない）。
const PARALLEL: usize = 64;
/// 繰り返す試行の回数（ADB-3 の PoC に合わせた試験の値）。
const ATTEMPTS: usize = 100;
/// 固定の時刻（AUDB-16。時計は読まない）。
const NOW_MS: i64 = 1_700_000_000_000;
const CODE_EXPIRES_MS: i64 = NOW_MS + 60_000;
const SESSION_EXPIRES_MS: i64 = NOW_MS + 3_600_000;
/// refresh・アクセストークンの期限（十分先。期限による判定を入れない）。
const TOKEN_EXPIRES_MS: i64 = NOW_MS + 86_400_000;
/// 期限内の後の時刻での再提示。
const LATER_MS: i64 = NOW_MS + 1_000;
/// ケースごとの印。同じ表を使うケースどうしで衝突させない。
const TAG_CONCURRENT: u8 = 0xD3;
const TAG_REPLAY: u8 = 0xD4;

/// 発行物の件数（値・jti は持たない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuedCounts {
    /// 保存された発行物の件数。
    pub stored: usize,
    /// 失効の印が付いていない refresh の件数。
    pub live_refresh: usize,
    /// 失効の印が付いていないアクセストークンの jti の件数。
    pub live_access_jti: usize,
}

/// 試験の読み出し専用の口（仮称・人の確認待ち。契約の操作ではない）。
///
/// コードの最初の交換で保存した発行物の件数を返す。失効の印は発行物そのものから読み、コードの消費済みの印から導かない
/// （導くと発行物を失効させない実装を見逃す）。期限による判定は入れない。既定の実装は置かない（HOST-23）。
/// 形は仮置きで、refresh の系列（TASK-594）が引けるようになったら契約の戻り値で読む形に置き換える。
// TODO(TASK-594): 系列を契約の戻り値で読めるようになったら置き換える。
pub trait AuthCodeIssuedReadBack: Send + Sync {
    /// `code` の発行物の件数を返す。
    fn count_issued(
        &self,
        code: &AuthCodeValue,
    ) -> impl Future<Output = Result<IssuedCounts, StoreError>> + Send;
}

/// 認可コードの契約のケース表。[0] 同時交換、[1] 再提示による失効（どちらも ADB-3・AUDB-10）。
pub fn cases<S: AuthCodeStore + SessionExpirySeed + AuthCodeIssuedReadBack>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "ADB-3",
            run: concurrent_exchange::<S>,
        },
        Case {
            id: "ADB-3",
            run: replay_revokes_issued::<S>,
        },
    ]
}

/// 実行時に生成する疑似の秘密部（SECR-26・SECR-27）。ソースにコミットしない。暗号用の乱数ではない（試験専用）。
fn runtime_secret(tag: u8, attempt: usize, salt: u64) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = |s: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_u8(tag);
        h.write_usize(attempt);
        h.write_u64(salt);
        h.write_u64(s);
        h.finish()
    };
    format!("{:016x}{:016x}", part(1), part(2))
}

fn grant_for(tag: u8, attempt: usize) -> Option<AuthCodeGrantId> {
    let mut raw = vec![tag; 32];
    raw[24..].copy_from_slice(&(attempt as u64).to_be_bytes());
    AuthCodeGrantId::new(raw)
}

fn issued_set(tag: u8, attempt: usize, n: usize) -> Option<IssuedTokenSet> {
    let mut jti = vec![tag; 24];
    jti[8..16].copy_from_slice(&(attempt as u64).to_be_bytes());
    jti[16..].copy_from_slice(&(n as u64).to_be_bytes());
    IssuedTokenSet::new(
        SecretString::new(runtime_secret(tag, attempt, 100 + n as u64)),
        AccessTokenJti::new(jti)?,
        TOKEN_EXPIRES_MS,
        TOKEN_EXPIRES_MS,
    )
}

/// 準備したセッションと発行済みのコード。
struct Seeded {
    value: AuthCodeValue,
    grant: AuthCodeGrantId,
}

/// セッションを置いてコードを発行する。準備の失敗（`Unknown` を含む）は不合格（AUDB-28）。
async fn seed<S: AuthCodeStore + SessionExpirySeed>(
    store: &S,
    tag: u8,
    attempt: usize,
) -> Result<Seeded, String> {
    let session = SessionId::new(runtime_secret(tag, attempt, 1)).ok_or("session")?;
    let value =
        AuthCodeValue::new(SecretString::new(runtime_secret(tag, attempt, 2))).ok_or("code")?;
    let grant = grant_for(tag, attempt).ok_or("grant")?;
    if store
        .seed_session_with_expiry(&session, NOW_MS - 1_000, NOW_MS - 1_000, SESSION_EXPIRES_MS)
        .await
        .is_err()
    {
        return Err(format!("attempt {attempt}: session seed failed"));
    }
    let new = NewAuthCode::new(
        AuthCodeValue::new(SecretString::new(value.secret().expose().to_owned())).ok_or("code")?,
        grant.clone(),
        session,
        CODE_EXPIRES_MS,
    );
    if store.issue_auth_code(&new).await.is_err() {
        return Err(format!("attempt {attempt}: issue failed"));
    }
    Ok(Seeded { value, grant })
}

fn is_already_consumed(r: &Result<AuthCodeGrantId, StoreError>) -> bool {
    matches!(r, Err(StoreError::Rejected(Rejection::AlreadyConsumed)))
}

/// 64 本の同時交換。組は試行ごとに 64 個を別々に作って、完了まで生かす。
async fn exchange_parallel<S: AuthCodeStore>(
    store: &S,
    value: &AuthCodeValue,
    now_ms: i64,
    sets: &[IssuedTokenSet],
) -> Vec<Result<AuthCodeGrantId, StoreError>> {
    type Fut<'a> =
        std::pin::Pin<Box<dyn Future<Output = Result<AuthCodeGrantId, StoreError>> + Send + 'a>>;
    let futs: Vec<Fut<'_>> = sets
        .iter()
        .map(|s| -> Fut<'_> { Box::pin(store.exchange_auth_code(value, now_ms, s)) })
        .collect();
    join_all(futs).await
}

fn sets_for(tag: u8, attempt: usize) -> Result<Vec<IssuedTokenSet>, String> {
    (0..PARALLEL)
        .map(|n| issued_set(tag, attempt, n).ok_or_else(|| "issued".to_owned()))
        .collect()
}

async fn counts<S: AuthCodeIssuedReadBack>(
    store: &S,
    value: &AuthCodeValue,
    stage: &str,
    attempt: usize,
) -> Result<IssuedCounts, String> {
    store
        .count_issued(value)
        .await
        .map_err(|_| format!("attempt {attempt} {stage}: read back failed"))
}

/// 再提示の後の件数が (1, 0, 0) であること。
fn revoked_counts(c: IssuedCounts) -> bool {
    c == IssuedCounts {
        stored: 1,
        live_refresh: 0,
        live_access_jti: 0,
    }
}

/// ADB-3（AUDB-10）: 同じコードを 64 本で同時に交換する試行を 100 回行い、成功がちょうど 1 件で付与が発行時と一致し、
/// 残りは全て「消費済み」であること。保存された発行物は勝った 1 件だけ。続く再提示は「消費済み」で、有効な refresh・jti が 0 件。
/// `Retryable`・`Unknown`・ほかの拒否は「消費済み」に数えず不合格にする（AUDB-6・AUDB-28・AUDB-30）。
fn concurrent_exchange<S: AuthCodeStore + SessionExpirySeed + AuthCodeIssuedReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let seeded = seed(store, TAG_CONCURRENT, attempt).await?;
            let sets = sets_for(TAG_CONCURRENT, attempt)?;
            let results = exchange_parallel(store, &seeded.value, NOW_MS, &sets).await;
            let ok = results
                .iter()
                .filter(|r| matches!(r, Ok(g) if *g == seeded.grant))
                .count();
            let wrong = results.iter().filter(|r| r.is_ok()).count();
            let used = results.iter().filter(|r| is_already_consumed(r)).count();
            if ok != 1 || wrong != 1 || used != PARALLEL - 1 {
                return Err(format!(
                    "attempt {attempt}: success={ok} any_ok={wrong} already_consumed={used} of {PARALLEL}"
                ));
            }
            let c = counts(store, &seeded.value, "concurrent", attempt).await?;
            if c.stored != 1 {
                return Err(format!("attempt {attempt}: stored={} of 1", c.stored));
            }

            let again = issued_set(TAG_CONCURRENT, attempt, PARALLEL).ok_or("issued")?;
            let replay = store
                .exchange_auth_code(&seeded.value, NOW_MS, &again)
                .await;
            if !is_already_consumed(&replay) {
                return Err(format!("attempt {attempt} replay: not already_consumed"));
            }
            let c = counts(store, &seeded.value, "replay", attempt).await?;
            if !revoked_counts(c) {
                return Err(format!(
                    "attempt {attempt} replay: stored={} live_refresh={} live_jti={}",
                    c.stored, c.live_refresh, c.live_access_jti
                ));
            }
        }
        Ok(())
    })
}

/// ADB-3（AUDB-10）: 1 回の成功の後に、有効な refresh・jti が 1 件あること（陽性対照）を確かめ、同じ時刻・後の時刻・64 本の
/// 同時の再提示がどれも「消費済み」で、有効な refresh・jti が 0 件になることを、新しいコードで 100 回行う。再提示の組は保存されない。
fn replay_revokes_issued<S: AuthCodeStore + SessionExpirySeed + AuthCodeIssuedReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let seeded = seed(store, TAG_REPLAY, attempt).await?;
            let first = issued_set(TAG_REPLAY, attempt, 0).ok_or("issued")?;
            match store
                .exchange_auth_code(&seeded.value, NOW_MS, &first)
                .await
            {
                Ok(g) if g == seeded.grant => {}
                _ => return Err(format!("attempt {attempt}: first exchange not ok")),
            }
            let c = counts(store, &seeded.value, "control", attempt).await?;
            let live = IssuedCounts {
                stored: 1,
                live_refresh: 1,
                live_access_jti: 1,
            };
            if c != live {
                return Err(format!(
                    "attempt {attempt} control: stored={} live_refresh={} live_jti={}",
                    c.stored, c.live_refresh, c.live_access_jti
                ));
            }

            let second = issued_set(TAG_REPLAY, attempt, 1).ok_or("issued")?;
            let r = store
                .exchange_auth_code(&seeded.value, NOW_MS, &second)
                .await;
            if !is_already_consumed(&r) {
                return Err(format!("attempt {attempt} replay: not already_consumed"));
            }
            let c = counts(store, &seeded.value, "replay", attempt).await?;
            if !revoked_counts(c) {
                return Err(format!(
                    "attempt {attempt} replay: stored={} live_refresh={} live_jti={}",
                    c.stored, c.live_refresh, c.live_access_jti
                ));
            }

            let third = issued_set(TAG_REPLAY, attempt, 2).ok_or("issued")?;
            let r = store
                .exchange_auth_code(&seeded.value, LATER_MS, &third)
                .await;
            if !is_already_consumed(&r) {
                return Err(format!(
                    "attempt {attempt} later replay: not already_consumed"
                ));
            }
            let c = counts(store, &seeded.value, "later", attempt).await?;
            if !revoked_counts(c) {
                return Err(format!("attempt {attempt} later replay: counts changed"));
            }

            let sets = sets_for(TAG_REPLAY, attempt + ATTEMPTS)?;
            let results = exchange_parallel(store, &seeded.value, NOW_MS, &sets).await;
            let used = results.iter().filter(|r| is_already_consumed(r)).count();
            if used != PARALLEL {
                return Err(format!(
                    "attempt {attempt} replay parallel: already_consumed={used} of {PARALLEL}"
                ));
            }
            let c = counts(store, &seeded.value, "parallel", attempt).await?;
            if !revoked_counts(c) {
                return Err(format!("attempt {attempt} replay parallel: counts changed"));
            }
        }
        Ok(())
    })
}
