//! 領域「認可コード」の契約テストの本体（TASK-589 5/8。ADB-3・AUDB-10）。
//!
//! 同時交換と再提示のケースは戻り値と、試験専用の読み出し（[`AuthCodeIssuedReadBack`]）で判定する。
//! セッションの失効後の交換と、書き込みの直前で止める競合は [`session_validity_cases`]（TASK-589 6/8。AUDB-11）。
//! 別クライアントの提示の拒否は [`binding_mismatch_cases`]（TASK-609 5/8。AUDB-48・OPRV-32）。
//! 交換の戻り値が発行時に結び付けた値と欄ごとに一致することは [`grant_reflection_cases`]（TASK-609 6/8。AUDB-48）。
//! `redirect_uri`・PKCE の不一致と省略の拒否、同じ値の再保存の拒否は [`rejection_cases`]（TASK-718。OPRV-32・OPRV-34・AUDB-30）。
//! 持ち主が通常のスコープでないコードの拒否は [`session_scope_cases`]（#8059。LIFE-29・AUDB-48）。
//! 新しい口と表は仮称で人の確認待ち。変異 M3-1〜M3-3 は `tests/mutation/auth_code_m3.rs`。
//! 未決（契約の doc のとおり）: 期限の後・セッション無効の後の再提示での失効と、セッション無効・未知の値の拒否の種類。合否に入れない。
//! 消費済みのコードの再提示の拒否の種類は、契約の本文のとおり時刻によらず `AlreadyConsumed` を合否に入れる。
//! 同時交換で負けた側が勝った側の発行物を失効させるかは人の確認待ちで、同時交換の合否に使わない。
//! 失敗の理由は段の名前・試行の番号・件数だけで、値・jti・セッション値を出さない（SECR-23〜27）。

pub mod injection;
mod rejection;
mod session_scope;

pub use rejection::rejection_cases;
pub use session_scope::session_scope_cases;

use super::pause::PauseGate;
use super::session::SessionExpirySeed;
use super::{StoreFuture, join_all};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AccessTokenJti, AuthCodeBinding, AuthCodeClientId, AuthCodeGrant, AuthCodeGrantId,
    AuthCodeRedirectUri, AuthCodeScope, AuthCodeStore, AuthCodeValue, ChangeKind, IssuedTokenSet,
    NewAuthCode, NewRefresh, PkceS256Challenge, Recorded, RefreshJti, Rejection, SessionId,
    SessionRevocation, SessionStore, StoreError,
};
use fandhe_auth_secret::SecretString;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

/// 同じコードに同時に出す交換の本数（試験の値で、要件の値ではない）。
const PARALLEL: usize = 64;
/// 繰り返す試行の回数（ADB-3 の PoC に合わせた試験の値）。
const ATTEMPTS: usize = 100;
/// クライアントの不一致で、持ち主に近い値ごとに足す試行回数。
const NEAR_ATTEMPTS: usize = 10;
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
const TAG_REVOKED: u8 = 0xD5;
const TAG_REVOKED_CONTROL: u8 = 0xD6;
const TAG_PAUSED: u8 = 0xD7;
const TAG_PAUSED_CONTROL: u8 = 0xD8;
const TAG_BAD_KINDS: u8 = 0xD9;
const TAG_CLIENT_MISMATCH: u8 = 0xDA;
const TAG_CLIENT_MISMATCH_CONTROL: u8 = 0xDB;
const TAG_CLIENT_RACE: u8 = 0xDC;
const TAG_GRANT_REFLECT: u8 = 0xDD;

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
/// 形は仮置き。系列の失効は回転で読めるが、アクセストークンの jti の印は契約の戻り値で読めないので、読み返しを残す。
pub trait AuthCodeIssuedReadBack: Send + Sync {
    /// `code` の発行物の件数を返す。
    fn count_issued(
        &self,
        code: &AuthCodeValue,
    ) -> impl Future<Output = Result<IssuedCounts, StoreError>> + Send;
}

/// 止められる交換の合図（仮称・人の確認待ち）。秘密値を持たない。
pub struct ExchangePause(PauseGate);

impl std::fmt::Debug for ExchangePause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ExchangePause")
    }
}

impl ExchangePause {
    fn new() -> Self {
        Self(PauseGate::new())
    }

    /// 実装側が、交換の条件を読み終えたときに必ず 1 回呼ぶ。
    pub fn arrive(&self) {
        self.0.arrive();
    }

    /// 実装側が、書き込みの前に待つ future。解放されると終わる。
    pub fn released(&self) -> impl Future<Output = ()> + Send + '_ {
        self.0.released()
    }
}

/// 止められる交換の試験専用の口（仮称・人の確認待ち。契約の操作ではない）。
///
/// 交換の条件（コードとセッションの状態）を 1 回読み、結果によらず [`ExchangePause::arrive`] を呼ぶ。
/// [`ExchangePause::released`] が済むまで待ち、その後に契約の `exchange_auth_code` と同じ 1 つの操作で交換する。
/// 待つ間にトランザクション・ロック・接続を握らない（握ると失効が待たされる）。
/// 読みで対象外なら、待った後に拒否を返してよい。既定の実装は置かない（HOST-23）。
pub trait AuthCodePausedExchange: Send + Sync {
    /// 条件を読んだ後で止まり、解放されてから交換する。
    fn exchange_auth_code_paused(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
        pause: &ExchangePause,
    ) -> impl Future<Output = Result<AuthCodeGrant, StoreError>> + Send;
}

/// 認可コードの契約のケース表。[0] 同時交換、[1] 再提示による失効、[2] 記録の種別の欠落・未知（いずれも ADB-3・AUDB-10・AUDB-52）。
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
        Case {
            id: "ADB-3",
            run: bad_kinds_leave_nothing::<S>,
        },
    ]
}

/// セッションの有効性のケース表。[0] 失効の後の交換、[1] 書き込みの直前で止めて失効する（どちらも ADB-3・AUDB-11）。
///
/// 正しい 1 文の実装では [1] は [0] と同じ結果になる。前の読みを持ち越す実装の検知は、偽実装の試験と `tests/mutation/auth_code_m3.rs` の変異が持つ。
pub fn session_validity_cases<
    S: AuthCodeStore
        + SessionStore
        + SessionExpirySeed
        + AuthCodeIssuedReadBack
        + AuthCodePausedExchange,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "ADB-3",
            run: revoked_session_exchange::<S>,
        },
        Case {
            id: "ADB-3",
            run: paused_exchange_then_revoke::<S>,
        },
    ]
}

/// クライアント不一致のケース表（TASK-609 5/8。AUDB-48・OPRV-32）。[0] 直列の不一致、[1] 持ち主との同時の競合。
pub fn binding_mismatch_cases<S: AuthCodeStore + SessionExpirySeed + AuthCodeIssuedReadBack>()
-> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-48/client_mismatch",
            run: client_mismatch::<S>,
        },
        Case {
            id: "AUDB-48/client_mismatch_race",
            run: client_mismatch_race::<S>,
        },
    ]
}

/// グラントの反映のケース表（TASK-609 6/8。AUDB-48・OPRV-32）。[0] 交換の戻り値の 5 欄が発行時の値と一致する。
pub fn grant_reflection_cases<S: AuthCodeStore + SessionExpirySeed + AuthCodeIssuedReadBack>()
-> Vec<Case<S>> {
    vec![Case {
        id: "AUDB-48/grant_reflection",
        run: grant_reflection::<S>,
    }]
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

/// 試験用のグラント。クライアント・`redirect_uri`・PKCE・scope・認証時刻は `seed` から決まる試験の値で、秘密値ではない。
pub fn test_grant(id: AuthCodeGrantId, seed: u8) -> Option<AuthCodeGrant> {
    Some(AuthCodeGrant::new(
        id,
        AuthCodeClientId::new(vec![seed; 8])?,
        AuthCodeRedirectUri::new(format!("https://rp.example/cb/{seed}"))?,
        PkceS256Challenge::new(&[seed.wrapping_add(1); 32])?,
        AuthCodeScope::new(["openid".to_owned(), format!("scope{seed}")])?,
        1_000 + i64::from(seed),
    ))
}

/// グラントと全部一致する提示の値。
pub fn binding_for(grant: &AuthCodeGrant) -> AuthCodeBinding {
    AuthCodeBinding::new(
        grant.client().clone(),
        Some(grant.redirect_uri().clone()),
        Some(grant.pkce().clone()),
    )
}

fn grant_for(tag: u8, attempt: usize) -> Option<AuthCodeGrant> {
    let mut raw = vec![tag; 32];
    raw[24..].copy_from_slice(&(attempt as u64).to_be_bytes());
    test_grant(AuthCodeGrantId::new(raw)?, tag)
}

/// 交換の引数。成功の発行と再提示の失効の両方の種別を渡す（AUDB-52。仮置き）。
pub fn recorded_issued(set: &IssuedTokenSet) -> Recorded<&IssuedTokenSet> {
    Recorded::new(set, ChangeKind::Issuance).with_kind(ChangeKind::Revocation)
}

fn issued_set(tag: u8, attempt: usize, n: usize) -> Option<IssuedTokenSet> {
    let mut jti = vec![tag; 24];
    jti[8..16].copy_from_slice(&(attempt as u64).to_be_bytes());
    jti[16..].copy_from_slice(&(n as u64).to_be_bytes());
    Some(IssuedTokenSet::new(
        NewRefresh::new(
            RefreshJti::new([&[0xAAu8][..], &jti].concat())?,
            SecretString::new(runtime_secret(tag, attempt, 100 + n as u64)),
            TOKEN_EXPIRES_MS,
        )?,
        AccessTokenJti::new(jti)?,
        TOKEN_EXPIRES_MS,
    ))
}

/// 準備したセッションと発行済みのコード。
struct Seeded {
    value: AuthCodeValue,
    grant: AuthCodeGrant,
    binding: AuthCodeBinding,
    session: SessionId,
}

/// セッションを置いてコードを発行する。準備の失敗（`Unknown` を含む）は不合格（AUDB-28）。
async fn seed<S: AuthCodeStore + SessionExpirySeed>(
    store: &S,
    tag: u8,
    attempt: usize,
) -> Result<Seeded, String> {
    let grant = grant_for(tag, attempt).ok_or("grant")?;
    seed_grant(store, tag, attempt, 0, grant, SESSION_EXPIRES_MS).await
}

/// 指定のグラントとセッションの期限でコードを置く。`salt_base` が違えば同じ試行でも別のセッション値・コードになる。
async fn seed_grant<S: AuthCodeStore + SessionExpirySeed>(
    store: &S,
    tag: u8,
    attempt: usize,
    salt_base: u64,
    grant: AuthCodeGrant,
    session_expires_ms: i64,
) -> Result<Seeded, String> {
    let session = SessionId::new(runtime_secret(tag, attempt, salt_base + 1)).ok_or("session")?;
    let value = AuthCodeValue::new(SecretString::new(runtime_secret(
        tag,
        attempt,
        salt_base + 2,
    )))
    .ok_or("code")?;
    if store
        .seed_session_with_expiry(&session, NOW_MS - 1_000, NOW_MS - 1_000, session_expires_ms)
        .await
        .is_err()
    {
        return Err(format!("attempt {attempt}: session seed failed"));
    }
    let new = NewAuthCode::new(
        AuthCodeValue::new(SecretString::new(value.secret().expose().to_owned())).ok_or("code")?,
        grant.clone(),
        session.clone(),
        CODE_EXPIRES_MS,
    );
    if store.issue_auth_code(&new).await.is_err() {
        return Err(format!("attempt {attempt}: issue failed"));
    }
    Ok(Seeded {
        value,
        binding: binding_for(&grant),
        grant,
        session,
    })
}

fn is_already_consumed(r: &Result<AuthCodeGrant, StoreError>) -> bool {
    matches!(r, Err(StoreError::Rejected(Rejection::AlreadyConsumed)))
}

/// 64 本の同時交換。組は試行ごとに 64 個を別々に作って、完了まで生かす。
async fn exchange_parallel<S: AuthCodeStore>(
    store: &S,
    value: &AuthCodeValue,
    presented: &AuthCodeBinding,
    now_ms: i64,
    sets: &[IssuedTokenSet],
) -> Vec<Result<AuthCodeGrant, StoreError>> {
    type Fut<'a> =
        std::pin::Pin<Box<dyn Future<Output = Result<AuthCodeGrant, StoreError>> + Send + 'a>>;
    let futs: Vec<Fut<'_>> = sets
        .iter()
        .map(|s| -> Fut<'_> {
            Box::pin(store.exchange_auth_code(value, presented, now_ms, recorded_issued(s)))
        })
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
            let results =
                exchange_parallel(store, &seeded.value, &seeded.binding, NOW_MS, &sets).await;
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
                .exchange_auth_code(
                    &seeded.value,
                    &seeded.binding,
                    NOW_MS,
                    recorded_issued(&again),
                )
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
                .exchange_auth_code(
                    &seeded.value,
                    &seeded.binding,
                    NOW_MS,
                    recorded_issued(&first),
                )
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
                .exchange_auth_code(
                    &seeded.value,
                    &seeded.binding,
                    NOW_MS,
                    recorded_issued(&second),
                )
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
                .exchange_auth_code(
                    &seeded.value,
                    &seeded.binding,
                    LATER_MS,
                    recorded_issued(&third),
                )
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
            let results =
                exchange_parallel(store, &seeded.value, &seeded.binding, NOW_MS, &sets).await;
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

type ControlFut<'a> =
    Pin<Box<dyn Future<Output = Option<Result<AuthCodeGrant, StoreError>>> + Send + 'a>>;

/// 拒否だけを「拒否」に数える。種類は問わない（セッション無効の拒否の種類は契約の doc で未決）。
/// `Ok`・`Unknown`・`Retryable` は拒否ではない（AUDB-28・AUDB-30）。
fn is_rejected(r: &Result<AuthCodeGrant, StoreError>) -> bool {
    matches!(r, Err(StoreError::Rejected(_)))
}

async fn revoke<S: SessionStore>(store: &S, session: &SessionId) -> bool {
    store
        .revoke_session(Recorded::new(
            SessionRevocation::new(session.clone(), NOW_MS),
            ChangeKind::Revocation,
        ))
        .await
        .is_ok()
}

/// ADB-3（AUDB-52・HOST-11・HOST-12）: `Issuance` と `Revocation` の両方を含まない（単独を含む）・知らない種別を渡した交換は `Unknown` で、発行物を保存せず、
/// コードも消費しない（後の正しい交換が成功する）こと。拒否・成功に見せない（AUDB-28）。
fn bad_kinds_leave_nothing<S: AuthCodeStore + SessionExpirySeed + AuthCodeIssuedReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let seeded = seed(store, TAG_BAD_KINDS, attempt).await?;
            let set = issued_set(TAG_BAD_KINDS, attempt, 0).ok_or("issued")?;
            let bad = [
                Recorded::new(&set, ChangeKind::Issuance),
                Recorded::new(&set, ChangeKind::Revocation),
                Recorded::new(&set, ChangeKind::Link),
                Recorded::new(&set, ChangeKind::Issuance).with_kind(ChangeKind::Link),
            ];
            for (n, recorded) in bad.into_iter().enumerate() {
                let r = store
                    .exchange_auth_code(&seeded.value, &seeded.binding, NOW_MS, recorded)
                    .await;
                if r != Err(StoreError::Unknown) {
                    return Err(format!("attempt {attempt} bad kinds {n}: not unknown"));
                }
                nothing_stored(store, &seeded.value, "bad kinds", attempt).await?;
            }
            let ok = store
                .exchange_auth_code(
                    &seeded.value,
                    &seeded.binding,
                    NOW_MS,
                    recorded_issued(&set),
                )
                .await;
            control_exchange_ok(store, &seeded, ok, attempt).await?;
        }
        Ok(())
    })
}

/// 発行物が 1 件も保存されていないこと。
async fn nothing_stored<S: AuthCodeIssuedReadBack>(
    store: &S,
    value: &AuthCodeValue,
    stage: &str,
    attempt: usize,
) -> Result<(), String> {
    let c = counts(store, value, stage, attempt).await?;
    if c.stored != 0 {
        return Err(format!(
            "attempt {attempt} {stage}: stored={} of 0",
            c.stored
        ));
    }
    Ok(())
}

/// 陽性対照: 失効させないセッションのコードの交換は成功し、発行物が 1 件残る。
/// 常に拒否する実装を空の合格にしない（AUDB-6）。
async fn control_exchange_ok<S: AuthCodeStore + AuthCodeIssuedReadBack>(
    store: &S,
    seeded: &Seeded,
    first: Result<AuthCodeGrant, StoreError>,
    attempt: usize,
) -> Result<(), String> {
    match first {
        Ok(g) if g == seeded.grant => {}
        _ => return Err(format!("attempt {attempt} control: exchange not ok")),
    }
    let c = counts(store, &seeded.value, "control", attempt).await?;
    if c.stored != 1 {
        return Err(format!(
            "attempt {attempt} control: stored={} of 1",
            c.stored
        ));
    }
    Ok(())
}

/// ADB-3（AUDB-11）: セッションを失効させてからコードを交換する試行を 100 回行い、同じ時刻・後の時刻・64 本の同時の交換が
/// どれも拒否で、発行物が保存されないこと。失効させないセッションのコードは成功する（陽性対照）。
fn revoked_session_exchange<
    S: AuthCodeStore
        + SessionStore
        + SessionExpirySeed
        + AuthCodeIssuedReadBack
        + AuthCodePausedExchange,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let target = seed(store, TAG_REVOKED, attempt).await?;
            let control = seed(store, TAG_REVOKED_CONTROL, attempt).await?;
            if !revoke(store, &target.session).await {
                return Err(format!("attempt {attempt}: revoke not ok"));
            }

            let one = issued_set(TAG_REVOKED, attempt, 0).ok_or("issued")?;
            let r = store
                .exchange_auth_code(
                    &target.value,
                    &target.binding,
                    NOW_MS,
                    recorded_issued(&one),
                )
                .await;
            if !is_rejected(&r) {
                return Err(format!("attempt {attempt} revoked: not rejected"));
            }
            nothing_stored(store, &target.value, "revoked", attempt).await?;

            let two = issued_set(TAG_REVOKED, attempt, 1).ok_or("issued")?;
            let r = store
                .exchange_auth_code(
                    &target.value,
                    &target.binding,
                    LATER_MS,
                    recorded_issued(&two),
                )
                .await;
            if !is_rejected(&r) {
                return Err(format!("attempt {attempt} later: not rejected"));
            }

            let sets = sets_for(TAG_REVOKED, attempt + ATTEMPTS)?;
            let results =
                exchange_parallel(store, &target.value, &target.binding, NOW_MS, &sets).await;
            let rejected = results.iter().filter(|r| is_rejected(r)).count();
            if rejected != PARALLEL {
                return Err(format!(
                    "attempt {attempt} parallel: rejected={rejected} of {PARALLEL}"
                ));
            }
            nothing_stored(store, &target.value, "parallel", attempt).await?;

            let set = issued_set(TAG_REVOKED_CONTROL, attempt, 0).ok_or("issued")?;
            let first = store
                .exchange_auth_code(
                    &control.value,
                    &control.binding,
                    NOW_MS,
                    recorded_issued(&set),
                )
                .await;
            control_exchange_ok(store, &control, first, attempt).await?;
        }
        Ok(())
    })
}

/// ADB-3（AUDB-11）: 交換が条件を読んだ後・書き込みの前で止まり、その間にセッションを失効させて解放する試行を 100 回行う。
/// 止まっていた交換は拒否で、発行物は保存されず、続く交換も拒否。止めても失効させない対照の交換は成功する（陽性対照）。
fn paused_exchange_then_revoke<
    S: AuthCodeStore
        + SessionStore
        + SessionExpirySeed
        + AuthCodeIssuedReadBack
        + AuthCodePausedExchange,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let target = seed(store, TAG_PAUSED, attempt).await?;
            let control = seed(store, TAG_PAUSED_CONTROL, attempt).await?;

            // 陽性対照: 止めて、失効させずに解放する。
            let cset = issued_set(TAG_PAUSED_CONTROL, attempt, 0).ok_or("issued")?;
            let pause = ExchangePause::new();
            let first = {
                let ex: ControlFut<'_> = Box::pin(async {
                    let r = store
                        .exchange_auth_code_paused(
                            &control.value,
                            &control.binding,
                            NOW_MS,
                            recorded_issued(&cset),
                            &pause,
                        )
                        .await;
                    pause.0.finish();
                    Some(r)
                });
                let rel: ControlFut<'_> = Box::pin(async {
                    if pause.0.arrived_or_finished().await {
                        pause.0.release();
                    }
                    None
                });
                join_all(vec![ex, rel]).await.into_iter().flatten().next()
            };
            let first = first.ok_or("control")?;
            control_exchange_ok(store, &control, first, attempt).await?;

            let tset = issued_set(TAG_PAUSED, attempt, 0).ok_or("issued")?;
            let pause = ExchangePause::new();
            let result: Mutex<Option<Result<AuthCodeGrant, StoreError>>> = Mutex::new(None);
            let failure: Mutex<Option<String>> = Mutex::new(None);
            let (pause_ref, result_ref, fail_ref) = (&pause, &result, &failure);
            let (target_ref, tset_ref) = (&target, &tset);

            let exchange: StoreFuture<'_> = Box::pin(async move {
                let r = store
                    .exchange_auth_code_paused(
                        &target_ref.value,
                        &target_ref.binding,
                        NOW_MS,
                        recorded_issued(tset_ref),
                        pause_ref,
                    )
                    .await;
                pause_ref.0.finish();
                *result_ref.lock().expect("result") = Some(r);
                Ok(())
            });
            let revoker: StoreFuture<'_> = Box::pin(async move {
                if !pause_ref.0.arrived_or_finished().await {
                    *fail_ref.lock().expect("failure") =
                        Some(format!("attempt {attempt}: exchange never reached pause"));
                    return Ok(());
                }
                let ok = revoke(store, &target_ref.session).await;
                pause_ref.0.release();
                if !ok {
                    *fail_ref.lock().expect("failure") =
                        Some(format!("attempt {attempt}: revoke while paused not ok"));
                }
                Ok(())
            });
            join_all(vec![exchange, revoker]).await;

            if let Some(msg) = failure.into_inner().expect("failure") {
                return Err(msg);
            }
            let paused = result.into_inner().expect("result");
            if !paused.as_ref().is_some_and(is_rejected) {
                return Err(format!("attempt {attempt} paused: not rejected"));
            }
            nothing_stored(store, &target.value, "paused", attempt).await?;

            let after = issued_set(TAG_PAUSED, attempt, 1).ok_or("issued")?;
            let r = store
                .exchange_auth_code(
                    &target.value,
                    &target.binding,
                    NOW_MS,
                    recorded_issued(&after),
                )
                .await;
            if !is_rejected(&r) {
                return Err(format!("attempt {attempt} after paused: not rejected"));
            }
            nothing_stored(store, &target.value, "after", attempt).await?;
        }
        Ok(())
    })
}

/// 持ち主と `redirect_uri`・PKCE が同じで、クライアントだけが異なる提示。拒否の原因をクライアントの 1 点に絞る。
fn other_client_binding(grant: &AuthCodeGrant, tag: u8) -> Result<AuthCodeBinding, String> {
    let other = AuthCodeClientId::new(vec![tag ^ 0xFF; 8]).ok_or("client")?;
    if &other == grant.client() {
        return Err("other client equals owner".to_owned());
    }
    Ok(AuthCodeBinding::new(
        other,
        Some(grant.redirect_uri().clone()),
        Some(grant.pkce().clone()),
    ))
}

/// 3 つの件数がどれも 0 であること（別クライアントにも持ち主にも発行物が出ていない）。
async fn nothing_issued<S: AuthCodeIssuedReadBack>(
    store: &S,
    value: &AuthCodeValue,
    stage: &str,
    attempt: usize,
) -> Result<(), String> {
    let c = counts(store, value, stage, attempt).await?;
    if c.stored != 0 || c.live_refresh != 0 || c.live_access_jti != 0 {
        return Err(format!(
            "attempt {attempt} {stage}: stored={} live_refresh={} live_jti={}",
            c.stored, c.live_refresh, c.live_access_jti
        ));
    }
    Ok(())
}

/// AUDB-48・OPRV-32: 別のクライアントの提示でコードを交換する試行を 100 回行い、結果が「消費済み」の拒否で、
/// 発行物が 0 件であること。その後の持ち主の正しい提示も拒否される（不一致でコードは消費される）。
/// 正しい提示のコードの交換は成功し 1 件残る（陽性対照。常に拒否する実装を空の合格にしない。AUDB-6）。
/// `Ok`・`Retryable`・`Unknown`・ほかの拒否は合格に数えない（AUDB-28・AUDB-30）。
fn client_mismatch<S: AuthCodeStore + SessionExpirySeed + AuthCodeIssuedReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let target = seed(store, TAG_CLIENT_MISMATCH, attempt).await?;
            let control = seed(store, TAG_CLIENT_MISMATCH_CONTROL, attempt).await?;

            let set = issued_set(TAG_CLIENT_MISMATCH_CONTROL, attempt, 0).ok_or("issued")?;
            let first = store
                .exchange_auth_code(
                    &control.value,
                    &control.binding,
                    NOW_MS,
                    recorded_issued(&set),
                )
                .await;
            control_exchange_ok(store, &control, first, attempt).await?;

            let other = other_client_binding(&target.grant, TAG_CLIENT_MISMATCH)?;
            mismatch_consumes(store, &target, &other, attempt).await?;
        }
        near_client_mismatch(store).await
    })
}

/// 持ち主に近い値（先頭だけ一致・末尾に足す・大小だけ違う・末尾の空白）も別のクライアントとして拒否する。
async fn near_client_mismatch<S: AuthCodeStore + SessionExpirySeed + AuthCodeIssuedReadBack>(
    store: &S,
) -> Result<(), String> {
    const OWNER: &[u8] = b"Client-Mismatch-Owner";
    let owner_grant = |tag: u8, attempt: usize| -> Result<AuthCodeGrant, String> {
        let base = grant_for(tag, attempt).ok_or("grant")?;
        Ok(AuthCodeGrant::new(
            base.id().clone(),
            AuthCodeClientId::new(OWNER.to_vec()).ok_or("client")?,
            base.redirect_uri().clone(),
            base.pkce().clone(),
            base.scope().clone(),
            base.auth_time_ms(),
        ))
    };
    let mut attempt = ATTEMPTS;
    for near in crate::contract::token::client_binding::others(OWNER)? {
        for _ in 0..NEAR_ATTEMPTS {
            let grant = owner_grant(TAG_CLIENT_MISMATCH, attempt)?;
            let target = seed_grant(
                store,
                TAG_CLIENT_MISMATCH,
                attempt,
                0,
                grant,
                SESSION_EXPIRES_MS,
            )
            .await?;
            let grant = owner_grant(TAG_CLIENT_MISMATCH_CONTROL, attempt)?;
            let control = seed_grant(
                store,
                TAG_CLIENT_MISMATCH_CONTROL,
                attempt,
                0,
                grant,
                SESSION_EXPIRES_MS,
            )
            .await?;
            let set = issued_set(TAG_CLIENT_MISMATCH_CONTROL, attempt, 0).ok_or("issued")?;
            let first = store
                .exchange_auth_code(
                    &control.value,
                    &control.binding,
                    NOW_MS,
                    recorded_issued(&set),
                )
                .await;
            control_exchange_ok(store, &control, first, attempt).await?;

            let other = AuthCodeBinding::new(
                near.clone(),
                Some(target.grant.redirect_uri().clone()),
                Some(target.grant.pkce().clone()),
            );
            mismatch_consumes(store, &target, &other, attempt).await?;
            attempt += 1;
        }
    }
    Ok(())
}

/// 別のクライアントの提示は消費して発行せず、その後の持ち主の正しい提示も拒否する。
async fn mismatch_consumes<S: AuthCodeStore + AuthCodeIssuedReadBack>(
    store: &S,
    target: &Seeded,
    other: &AuthCodeBinding,
    attempt: usize,
) -> Result<(), String> {
    let one = issued_set(TAG_CLIENT_MISMATCH, attempt, 0).ok_or("issued")?;
    let r = store
        .exchange_auth_code(&target.value, other, NOW_MS, recorded_issued(&one))
        .await;
    if !is_already_consumed(&r) {
        return Err(format!(
            "attempt {attempt} mismatch: not already_consumed (ok={})",
            r.is_ok()
        ));
    }
    nothing_issued(store, &target.value, "mismatch", attempt).await?;

    let two = issued_set(TAG_CLIENT_MISMATCH, attempt, 1).ok_or("issued")?;
    let owner = store
        .exchange_auth_code(
            &target.value,
            &target.binding,
            NOW_MS,
            recorded_issued(&two),
        )
        .await;
    if !is_already_consumed(&owner) {
        return Err(format!(
            "attempt {attempt} owner after mismatch: not already_consumed (ok={})",
            owner.is_ok()
        ));
    }
    nothing_issued(store, &target.value, "owner", attempt).await?;
    Ok(())
}

/// AUDB-48・OPRV-32: 同じコードに、別クライアントの提示 32 本と持ち主の提示 32 本を同時に出す試行を 100 回行う。
/// 別クライアントの成功が 0 件で、持ち主の成功は 0 件か 1 件（先に別クライアントが着けば消費済み）。
/// 成功以外は全て「消費済み」で、保存された発行物は持ち主の成功の件数と等しく、有効な発行物は成功の件数以下（再提示時の失効は合否に数えない）。順序に依る結果は合否に数えない。
fn client_mismatch_race<S: AuthCodeStore + SessionExpirySeed + AuthCodeIssuedReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        const HALF: usize = PARALLEL / 2;
        for attempt in 0..ATTEMPTS {
            let seeded = seed(store, TAG_CLIENT_RACE, attempt).await?;
            let other = other_client_binding(&seeded.grant, TAG_CLIENT_RACE)?;
            let sets = sets_for(TAG_CLIENT_RACE, attempt)?;
            type Fut<'a> =
                Pin<Box<dyn Future<Output = Result<AuthCodeGrant, StoreError>> + Send + 'a>>;
            // 先頭 HALF 本が別クライアント、残りが持ち主。join_all は添字の順を保つ。
            let futs: Vec<Fut<'_>> = sets
                .iter()
                .enumerate()
                .map(|(n, s)| -> Fut<'_> {
                    let presented = if n < HALF { &other } else { &seeded.binding };
                    Box::pin(store.exchange_auth_code(
                        &seeded.value,
                        presented,
                        NOW_MS,
                        recorded_issued(s),
                    ))
                })
                .collect();
            let results = join_all(futs).await;
            if results.len() != PARALLEL {
                return Err(format!("attempt {attempt}: results={}", results.len()));
            }
            let other_ok = results[..HALF].iter().filter(|r| r.is_ok()).count();
            let owner_ok = results[HALF..]
                .iter()
                .filter(|r| matches!(r, Ok(g) if *g == seeded.grant))
                .count();
            let any_ok = results.iter().filter(|r| r.is_ok()).count();
            let used = results.iter().filter(|r| is_already_consumed(r)).count();
            if other_ok != 0 || owner_ok > 1 || any_ok != owner_ok || used != PARALLEL - any_ok {
                return Err(format!(
                    "attempt {attempt}: other_ok={other_ok} owner_ok={owner_ok} any_ok={any_ok} already_consumed={used} of {PARALLEL}"
                ));
            }
            let c = counts(store, &seeded.value, "race", attempt).await?;
            // 保存件数は成功件数と等しい。有効な発行物は、成功が 0 件なら 0 件、1 件なら
            // 再提示時の失効（AUDB-10）の後の 0 か 1 を許し、失効の有無は合否に使わない。
            let live_limit = owner_ok;
            if c.stored != owner_ok || c.live_refresh > live_limit || c.live_access_jti > live_limit
            {
                return Err(format!(
                    "attempt {attempt} race: stored={} live_refresh={} live_jti={} of {owner_ok}",
                    c.stored, c.live_refresh, c.live_access_jti
                ));
            }
        }
        Ok(())
    })
}

/// 5 欄が A・B で必ず異なり、試行ごとにも異なるグラント（AUDB-48）。`which` は 0 か 1。
/// `auth_time_ms` は発行時刻・交換時刻・セッションの認証時刻のどれとも異なる。
fn distinct_grant(tag: u8, attempt: usize, which: u8) -> Option<AuthCodeGrant> {
    let n = attempt as u64;
    let mut id = vec![tag; 32];
    id[23] = which;
    id[24..].copy_from_slice(&n.to_be_bytes());
    let mut client = vec![tag, which, 0x5a, 0xa5];
    client.extend_from_slice(&(attempt as u32).to_be_bytes());
    let mut pkce = [tag ^ (which + 1); 32];
    pkce[..8].copy_from_slice(&n.to_be_bytes());
    pkce[8] = which;
    let mut tokens = vec![format!("g{which}x{attempt}")];
    for i in 1..=(attempt % 3) {
        tokens.push(format!("s{i}w{which}a{attempt}"));
    }
    Some(AuthCodeGrant::new(
        AuthCodeGrantId::new(id)?,
        AuthCodeClientId::new(client)?,
        AuthCodeRedirectUri::new(format!("https://rp.example/cb/{tag}/{which}/{attempt}"))?,
        PkceS256Challenge::new(&pkce)?,
        AuthCodeScope::new(tokens)?,
        2_000_000 + 7 * attempt as i64 + 1_000 * i64::from(which),
    ))
}

/// 最初に食い違った欄の名前（値は出さない）。
fn first_field_diff(got: &AuthCodeGrant, want: &AuthCodeGrant) -> Option<&'static str> {
    if got.id() != want.id() {
        Some("id")
    } else if got.client() != want.client() {
        Some("client")
    } else if got.redirect_uri() != want.redirect_uri() {
        Some("redirect_uri")
    } else if got.pkce() != want.pkce() {
        Some("pkce")
    } else if got.scope().iter().collect::<Vec<_>>() != want.scope().iter().collect::<Vec<_>>() {
        Some("scope")
    } else if got.auth_time_ms() != want.auth_time_ms() {
        Some("auth_time")
    } else {
        None
    }
}

/// AUDB-48・OPRV-32: 欄ごとに全て異なる 2 つのコードを発行し、後に発行した側を先に交換する試行を 100 回行い、
/// 各交換の戻り値の `id`・クライアント・`redirect_uri`・PKCE・scope・`auth_time` が、それぞれ発行時の値と欄ごとに一致すること。
/// 取り違え・固定値・最後に発行した行の返却を検知する。交換の成功で発行物が 1 件ずつ有効に残る（AUDB-6）。
/// 「トークンへの反映」は戻り値のグラントで読み、クレームの決め方は含まない。
fn grant_reflection<S: AuthCodeStore + SessionExpirySeed + AuthCodeIssuedReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let a = distinct_grant(TAG_GRANT_REFLECT, attempt, 0).ok_or("grant")?;
            let b = distinct_grant(TAG_GRANT_REFLECT, attempt, 1).ok_or("grant")?;
            let a = seed_grant(store, TAG_GRANT_REFLECT, attempt, 0, a, SESSION_EXPIRES_MS).await?;
            let b =
                seed_grant(store, TAG_GRANT_REFLECT, attempt, 10, b, SESSION_EXPIRES_MS).await?;
            for (name, seeded, n) in [("B", &b, 1), ("A", &a, 0)] {
                let set = issued_set(TAG_GRANT_REFLECT, attempt, n).ok_or("issued")?;
                let got = store
                    .exchange_auth_code(
                        &seeded.value,
                        &seeded.binding,
                        LATER_MS,
                        recorded_issued(&set),
                    )
                    .await;
                let Ok(got) = got else {
                    return Err(format!("attempt {attempt} grant {name}: exchange not ok"));
                };
                if let Some(field) = first_field_diff(&got, &seeded.grant) {
                    return Err(format!("attempt {attempt} grant {name} field={field}"));
                }
                let c = counts(store, &seeded.value, "reflection", attempt).await?;
                let live = IssuedCounts {
                    stored: 1,
                    live_refresh: 1,
                    live_access_jti: 1,
                };
                if c != live {
                    return Err(format!(
                        "attempt {attempt} grant {name}: stored={} live_refresh={} live_jti={}",
                        c.stored, c.live_refresh, c.live_access_jti
                    ));
                }
            }
        }
        Ok(())
    })
}
