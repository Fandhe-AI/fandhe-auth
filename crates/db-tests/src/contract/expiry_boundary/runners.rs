//! 期限のある 5 契約を、境界の 3 点で流す実行関数（AUDB-16・ADB-8。TASK-593 5/8）。
//!
//! - 時計は読まない。渡す時刻は [`ExpiryProbe`] の値だけ。DB の語（SQL・now）を書かない（AUDB-3）。
//! - 1 回の呼び出しごとに新しい行を置く。期限切れの拒否は裏取りとして `exp - 1` で同じ行を呼び直し、有効を要求する
//!   （行が無い・状態が変わった拒否を期限切れに数えない。AUDB-6）。準備の失敗・成否不明は `Other`。
//! - 値は実行時に作る疑似の値で、暗号用の乱数ではない（SECR-23・SECR-26）。名前は仮称で人の確認待ち。
//! - 連番（行ごとの ID の素）は各 `run_*_expiry` の呼び出しごとに 0 から数える。同じストアに同じ `run_*_expiry` を 2 回流すと
//!   ID が衝突して `Other` になるので、1 ストアにつき 1 回だけ呼ぶ（AUDB-6）。
//! - 復旧コードは契約が時刻を受けないので、ここに実行関数は無い（`TimeInput::NotInContract`）。

use super::{
    ExpiryProbe, ExpiryTally, ExpiryTarget, ExpiryVerdict, ProbeFuture, classify_expiry_ok,
    classify_refresh_expiry, classify_state_expiry, run_expiry_probes_by_value,
};
use crate::contract::auth_code::recorded_issued;
use crate::contract::invitation::InvitationContactSeed;
use crate::contract::session::SessionExpirySeed;
use crate::contract::token::{RefreshSeed, client};
use fandhe_auth_core::db_contract::{
    AccessTokenJti, AuthCodeGrantId, AuthCodeStore, AuthCodeValue, ChangeKind, Contact,
    CredentialId, DeviceRequestId, DeviceRequestStore, InvitationRedemption, InvitationStore,
    IssuedTokenSet, NewAuthCode, NewDeviceRequest, NewRefresh, PresentedInvitation,
    PresentedRefresh, PrincipalId, Recorded, RefreshJti, RefreshRotation, RegistrationBinding,
    SessionId, TokenStore, WebauthnState, WebauthnStateId, WebauthnStatePayload,
    WebauthnStateStore,
};
use fandhe_auth_secret::SecretString;
use std::future::Future;
use std::sync::atomic::{AtomicU32, Ordering};

const TAG_STATE: u8 = 0xF1;
const TAG_AUTH_CODE: u8 = 0xF2;
const TAG_DEVICE: u8 = 0xF3;
const TAG_INVITATION: u8 = 0xF4;
const TAG_REFRESH: u8 = 0xF5;

/// 実行時に作る疑似の値（試験専用）。プロセスごとの乱数鍵から決まり、同じ入力には同じ値を返す
/// （準備と呼び出しで同じ値を組み直すため）。`role` で同じ行の中の別の値を分ける。
fn runtime_value(tag: u8, n: u32, role: u8) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::OnceLock;
    static KEY: OnceLock<RandomState> = OnceLock::new();
    let key = KEY.get_or_init(RandomState::new);
    let part = |salt: u64| {
        let mut h = key.build_hasher();
        h.write_u8(tag);
        h.write_u32(n);
        h.write_u8(role);
        h.write_u64(salt);
        h.finish()
    };
    format!("{:016x}{:016x}", part(1), part(2))
}

/// 行ごとに別の番号・役割から決まる固定長の ID の素。
fn id_bytes(len: usize, tag: u8, n: u32, role: u8) -> Vec<u8> {
    let mut v = vec![tag; len];
    v[len - 8..len - 4].copy_from_slice(&n.to_be_bytes());
    v[len - 4] = role;
    v
}

/// 期限切れを返したときだけ、期限の 1 ms 前で同じ行を呼び直して有効を確かめる。
async fn backed<F: Future<Output = ExpiryVerdict>>(
    first: ExpiryVerdict,
    expires_at_ms: i64,
    back: impl FnOnce(i64) -> F,
) -> ExpiryVerdict {
    if first != ExpiryVerdict::Expired {
        return first;
    }
    let Some(t) = expires_at_ms.checked_sub(1) else {
        return ExpiryVerdict::Other;
    };
    if back(t).await == ExpiryVerdict::Valid {
        ExpiryVerdict::Expired
    } else {
        ExpiryVerdict::Other
    }
}

/// WebAuthn の state（ADB-8）。
pub async fn run_state_expiry<S: WebauthnStateStore>(
    store: &S,
    repeats: usize,
    reference_now_ms: i64,
) -> ExpiryTally {
    let counter = AtomicU32::new(0);
    run_expiry_probes_by_value(ExpiryTarget::State, repeats, reference_now_ms, |p| {
        let n = counter.fetch_add(1, Ordering::Relaxed);
        Box::pin(state_one(store, p, n))
    })
    .await
}

fn state_one<'s, S: WebauthnStateStore>(store: &'s S, p: ExpiryProbe, n: u32) -> ProbeFuture<'s> {
    Box::pin(async move {
        let raw = id_bytes(32, TAG_STATE, n, 0);
        let (Some(id), Some(payload)) = (
            WebauthnStateId::new(raw.clone()),
            WebauthnStatePayload::new(raw[24..].to_vec()),
        ) else {
            return ExpiryVerdict::Other;
        };
        let state = WebauthnState::new(id.clone(), p.expires_at_ms, payload);
        if store.issue_webauthn_state(&state).await.is_err() {
            return ExpiryVerdict::Other;
        }
        let first = classify_state_expiry(&store.consume_webauthn_state(&id, p.now_ms).await);
        backed(first, p.expires_at_ms, |t| async move {
            classify_state_expiry(&store.consume_webauthn_state(&id, t).await)
        })
        .await
    })
}

/// 認可コード（結び付くセッションはコードの期限の 30 分前から 1 時間後まで、発行するトークンの期限は `later_ms`。ADB-8）。
pub async fn run_auth_code_expiry<S: AuthCodeStore + SessionExpirySeed>(
    store: &S,
    repeats: usize,
    reference_now_ms: i64,
) -> ExpiryTally {
    let counter = AtomicU32::new(0);
    run_expiry_probes_by_value(ExpiryTarget::AuthCode, repeats, reference_now_ms, |p| {
        let n = counter.fetch_add(1, Ordering::Relaxed);
        auth_code_one(store, p, n)
    })
    .await
}

fn issued_set(p: &ExpiryProbe, n: u32, role: u8) -> Option<IssuedTokenSet> {
    Some(IssuedTokenSet::new(
        NewRefresh::new(
            RefreshJti::new([&[0xAAu8][..], &id_bytes(24, TAG_AUTH_CODE, n, role)].concat())?,
            SecretString::new(runtime_value(TAG_AUTH_CODE, n, role)),
            p.later_ms,
        )?,
        AccessTokenJti::new(id_bytes(24, TAG_AUTH_CODE, n, role))?,
        p.later_ms,
    ))
}

const HOUR_MS: i64 = 60 * 60 * 1_000;

fn auth_code_one<'s, S: AuthCodeStore + SessionExpirySeed>(
    store: &'s S,
    p: ExpiryProbe,
    n: u32,
) -> ProbeFuture<'s> {
    Box::pin(async move {
        let (Some(session), Some(value), Some(grant)) = (
            SessionId::new(runtime_value(TAG_AUTH_CODE, n, 1)),
            AuthCodeValue::new(SecretString::new(runtime_value(TAG_AUTH_CODE, n, 2))),
            AuthCodeGrantId::new(id_bytes(32, TAG_AUTH_CODE, n, 3)),
        ) else {
            return ExpiryVerdict::Other;
        };
        let Some(stored) =
            AuthCodeValue::new(SecretString::new(runtime_value(TAG_AUTH_CODE, n, 2)))
        else {
            return ExpiryVerdict::Other;
        };
        if store
            // 期間は上限内（SESS-18）。作成から 1 時間の無操作の期限がコードの期限と重ならないようにする（SESS-19）。
            .seed_session_with_expiry(
                &session,
                p.expires_at_ms.saturating_sub(HOUR_MS / 2),
                p.expires_at_ms.saturating_sub(HOUR_MS / 2),
                p.expires_at_ms.saturating_add(HOUR_MS),
            )
            .await
            .is_err()
        {
            return ExpiryVerdict::Other;
        }
        let Some(grant) = crate::contract::auth_code::test_grant(grant, 9) else {
            return ExpiryVerdict::Other;
        };
        let presented = crate::contract::auth_code::binding_for(&grant);
        let new = NewAuthCode::new(stored, grant, session, p.expires_at_ms);
        if store.issue_auth_code(&new).await.is_err() {
            return ExpiryVerdict::Other;
        }
        let (Some(a), Some(b)) = (issued_set(&p, n, 4), issued_set(&p, n, 5)) else {
            return ExpiryVerdict::Other;
        };
        let first = classify_expiry_ok(
            &store
                .exchange_auth_code(&value, &presented, p.now_ms, recorded_issued(&a))
                .await,
        );
        backed(first, p.expires_at_ms, |t| async move {
            classify_expiry_ok(
                &store
                    .exchange_auth_code(&value, &presented, t, recorded_issued(&b))
                    .await,
            )
        })
        .await
    })
}

/// デバイスコード（承認は期限の前に済ませ、交換で判定する。ADB-8）。
pub async fn run_device_code_expiry<S: DeviceRequestStore>(
    store: &S,
    repeats: usize,
    reference_now_ms: i64,
) -> ExpiryTally {
    let counter = AtomicU32::new(0);
    run_expiry_probes_by_value(ExpiryTarget::DeviceCode, repeats, reference_now_ms, |p| {
        let n = counter.fetch_add(1, Ordering::Relaxed);
        device_one(store, p, n)
    })
    .await
}

fn device_one<'s, S: DeviceRequestStore>(store: &'s S, p: ExpiryProbe, n: u32) -> ProbeFuture<'s> {
    Box::pin(async move {
        let Some(id) = DeviceRequestId::new(id_bytes(32, TAG_DEVICE, n, 0)) else {
            return ExpiryVerdict::Other;
        };
        if store
            .start_device_request(&NewDeviceRequest::new(id.clone(), p.expires_at_ms))
            .await
            .is_err()
            || store
                .approve_device_request(&id, p.earlier_ms)
                .await
                .is_err()
        {
            return ExpiryVerdict::Other;
        }
        let first = classify_expiry_ok(&store.exchange_device_request(&id, p.now_ms).await);
        backed(first, p.expires_at_ms, |t| async move {
            classify_expiry_ok(&store.exchange_device_request(&id, t).await)
        })
        .await
    })
}

/// 招待（ADB-8）。
pub async fn run_invitation_expiry<S: InvitationStore + InvitationContactSeed>(
    store: &S,
    repeats: usize,
    reference_now_ms: i64,
) -> ExpiryTally {
    let counter = AtomicU32::new(0);
    run_expiry_probes_by_value(ExpiryTarget::Invitation, repeats, reference_now_ms, |p| {
        let n = counter.fetch_add(1, Ordering::Relaxed);
        invitation_one(store, p, n)
    })
    .await
}

fn redemption(n: u32) -> Option<Recorded<InvitationRedemption>> {
    Some(Recorded::new(
        InvitationRedemption::new(
            PresentedInvitation::new(SecretString::new(runtime_value(TAG_INVITATION, n, 1)))?,
            PrincipalId::new(id_bytes(16, TAG_INVITATION, n, 2))?,
            CredentialId::new(id_bytes(16, TAG_INVITATION, n, 3))?,
            WebauthnStateId::new(id_bytes(16, TAG_INVITATION, n, 4))?,
            RegistrationBinding::new(SecretString::new(runtime_value(TAG_INVITATION, n, 5)))?,
        ),
        ChangeKind::PrincipalCreation,
    ))
}

fn invitation_one<'s, S: InvitationStore + InvitationContactSeed>(
    store: &'s S,
    p: ExpiryProbe,
    n: u32,
) -> ProbeFuture<'s> {
    Box::pin(async move {
        let Some(seed) =
            PresentedInvitation::new(SecretString::new(runtime_value(TAG_INVITATION, n, 1)))
        else {
            return ExpiryVerdict::Other;
        };
        // 連絡先の無い招待は消費が拒否されるので、連絡先つきで置く（IDLK-26）。
        let Some(contact) = Contact::new(format!(
            "u{}@example.invalid",
            &runtime_value(TAG_INVITATION, n, 6)[..16]
        )) else {
            return ExpiryVerdict::Other;
        };
        if store
            .seed_invitation_with_contact(&seed, &contact, p.expires_at_ms)
            .await
            .is_err()
        {
            return ExpiryVerdict::Other;
        }
        let (Some(a), Some(b)) = (redemption(n), redemption(n)) else {
            return ExpiryVerdict::Other;
        };
        let first = classify_expiry_ok(&store.redeem_invitation(a, p.now_ms).await);
        backed(first, p.expires_at_ms, |t| async move {
            classify_expiry_ok(&store.redeem_invitation(b, t).await)
        })
        .await
    })
}

/// refresh（一様の拒否を期限切れと読むので、裏取りで本当の期限切れを区別する。ADB-8）。
pub async fn run_refresh_expiry<S: TokenStore + RefreshSeed>(
    store: &S,
    repeats: usize,
    reference_now_ms: i64,
) -> ExpiryTally {
    let counter = AtomicU32::new(0);
    run_expiry_probes_by_value(ExpiryTarget::Refresh, repeats, reference_now_ms, |p| {
        let n = counter.fetch_add(1, Ordering::Relaxed);
        refresh_one(store, p, n)
    })
    .await
}

fn new_refresh(n: u32, role: u8, expires_at_ms: i64) -> Option<NewRefresh> {
    NewRefresh::new(
        RefreshJti::new(id_bytes(16, TAG_REFRESH, n, role))?,
        SecretString::new(runtime_value(TAG_REFRESH, n, role)),
        expires_at_ms,
    )
}

fn presented(n: u32, role: u8) -> Option<PresentedRefresh> {
    PresentedRefresh::new(SecretString::new(runtime_value(TAG_REFRESH, n, role)))
}

/// 回転 1 件。次の値の期限が渡す時刻以下で組めないときは `None`。
fn rotation(
    n: u32,
    next_role: u8,
    next_exp: i64,
    now_ms: i64,
) -> Option<Recorded<RefreshRotation>> {
    let rotation = RefreshRotation::new(
        presented(n, 0)?,
        client().ok()?,
        new_refresh(n, next_role, next_exp)?,
        now_ms,
    )?;
    Some(Recorded::new(rotation, ChangeKind::Issuance).with_kind(ChangeKind::Revocation))
}

fn refresh_one<'s, S: TokenStore + RefreshSeed>(
    store: &'s S,
    p: ExpiryProbe,
    n: u32,
) -> ProbeFuture<'s> {
    Box::pin(async move {
        let Some(first_value) = new_refresh(n, 0, p.expires_at_ms) else {
            return ExpiryVerdict::Other;
        };
        let Ok(owner) = client() else {
            return ExpiryVerdict::Other;
        };
        if store.seed_refresh(&first_value, &owner).await.is_err() {
            return ExpiryVerdict::Other;
        }
        let (Some(a), Some(b)) = (
            rotation(n, 1, p.later_ms, p.now_ms),
            p.expires_at_ms
                .checked_sub(1)
                .and_then(|t| rotation(n, 2, p.later_ms, t)),
        ) else {
            return ExpiryVerdict::Other;
        };
        let first = classify_refresh_expiry(&store.rotate_refresh(a).await);
        backed(first, p.expires_at_ms, |_| async move {
            classify_refresh_expiry(&store.rotate_refresh(b).await)
        })
        .await
    })
}
