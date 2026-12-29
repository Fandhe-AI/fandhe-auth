//! 期限判定の実行関数と判定関数を、偽の実装で確かめる（AUDB-16・ADB-8。TASK-593 5/8）。DB・時計は使わない。
//! 偽の実装は引数の `now_ms` だけで判定し、値は保持せずハッシュ値（試験専用）だけを持つ。
//! 偽の実装での合格は、組込み先の合格にも AUDB-16 の確定にも数えない（ACPT-7）。DB の時刻で判定する変異 M8-1 は `mutation/expiry_m8_1.rs` と adapter-pg の `expiry_boundary_pg`（6/8）。

use fandhe_auth_core::db_contract::{
    AuthCodeBinding, AuthCodeGrant, AuthCodeStore, AuthCodeValue, Contact, DeviceRequestId,
    DeviceRequestState, DeviceRequestStore, InvitationRedemption, InvitationStore, IssuedTokenSet,
    NewAuthCode, NewDeviceRequest, NewRefresh, PresentedInvitation, PrincipalId, Recorded,
    RefreshRotation, RefreshRotationOutcome, Rejection, SessionId, StoreError, TokenStore,
    WebauthnState, WebauthnStateId, WebauthnStatePayload, WebauthnStateStore,
};
use fandhe_auth_db_tests::contract::expiry_boundary::{
    ExpiryTarget, REPEATS, judge_boundary, run_auth_code_expiry, run_device_code_expiry,
    run_invitation_expiry, run_refresh_expiry, run_state_expiry,
};
use fandhe_auth_db_tests::contract::invitation::InvitationContactSeed;
use fandhe_auth_db_tests::contract::session::SessionExpirySeed;
use fandhe_auth_db_tests::contract::token::RefreshSeed;
use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::future::{Future, ready};
use std::hash::{Hash, Hasher};
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

const REF_NOW: i64 = 1_800_000_000_000;

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    // 偽の実装は常に即時に完了する。Pending はハングでなく失敗として返す。
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("fake store future must not be pending"),
    }
}

fn digest(x: impl Hash) -> u64 {
    let mut h = DefaultHasher::new();
    x.hash(&mut h);
    h.finish()
}

struct Row {
    exp: i64,
    used: bool,
}

#[derive(Default)]
struct Tables {
    states: HashMap<u64, (Row, WebauthnStatePayload)>,
    sessions: HashMap<u64, i64>,
    codes: HashMap<u64, (u64, Row, AuthCodeGrant)>,
    devices: HashMap<u64, (Row, bool)>,
    invitations: HashMap<u64, Row>,
    refresh: HashMap<u64, Row>,
}

/// `inclusive` が真なら `now <= exp` を有効と読む（壊した判定）。
struct Fake {
    inclusive: bool,
    t: Mutex<Tables>,
}

impl Fake {
    fn new(inclusive: bool) -> Self {
        Self {
            inclusive,
            t: Mutex::default(),
        }
    }

    fn valid(&self, now: i64, exp: i64) -> bool {
        if self.inclusive {
            now <= exp
        } else {
            now < exp
        }
    }

    fn expired() -> StoreError {
        StoreError::Rejected(Rejection::Expired)
    }

    fn consumed() -> StoreError {
        StoreError::Rejected(Rejection::AlreadyConsumed)
    }
}

impl WebauthnStateStore for Fake {
    fn issue_webauthn_state(
        &self,
        state: &WebauthnState,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.t.lock().expect("lock").states.insert(
            digest(state.id().as_bytes()),
            (
                Row {
                    exp: state.expires_at_ms(),
                    used: false,
                },
                state.payload().clone(),
            ),
        );
        ready(Ok(()))
    }

    fn consume_webauthn_state(
        &self,
        id: &WebauthnStateId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<WebauthnState>, StoreError>> + Send {
        let mut t = self.t.lock().expect("lock");
        let r = match t.states.get_mut(&digest(id.as_bytes())) {
            None => Ok(None),
            Some((row, _)) if row.used => Err(Self::consumed()),
            Some((row, _)) if !self.valid(now_ms, row.exp) => Err(Self::expired()),
            Some((row, p)) => {
                row.used = true;
                Ok(Some(WebauthnState::new(id.clone(), row.exp, p.clone())))
            }
        };
        ready(r)
    }
}

impl SessionExpirySeed for Fake {
    fn seed_session_with_expiry(
        &self,
        id: &SessionId,
        _created_at_ms: i64,
        _auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.t
            .lock()
            .expect("lock")
            .sessions
            .insert(digest(id.expose()), expires_at_ms);
        ready(Ok(()))
    }
}

impl AuthCodeStore for Fake {
    fn issue_auth_code(
        &self,
        code: &NewAuthCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.t.lock().expect("lock").codes.insert(
            digest(code.value().secret().expose()),
            (
                digest(code.session().expose()),
                Row {
                    exp: code.expires_at_ms(),
                    used: false,
                },
                code.grant().clone(),
            ),
        );
        ready(Ok(()))
    }

    fn exchange_auth_code(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        _issued: Recorded<&IssuedTokenSet>,
    ) -> impl Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
        let mut t = self.t.lock().expect("lock");
        let Tables {
            sessions, codes, ..
        } = &mut *t;
        let r = match codes.get_mut(&digest(code.secret().expose())) {
            None => Err(Self::consumed()),
            Some((_, row, _)) if row.used => Err(Self::consumed()),
            Some((s, row, grant)) => {
                let live = sessions.get(s).is_some_and(|e| self.valid(now_ms, *e));
                if !self.valid(now_ms, row.exp) || !live {
                    Err(Self::expired())
                } else {
                    row.used = true;
                    if grant.matches(presented) {
                        Ok(grant.clone())
                    } else {
                        Err(Self::consumed())
                    }
                }
            }
        };
        ready(r)
    }
}

impl DeviceRequestStore for Fake {
    fn start_device_request(
        &self,
        request: &NewDeviceRequest,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.t.lock().expect("lock").devices.insert(
            digest(request.id().as_bytes()),
            (
                Row {
                    exp: request.expires_at_ms(),
                    used: false,
                },
                false,
            ),
        );
        ready(Ok(()))
    }

    fn insert_unique_user_code(
        &self,
        _: &NewDeviceRequest,
        _: &fandhe_auth_core::db_contract::UserCodeHmac,
        _: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        // 試験専用: この表では流さない。成否不明は失敗として扱う
        std::future::ready(Err(StoreError::Unknown))
    }
    fn approve_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut t = self.t.lock().expect("lock");
        let r = match t.devices.get_mut(&digest(id.as_bytes())) {
            None => Err(StoreError::Unknown),
            Some((row, _)) if !self.valid(now_ms, row.exp) => Err(Self::expired()),
            Some((_, true)) | Some((Row { used: true, .. }, _)) => Err(Self::consumed()),
            Some((_, approved)) => {
                *approved = true;
                Ok(())
            }
        };
        ready(r)
    }

    fn deny_device_request(
        &self,
        _id: &DeviceRequestId,
        _now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn exchange_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut t = self.t.lock().expect("lock");
        let r = match t.devices.get_mut(&digest(id.as_bytes())) {
            None => Err(StoreError::Unknown),
            Some((row, _)) if row.used => Err(Self::consumed()),
            Some((row, _)) if !self.valid(now_ms, row.exp) => Err(Self::expired()),
            Some((_, false)) => Err(StoreError::Unknown),
            Some((row, true)) => {
                row.used = true;
                Ok(())
            }
        };
        ready(r)
    }

    fn device_request_state(
        &self,
        _id: &DeviceRequestId,
        _now_ms: i64,
    ) -> impl Future<Output = Result<Option<DeviceRequestState>, StoreError>> + Send {
        ready(Ok(None))
    }
}

impl InvitationContactSeed for Fake {
    fn seed_invitation_with_contact(
        &self,
        invitation: &PresentedInvitation,
        _contact: &Contact,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.t.lock().expect("lock").invitations.insert(
            digest(invitation.secret().expose()),
            Row {
                exp: expires_at_ms,
                used: false,
            },
        );
        ready(Ok(()))
    }
}

impl InvitationStore for Fake {
    fn find_invitation(
        &self,
        _: &fandhe_auth_core::db_contract::PresentedInvitation,
    ) -> impl std::future::Future<
        Output = Result<
            fandhe_auth_core::invitation::InviteRecord,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = redemption.into_parts();
        let mut t = self.t.lock().expect("lock");
        let r = match t
            .invitations
            .get_mut(&digest(change.invitation().secret().expose()))
        {
            None => Err(Self::consumed()),
            Some(row) if row.used => Err(Self::consumed()),
            Some(row) if !self.valid(now_ms, row.exp) => Err(Self::expired()),
            Some(row) => {
                row.used = true;
                Ok(())
            }
        };
        ready(r)
    }

    fn redeem_reinvitation(
        &self,
        _redemption: Recorded<fandhe_auth_core::db_contract::ReinvitationRedemption>,
        _now_ms: i64,
    ) -> impl Future<Output = Result<PrincipalId, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn record_registration_attempt(
        &self,
        _attempt: Recorded<fandhe_auth_core::db_contract::RegistrationAttempt>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn match_registration_attempt(
        &self,
        _replay: &fandhe_auth_core::db_contract::RegistrationReplay,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

impl RefreshSeed for Fake {
    fn seed_refresh(
        &self,
        first: &NewRefresh,
        _: &fandhe_auth_core::db_contract::AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.t.lock().expect("lock").refresh.insert(
            digest(first.secret().expose()),
            Row {
                exp: first.expires_at_ms(),
                used: false,
            },
        );
        ready(Ok(()))
    }
}

impl TokenStore for Fake {
    fn revoke_refresh_lineage(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RefreshLineageRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        let (change, _) = rotation.into_parts();
        let mut t = self.t.lock().expect("lock");
        let key = digest(change.presented().secret().expose());
        let r = match t.refresh.get_mut(&key) {
            None => Err(Self::expired()),
            Some(row) if row.used => Ok(RefreshRotationOutcome::ReuseDetected),
            Some(row) if !self.valid(change.now_ms(), row.exp) => Err(Self::expired()),
            Some(row) => {
                row.used = true;
                let next = Row {
                    exp: change.next().expires_at_ms(),
                    used: false,
                };
                t.refresh
                    .insert(digest(change.next().secret().expose()), next);
                Ok(RefreshRotationOutcome::Rotated)
            }
        };
        ready(r)
    }
}

fn judge_all(f: &Fake) -> Vec<(ExpiryTarget, Result<(), String>)> {
    let j = |target, tally| (target, judge_boundary(target, &tally, REPEATS));
    vec![
        j(
            ExpiryTarget::State,
            block_on(run_state_expiry(f, REPEATS, REF_NOW)),
        ),
        j(
            ExpiryTarget::AuthCode,
            block_on(run_auth_code_expiry(f, REPEATS, REF_NOW)),
        ),
        j(
            ExpiryTarget::DeviceCode,
            block_on(run_device_code_expiry(f, REPEATS, REF_NOW)),
        ),
        j(
            ExpiryTarget::Invitation,
            block_on(run_invitation_expiry(f, REPEATS, REF_NOW)),
        ),
        j(
            ExpiryTarget::Refresh,
            block_on(run_refresh_expiry(f, REPEATS, REF_NOW)),
        ),
    ]
}

#[test]
fn exclusive_judge_passes_every_target() {
    for (target, r) in judge_all(&Fake::new(false)) {
        assert_eq!(r, Ok(()), "{}", target.label());
    }
}

#[test]
fn inclusive_judge_fails_every_target() {
    for (target, r) in judge_all(&Fake::new(true)) {
        assert!(
            r.is_err(),
            "{} passed with inclusive expiry",
            target.label()
        );
    }
}
