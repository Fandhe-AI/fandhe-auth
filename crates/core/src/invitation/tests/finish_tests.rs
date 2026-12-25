//! 登録の完了の確定の段の試験（`TASK-247` の 1/8。`LIFE-7`〜`LIFE-10`・`AUDB-14`・`AUDB-53`・`THRT-25`・`AVLB-22`）。
//! 模擬の store・照会は〔モック〕で、契約の充足の根拠にしない（契約の確かめは `db-tests`）。
//! 値は実行時に生成する（`SECR-23`）。

use std::future::{Future, ready};
use std::hash::{BuildHasher, Hasher};
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_secret::SecretString;

use crate::db_contract::{
    ChangeKind, CredentialId, InvitationRedemption, InvitationStore, PresentedInvitation,
    PrincipalId, Recorded, RegistrationAttempt, RegistrationBinding as PresentedBinding,
    RegistrationReplay, ReinvitationRedemption, Rejection, StoreError, WebauthnStateId,
};
use crate::invitation::binding::{
    BindingMatch, BindingRejectReason, RegistrationStateKind, RegistrationStateLookup,
    RegistrationStateLookupFailed, RegistrationStateRecord, RegistrationStateUse,
    RegistrationStateView,
};
use crate::invitation::finish::test_support::verified;
use crate::invitation::finish::{
    BoundRegistration, RegisterFinishError, RegisterFinishRejection, bind_registration,
    complete_registration,
};

const STATE_EXP: i64 = 5_000;
const INVITE_EXP: i64 = 10_000;

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn runtime_value(tag: &str) -> SecretString {
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write(tag.as_bytes());
    SecretString::new(format!("{tag}{:016x}", h.finish()))
}

fn state_id(v: u8) -> WebauthnStateId {
    WebauthnStateId::new(vec![v]).unwrap()
}

fn principal(v: u8) -> PrincipalId {
    PrincipalId::new(vec![v]).unwrap()
}

fn credential(v: u8) -> CredentialId {
    CredentialId::new(vec![v]).unwrap()
}

/// 1 回の開始の値。結び付けの照会の模擬を兼ねる。
struct OpenedStart {
    binding: SecretString,
    invitation: SecretString,
    kind: RegistrationStateKind,
    use_state: RegistrationStateUse,
    fail: bool,
    calls: Mutex<usize>,
}

impl OpenedStart {
    fn new() -> Self {
        Self {
            binding: runtime_value("b"),
            invitation: runtime_value("i"),
            kind: RegistrationStateKind::InviteRegistration,
            use_state: RegistrationStateUse::Unused,
            fail: false,
            calls: Mutex::new(0),
        }
    }

    fn presented_binding(&self) -> Option<PresentedBinding> {
        PresentedBinding::new(SecretString::new(self.binding.expose()))
    }

    fn presented_invitation(&self) -> PresentedInvitation {
        PresentedInvitation::new(SecretString::new(self.invitation.expose())).unwrap()
    }

    fn lookups(&self) -> usize {
        *self.calls.lock().unwrap()
    }
}

impl RegistrationStateLookup for OpenedStart {
    fn find(
        &self,
        presented: &SecretString,
    ) -> Result<RegistrationStateRecord, RegistrationStateLookupFailed> {
        *self.calls.lock().unwrap() += 1;
        if self.fail {
            return Err(RegistrationStateLookupFailed);
        }
        let binding = if presented.expose() == self.binding.expose() {
            BindingMatch::Matched
        } else {
            BindingMatch::Mismatched
        };
        Ok(RegistrationStateRecord::Found(RegistrationStateView::new(
            self.kind,
            self.use_state,
            binding,
            STATE_EXP,
        )))
    }
}

/// 模擬の store の壊し方（陰性対照）。
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Defect {
    #[default]
    None,
    DropsRecord,
    SplitsWrite,
}

#[derive(Default)]
struct MockRows {
    consumed: bool,
    principals: Vec<PrincipalId>,
    credentials: Vec<(CredentialId, PrincipalId)>,
    kinds: Vec<ChangeKind>,
    /// 受けた state と `now_ms`。
    received: Option<(WebauthnStateId, i64)>,
    redeems: usize,
    other_operations: usize,
}

struct MockStore {
    invitation: SecretString,
    binding: SecretString,
    fail: Option<StoreError>,
    defect: Defect,
    rows: Mutex<MockRows>,
}

impl MockStore {
    fn for_start(start: &OpenedStart) -> Self {
        Self {
            invitation: SecretString::new(start.invitation.expose()),
            binding: SecretString::new(start.binding.expose()),
            fail: None,
            defect: Defect::None,
            rows: Mutex::default(),
        }
    }

    /// 1 回の成功で残るはずの姿（本人・credential・記録が各 1 件で、他の操作が無い）。
    fn is_one_complete_registration(&self) -> bool {
        let rows = self.rows.lock().unwrap();
        rows.consumed
            && rows.redeems == 1
            && rows.other_operations == 0
            && rows.principals.len() == 1
            && rows.credentials.len() == 1
            && rows.kinds == [ChangeKind::PrincipalCreation]
    }

    fn redeems(&self) -> usize {
        self.rows.lock().unwrap().redeems
    }

    fn written(&self) -> usize {
        let rows = self.rows.lock().unwrap();
        rows.principals.len() + rows.credentials.len() + rows.kinds.len()
    }

    fn redeem(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let (input, records) = redemption.into_parts();
        let mut rows = self.rows.lock().unwrap();
        rows.redeems += 1;
        rows.received = Some((input.state().clone(), now_ms));
        if let Some(error) = self.fail {
            return Err(error);
        }
        assert!(input.binding().secret().expose() == self.binding.expose());
        if rows.consumed || input.invitation().secret().expose() != self.invitation.expose() {
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        }
        if now_ms >= INVITE_EXP {
            return Err(StoreError::Rejected(Rejection::Expired));
        }
        rows.consumed = true;
        rows.principals.push(input.principal().clone());
        if self.defect != Defect::SplitsWrite {
            let first = input.first_credential();
            rows.credentials
                .push((first.credential_id().clone(), first.principal().clone()));
        }
        if self.defect != Defect::DropsRecord {
            rows.kinds.extend(records.iter().map(|r| r.kind()));
        }
        Ok(())
    }

    fn other<T: Send>(&self) -> impl Future<Output = Result<T, StoreError>> + Send + use<T> {
        self.rows.lock().unwrap().other_operations += 1;
        ready(Err(StoreError::Unknown))
    }
}

#[cfg(test)]
impl InvitationStore for MockStore {
    fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.redeem(redemption, now_ms))
    }

    fn redeem_reinvitation(
        &self,
        _: Recorded<ReinvitationRedemption>,
        _: i64,
    ) -> impl Future<Output = Result<PrincipalId, StoreError>> + Send {
        self.other()
    }

    fn record_registration_attempt(
        &self,
        _: Recorded<RegistrationAttempt>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.other()
    }

    fn match_registration_attempt(
        &self,
        _: &RegistrationReplay,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        self.other()
    }
}

fn bind(start: &OpenedStart, now_ms: i64) -> Result<BoundRegistration, RegisterFinishError> {
    bind_registration(state_id(1), start.presented_binding(), start, now_ms)
}

fn complete(
    store: &MockStore,
    start: &OpenedStart,
    now_ms: i64,
    new_principal: u8,
) -> Result<PrincipalId, RegisterFinishError> {
    let bound = bind(start, 0).unwrap();
    block_on(complete_registration(
        store,
        start.presented_invitation(),
        bound,
        verified(state_id(1), credential(7)),
        principal(new_principal),
        now_ms,
    ))
}

fn binding_rejected(reason: BindingRejectReason) -> RegisterFinishError {
    RegisterFinishError::Rejected(RegisterFinishRejection::Binding(reason))
}

// LIFE-10・AUDB-14・AUDB-53: 1 操作で本人・credential・記録が各 1 件残り、入力がそのまま渡る。
#[test]
fn success_is_one_operation() {
    let start = OpenedStart::new();
    let store = MockStore::for_start(&start);
    let created = complete(&store, &start, 123, 9);
    assert!(created.is_ok_and(|p| p == principal(9)));
    assert!(store.is_one_complete_registration());
    let rows = store.rows.lock().unwrap();
    assert!(rows.principals[0] == principal(9));
    assert!(rows.credentials[0].0 == credential(7));
    assert!(rows.credentials[0].1 == principal(9));
    assert!(
        rows.received
            .as_ref()
            .is_some_and(|(state, at)| *state == state_id(1) && *at == 123)
    );
}

// LIFE-9: 結び付けが無ければ照会もせず拒否する。
#[test]
fn missing_binding_skips_lookup() {
    let start = OpenedStart::new();
    let result = bind_registration(state_id(1), None, &start, 0);
    assert_eq!(
        result.err(),
        Some(binding_rejected(BindingRejectReason::Missing))
    );
    assert_eq!(start.lookups(), 0);
}

// LIFE-9: 別の開始・追加用の state・使用済みでは、確定の入力が作れない。
#[test]
fn binding_rejections() {
    let start = OpenedStart::new();
    let other = OpenedStart::new();
    let result = bind_registration(state_id(1), other.presented_binding(), &start, 0);
    assert_eq!(
        result.err(),
        Some(binding_rejected(BindingRejectReason::Mismatched))
    );

    let mut add = OpenedStart::new();
    add.kind = RegistrationStateKind::AddCredential;
    assert_eq!(
        bind(&add, 0).err(),
        Some(binding_rejected(BindingRejectReason::WrongKind))
    );

    let mut consumed = OpenedStart::new();
    consumed.use_state = RegistrationStateUse::Consumed;
    assert_eq!(
        bind(&consumed, 0).err(),
        Some(binding_rejected(BindingRejectReason::Consumed))
    );
}

// LIFE-8・AUDB-16: state の期限は exp の手前だけ有効。
#[test]
fn state_expiry_boundary() {
    let start = OpenedStart::new();
    assert!(bind(&start, STATE_EXP - 1).is_ok());
    for now in [STATE_EXP, STATE_EXP + 1] {
        assert_eq!(
            bind(&start, now).err(),
            Some(binding_rejected(BindingRejectReason::Expired))
        );
    }
}

// AVLB-22: 照会の失敗は拒否に畳まない。
#[test]
fn lookup_failure_is_not_a_rejection() {
    let mut start = OpenedStart::new();
    start.fail = true;
    assert_eq!(
        bind(&start, 0).err(),
        Some(RegisterFinishError::LookupFailed)
    );
}

// LIFE-7: 照合した state と検証した state が違えば store を呼ばない。
#[test]
fn state_mismatch_does_not_reach_store() {
    let start = OpenedStart::new();
    let store = MockStore::for_start(&start);
    let result = block_on(complete_registration(
        &store,
        start.presented_invitation(),
        bind(&start, 0).unwrap(),
        verified(state_id(2), credential(7)),
        principal(9),
        0,
    ));
    assert_eq!(result.err(), Some(RegisterFinishError::Internal));
    assert_eq!(store.redeems(), 0);
}

// LIFE-7・LIFE-8: 期限切れ・使用済みの招待は拒否で、何も増えない。
#[test]
fn invitation_rejections_leave_nothing() {
    let start = OpenedStart::new();
    let expired = MockStore::for_start(&start);
    assert_eq!(
        complete(&expired, &start, INVITE_EXP, 9).err(),
        Some(RegisterFinishError::Rejected(
            RegisterFinishRejection::InvitationExpired
        ))
    );
    assert_eq!(expired.written(), 0);

    let used = MockStore::for_start(&start);
    assert!(complete(&used, &start, 0, 9).is_ok());
    let before = used.written();
    assert_eq!(
        complete(&used, &start, 0, 10).err(),
        Some(RegisterFinishError::Rejected(
            RegisterFinishRejection::InvitationConsumed
        ))
    );
    assert_eq!(used.written(), before);
}

// AUDB-28・AUDB-30: 重複は分け、その他の失敗は畳まず、再試行しない。
#[test]
fn store_errors_are_mapped_without_retry() {
    let cases = [
        (
            StoreError::Rejected(Rejection::AlreadyRegistered),
            RegisterFinishError::Duplicate,
        ),
        (
            StoreError::Retryable,
            RegisterFinishError::Store(StoreError::Retryable),
        ),
        (
            StoreError::Unknown,
            RegisterFinishError::Store(StoreError::Unknown),
        ),
        (
            StoreError::Rejected(Rejection::Reused),
            RegisterFinishError::Store(StoreError::Rejected(Rejection::Reused)),
        ),
    ];
    for (error, expected) in cases {
        let start = OpenedStart::new();
        let mut store = MockStore::for_start(&start);
        store.fail = Some(error);
        assert_eq!(complete(&store, &start, 0, 9).err(), Some(expected));
        assert_eq!(store.redeems(), 1);
        assert_eq!(store.rows.lock().unwrap().other_operations, 0);
    }
}

// THRT-25・SECR-11: 拒否は 1 種類に畳まれ、Debug は固定。
#[test]
fn rejections_are_uniform() {
    let rejections = [
        RegisterFinishRejection::Binding(BindingRejectReason::Missing),
        RegisterFinishRejection::Binding(BindingRejectReason::Mismatched),
        RegisterFinishRejection::Binding(BindingRejectReason::Expired),
        RegisterFinishRejection::InvitationConsumed,
        RegisterFinishRejection::InvitationExpired,
    ];
    for rejection in rejections {
        assert!(rejection.fold() == rejections[0].fold());
        let error = RegisterFinishError::Rejected(rejection);
        for text in [format!("{rejection:?}"), format!("{rejection:#?}")] {
            assert_eq!(text, "RegisterFinishRejection");
        }
        for text in [format!("{error:?}"), format!("{error:#?}")] {
            assert_eq!(text, "RegisterFinishError");
        }
    }
    let start = OpenedStart::new();
    let bound = bind(&start, 0).unwrap();
    let done = verified(state_id(1), credential(7));
    assert_eq!(format!("{bound:#?}"), "BoundRegistration");
    assert_eq!(format!("{done:#?}"), "VerifiedRegistration");
}

// AUDB-6: 陰性対照。記録を落とす・書き込みが欠ける store では、成功の数え上げが合わない。
#[test]
fn defective_stores_are_detected() {
    for defect in [Defect::DropsRecord, Defect::SplitsWrite] {
        let start = OpenedStart::new();
        let mut store = MockStore::for_start(&start);
        store.defect = defect;
        assert!(complete(&store, &start, 0, 9).is_ok());
        assert!(!store.is_one_complete_registration());
    }
}
