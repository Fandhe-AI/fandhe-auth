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
    BindingMatch, BindingRejectReason, InvitationMatch, RegistrationStateKind,
    RegistrationStateLookup, RegistrationStateLookupFailed, RegistrationStateRecord,
    RegistrationStateUse, RegistrationStateView,
};
use crate::invitation::finish::test_support::verified;
use crate::invitation::finish::{
    BoundRegistration, RegisterFinishError, RegisterFinishRejection, bind_registration,
    complete_registration,
};
use crate::passkey_state::FinishStateRejection;

pub(super) const STATE_EXP: i64 = 5_000;
/// 招待の期限は state の期限より手前に置く（招待の期限切れを、state が有効な時刻で試すため）。
const INVITE_EXP: i64 = 4_000;

pub(super) fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

pub(super) fn runtime_value(tag: &str) -> SecretString {
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write(tag.as_bytes());
    SecretString::new(format!("{tag}{:016x}", h.finish()))
}

/// 招待の値。受け取りの検査を通る 43 文字。
fn runtime_invitation() -> SecretString {
    let part = || {
        std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish()
    };
    let hex = format!("i{:016x}{:016x}{:016x}", part(), part(), part());
    SecretString::new(&hex[..43])
}

fn state_id(v: u8) -> WebauthnStateId {
    WebauthnStateId::new(vec![v]).unwrap()
}

pub(super) fn principal(v: u8) -> PrincipalId {
    PrincipalId::new(vec![v]).unwrap()
}

fn credential(v: u8) -> CredentialId {
    CredentialId::new(vec![v]).unwrap()
}

/// 1 回の開始の値。結び付けの照会の模擬を兼ねる。
pub(super) struct OpenedStart {
    pub(super) state: WebauthnStateId,
    binding: SecretString,
    invitation: SecretString,
    /// 開始の state に招待が保存されているか。
    pub(super) invitation_stored: bool,
    kind: RegistrationStateKind,
    pub(super) use_state: RegistrationStateUse,
    pub(super) fail: bool,
    /// 照会が返す state の期限。保存した state の期限とそろえる。
    pub(super) state_exp: i64,
    calls: Mutex<usize>,
}

impl OpenedStart {
    pub(super) fn new() -> Self {
        Self {
            state: state_id(1),
            binding: runtime_value("b"),
            invitation: runtime_invitation(),
            invitation_stored: true,
            kind: RegistrationStateKind::InviteRegistration,
            use_state: RegistrationStateUse::Unused,
            fail: false,
            state_exp: STATE_EXP,
            calls: Mutex::new(0),
        }
    }

    /// 同じ招待で、結び付けだけが別の開始。state の ID は呼び出し側が入れる。
    pub(super) fn another_with_same_invitation(&self) -> Self {
        Self::with_invitation(SecretString::new(self.invitation.expose()))
    }

    /// 渡された招待の値での開始。ほかは `new` と同じ。
    pub(super) fn with_invitation(invitation: SecretString) -> Self {
        Self {
            invitation,
            ..Self::new()
        }
    }

    pub(super) fn presented_binding(&self) -> Option<PresentedBinding> {
        PresentedBinding::new(SecretString::new(self.binding.expose()))
    }

    pub(super) fn presented_invitation(&self) -> PresentedInvitation {
        PresentedInvitation::new(SecretString::new(self.invitation.expose())).unwrap()
    }

    pub(super) fn lookups(&self) -> usize {
        *self.calls.lock().unwrap()
    }
}

impl RegistrationStateLookup for OpenedStart {
    fn find(
        &self,
        presented: &SecretString,
        invitation: &PresentedInvitation,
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
            self.state.clone(),
            self.kind,
            self.use_state,
            binding,
            if !self.invitation_stored {
                InvitationMatch::NotStored
            } else if invitation.secret().expose() == self.invitation.expose() {
                InvitationMatch::Matched
            } else {
                InvitationMatch::Mismatched
            },
            self.state_exp,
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
pub(super) struct MockRows {
    pub(super) consumed: bool,
    principals: Vec<PrincipalId>,
    credentials: Vec<(CredentialId, PrincipalId)>,
    kinds: Vec<ChangeKind>,
    /// 受けた state と `now_ms`。
    received: Option<(WebauthnStateId, i64)>,
    redeems: usize,
    matches: usize,
    /// 冪等の記録（state・credential・本人）。招待と結び付けは store の値と照らす。
    pub(super) attempts: Vec<(WebauthnStateId, CredentialId, PrincipalId)>,
    other_operations: usize,
}

pub(super) struct MockStore {
    invitation: SecretString,
    binding: SecretString,
    pub(super) fail: Option<StoreError>,
    /// 再送の照合の失敗。
    pub(super) fail_match: Option<StoreError>,
    /// 書き込みを残したまま返す失敗（結果が呼び出し側に分からない場合）。
    pub(super) fail_after_write: Option<StoreError>,
    /// 招待の期限（UTC のミリ秒）。
    pub(super) invite_exp: i64,
    defect: Defect,
    pub(super) rows: Mutex<MockRows>,
}

impl MockStore {
    pub(super) fn for_start(start: &OpenedStart) -> Self {
        Self {
            invitation: SecretString::new(start.invitation.expose()),
            binding: SecretString::new(start.binding.expose()),
            fail: None,
            fail_match: None,
            fail_after_write: None,
            invite_exp: INVITE_EXP,
            defect: Defect::None,
            rows: Mutex::default(),
        }
    }

    /// 1 回の成功で残るはずの姿（本人・credential・記録が各 1 件で、他の操作が無い）。
    pub(super) fn is_one_complete_registration(&self) -> bool {
        let rows = self.rows.lock().unwrap();
        rows.consumed
            && rows.redeems == 1
            && rows.other_operations == 0
            && rows.principals.len() == 1
            && rows.credentials.len() == 1
            && rows.kinds == [ChangeKind::PrincipalCreation]
    }

    pub(super) fn redeems(&self) -> usize {
        self.rows.lock().unwrap().redeems
    }

    pub(super) fn matches(&self) -> usize {
        self.rows.lock().unwrap().matches
    }

    pub(super) fn credential_ids(&self) -> Vec<CredentialId> {
        let rows = self.rows.lock().unwrap();
        rows.credentials.iter().map(|(id, _)| id.clone()).collect()
    }

    fn match_attempt(
        &self,
        replay: &RegistrationReplay,
    ) -> Result<Option<PrincipalId>, StoreError> {
        let mut rows = self.rows.lock().unwrap();
        rows.matches += 1;
        if let Some(error) = self.fail_match {
            return Err(error);
        }
        if replay.invitation().secret().expose() != self.invitation.expose()
            || replay.binding().secret().expose() != self.binding.expose()
        {
            return Ok(None);
        }
        Ok(rows
            .attempts
            .iter()
            .find(|(state, credential, _)| {
                state == replay.state() && credential == replay.credential()
            })
            .map(|(_, _, principal)| principal.clone()))
    }

    pub(super) fn written(&self) -> usize {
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
        if now_ms >= self.invite_exp {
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
        rows.attempts.push((
            input.state().clone(),
            input.first_credential().credential_id().clone(),
            input.principal().clone(),
        ));
        self.fail_after_write.map_or(Ok(()), Err)
    }

    fn other<T: Send>(&self) -> impl Future<Output = Result<T, StoreError>> + Send + use<T> {
        self.rows.lock().unwrap().other_operations += 1;
        ready(Err(StoreError::Unknown))
    }
}

#[cfg(test)]
impl InvitationStore for MockStore {
    fn find_invitation(
        &self,
        _: &crate::db_contract::PresentedInvitation,
    ) -> impl std::future::Future<
        Output = Result<crate::invitation::InviteRecord, crate::db_contract::StoreError>,
    > + Send {
        std::future::ready(Err(crate::db_contract::StoreError::Unknown))
    }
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
        replay: &RegistrationReplay,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        ready(self.match_attempt(replay))
    }
}

fn bind(start: &OpenedStart, now_ms: i64) -> Result<BoundRegistration, RegisterFinishError> {
    bind_registration(
        state_id(1),
        start.presented_binding(),
        start.presented_invitation(),
        start,
        now_ms,
    )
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
    let result = bind_registration(state_id(1), None, start.presented_invitation(), &start, 0);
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
    let result = bind_registration(
        state_id(1),
        other.presented_binding(),
        start.presented_invitation(),
        &start,
        0,
    );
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

// LIFE-9: 別の開始の結び付けは、値が一致しても state が違えば拒否し、store を呼ばない。
#[test]
fn binding_of_another_start_is_refused() {
    let mut other = OpenedStart::new();
    other.state = state_id(2);
    let store = MockStore::for_start(&other);
    // 要求の state は 1、照会が引くのは開始 2 の行。
    let result = bind_registration(
        state_id(1),
        other.presented_binding(),
        other.presented_invitation(),
        &other,
        0,
    )
    .and_then(|bound| {
        block_on(complete_registration(
            &store,
            bound,
            verified(state_id(1), credential(7)),
            principal(9),
            0,
        ))
    });
    assert_eq!(
        result.err(),
        Some(binding_rejected(BindingRejectReason::Mismatched))
    );
    assert_eq!(other.lookups(), 1);
    assert_eq!(store.redeems(), 0);
    assert_eq!(store.written(), 0);
    assert!(!store.rows.lock().unwrap().consumed);

    // 種類・使用の状態より先に拒否する。
    other.kind = RegistrationStateKind::AddCredential;
    other.use_state = RegistrationStateUse::Consumed;
    assert_eq!(
        bind(&other, 0).err(),
        Some(binding_rejected(BindingRejectReason::Mismatched))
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

/// `bound_at` で照合し、`now` で確定する。
fn complete_at(
    store: &MockStore,
    start: &OpenedStart,
    bound_at: i64,
    now: i64,
) -> Result<PrincipalId, RegisterFinishError> {
    let bound = bind(start, bound_at).unwrap();
    block_on(complete_registration(
        store,
        bound,
        verified(state_id(1), credential(7)),
        principal(9),
        now,
    ))
}

/// 拒否で、store の操作が 0 回、招待が未消費のままであることを確かめる。
fn assert_refused_before_store(bound_at: i64, now: i64, reason: RegisterFinishRejection) {
    let start = OpenedStart::new();
    let mut store = MockStore::for_start(&start);
    // 招待は期限内にする。招待の期限切れで先に断られると、未消費の確かめが意味を持たない。
    store.invite_exp = STATE_EXP + 1_000;
    let error = complete_at(&store, &start, bound_at, now).err();
    assert_eq!(error, Some(RegisterFinishError::Rejected(reason)));
    assert_eq!(store.redeems(), 0);
    assert_eq!(store.written(), 0);
    let rows = store.rows.lock().unwrap();
    assert!(!rows.consumed);
    assert_eq!(rows.other_operations, 0);
}

// LIFE-8・AUDB-16: 期限内に照合した値でも、確定が state の期限以後なら拒否する。
#[test]
fn state_expiry_is_enforced_at_completion() {
    let start = OpenedStart::new();
    let mut store = MockStore::for_start(&start);
    store.invite_exp = STATE_EXP + 1_000;
    assert!(complete_at(&store, &start, 0, STATE_EXP - 1).is_ok());
    assert!(store.is_one_complete_registration());

    for now in [STATE_EXP, STATE_EXP + 1] {
        let expired = RegisterFinishRejection::Binding(BindingRejectReason::Expired);
        assert_refused_before_store(0, now, expired);
    }
}

// 確定の時刻が照合の時刻より前に戻っていれば拒否する（厳しい側に倒した選択）。同じ時刻は受ける。
#[test]
fn clock_going_back_is_refused() {
    let start = OpenedStart::new();
    let store = MockStore::for_start(&start);
    assert!(complete_at(&store, &start, 100, 100).is_ok());
    assert_refused_before_store(100, 99, RegisterFinishRejection::ClockWentBack);
}

// LIFE-7: 照合した state と検証した state が違えば store を呼ばない。
#[test]
fn state_mismatch_does_not_reach_store() {
    let start = OpenedStart::new();
    let store = MockStore::for_start(&start);
    let result = block_on(complete_registration(
        &store,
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

// AUDB-28・AUDB-30: 重複と保存先の失敗は分け、契約が返さないはずの拒否は Internal にし、再試行しない。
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
            RegisterFinishError::Internal,
        ),
        (
            StoreError::Rejected(Rejection::CapacityReached),
            RegisterFinishError::Internal,
        ),
        (
            StoreError::Rejected(Rejection::AlreadyLinked),
            RegisterFinishError::Internal,
        ),
        (
            StoreError::Rejected(Rejection::LastLoginMethod),
            RegisterFinishError::Internal,
        ),
        (
            StoreError::Rejected(Rejection::Collision),
            RegisterFinishError::Internal,
        ),
        (
            StoreError::Rejected(Rejection::ActorNotAccepted),
            RegisterFinishError::Internal,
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
        RegisterFinishRejection::ClockWentBack,
        RegisterFinishRejection::Binding(BindingRejectReason::InvitationMismatched),
        RegisterFinishRejection::Binding(BindingRejectReason::InvitationNotStored),
        RegisterFinishRejection::State(FinishStateRejection::InvalidState),
        RegisterFinishRejection::State(FinishStateRejection::KindMismatch),
        RegisterFinishRejection::State(FinishStateRejection::PrincipalMismatch),
        RegisterFinishRejection::ResponseInvalid,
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
    for text in [format!("{bound:?}"), format!("{bound:#?}")] {
        assert_eq!(text, "BoundRegistration");
    }
    for text in [format!("{done:?}"), format!("{done:#?}")] {
        assert_eq!(text, "VerifiedRegistration");
    }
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
