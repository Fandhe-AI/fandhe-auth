//! 登録の完了の配線の試験（`TASK-247` の 2/8。`PKEY-9`〜`PKEY-11`・`PKEY-13`・`LIFE-9`・`THRT-25`・`AVLB-22`）。
//! 検証の口・照会・store は〔モック〕で、実物の WebAuthn の検証や契約の充足の根拠にしない。値は実行時に生成する（`SECR-23`）。

use std::future::{Future, ready};
use std::sync::atomic::{AtomicUsize, Ordering};

use fandhe_auth_secret::SecretString;

use super::finish_tests::{MockStore, OpenedStart, STATE_EXP, block_on, principal, runtime_value};
use crate::db_contract::{
    CredentialId, PresentedInvitation, PrincipalId, StoreError, WebauthnState, WebauthnStateId,
    WebauthnStateStore,
};
use crate::invitation::binding::{
    BindingMatch, BindingRejectReason, InvitationMatch, RegistrationStateKind,
    RegistrationStateLookup, RegistrationStateLookupFailed, RegistrationStateRecord,
    RegistrationStateUse, RegistrationStateView,
};
use crate::invitation::finish::{
    RegisterFinishError, RegisterFinishRejection, RegistrationResponseRejection,
    RegistrationVerifyPort, bind_registration, complete_registration, verify_registration_finish,
};
use crate::passkey_state::consume_tests::MemStore;
use crate::passkey_state::{
    FinishStateRejection, StateBinding, StateId, issue_state, store_id_from_text,
};
use crate::ports::fixed::FixedRng;

const ORIGIN: &str = "https://app.example.test";
const N: u64 = 20;

/// 消費の回数を数え、失敗や ID の食い違いを起こせる store。
#[derive(Default)]
struct States {
    mem: MemStore,
    consumes: AtomicUsize,
    fail: Option<StoreError>,
    swaps_id: bool,
}

impl States {
    fn consumes(&self) -> usize {
        self.consumes.load(Ordering::Relaxed)
    }
}

impl WebauthnStateStore for States {
    fn issue_webauthn_state(
        &self,
        state: &WebauthnState,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.mem.issue_webauthn_state(state)
    }

    fn consume_webauthn_state(
        &self,
        id: &WebauthnStateId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<WebauthnState>, StoreError>> + Send {
        self.consumes.fetch_add(1, Ordering::Relaxed);
        let result = match self.fail {
            Some(e) => Err(e),
            None => block_on(self.mem.consume_webauthn_state(id, now_ms)).map(|found| {
                found.map(|s| {
                    if !self.swaps_id {
                        return s;
                    }
                    let other = WebauthnStateId::new(vec![0; 16]).unwrap();
                    WebauthnState::new(other, s.expires_at_ms(), s.payload().clone())
                })
            }),
        };
        ready(result)
    }
}

/// この要求の応答の origin を持つ口。origin と、渡った本体が保存した本体の両方が一致するときだけ通す。
struct Verifier<'a> {
    body: &'a SecretString,
    origin: &'static str,
    calls: &'a AtomicUsize,
}

impl RegistrationVerifyPort for Verifier<'_> {
    fn verify_registration(
        &self,
        state_body: &SecretString,
    ) -> Result<CredentialId, RegistrationResponseRejection> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if self.origin == ORIGIN && state_body.expose() == self.body.expose() {
            Ok(CredentialId::new(vec![7]).unwrap())
        } else {
            Err(RegistrationResponseRejection)
        }
    }
}

/// 1 回の開始と、その完了に使う部品。
struct Flow {
    id: StateId,
    start: OpenedStart,
    states: States,
    /// 開始の state に保存した本体。
    body: SecretString,
    verifies: AtomicUsize,
    store: MockStore,
}

impl Flow {
    fn new(seed: u64) -> Self {
        Self::issued(seed, &StateBinding::Register, STATE_EXP)
    }

    fn issued(seed: u64, kind: &StateBinding, ttl_ms: i64) -> Self {
        let states = States::default();
        let body = runtime_value("s");
        let id = block_on(issue_state(
            &states,
            &FixedRng::new(seed),
            kind,
            &body,
            0,
            ttl_ms,
        ))
        .unwrap();
        let mut start = OpenedStart::new();
        start.state = store_id_from_text(id.expose()).unwrap();
        let store = MockStore::for_start(&start);
        Self {
            id,
            start,
            states,
            body,
            verifies: AtomicUsize::new(0),
            store,
        }
    }

    /// 検証が通ったときだけ確定へ進む。
    fn run(
        &self,
        state_id: Option<StateId>,
        binding: &OpenedStart,
        invitation: PresentedInvitation,
        origin: &'static str,
        now_ms: i64,
    ) -> Result<PrincipalId, RegisterFinishError> {
        let verifier = Verifier {
            body: &self.body,
            origin,
            calls: &self.verifies,
        };
        let (bound, verified) = block_on(verify_registration_finish(
            &self.states,
            &self.start,
            &verifier,
            state_id,
            binding.presented_binding(),
            invitation,
            now_ms,
        ))?;
        block_on(complete_registration(
            &self.store,
            bound,
            verified,
            principal(9),
            now_ms,
        ))
    }

    fn finish(
        &self,
        origin: &'static str,
        now_ms: i64,
    ) -> Result<PrincipalId, RegisterFinishError> {
        let invitation = self.start.presented_invitation();
        self.run(
            Some(self.id.clone()),
            &self.start,
            invitation,
            origin,
            now_ms,
        )
    }

    fn verifies(&self) -> usize {
        self.verifies.load(Ordering::Relaxed)
    }

    /// state・招待のどちらも使われていないこと。
    fn assert_untouched(&self) {
        assert_eq!(self.states.consumes(), 0);
        assert_eq!(self.verifies(), 0);
        assert_eq!(self.store.redeems(), 0);
        assert_eq!(self.store.written(), 0);
    }
}

fn rejected(rejection: RegisterFinishRejection) -> Option<RegisterFinishError> {
    Some(RegisterFinishError::Rejected(rejection))
}

fn invalid_state() -> Option<RegisterFinishError> {
    rejected(RegisterFinishRejection::State(
        FinishStateRejection::InvalidState,
    ))
}

// PKEY-10・PKEY-13: 1 回だけ通る。口には保存した本体が渡り、再使用は検証にも確定にも届かない。
#[test]
fn success_once_then_reuse_is_refused() {
    let mut accepted = 0;
    for seed in 0..N {
        let flow = Flow::new(seed);
        assert!(flow.finish(ORIGIN, 1).is_ok_and(|p| p == principal(9)));
        assert!(flow.store.is_one_complete_registration());
        // 照会は未使用を返すままでも、消費の段が拒否する。
        accepted += usize::from(flow.finish(ORIGIN, 1).is_ok());
        assert_eq!(flow.finish(ORIGIN, 1).err(), invalid_state());
        assert_eq!(flow.verifies(), 1);
        assert_eq!(flow.store.redeems(), 1);
    }
    assert_eq!(accepted, 0);
}

// PKEY-13: 異なる origin は受理せず、state は消費済みになって同じ state のやり直しも通らない。
#[test]
fn other_origin_is_refused_and_consumes_state() {
    let mut accepted = 0;
    for seed in 0..N {
        let flow = Flow::new(seed);
        let first = flow.finish("https://evil.example.test", 1);
        accepted += usize::from(first.is_ok());
        assert_eq!(
            first.err(),
            rejected(RegisterFinishRejection::ResponseInvalid)
        );
        assert_eq!(flow.finish(ORIGIN, 1).err(), invalid_state());
        assert_eq!(flow.verifies(), 1);
        assert_eq!(flow.store.redeems(), 0);
        assert_eq!(flow.store.written(), 0);
    }
    assert_eq!(accepted, 0);
}

// PKEY-11・AUDB-16: exp の手前だけ受理する。
#[test]
fn state_expiry_boundary() {
    let mut flow = Flow::new(1);
    // 招待の期限は state の期限より後にする。
    flow.store.invite_exp = STATE_EXP + 1_000;
    assert!(flow.finish(ORIGIN, STATE_EXP - 1).is_ok());
    for now in [STATE_EXP, STATE_EXP + 1] {
        let flow = Flow::new(1);
        let expired = RegisterFinishRejection::Binding(BindingRejectReason::Expired);
        assert_eq!(flow.finish(ORIGIN, now).err(), rejected(expired));
        flow.assert_untouched();
    }
}

// PKEY-11: 照会の期限が有効でも、保存した state の期限が切れていれば消費の段で拒否する。
#[test]
fn stored_state_expiry_is_enforced_at_consumption() {
    for now in [100, 101] {
        let flow = Flow::issued(1, &StateBinding::Register, 100);
        assert_eq!(flow.finish(ORIGIN, now).err(), invalid_state());
        assert_eq!(flow.verifies(), 0);
        assert_eq!(flow.store.redeems(), 0);
    }
}

// PKEY-14: 登録以外の種類の state は検証の口に届かない。
#[test]
fn other_state_kinds_are_refused() {
    let p = principal(3);
    for kind in [
        StateBinding::Login,
        StateBinding::Reauth(p.clone()),
        StateBinding::AddPasskey(p),
    ] {
        let flow = Flow::issued(1, &kind, STATE_EXP);
        let mismatch = RegisterFinishRejection::State(FinishStateRejection::KindMismatch);
        assert_eq!(flow.finish(ORIGIN, 1).err(), rejected(mismatch));
        assert_eq!(flow.verifies(), 0);
        assert_eq!(flow.store.redeems(), 0);
    }
}

// PKEY-9: state_id が無い・形が不正なら、照会も store も呼ばない。
#[test]
fn missing_state_id_touches_nothing() {
    let flow = Flow::new(1);
    let malformed = StateId::parse("not-a-state-id");
    assert!(malformed.is_none());
    let invitation = flow.start.presented_invitation();
    let result = flow.run(malformed, &flow.start, invitation, ORIGIN, 1);
    assert_eq!(result.err(), invalid_state());
    assert_eq!(flow.start.lookups(), 0);
    flow.assert_untouched();
}

// LIFE-9: 結び付けが別・招待が別・招待の保存が無いときは、state を消費しない。
#[test]
fn binding_and_invitation_rejections_keep_the_state() {
    let other = OpenedStart::new();
    let mut flow = Flow::new(1);
    let binding = |r| rejected(RegisterFinishRejection::Binding(r));

    let invitation = flow.start.presented_invitation();
    let result = flow.run(Some(flow.id.clone()), &other, invitation, ORIGIN, 1);
    assert_eq!(result.err(), binding(BindingRejectReason::Mismatched));

    let invitation = other.presented_invitation();
    let result = flow.run(Some(flow.id.clone()), &flow.start, invitation, ORIGIN, 1);
    assert_eq!(
        result.err(),
        binding(BindingRejectReason::InvitationMismatched)
    );

    flow.start.invitation_stored = false;
    assert_eq!(
        flow.finish(ORIGIN, 1).err(),
        binding(BindingRejectReason::InvitationNotStored)
    );
    flow.assert_untouched();

    // 同じ state で正しい要求は通る。
    flow.start.invitation_stored = true;
    assert!(flow.finish(ORIGIN, 1).is_ok());
}

// LIFE-9: 結び付けが無い要求は、照会を呼ばず state を消費しない。
#[test]
fn missing_binding_keeps_the_state() {
    let flow = Flow::new(1);
    let verifier = Verifier {
        body: &flow.body,
        origin: ORIGIN,
        calls: &flow.verifies,
    };
    let result = block_on(verify_registration_finish(
        &flow.states,
        &flow.start,
        &verifier,
        Some(flow.id.clone()),
        None,
        flow.start.presented_invitation(),
        1,
    ));
    let missing = RegisterFinishRejection::Binding(BindingRejectReason::Missing);
    assert_eq!(result.err(), rejected(missing));
    assert_eq!(flow.start.lookups(), 0);
    flow.assert_untouched();
    assert!(flow.finish(ORIGIN, 1).is_ok());
}

// AVLB-22・AUDB-28: 照会・state の store・確定の store の失敗は拒否に畳まず、再試行しない。
#[test]
fn failures_are_not_rejections() {
    let mut flow = Flow::new(1);
    flow.start.fail = true;
    assert_eq!(
        flow.finish(ORIGIN, 1).err(),
        Some(RegisterFinishError::LookupFailed)
    );
    flow.assert_untouched();

    for error in [StoreError::Retryable, StoreError::Unknown] {
        let mut flow = Flow::new(1);
        flow.states.fail = Some(error);
        assert_eq!(
            flow.finish(ORIGIN, 1).err(),
            Some(RegisterFinishError::Store(error))
        );
        assert_eq!(flow.states.consumes(), 1);
        assert_eq!(flow.verifies(), 0);
        assert_eq!(flow.store.redeems(), 0);

        let mut flow = Flow::new(1);
        flow.store.fail = Some(error);
        assert_eq!(
            flow.finish(ORIGIN, 1).err(),
            Some(RegisterFinishError::Store(error))
        );
        assert_eq!(flow.store.redeems(), 1);
    }

    let mut flow = Flow::new(1);
    flow.states.swaps_id = true;
    assert_eq!(
        flow.finish(ORIGIN, 1).err(),
        Some(RegisterFinishError::Internal)
    );
    assert_eq!(flow.verifies(), 0);
}

// SECR-11: 配線で足した型の Debug は固定。
#[test]
fn response_rejection_debug_is_fixed() {
    let value = RegistrationResponseRejection;
    for text in [format!("{value:?}"), format!("{value:#?}")] {
        assert_eq!(text, "RegistrationResponseRejection");
    }
}

/// 要求の state の ID をそのまま返す、条件を満たさない照会。
struct EchoLookup(WebauthnStateId);

impl RegistrationStateLookup for EchoLookup {
    fn find(
        &self,
        _: &SecretString,
        _: &PresentedInvitation,
    ) -> Result<RegistrationStateRecord, RegistrationStateLookupFailed> {
        Ok(RegistrationStateRecord::Found(RegistrationStateView::new(
            self.0.clone(),
            RegistrationStateKind::InviteRegistration,
            RegistrationStateUse::Unused,
            BindingMatch::Matched,
            InvitationMatch::Matched,
            STATE_EXP,
        )))
    }
}

/// 照会の条件の確かめ: 開始 A の結び付けを要求 B で出したとき、A の行の ID が返り、照合が落ちる。
fn refuses_cross_start(
    lookup: &impl RegistrationStateLookup,
    a: &OpenedStart,
    b: &WebauthnStateId,
) -> bool {
    let result = bind_registration(
        b.clone(),
        a.presented_binding(),
        a.presented_invitation(),
        lookup,
        1,
    );
    result.err()
        == rejected(RegisterFinishRejection::Binding(
            BindingRejectReason::Mismatched,
        ))
}

// LIFE-9: 正しい模擬は通り、要求の ID を返す模擬は落ちる（陰性対照）。
#[test]
fn lookup_must_return_the_stored_state_id() {
    let a = Flow::new(1);
    let b = Flow::new(2);
    assert!(refuses_cross_start(&a.start, &a.start, &b.start.state));
    let echo = EchoLookup(b.start.state.clone());
    assert!(!refuses_cross_start(&echo, &a.start, &b.start.state));
}
