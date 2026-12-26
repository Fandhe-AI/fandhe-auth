//! UISF-31・LIFE-4・LIFE-9・LIFE-13・THRT-25: 招待の開始と完了の拒否の理由で、本体が外へ出す表示の面が
//! 分かれないことを確かめる。文言・画面は組込み先の試験。値は実行時に組み立てる（SECR-23）。
//! 招待の鍵とログインの鍵が等しいことは要求しない（画面の軸は未決。決める人は利用者で、追跡は #5810）。

use core::hash::{Hash, Hasher};
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};

use super::{allow, run};
use crate::attempt_gate::AttemptDecision;
use crate::attempt_gate::fake::{FakeAttemptGate, Injected};
use crate::db_contract::{PresentedInvitation, WebauthnStateId};
use crate::invitation::InviteValueChecked as Checked;
use crate::invitation::binding::{
    BindingMatch, BindingRejectReason, InvitationMatch, RegistrationBinding,
    RegistrationBindingError, RegistrationStateKind, RegistrationStateLookup,
    RegistrationStateLookupFailed, RegistrationStateRecord, RegistrationStateUse,
    RegistrationStateView, decide_binding_reason,
};
use crate::invitation::{
    InviteInvalid, InviteRecord, InviteRecordView, InviteRejectReason, InviteUseState,
    InviteValueFormat, check_invite_value, check_value_reason, decide_invite_start, decide_reason,
};
use crate::uniform_failure::{FailureMessageKey, UniformFailure};
use fandhe_auth_secret::SecretString;

const EXP: i64 = 5_000;

fn format() -> InviteValueFormat {
    InviteValueFormat::new(8, 16).unwrap()
}

fn valid() -> SecretString {
    SecretString::new("k".repeat(10))
}

fn gate(d: AttemptDecision) -> FakeAttemptGate {
    FakeAttemptGate::always(Injected::Respond(d))
}

fn value_reason(
    d: AttemptDecision,
    presented: Option<&SecretString>,
) -> Result<Checked, InviteRejectReason> {
    run(check_value_reason(&gate(d), presented, &format()))
}

fn checked() -> Checked {
    value_reason(AttemptDecision::Allow, Some(&valid())).unwrap()
}

// 本体が外へ出す表示の面。文言は試験用の仮の表を鍵で引いた結果。
#[derive(Debug, PartialEq, Eq, Hash)]
struct Surface {
    debug: String,
    debug_alt: String,
    hash: u64,
    key: FailureMessageKey,
    key_debug: String,
    text: &'static str,
}

fn surface_with(f: UniformFailure, text: Option<&'static str>) -> Surface {
    let table = HashMap::from([(
        UniformFailure::new().message_key(),
        "test-only-uniform-failure-text",
    )]);
    let mut h = DefaultHasher::new();
    f.hash(&mut h);
    let key = f.message_key();
    Surface {
        debug: format!("{f:?}"),
        debug_alt: format!("{f:#?}"),
        hash: h.finish(),
        key,
        key_debug: format!("{key:?}"),
        text: text.unwrap_or_else(|| table[&key]),
    }
}

fn distinct<T: Hash + Eq>(items: impl IntoIterator<Item = T>) -> usize {
    items.into_iter().collect::<HashSet<T>>().len()
}

// 網羅の match。列挙子を足すとコンパイルが落ちる。
const fn start_index(r: InviteRejectReason) -> usize {
    match r {
        InviteRejectReason::Missing => 0,
        InviteRejectReason::Malformed => 1,
        InviteRejectReason::Unknown => 2,
        InviteRejectReason::Consumed => 3,
        InviteRejectReason::Revoked => 4,
        InviteRejectReason::Expired => 5,
        InviteRejectReason::NotAdmitted => 6,
    }
}
const START_COUNT: usize = 7;

const fn binding_index(r: BindingRejectReason) -> usize {
    match r {
        BindingRejectReason::Missing => 0,
        BindingRejectReason::NotFound => 1,
        BindingRejectReason::Mismatched => 2,
        BindingRejectReason::NotStored => 3,
        BindingRejectReason::WrongKind => 4,
        BindingRejectReason::Consumed => 5,
        BindingRejectReason::Expired => 6,
        BindingRejectReason::InvitationMismatched => 7,
        BindingRejectReason::InvitationNotStored => 8,
    }
}
const BINDING_COUNT: usize = 9;

fn found(state: InviteUseState) -> InviteRecord {
    InviteRecord::Found(InviteRecordView::new(EXP, state))
}

// 入力から実際に起こした開始の拒否の理由。全列挙子がそろうことは呼び出し側で確かめる。
fn start_reasons() -> Vec<InviteRejectReason> {
    let bad = SecretString::new("k".repeat(2));
    let mut out = vec![
        value_reason(AttemptDecision::Deny, Some(&valid())).unwrap_err(),
        value_reason(AttemptDecision::Allow, None).unwrap_err(),
        value_reason(AttemptDecision::Allow, Some(&bad)).unwrap_err(),
        decide_reason(checked(), &InviteRecord::NotFound, 1_000).unwrap_err(),
        decide_reason(checked(), &found(InviteUseState::Consumed), 1_000).unwrap_err(),
        decide_reason(checked(), &found(InviteUseState::Revoked), 1_000).unwrap_err(),
        decide_reason(checked(), &found(InviteUseState::Unused), EXP).unwrap_err(),
    ];
    out.push(decide_reason(checked(), &found(InviteUseState::Unused), EXP + 1).unwrap_err());
    out
}

fn rec(
    kind: RegistrationStateKind,
    u: RegistrationStateUse,
    b: BindingMatch,
) -> RegistrationStateRecord {
    let i = InvitationMatch::Matched;
    RegistrationStateRecord::Found(RegistrationStateView::new(sid(), kind, u, b, i, EXP))
}

fn rec_invite(i: InvitationMatch) -> RegistrationStateRecord {
    RegistrationStateRecord::Found(RegistrationStateView::new(
        sid(),
        RegistrationStateKind::InviteRegistration,
        RegistrationStateUse::Unused,
        BindingMatch::Matched,
        i,
        EXP,
    ))
}

fn invite() -> PresentedInvitation {
    PresentedInvitation::new(valid()).unwrap()
}

fn binding_reasons() -> Vec<BindingRejectReason> {
    use RegistrationStateKind as K;
    use RegistrationStateUse as U;
    let ok = (K::InviteRegistration, U::Unused, BindingMatch::Matched);
    let case = |k, u, b, now| decide_binding_reason(&rec(k, u, b), now).unwrap_err();
    vec![
        decide_binding_reason(&RegistrationStateRecord::NotFound, 1_000).unwrap_err(),
        case(ok.0, ok.1, BindingMatch::Mismatched, 1_000),
        case(ok.0, ok.1, BindingMatch::NotStored, 1_000),
        case(K::AddCredential, ok.1, ok.2, 1_000),
        case(ok.0, U::Consumed, ok.2, 1_000),
        case(ok.0, ok.1, ok.2, EXP),
        decide_binding_reason(&rec_invite(InvitationMatch::Mismatched), 1_000).unwrap_err(),
        decide_binding_reason(&rec_invite(InvitationMatch::NotStored), 1_000).unwrap_err(),
    ]
}

fn sid() -> WebauthnStateId {
    WebauthnStateId::new(vec![1]).unwrap()
}

struct MissingLookup;
impl RegistrationStateLookup for MissingLookup {
    fn find(
        &self,
        _: &SecretString,
        _: &PresentedInvitation,
    ) -> Result<RegistrationStateRecord, RegistrationStateLookupFailed> {
        Ok(RegistrationStateRecord::NotFound)
    }
}

// UISF-31・LIFE-4: 開始の拒否の理由を入力から全て起こし、表示の面が 1 種類
#[test]
fn uisf_31_start_reasons_fold_to_one_surface() {
    let reasons = start_reasons();
    let idx: HashSet<_> = reasons.iter().map(|r| start_index(*r)).collect();
    assert_eq!(idx.len(), START_COUNT);
    assert_eq!(
        distinct(reasons.iter().map(|r| surface_with(r.fold(), None))),
        1
    );
}

// UISF-31・LIFE-9: 完了の拒否の理由のうち入力から起こせるもの（Missing は verify の経路で下で起こす）
#[test]
fn uisf_31_binding_reasons_fold_to_one_surface() {
    let mut reasons = binding_reasons();
    // Missing は値が無いときの verify の拒否で、理由の型では起こせない入口があるため直接置く。
    reasons.push(BindingRejectReason::Missing);
    let idx: HashSet<_> = reasons.iter().map(|r| binding_index(*r)).collect();
    assert_eq!(idx.len(), BINDING_COUNT);
    assert_eq!(
        distinct(reasons.iter().map(|r| surface_with(r.fold(), None))),
        1
    );
}

// UISF-31: 開始と完了を合わせた集合でも 1 種類
#[test]
fn uisf_31_start_and_binding_share_one_surface() {
    let a = start_reasons().into_iter().map(InviteRejectReason::fold);
    let b = binding_reasons().into_iter().map(BindingRejectReason::fold);
    assert_eq!(distinct(a.chain(b).map(|f| surface_with(f, None))), 1);
}

// UISF-31・THRT-25: 公開の入口の拒否は理由によらず等しく、Debug が固定
#[test]
fn uisf_31_public_entry_rejection_is_single_and_fixed() {
    let bad = SecretString::new("k".repeat(2));
    let mut errs = vec![
        run(check_invite_value(&allow(), None, &format()))
            .err()
            .unwrap(),
        run(check_invite_value(&allow(), Some(&bad), &format()))
            .err()
            .unwrap(),
        run(check_invite_value(
            &gate(AttemptDecision::Deny),
            Some(&valid()),
            &format(),
        ))
        .err()
        .unwrap(),
    ];
    for (rec, now) in [
        (InviteRecord::NotFound, 1_000),
        (found(InviteUseState::Consumed), 1_000),
        (found(InviteUseState::Revoked), 1_000),
        (found(InviteUseState::Unused), EXP),
    ] {
        let c = run(check_invite_value(&allow(), Some(&valid()), &format())).unwrap();
        errs.push(decide_invite_start(c, &rec, now).err().unwrap());
    }
    for r in binding_reasons() {
        errs.push(InviteInvalid::from(r));
    }
    let err =
        RegistrationBinding::verify(&sid(), None, &invite(), &MissingLookup, 1_000).unwrap_err();
    let RegistrationBindingError::Invalid(e) = err else {
        panic!("Missing must be Invalid");
    };
    errs.push(e);
    let first = errs[0];
    for e in &errs {
        assert_eq!(*e, first);
        assert_eq!(format!("{e:?}"), "InviteInvalid");
        assert_eq!(format!("{e:#?}"), "InviteInvalid");
    }
}

// 陰性対照: 理由で割れる射影（試験の中だけ）を渡すと、種類の数が理由の数になる。
#[test]
fn uisf_31_surface_comparison_detects_a_reason_dependent_projection() {
    let labels = ["a", "b", "c", "d", "e", "f", "g"];
    let reasons = start_reasons();
    let n = distinct(
        reasons
            .iter()
            .map(|r| surface_with(r.fold(), Some(labels[start_index(*r)]))),
    );
    assert_eq!(n, START_COUNT);
}

// 「型 T に trait の実装が無い」をコンパイル時に確かめる（uniform_failure の試験と同じ曖昧性の手法）。
macro_rules! assert_not_impl {
    ($t:ty: $($bound:tt)+) => {
        const _: fn() = || {
            trait AmbiguousIfImpl<A> {
                fn some_item() {}
            }
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            impl<T: ?Sized + $($bound)+> AmbiguousIfImpl<u8> for T {}
            let _ = <$t as AmbiguousIfImpl<_>>::some_item;
        };
    };
}

// UISF-31: 理由から UniformFailure を作る道は fold だけで、逆向きも表示の trait も無い。
assert_not_impl!(UniformFailure: From<InviteRejectReason>);
assert_not_impl!(UniformFailure: From<BindingRejectReason>);
assert_not_impl!(InviteRejectReason: From<UniformFailure>);
assert_not_impl!(BindingRejectReason: From<UniformFailure>);
assert_not_impl!(UniformFailure: Into<InviteRejectReason>);
assert_not_impl!(UniformFailure: Into<BindingRejectReason>);
assert_not_impl!(InviteRejectReason: From<FailureMessageKey>);
assert_not_impl!(BindingRejectReason: From<FailureMessageKey>);
assert_not_impl!(InviteRejectReason: core::fmt::Display);
assert_not_impl!(BindingRejectReason: core::fmt::Display);
assert_not_impl!(InviteRejectReason: core::str::FromStr);
assert_not_impl!(BindingRejectReason: core::str::FromStr);
assert_not_impl!(InviteRejectReason: Default);
assert_not_impl!(BindingRejectReason: Default);
