//! 結び付けの検査の試験（#414・`TASK-246`。`LIFE-9`・`AUDB-16`・`THRT-25`・`AVLB-22`）。
//! 値は実行時に生成し、秘密値らしい固定の値をコミットしない（`SECR-23`）。

use core::cell::Cell;

use crate::db_contract::{PresentedInvitation, WebauthnStateId};
use crate::invitation::InviteInvalid;
use crate::invitation::binding::{
    BindingMatch, BindingRejectReason, InvitationMatch, RegistrationBinding,
    RegistrationBindingError, RegistrationBindingVerified, RegistrationStateKind,
    RegistrationStateLookup, RegistrationStateLookupFailed, RegistrationStateRecord,
    RegistrationStateUse, RegistrationStateView, decide_binding_reason,
};
use fandhe_auth_secret::SecretString;

const EXP: i64 = 5_000;

fn sid() -> WebauthnStateId {
    WebauthnStateId::new(vec![1]).unwrap()
}

fn rec(
    kind: RegistrationStateKind,
    u: RegistrationStateUse,
    b: BindingMatch,
) -> RegistrationStateRecord {
    rec_invite(kind, u, b, InvitationMatch::Matched)
}

fn rec_invite(
    kind: RegistrationStateKind,
    u: RegistrationStateUse,
    b: BindingMatch,
    i: InvitationMatch,
) -> RegistrationStateRecord {
    RegistrationStateRecord::Found(RegistrationStateView::new(sid(), kind, u, b, i, EXP))
}

fn invite() -> PresentedInvitation {
    PresentedInvitation::new(value()).unwrap()
}

fn good() -> RegistrationStateRecord {
    rec(
        RegistrationStateKind::InviteRegistration,
        RegistrationStateUse::Unused,
        BindingMatch::Matched,
    )
}

fn reason(r: &RegistrationStateRecord, now: i64) -> Option<BindingRejectReason> {
    decide_binding_reason(r, now).err()
}

// LIFE-9: 通る腕は 1 つだけ。
#[test]
fn only_one_arm_passes() {
    assert!(decide_binding_reason(&good(), 1_000).is_ok());
    let kinds = [
        RegistrationStateKind::InviteRegistration,
        RegistrationStateKind::AddCredential,
    ];
    let uses = [RegistrationStateUse::Unused, RegistrationStateUse::Consumed];
    let bs = [
        BindingMatch::Matched,
        BindingMatch::Mismatched,
        BindingMatch::NotStored,
    ];
    let mut ok = 0;
    for k in kinds {
        for u in uses {
            for b in bs {
                for i in [
                    InvitationMatch::Matched,
                    InvitationMatch::Mismatched,
                    InvitationMatch::NotStored,
                ] {
                    if decide_binding_reason(&rec_invite(k, u, b, i), 1_000).is_ok() {
                        ok += 1;
                    }
                }
            }
        }
    }
    assert_eq!(ok, 1);
}

// LIFE-9: 拒否の腕ごとの内部の理由。
#[test]
fn reject_reasons() {
    assert_eq!(
        reason(&RegistrationStateRecord::NotFound, 0),
        Some(BindingRejectReason::NotFound)
    );
    let r = |k, u, b| reason(&rec(k, u, b), 0);
    use BindingMatch::*;
    use RegistrationStateKind::*;
    use RegistrationStateUse::*;
    assert_eq!(
        r(InviteRegistration, Unused, Mismatched),
        Some(BindingRejectReason::Mismatched)
    );
    assert_eq!(
        r(InviteRegistration, Unused, NotStored),
        Some(BindingRejectReason::NotStored)
    );
    assert_eq!(
        r(AddCredential, Unused, Matched),
        Some(BindingRejectReason::WrongKind)
    );
    assert_eq!(
        r(InviteRegistration, Consumed, Matched),
        Some(BindingRejectReason::Consumed)
    );
    for (i, want) in [
        (
            InvitationMatch::Mismatched,
            BindingRejectReason::InvitationMismatched,
        ),
        (
            InvitationMatch::NotStored,
            BindingRejectReason::InvitationNotStored,
        ),
    ] {
        let record = rec_invite(InviteRegistration, Unused, Matched, i);
        assert_eq!(reason(&record, 0), Some(want));
    }
}

// AUDB-16: exp - 1ms は通り、exp と exp + 1ms は拒否。
#[test]
fn expiry_boundary() {
    for now in [i64::MIN, 0, EXP - 1_000, EXP - 1] {
        assert!(decide_binding_reason(&good(), now).is_ok());
    }
    for now in [EXP, EXP + 1, EXP + 1_000_000, i64::MAX] {
        assert_eq!(reason(&good(), now), Some(BindingRejectReason::Expired));
    }
}

struct Counting(
    Cell<usize>,
    Result<RegistrationStateRecord, RegistrationStateLookupFailed>,
);

impl RegistrationStateLookup for Counting {
    fn find(
        &self,
        _: &SecretString,
        _: &PresentedInvitation,
    ) -> Result<RegistrationStateRecord, RegistrationStateLookupFailed> {
        self.0.set(self.0.get() + 1);
        self.1.clone()
    }
}

fn value() -> SecretString {
    SecretString::new(
        (0..24)
            .map(|k| (b'a' + (k * 7 % 26) as u8) as char)
            .collect::<String>(),
    )
}

// LIFE-9: 値が無ければ照会を呼ばない。
#[test]
fn verify_missing_skips_lookup() {
    let l = Counting(Cell::new(0), Ok(good()));
    let e = RegistrationBinding::verify(&sid(), None, &invite(), &l, 0).err();
    assert_eq!(e, Some(RegistrationBindingError::Invalid(InviteInvalid)));
    assert_eq!(l.0.get(), 0);
}

// AVLB-22: 照会の失敗は LookupFailed で、印に届かない。
#[test]
fn verify_lookup_failure() {
    let l = Counting(Cell::new(0), Err(RegistrationStateLookupFailed));
    let v = value();
    let e = RegistrationBinding::verify(&sid(), Some(&v), &invite(), &l, 0).err();
    assert_eq!(e, Some(RegistrationBindingError::LookupFailed));
    assert_eq!(l.0.get(), 1);
}

// 通る・拒否が 1 種類・Debug が固定。
#[test]
fn verify_outcomes() {
    let v = value();
    let l = Counting(Cell::new(0), Ok(good()));
    let ok = RegistrationBinding::verify(&sid(), Some(&v), &invite(), &l, 0).unwrap();
    assert_eq!(format!("{ok:?}"), "RegistrationBindingVerified");
    assert_eq!(l.0.get(), 1);
    let l = Counting(Cell::new(0), Ok(RegistrationStateRecord::NotFound));
    let e = RegistrationBinding::verify(&sid(), Some(&v), &invite(), &l, 0)
        .err()
        .unwrap();
    assert_eq!(e, RegistrationBindingError::Invalid(InviteInvalid));
    assert_eq!(format!("{e:?}"), "RegistrationBindingError");
    for r in [
        BindingRejectReason::Mismatched,
        BindingRejectReason::Expired,
    ] {
        assert_eq!(format!("{r:?}"), "BindingRejectReason");
        assert_eq!(InviteInvalid::from(r), InviteInvalid);
    }
}

// 印は複製できず、既定値も無い（陽性対照付き）。
#[test]
fn verified_is_not_clone_copy_default() {
    trait Probe {
        fn has(&self) -> bool {
            false
        }
    }
    impl<T> Probe for &T {}
    macro_rules! has_trait {
        ($t:ty, $tr:path) => {{
            struct Y<T>(core::marker::PhantomData<T>);
            impl<T: $tr> Y<T> {
                #[allow(dead_code)]
                fn has(&self) -> bool {
                    true
                }
            }
            (&Y::<$t>(core::marker::PhantomData)).has()
        }};
    }
    assert!(has_trait!(u8, Clone));
    assert!(!has_trait!(RegistrationBindingVerified, Clone));
    assert!(!has_trait!(RegistrationBindingVerified, Copy));
    assert!(!has_trait!(RegistrationBindingVerified, Default));
}

// 印を作る箇所はソースの中で 1 つだけ。
#[test]
fn verified_literal_site_is_single() {
    let src = include_str!("../binding.rs");
    let prod = src.split("#[cfg(test)]").next().unwrap();
    let c: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(c.matches("RegistrationBindingVerified{_private").count(), 2); // 定義 + リテラル 1
    assert_eq!(c.matches("Self{_private").count(), 0);
    // 陽性対照
    let d: String = "Ok(RegistrationBindingVerified { _private: () })"
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    assert_eq!(d.matches("RegistrationBindingVerified{_private").count(), 1);
}
