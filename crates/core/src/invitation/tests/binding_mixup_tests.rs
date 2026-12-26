//! 結び付けの取り違えを各 100 件流し、成功 0 件を確かめる試験（#415・`TASK-246` の 5/6。`LIFE-9`・`THRT-25`）。
//! 〔仮想〕の単体試験で、`LIFE-9` の確定の範囲を広げない（`ACPT-7`）。値は実行時に生成する（`SECR-23`）。
//! 試験内の `==` は仮の store の比較で、本番の照合（ハッシュ・比較）は組込み先の担当（`DPOL-47`・`TASK-718`）。
//! ここでは印が得られないことまでを確かめる（完了の配線は `finish_verify_tests`）。ブラウザの試験は #416。

use core::cell::Cell;
use std::collections::HashSet;

use crate::db_contract::{PresentedInvitation, WebauthnStateId};
use crate::invitation::InviteInvalid;
use crate::invitation::binding::{
    BindingMatch, BindingRejectReason, InvitationMatch, RegistrationBinding,
    RegistrationBindingError, RegistrationStateKind, RegistrationStateLookup,
    RegistrationStateLookupFailed, RegistrationStateRecord, RegistrationStateUse,
    RegistrationStateView, decide_binding_reason,
};
use fandhe_auth_secret::SecretString;

const N: usize = 100;
// 試験用の値。有効時間の本番の値は TASK-250 の担当。
const EXP: i64 = 5_000;
const NOW: i64 = 1_000;

fn sid() -> WebauthnStateId {
    WebauthnStateId::new(vec![1]).unwrap()
}

/// 添字から決まる、互いに異なる値（英小文字 32 文字の後ろに 4 桁の添字を連結する）。
fn binding_value(i: usize) -> SecretString {
    let mut s = String::new();
    let mut x = i + 1;
    for k in 0..32usize {
        x = (x * 31 + k + 7) % 1_000_003;
        s.push((b'a' + u8::try_from(x % 26).unwrap()) as char);
    }
    s.push_str(&format!("{i:04}"));
    SecretString::new(s)
}

struct Started {
    kind: RegistrationStateKind,
    binding: Option<SecretString>,
}

/// 完了の要求が指す開始（`target`）の state と、提示された値を実際に比べる照会。
struct CompletionLookup<'a> {
    states: &'a [Started],
    target: usize,
    calls: Cell<usize>,
}

impl RegistrationStateLookup for CompletionLookup<'_> {
    fn find(
        &self,
        presented: &SecretString,
        _: &PresentedInvitation,
    ) -> Result<RegistrationStateRecord, RegistrationStateLookupFailed> {
        self.calls.set(self.calls.get() + 1);
        let s = &self.states[self.target];
        let m = match &s.binding {
            None => BindingMatch::NotStored,
            Some(b) if b.expose() == presented.expose() => BindingMatch::Matched,
            Some(_) => BindingMatch::Mismatched,
        };
        Ok(RegistrationStateRecord::Found(RegistrationStateView::new(
            sid(),
            s.kind,
            RegistrationStateUse::Unused,
            m,
            InvitationMatch::Matched,
            EXP,
        )))
    }
}

/// 招待は取り違えの対象外で、照会は常に一致を返す。
fn invite() -> PresentedInvitation {
    PresentedInvitation::new(binding_value(0)).unwrap()
}

fn starts(kind: RegistrationStateKind) -> Vec<Started> {
    (0..N)
        .map(|i| Started {
            kind,
            binding: Some(binding_value(i)),
        })
        .collect()
}

fn lookup(states: &[Started], target: usize) -> CompletionLookup<'_> {
    CompletionLookup {
        states,
        target,
        calls: Cell::new(0),
    }
}

fn is_invalid<T>(r: &Result<T, RegistrationBindingError>) -> bool {
    matches!(r, Err(RegistrationBindingError::Invalid(InviteInvalid)))
}

/// 照会の結果から内部の拒否の理由を取る。
fn reason(l: &CompletionLookup<'_>, presented: &SecretString) -> Option<BindingRejectReason> {
    let rec = l.find(presented, &invite()).unwrap();
    decide_binding_reason(&rec, NOW).err()
}

#[test]
fn values_are_distinct() {
    let set: HashSet<String> = (0..N)
        .map(|i| binding_value(i).expose().to_owned())
        .collect();
    assert_eq!(set.len(), N);
}

// LIFE-9: 陽性対照。自分の値なら通る（成功 0 件の試験が空振りでないことの裏付け）。
#[test]
fn own_binding_passes() {
    let st = starts(RegistrationStateKind::InviteRegistration);
    let mut ok = 0;
    for i in 0..N {
        let l = lookup(&st, i);
        let v = binding_value(i);
        if RegistrationBinding::verify(&sid(), Some(&v), &invite(), &l, NOW).is_ok() {
            ok += 1;
        }
        assert_eq!(l.calls.get(), 1);
    }
    assert_eq!(ok, N);
}

// LIFE-9 (1): 結び付けなしでの完了は成功 0 件。照会も呼ばない。
#[test]
fn no_binding_never_completes() {
    let st = starts(RegistrationStateKind::InviteRegistration);
    let (mut tried, mut ok, mut calls) = (0, 0, 0);
    for i in 0..N {
        let l = lookup(&st, i);
        let r = RegistrationBinding::verify(&sid(), None, &invite(), &l, NOW);
        tried += 1;
        ok += usize::from(r.is_ok());
        assert!(is_invalid(&r));
        calls += l.calls.get();
    }
    assert_eq!((tried, ok, calls), (N, 0, 0));
}

// LIFE-9 (1) 補足: state に結び付けが保存されていなければ、何を出しても通らない。
#[test]
fn unstored_binding_never_completes() {
    let st: Vec<Started> = (0..N)
        .map(|_| Started {
            kind: RegistrationStateKind::InviteRegistration,
            binding: None,
        })
        .collect();
    let (mut tried, mut ok) = (0, 0);
    for i in 0..N {
        let l = lookup(&st, i);
        let v = binding_value(i);
        let r = RegistrationBinding::verify(&sid(), Some(&v), &invite(), &l, NOW);
        tried += 1;
        ok += usize::from(r.is_ok());
        assert!(is_invalid(&r));
        assert_eq!(reason(&l, &v), Some(BindingRejectReason::NotStored));
    }
    assert_eq!((tried, ok), (N, 0));
}

// LIFE-9 (2): 別の開始の結び付けでは成功 0 件。拒否は結び付けの不一致で起きる。
#[test]
fn other_start_binding_never_completes() {
    let st = starts(RegistrationStateKind::InviteRegistration);
    for shift in [1usize, 37] {
        let (mut tried, mut ok) = (0, 0);
        for i in 0..N {
            let l = lookup(&st, i);
            let other = binding_value((i + shift) % N);
            let r = RegistrationBinding::verify(&sid(), Some(&other), &invite(), &l, NOW);
            tried += 1;
            ok += usize::from(r.is_ok());
            assert!(is_invalid(&r));
            assert_eq!(l.calls.get(), 1);
            assert_eq!(reason(&l, &other), Some(BindingRejectReason::Mismatched));
        }
        assert_eq!((tried, ok), (N, 0));
    }
}

// LIFE-9 (3): 追加用の state で招待の登録は完了できない（成功 0 件）。
#[test]
fn add_credential_state_never_completes_invite() {
    let st = starts(RegistrationStateKind::AddCredential);
    let (mut tried, mut ok) = (0, 0);
    for i in 0..N {
        let l = lookup(&st, i);
        let v = binding_value(i);
        let r = RegistrationBinding::verify(&sid(), Some(&v), &invite(), &l, NOW);
        tried += 1;
        ok += usize::from(r.is_ok());
        assert!(is_invalid(&r));
        assert_eq!(reason(&l, &v), Some(BindingRejectReason::WrongKind));
    }
    assert_eq!((tried, ok), (N, 0));
    // 陽性対照: 種類だけを招待用にすると通る。
    let inv = starts(RegistrationStateKind::InviteRegistration);
    let l = lookup(&inv, 0);
    assert!(
        RegistrationBinding::verify(&sid(), Some(&binding_value(0)), &invite(), &l, NOW).is_ok()
    );
}

// THRT-25: 取り違えの拒否は InviteInvalid の 1 種類で、理由も照会の失敗も運ばない。
#[test]
fn mixups_collapse_to_single_kind() {
    let inv = starts(RegistrationStateKind::InviteRegistration);
    let add = starts(RegistrationStateKind::AddCredential);
    let mut rejected = 0;
    for i in 0..N {
        let v = binding_value(i);
        let o = binding_value((i + 1) % N);
        for r in [
            RegistrationBinding::verify(&sid(), None, &invite(), &lookup(&inv, i), NOW),
            RegistrationBinding::verify(&sid(), Some(&o), &invite(), &lookup(&inv, i), NOW),
            RegistrationBinding::verify(&sid(), Some(&v), &invite(), &lookup(&add, i), NOW),
        ] {
            assert!(is_invalid(&r));
            assert_eq!(format!("{r:?}"), "Err(RegistrationBindingError)");
            rejected += 1;
        }
    }
    assert_eq!(rejected, 3 * N);
}
