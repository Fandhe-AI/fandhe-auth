//! UISF-30: 承認口の誤りの案内に、デバイスコード・トークン・他の本人の情報・内部の識別子を出さない
//! （#5814・`TASK-773` の 4/10）。目的は一様化ではなく、場面ごとの案内の差は許される。
//!
//! 本体が外へ渡す承認の誤りの型（[`ConfirmationRefusal`]・[`ConfirmationOutcome`]）が値を運べないことを確かめる。
//! 照会の 404（`DGRT-35`）・429（`THRT-4`）の案内の型は本体に無く、ここでは扱わない。
//! 401・403・409・400 の画面の表示は組込み先の担当。値は実行時に組み立てる（`SECR-23`）。

use super::*;
use crate::db_contract::DeviceRequestId;
use fandhe_auth_secret::SecretString;

const ALL_REFUSALS: [ConfirmationRefusal; 5] = [
    ConfirmationRefusal::NotConfirmed,
    ConfirmationRefusal::SessionInvalid,
    ConfirmationRefusal::NotViewed,
    ConfirmationRefusal::ReauthRequired,
    ConfirmationRefusal::NotPending,
];

// 網羅の match。列挙子を足すとコンパイルが落ちる。
const fn index(r: ConfirmationRefusal) -> usize {
    match r {
        ConfirmationRefusal::NotConfirmed => 0,
        ConfirmationRefusal::SessionInvalid => 1,
        ConfirmationRefusal::NotViewed => 2,
        ConfirmationRefusal::ReauthRequired => 3,
        ConfirmationRefusal::NotPending => 4,
    }
}

fn outcomes() -> Vec<ConfirmationOutcome> {
    let mut v = vec![ConfirmationOutcome::ConditionsMet];
    v.extend(
        ALL_REFUSALS
            .iter()
            .map(|r| ConfirmationOutcome::Refused(*r)),
    );
    v
}

// 実行時に組み立てた、出してはならない値の試料。
fn samples() -> Vec<String> {
    let mut s: Vec<String> = ["devcode", "usercode", "bearer", "handle"]
        .iter()
        .map(|p| format!("{p}-{}", "q7".repeat(6)))
        .collect();
    let id_bytes: Vec<u8> = (0..8u8)
        .map(|n| n.wrapping_mul(37).wrapping_add(11))
        .collect();
    s.push(format!("{id_bytes:?}"));
    s.push(id_bytes.iter().map(|b| format!("{b:02x}")).collect());
    s
}

// UISF-30: 全ての拒否の理由を数え、欄を持たない（値を運べない）
#[test]
fn uisf_30_refusal_and_outcome_carry_no_values() {
    for (i, r) in ALL_REFUSALS.iter().enumerate() {
        assert_eq!(index(*r), i);
    }
    assert!(core::mem::size_of::<ConfirmationRefusal>() <= 1);
    assert!(core::mem::size_of::<ConfirmationOutcome>() <= 1);
}

// UISF-30: 試料が、全ての結果の Debug（{:?}・{:#?}）に含まれない
#[test]
fn uisf_30_outcome_debug_has_no_sample_values() {
    let samples = samples();
    for o in outcomes() {
        for out in [format!("{o:?}"), format!("{o:#?}")] {
            for s in &samples {
                assert!(!out.contains(s.as_str()));
            }
        }
    }
}

// 陰性対照: 試験の中だけの、値を運ぶ仮の型は同じ検査で落ちる。
#[test]
fn uisf_30_value_carrying_type_is_detected() {
    #[derive(Debug)]
    #[expect(dead_code, reason = "field read only through Debug")]
    struct Leaky(String);
    let samples = samples();
    let leaky = Leaky(samples[0].clone());
    assert!(core::mem::size_of::<Leaky>() > 1);
    assert!(format!("{leaky:?}").contains(samples[0].as_str()));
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

// UISF-30: 値から拒否・結果を作る道と、文言への直結が無い。
assert_not_impl!(ConfirmationRefusal: From<String>);
assert_not_impl!(ConfirmationRefusal: From<&'static str>);
assert_not_impl!(ConfirmationRefusal: From<DeviceRequestId>);
assert_not_impl!(ConfirmationRefusal: From<SecretString>);
assert_not_impl!(ConfirmationRefusal: core::fmt::Display);
assert_not_impl!(ConfirmationOutcome: From<String>);
assert_not_impl!(ConfirmationOutcome: From<&'static str>);
assert_not_impl!(ConfirmationOutcome: From<DeviceRequestId>);
assert_not_impl!(ConfirmationOutcome: From<SecretString>);
assert_not_impl!(ConfirmationOutcome: core::fmt::Display);
