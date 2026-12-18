//! UISF-34（本体に残る部分）・LIFE-42・THRT-25: 再招待の失敗の理由で、本体が外へ出す表示の面が分かれないことを確かめる。
//! 文言の本文・画面・管理者への再発行の案内は組込み先の試験。画面の軸は未決（決める人は利用者で、追跡は #5820）。

use super::{FailureMessageKey, LoginFailureReason, ReinviteFailureReason, UniformFailure};
use crate::db_contract::Rejection;
use core::hash::{Hash, Hasher};
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};

const REINVITE_REASONS: [ReinviteFailureReason; 4] = [
    ReinviteFailureReason::Missing,
    ReinviteFailureReason::Rejected,
    ReinviteFailureReason::Expired,
    ReinviteFailureReason::BindingRejected,
];

const NAMES: [&str; 4] = ["Missing", "Rejected", "Expired", "BindingRejected"];

// 網羅の match。列挙子を足して配列を直し忘れるとコンパイルか試験が落ちる。
const fn index(r: ReinviteFailureReason) -> usize {
    match r {
        ReinviteFailureReason::Missing => 0,
        ReinviteFailureReason::Rejected => 1,
        ReinviteFailureReason::Expired => 2,
        ReinviteFailureReason::BindingRejected => 3,
    }
}

// 本体が外へ出す表示の面。文言は試験用の仮の表を鍵で引いた結果。
#[derive(Debug, PartialEq, Eq, Hash)]
struct Surface {
    failure_debug: String,
    failure_debug_alt: String,
    failure_hash: u64,
    key: FailureMessageKey,
    key_debug: String,
    key_debug_alt: String,
    text: &'static str,
}

fn text_table() -> HashMap<FailureMessageKey, &'static str> {
    HashMap::from([(
        UniformFailure::new().message_key(),
        "test-only-uniform-failure-text",
    )])
}

fn surface(f: UniformFailure) -> Surface {
    let mut h = DefaultHasher::new();
    f.hash(&mut h);
    let key = f.message_key();
    Surface {
        failure_debug: format!("{f:?}"),
        failure_debug_alt: format!("{f:#?}"),
        failure_hash: h.finish(),
        key,
        key_debug: format!("{key:?}"),
        key_debug_alt: format!("{key:#?}"),
        text: text_table()[&key],
    }
}

fn distinct<T: Hash + Eq>(items: impl IntoIterator<Item = T>) -> usize {
    items.into_iter().collect::<HashSet<T>>().len()
}

// UISF-34: 前提 = 全ての理由 / 期待 = 配列が全列挙子を含み、表示の面が 1 種類。
// 落ちる変更: fold が理由で割れる値を返す。
#[test]
fn uisf_34_all_reasons_fold_to_one_surface() {
    for (i, r) in REINVITE_REASONS.iter().enumerate() {
        assert_eq!(index(*r), i);
    }
    assert_eq!(
        distinct(REINVITE_REASONS.iter().map(|r| surface(r.fold()))),
        1
    );
}

// UISF-34 の 4 つの前提と操作（試験の中だけの列挙）。
#[derive(Clone, Copy)]
enum Premise {
    Used,
    Expired,
    OtherBrowser,
    Superseded,
}

#[derive(Clone, Copy)]
enum Step {
    Start,
    Complete,
}

// 前提を理由に当てるのは試験の読み。本物の結線は #5820。
// 使用済み・新しい再招待による失効はストレージの契約が区別しない（THRT-25・LIFE-42）。
const fn reason_of(p: Premise, _step: Step) -> ReinviteFailureReason {
    match p {
        Premise::Used | Premise::Superseded => ReinviteFailureReason::Rejected,
        Premise::Expired => ReinviteFailureReason::Expired,
        Premise::OtherBrowser => ReinviteFailureReason::BindingRejected,
    }
}

// UISF-34: 前提 = 4 前提 x 開始・完了 / 期待 = 表示の面が 1 種類
#[test]
fn uisf_34_premises_yield_one_surface() {
    let mut surfaces = Vec::new();
    for p in [
        Premise::Used,
        Premise::Expired,
        Premise::OtherBrowser,
        Premise::Superseded,
    ] {
        for s in [Step::Start, Step::Complete] {
            surfaces.push(surface(reason_of(p, s).fold()));
        }
    }
    assert_eq!(surfaces.len(), 8);
    assert_eq!(distinct(surfaces), 1);
}

// 再招待の完了の契約が返す拒否を理由に当てる。網羅の match（wildcard なし）で、Rejection に列挙子が
// 足されるとコンパイルが落ちる。AlreadyRegistered の扱いは未決で None（UISF-34 の前提に無い）。
// Reused・CapacityReached・AlreadyLinked は redeem_reinvitation の契約が返さない。
const fn from_store(r: Rejection) -> Option<ReinviteFailureReason> {
    match r {
        Rejection::AlreadyConsumed => Some(ReinviteFailureReason::Rejected),
        Rejection::Expired => Some(ReinviteFailureReason::Expired),
        Rejection::AlreadyRegistered
        | Rejection::Reused
        | Rejection::CapacityReached
        | Rejection::AlreadyLinked => None,
    }
}

// UISF-34・THRT-25: 契約の拒否から当てた理由が、他の理由と同じ表示の面になる。
#[test]
fn uisf_34_store_rejections_map_into_reason_set() {
    let all = [
        Rejection::AlreadyRegistered,
        Rejection::AlreadyConsumed,
        Rejection::Expired,
        Rejection::Reused,
        Rejection::CapacityReached,
        Rejection::AlreadyLinked,
    ];
    let mapped: Vec<_> = all.into_iter().filter_map(from_store).collect();
    assert_eq!(mapped.len(), 2);
    let base = surface(ReinviteFailureReason::Missing.fold());
    for r in mapped {
        assert_eq!(surface(r.fold()), base);
    }
}

// UISF-34: UISF-4 と同じ種類の表示。全ての再招待の理由の鍵がログインの鍵と等しい。
// 画面の軸を足すかは未決で、本試験は今の型の形だけを確かめる。
#[test]
fn uisf_34_uses_same_key_as_login() {
    let login = LoginFailureReason::UnknownHandle.fold().message_key();
    for r in REINVITE_REASONS {
        assert_eq!(r.fold().message_key(), login);
    }
}

// UISF-34・THRT-25・SECR-11: Debug は全列挙子で固定の文字列と完全一致し、列挙子名を含まない。
// 落ちる変更: Debug を derive にする。
#[test]
fn uisf_34_reason_debug_is_fixed_for_all_variants() {
    for r in REINVITE_REASONS {
        for out in [format!("{r:?}"), format!("{r:#?}")] {
            assert_eq!(out, "ReinviteFailureReason");
            for name in NAMES {
                assert!(!out.contains(name));
            }
        }
    }
}

// UISF-34・SECR-23: 理由は欄を持たない。落ちる変更: 値・誤り文字列の欄の追加。
#[test]
fn uisf_34_reason_has_no_payload() {
    assert!(core::mem::size_of::<ReinviteFailureReason>() <= 1);
}

// 理由の名前が表示の面の文字列に現れない。
#[test]
fn uisf_34_reason_names_do_not_appear_in_surface() {
    for r in REINVITE_REASONS {
        let s = surface(r.fold());
        for field in [
            &s.failure_debug,
            &s.failure_debug_alt,
            &s.key_debug,
            &s.key_debug_alt,
        ] {
            for name in NAMES {
                assert!(!field.contains(name));
            }
        }
    }
}
