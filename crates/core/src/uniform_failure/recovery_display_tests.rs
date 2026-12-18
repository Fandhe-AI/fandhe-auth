//! UISF-32・UISF-33（本体に残る部分）・THRT-25・LIFE-24: 復旧の失敗の理由で、本体が外へ出す表示の面が分かれないことを確かめる。
//! 文言の本文・画面は組込み先の試験。復旧の鍵とログインの鍵が等しいことは要求しない（画面の軸は未決。決める人は利用者で、追跡は #5820）。
//! 上限到達後の表示を同じ型に含めるかは未決で、本試験はその判断を含まない。

use super::{FailureMessageKey, RecoveryFailureReason, UniformFailure};
use core::hash::{Hash, Hasher};
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};

const RECOVERY_REASONS: [RecoveryFailureReason; 3] = [
    RecoveryFailureReason::UnknownHandle,
    RecoveryFailureReason::CodeMalformed,
    RecoveryFailureReason::CodeRejected,
];

// 網羅の match。列挙子を足して配列を直し忘れるとコンパイルか試験が落ちる。
const fn index(r: RecoveryFailureReason) -> usize {
    match r {
        RecoveryFailureReason::UnknownHandle => 0,
        RecoveryFailureReason::CodeMalformed => 1,
        RecoveryFailureReason::CodeRejected => 2,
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

// UISF-32: 前提 = 全ての理由 / 期待 = 配列が全列挙子を含み、表示の面が 1 種類。
// 落ちる変更: fold が理由で割れる値を返す。
#[test]
fn uisf_32_all_reasons_fold_to_one_surface() {
    for (i, r) in RECOVERY_REASONS.iter().enumerate() {
        assert_eq!(index(*r), i);
    }
    assert_eq!(
        distinct(RECOVERY_REASONS.iter().map(|r| surface(r.fold()))),
        1
    );
}

// UISF-32 の 5 つの前提（試験の中だけの列挙）。
#[derive(Clone, Copy)]
enum Premise {
    RegisteredHandleWrongCode,
    UnregisteredHandle,
    WrongCode,
    MalformedCode,
    UsedCode,
}

// 本体が観測できる理由への当て方は試験の読み。本物の結線は #5820。
// 誤り・使用済みはストレージの契約が区別しない（THRT-25・LIFE-24）。
const fn reason_of(p: Premise) -> RecoveryFailureReason {
    match p {
        Premise::RegisteredHandleWrongCode | Premise::WrongCode | Premise::UsedCode => {
            RecoveryFailureReason::CodeRejected
        }
        Premise::UnregisteredHandle => RecoveryFailureReason::UnknownHandle,
        Premise::MalformedCode => RecoveryFailureReason::CodeMalformed,
    }
}

// UISF-32: 前提 = 5 つの送信の前提 / 期待 = 表示の面が 1 種類
#[test]
fn uisf_32_premises_yield_one_surface() {
    let premises = [
        Premise::RegisteredHandleWrongCode,
        Premise::UnregisteredHandle,
        Premise::WrongCode,
        Premise::MalformedCode,
        Premise::UsedCode,
    ];
    assert_eq!(
        distinct(premises.iter().map(|p| surface(reason_of(*p).fold()))),
        1
    );
}

// UISF-33（本体に残る部分）: 登録の有無だけが違う組が同じ面になる。上限到達後の表示そのものは確かめない（未決）。
#[test]
fn uisf_33_registration_status_does_not_split_surface() {
    use RecoveryFailureReason as R;
    for (a, b) in [
        (R::UnknownHandle, R::CodeRejected),
        (R::UnknownHandle, R::CodeMalformed),
    ] {
        assert_eq!(surface(a.fold()), surface(b.fold()));
    }
}

// UISF-32・THRT-25・SECR-11: Debug は全列挙子で固定の文字列と完全一致し、列挙子名を含まない。
// 落ちる変更: Debug を derive にする。
#[test]
fn uisf_32_reason_debug_is_fixed_for_all_variants() {
    for r in RECOVERY_REASONS {
        for out in [format!("{r:?}"), format!("{r:#?}")] {
            assert_eq!(out, "RecoveryFailureReason");
            for name in ["UnknownHandle", "CodeMalformed", "CodeRejected"] {
                assert!(!out.contains(name));
            }
        }
    }
}

// UISF-32・SECR-23: 理由は欄を持たない。落ちる変更: ハンドル・誤り文字列の欄の追加。
#[test]
fn uisf_32_reason_has_no_payload() {
    assert!(core::mem::size_of::<RecoveryFailureReason>() <= 1);
}

// 理由の値が表示の面の文字列に現れない。
#[test]
fn uisf_32_reason_names_do_not_appear_in_surface() {
    for r in RECOVERY_REASONS {
        let s = surface(r.fold());
        for field in [
            &s.failure_debug,
            &s.failure_debug_alt,
            &s.key_debug,
            &s.key_debug_alt,
        ] {
            for name in ["UnknownHandle", "CodeMalformed", "CodeRejected"] {
                assert!(!field.contains(name));
            }
        }
        assert!(!s.text.contains("Rejected"));
    }
}
