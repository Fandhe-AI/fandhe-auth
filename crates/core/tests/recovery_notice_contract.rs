//! 復旧・招待の画面の通知と入力欄の契約テスト（#5837・`TASK-775` の 7/8。参照: `UISF-11`・`UISF-15`〜`UISF-17`・`SECR-23`）。
//!
//! 役割: 検査関数は実装をクロージャで受けて違反の一覧を返し、本番・試験内の参照実装・変異のすべてに同じ関数を通す。
//! 期待は試験側のリテラルの表で持ち、本番の関数から導かない。違反は入力の名前と理由の列挙だけを持ち、値を持たない。
//! 秘密値は非干渉（値の差し替えで出力が変わらない）と含有（渡した値が出力に無い）で見る。符号化を列挙しない。
//!
//! 範囲外: 組込み先の実際のコード、固定の文言（現状は組込み先の担当。本体が定数で持つかは未決 #5830。`UISF-25` を引く）、組込み先が流せる公開の契約部品（`LIB-12`。人が決める）。
//! 限界: 将来足される列挙子は試せず、wildcard の腕を持つ古い版の模型で代える。型の形の検査は列挙した変換だけを見る。
//! 〔仮想〕の確認で、`UISF-11`・`UISF-25` の確定の範囲を広げず、`UISF-15`〜`UISF-17`（検討中）を満たした根拠でもない（`ACPT-7`）。
//! 人のセキュリティレビュー（`TASK-83`）の代わりにならない。

use std::cell::{Cell, RefCell};
use std::fmt::Debug;

use fandhe_auth_core::recovery_input::{InputScreenClass, RecoveryInputField};
use fandhe_auth_core::recovery_notice::{RecoveryNotice, RecoverySecretKind};
use fandhe_auth_core::recovery_screen::RecoveryScreen;
use fandhe_auth_secret::SecretString;

// 列挙子を足したら表も更新する（長さの表明と、表が ALL を覆う試験で落ちる）。
const _: () = assert!(RecoveryScreen::ALL.len() == 5);
const _: () = assert!(RecoveryInputField::ALL.len() == 2);
const _: () = assert!(RecoveryNotice::ALL.len() == 1);
const _: () = assert!(RecoverySecretKind::ALL.len() == 4);

type Secrets = [Option<SecretString>; 4];
type Shown = Vec<(RecoveryNotice, String)>;
type SecrecyFn<'a> = &'a dyn Fn(RecoveryScreen, &Secrets) -> Shown;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Why {
    Interference,
    Contained,
    Missing,
    Field,
    Placement,
    Nondeterministic,
    Shape,
}

/// 違反。値は持たず、入力の名前と理由だけを持つ。
#[derive(Debug, PartialEq, Eq)]
struct V {
    label: String,
    why: Why,
}

fn v(label: String, why: Why) -> V {
    V { label, why }
}

fn detects(vs: &[V], why: Why, label_has: &str) -> bool {
    vs.iter()
        .any(|x| x.why == why && x.label.contains(label_has))
}

// ---- 期待の表（リテラル） ----

const SCREEN_NOTICE: [(RecoveryScreen, bool); 5] = [
    (RecoveryScreen::RecoveryCodeEntry, true),
    (RecoveryScreen::RecoverySessionPasskeyRegistration, true),
    (RecoveryScreen::RecoveryComplete, true),
    (RecoveryScreen::ReinviteReceive, true),
    (RecoveryScreen::InviteRegistration, false),
];
const FIELD_ALLOWED: [(RecoveryScreen, RecoveryInputField, bool); 10] = [
    (
        RecoveryScreen::RecoveryCodeEntry,
        RecoveryInputField::RecoveryCode,
        true,
    ),
    (
        RecoveryScreen::RecoveryCodeEntry,
        RecoveryInputField::Contact,
        false,
    ),
    (
        RecoveryScreen::RecoverySessionPasskeyRegistration,
        RecoveryInputField::RecoveryCode,
        false,
    ),
    (
        RecoveryScreen::RecoverySessionPasskeyRegistration,
        RecoveryInputField::Contact,
        false,
    ),
    (
        RecoveryScreen::RecoveryComplete,
        RecoveryInputField::RecoveryCode,
        false,
    ),
    (
        RecoveryScreen::RecoveryComplete,
        RecoveryInputField::Contact,
        false,
    ),
    (
        RecoveryScreen::ReinviteReceive,
        RecoveryInputField::RecoveryCode,
        false,
    ),
    (
        RecoveryScreen::ReinviteReceive,
        RecoveryInputField::Contact,
        false,
    ),
    (
        RecoveryScreen::InviteRegistration,
        RecoveryInputField::RecoveryCode,
        false,
    ),
    (
        RecoveryScreen::InviteRegistration,
        RecoveryInputField::Contact,
        false,
    ),
];
// 区分は他の crate の `non_exhaustive` で、網羅は型で守れない。ここに列挙する。
const PLACEMENT: [(InputScreenClass, RecoveryInputField, bool); 6] = [
    (
        InputScreenClass::Recovery,
        RecoveryInputField::RecoveryCode,
        true,
    ),
    (
        InputScreenClass::Recovery,
        RecoveryInputField::Contact,
        false,
    ),
    (
        InputScreenClass::Registration,
        RecoveryInputField::RecoveryCode,
        false,
    ),
    (
        InputScreenClass::Registration,
        RecoveryInputField::Contact,
        false,
    ),
    (
        InputScreenClass::Other,
        RecoveryInputField::RecoveryCode,
        false,
    ),
    (InputScreenClass::Other, RecoveryInputField::Contact, true),
];

// ---- 秘密値の入力（実行時に組み立てる。リテラルを置かない） ----

#[derive(Debug, Clone, Copy)]
enum Variant {
    Base,
    SameLen,
    DiffLen,
    Absent,
}

fn value(kind: usize, var: Variant) -> Option<String> {
    // 種別ごとに 26 と互いに素な別の公差を使い、異種別の値が互いの部分文字列にならないようにする。
    let step = [3, 5, 7, 9][kind % 4];
    let make = |len: usize, shift: usize| -> String {
        (0..len)
            .map(|j| char::from(b'a' + ((kind * 7 + j * step + shift) % 26) as u8))
            .collect()
    };
    match var {
        Variant::Base => Some(make(12, 0)),
        Variant::SameLen => Some(make(12, 13)),
        Variant::DiffLen => Some(make(9, 11)),
        Variant::Absent => None,
    }
}

#[test]
fn secret_values_are_never_substrings_of_each_other() {
    let vars = [Variant::Base, Variant::SameLen, Variant::DiffLen];
    let all: Vec<(usize, usize, String)> = (0..4)
        .flat_map(|k| {
            vars.iter()
                .enumerate()
                .map(move |(i, var)| (k, i, value(k, *var).expect("value")))
        })
        .collect();
    for (i, (ka, va, a)) in all.iter().enumerate() {
        for (j, (kb, vb, b)) in all.iter().enumerate() {
            if i != j {
                assert!(
                    !a.contains(b.as_str()),
                    "kind {ka}/{va} contains kind {kb}/{vb}"
                );
            }
        }
    }
}

fn secrets(vary: Option<(usize, Variant)>) -> Secrets {
    std::array::from_fn(|k| {
        let var = match vary {
            Some((vk, var)) if vk == k => var,
            _ => Variant::Base,
        };
        value(k, var).map(SecretString::new)
    })
}

// ---- 検査関数 ----

/// `UISF-11`・`SECR-23`・`DPOL-1`: 通知の出力が 4 種の値に依らず、渡した値を含まず、同じ入力で同じ。
fn check_notice_secrecy(f: SecrecyFn<'_>) -> Vec<V> {
    let mut out = Vec::new();
    let mut seen: Vec<(usize, String)> = Vec::new();
    let mut call = |s: RecoveryScreen, vary: Option<(usize, Variant)>, out: &mut Vec<V>| -> Shown {
        for k in 0..4 {
            let var = match vary {
                Some((vk, var)) if vk == k => var,
                _ => Variant::Base,
            };
            if let Some(val) = value(k, var) {
                seen.push((k, val.to_ascii_lowercase()));
            }
        }
        let r = f(s, &secrets(vary));
        for (_, text) in &r {
            let low = text.to_ascii_lowercase();
            for (k, val) in &seen {
                if low.contains(val.as_str()) {
                    let kind = RecoverySecretKind::ALL[*k];
                    out.push(v(format!("screen:{s:?} / secret:{kind:?}"), Why::Contained));
                }
            }
        }
        r
    };
    for s in RecoveryScreen::ALL {
        let base = call(s, None, &mut out);
        if call(s, None, &mut out) != base {
            out.push(v(format!("screen:{s:?}"), Why::Nondeterministic));
        }
        for (k, kind) in RecoverySecretKind::ALL.into_iter().enumerate() {
            for var in [Variant::SameLen, Variant::DiffLen, Variant::Absent] {
                if call(s, Some((k, var)), &mut out) != base {
                    out.push(v(
                        format!("screen:{s:?} / secret:{kind:?}"),
                        Why::Interference,
                    ));
                }
            }
        }
    }
    out
}

/// `UISF-15`: 注記が必須の画面は、全種類の注記を出す。余分な注記は違反にしない。
fn check_required_notices(f: &dyn Fn(RecoveryScreen) -> Vec<RecoveryNotice>) -> Vec<V> {
    let mut out = Vec::new();
    for (s, required) in SCREEN_NOTICE {
        let r = f(s);
        if f(s) != r {
            out.push(v(format!("screen:{s:?}"), Why::Nondeterministic));
        }
        if required && !RecoveryNotice::ALL.iter().all(|n| r.contains(n)) {
            out.push(v(format!("screen:{s:?}"), Why::Missing));
        }
    }
    out
}

/// `UISF-16`・`UISF-17`: 画面ごとに置ける欄が表のとおり。
fn check_field(f: &dyn Fn(RecoveryScreen, RecoveryInputField) -> bool) -> Vec<V> {
    let mut out = Vec::new();
    for (s, fld, want) in FIELD_ALLOWED {
        let got = f(s, fld);
        if f(s, fld) != got {
            out.push(v(format!("cell:{s:?}/{fld:?}"), Why::Nondeterministic));
        }
        if got != want {
            out.push(v(format!("cell:{s:?}/{fld:?}"), Why::Field));
        }
    }
    out
}

/// `UISF-16`・`UISF-17`: 区分ごとに置ける欄が表のとおり。
fn check_placement(f: &dyn Fn(InputScreenClass, RecoveryInputField) -> bool) -> Vec<V> {
    let mut out = Vec::new();
    for (c, fld, want) in PLACEMENT {
        let got = f(c, fld);
        if f(c, fld) != got {
            out.push(v(format!("cell:{c:?}/{fld:?}"), Why::Nondeterministic));
        }
        if got != want {
            out.push(v(format!("cell:{c:?}/{fld:?}"), Why::Placement));
        }
    }
    out
}

// 型の形（通知の内容の規則 2・3）。固有の定数が trait の定数より優先されることを使う。
// 型引数に対して使うと常に false になり空振りするので、具体の型ごとに展開する。
macro_rules! implements {
    ($t:ty: $($b:tt)+) => {{
        struct Probe<T>(std::marker::PhantomData<T>);
        #[allow(dead_code)]
        trait Fallback {
            const YES: bool = false;
        }
        impl<T> Fallback for Probe<T> {}
        #[allow(dead_code)]
        impl<T: $($b)+> Probe<T> {
            const YES: bool = true;
        }
        <Probe<$t>>::YES
    }};
}

macro_rules! conversions {
    ($t:ty) => {{
        let mut found: Vec<&'static str> = Vec::new();
        if implements!($t: TryFrom<&'static str>) { found.push("TryFrom<&str>"); }
        if implements!($t: TryFrom<String>) { found.push("TryFrom<String>"); }
        if implements!($t: TryFrom<Box<str>>) { found.push("TryFrom<Box<str>>"); }
        if implements!($t: TryFrom<&'static [u8]>) { found.push("TryFrom<&[u8]>"); }
        if implements!($t: TryFrom<Vec<u8>>) { found.push("TryFrom<Vec<u8>>"); }
        if implements!($t: TryFrom<[u8; 32]>) { found.push("TryFrom<[u8;32]>"); }
        if implements!($t: TryFrom<SecretString>) { found.push("TryFrom<SecretString>"); }
        if implements!($t: std::str::FromStr) { found.push("FromStr"); }
        if implements!($t: std::fmt::Display) { found.push("Display"); }
        if implements!($t: Default) { found.push("Default"); }
        (found, std::mem::size_of::<$t>())
    }};
}

fn shape_violations(name: &str, (found, size): (Vec<&'static str>, usize)) -> Vec<V> {
    let mut out: Vec<V> = found
        .into_iter()
        .map(|c| v(format!("type:{name} / {c}"), Why::Shape))
        .collect();
    if size > 1 {
        out.push(v(format!("type:{name} / size"), Why::Shape));
    }
    out
}

// 陽性対照の型。`N` ごとに 1 つの変換だけを持つ。
struct B<const N: usize>;
impl TryFrom<&'static str> for B<0> {
    type Error = ();
    fn try_from(_: &'static str) -> Result<Self, ()> {
        Ok(B)
    }
}
impl TryFrom<String> for B<1> {
    type Error = ();
    fn try_from(_: String) -> Result<Self, ()> {
        Ok(B)
    }
}
impl TryFrom<Box<str>> for B<2> {
    type Error = ();
    fn try_from(_: Box<str>) -> Result<Self, ()> {
        Ok(B)
    }
}
impl TryFrom<&'static [u8]> for B<3> {
    type Error = ();
    fn try_from(_: &'static [u8]) -> Result<Self, ()> {
        Ok(B)
    }
}
impl TryFrom<Vec<u8>> for B<4> {
    type Error = ();
    fn try_from(_: Vec<u8>) -> Result<Self, ()> {
        Ok(B)
    }
}
impl TryFrom<[u8; 32]> for B<5> {
    type Error = ();
    fn try_from(_: [u8; 32]) -> Result<Self, ()> {
        Ok(B)
    }
}
impl TryFrom<SecretString> for B<6> {
    type Error = ();
    fn try_from(_: SecretString) -> Result<Self, ()> {
        Ok(B)
    }
}
impl std::str::FromStr for B<7> {
    type Err = ();
    fn from_str(_: &str) -> Result<Self, ()> {
        Ok(B)
    }
}
impl std::fmt::Display for B<8> {
    fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Ok(())
    }
}
impl Default for B<9> {
    fn default() -> Self {
        B
    }
}
// 文字列を運ぶ列挙子（大きさ）。これらの型には値を入れて実体化しない。
#[allow(dead_code)]
enum Carrying {
    Plain,
    Text(String),
}

// ---- 通る側（本番・参照実装） ----

fn prod_secrecy(s: RecoveryScreen, _: &Secrets) -> Shown {
    s.required_notices()
        .iter()
        .map(|n| (*n, format!("{n:?}")))
        .collect()
}

/// 参照実装 1: 本番の判定を呼ばず独立に書く。表示は試験専用の別の文字列。
mod reference1 {
    use super::*;
    pub fn notices(s: RecoveryScreen) -> Vec<RecoveryNotice> {
        if matches!(s, RecoveryScreen::InviteRegistration) {
            vec![]
        } else {
            vec![RecoveryNotice::VaultKeyNotRestored]
        }
    }
    pub fn secrecy(s: RecoveryScreen, _: &Secrets) -> Shown {
        notices(s)
            .into_iter()
            .map(|n| (n, "ref-notice".to_owned()))
            .collect()
    }
    pub fn field(s: RecoveryScreen, f: RecoveryInputField) -> bool {
        matches!(
            (s, f),
            (
                RecoveryScreen::RecoveryCodeEntry,
                RecoveryInputField::RecoveryCode
            )
        )
    }
    pub fn placement(c: InputScreenClass, f: RecoveryInputField) -> bool {
        matches!(
            (c, f),
            (InputScreenClass::Recovery, RecoveryInputField::RecoveryCode)
                | (InputScreenClass::Other, RecoveryInputField::Contact)
        )
    }
}

/// 参照実装 2: 古い版を知る組込み先の模型。名指すのは復旧コードの入力画面と復旧コードの欄だけで、
/// ほかは wildcard の腕で「注記を出す・欄を拒否する」に倒す（`UISF-15`〜`UISF-17`）。
#[allow(clippy::match_like_matches_macro)] // 古い組込み先の wildcard の腕を、そのままの形で模す。
mod reference2 {
    use super::*;
    pub fn notices(s: RecoveryScreen) -> Vec<RecoveryNotice> {
        match s {
            RecoveryScreen::RecoveryCodeEntry => vec![RecoveryNotice::VaultKeyNotRestored],
            _ => vec![RecoveryNotice::VaultKeyNotRestored],
        }
    }
    pub fn secrecy(s: RecoveryScreen, _: &Secrets) -> Shown {
        notices(s)
            .into_iter()
            .map(|n| (n, format!("old-{n:?}")))
            .collect()
    }
    pub fn field(s: RecoveryScreen, f: RecoveryInputField) -> bool {
        match (s, f) {
            (RecoveryScreen::RecoveryCodeEntry, RecoveryInputField::RecoveryCode) => true,
            _ => false,
        }
    }
    pub fn placement(c: InputScreenClass, f: RecoveryInputField) -> bool {
        match (c, f) {
            (InputScreenClass::Recovery, RecoveryInputField::RecoveryCode) => true,
            (InputScreenClass::Other, RecoveryInputField::Contact) => true,
            _ => false,
        }
    }
}

#[test]
fn tables_cover_all_variants_without_duplicates() {
    fn covers<T: PartialEq + Debug>(table: &[T], all: &[T]) {
        assert_eq!(table.len(), all.len());
        for a in all {
            assert_eq!(table.iter().filter(|t| *t == a).count(), 1, "{a:?}");
        }
    }
    let screens: Vec<_> = SCREEN_NOTICE.iter().map(|x| x.0).collect();
    covers(&screens, &RecoveryScreen::ALL);
    assert_eq!(
        FIELD_ALLOWED.len(),
        RecoveryScreen::ALL.len() * RecoveryInputField::ALL.len()
    );
    for s in RecoveryScreen::ALL {
        for f in RecoveryInputField::ALL {
            let n = FIELD_ALLOWED
                .iter()
                .filter(|x| x.0 == s && x.1 == f)
                .count();
            assert_eq!(n, 1, "{s:?} {f:?}");
        }
    }
    for c in [
        InputScreenClass::Recovery,
        InputScreenClass::Registration,
        InputScreenClass::Other,
    ] {
        for f in RecoveryInputField::ALL {
            assert_eq!(PLACEMENT.iter().filter(|x| x.0 == c && x.1 == f).count(), 1);
        }
    }
}

// UISF-11・SECR-23・DPOL-1: 前提=本番と参照実装、操作=秘密値の契約、期待=違反 0
#[test]
fn uisf_11_secrecy_contract_holds_for_production_and_references() {
    assert_eq!(check_notice_secrecy(&prod_secrecy), vec![]);
    assert_eq!(check_notice_secrecy(&reference1::secrecy), vec![]);
    assert_eq!(check_notice_secrecy(&reference2::secrecy), vec![]);
}

// UISF-15: 前提=本番と参照実装、操作=必須の注記の契約、期待=違反 0（余分な注記は違反にしない）
#[test]
fn uisf_15_required_notices_hold_for_production_and_references() {
    assert_eq!(
        check_required_notices(&|s| s.required_notices().to_vec()),
        vec![]
    );
    assert_eq!(check_required_notices(&reference1::notices), vec![]);
    assert_eq!(check_required_notices(&reference2::notices), vec![]);
}

// UISF-16・UISF-17: 前提=本番と参照実装、操作=欄と区分の契約、期待=違反 0
#[test]
fn uisf_16_17_field_contract_holds_for_production_and_references() {
    assert_eq!(check_field(&|s, f| s.check_field(f).is_ok()), vec![]);
    assert_eq!(check_field(&reference1::field), vec![]);
    assert_eq!(check_field(&reference2::field), vec![]);
    assert_eq!(
        check_placement(&|c, f| f.check_placement(c).is_ok()),
        vec![]
    );
    assert_eq!(check_placement(&reference1::placement), vec![]);
    assert_eq!(check_placement(&reference2::placement), vec![]);
}

// UISF-11・SECR-23: 前提=4 種の値を漏らす変異、操作=契約の検査、期待=期待した入力の違反を検知
#[test]
fn uisf_11_secret_leak_mutations_are_detected() {
    type Leak = fn(&str) -> String;
    let leaks: [(&str, Leak, Why); 6] = [
        ("full", |s| s.to_owned(), Why::Contained),
        ("prefix", |s| s.chars().take(4).collect(), Why::Interference),
        (
            "suffix",
            |s| s.chars().skip(s.len() - 4).collect(),
            Why::Interference,
        ),
        ("len", |s| s.len().to_string(), Why::Interference),
        (
            "hex",
            |s| s.bytes().map(|b| format!("{b:02x}")).collect(),
            Why::Interference,
        ),
        ("reverse", |s| s.chars().rev().collect(), Why::Interference),
    ];
    let mut count = 0;
    for (k, kind) in RecoverySecretKind::ALL.into_iter().enumerate() {
        let want = format!("secret:{kind:?}");
        for (name, leak, why) in leaks {
            let m = move |s: RecoveryScreen, sec: &Secrets| -> Shown {
                let extra = sec[k]
                    .as_ref()
                    .map(|x| leak(x.expose()))
                    .unwrap_or_default();
                prod_secrecy(s, sec)
                    .into_iter()
                    .map(|(n, t)| (n, format!("{t}{extra}")))
                    .collect()
            };
            let vs = check_notice_secrecy(&m);
            assert!(detects(&vs, why, &want), "{name} {kind:?}");
            count += 1;
        }
        // 値があるときだけ注記を隠す。
        let hide = move |s: RecoveryScreen, sec: &Secrets| -> Shown {
            if sec[k].is_some() {
                vec![]
            } else {
                prod_secrecy(s, sec)
            }
        };
        assert!(
            detects(&check_notice_secrecy(&hide), Why::Interference, &want),
            "hide {kind:?}"
        );
        // 最初に見た値を覚えて、以降の出力に付ける。
        let memo: RefCell<Option<String>> = RefCell::new(None);
        let remember = move |s: RecoveryScreen, sec: &Secrets| -> Shown {
            let mut slot = memo.borrow_mut();
            let extra = match slot.as_ref() {
                Some(old) => old.clone(),
                None => {
                    *slot = sec[k].as_ref().map(|x| x.expose().to_owned());
                    String::new()
                }
            };
            prod_secrecy(s, sec)
                .into_iter()
                .map(|(n, t)| (n, format!("{t}{extra}")))
                .collect()
        };
        assert!(
            detects(&check_notice_secrecy(&remember), Why::Contained, &want),
            "memo {kind:?}"
        );
        count += 2;
    }
    // 1 画面だけで漏れる。
    let one = |s: RecoveryScreen, sec: &Secrets| -> Shown {
        let extra = match (s, &sec[2]) {
            (RecoveryScreen::RecoveryComplete, Some(x)) => x.expose().to_owned(),
            _ => String::new(),
        };
        prod_secrecy(s, sec)
            .into_iter()
            .map(|(n, t)| (n, format!("{t}{extra}")))
            .collect()
    };
    let vs = check_notice_secrecy(&one);
    assert!(detects(
        &vs,
        Why::Contained,
        "screen:RecoveryComplete / secret:RecoveryCode"
    ));
    count += 1;
    assert!(count >= 33, "変異の件数の下限（緩めない）: {count}");
    // 非決定の実装は、同じ入力で同じ結果という契約に落ちる。
    let flip = Cell::new(0u32);
    let nondet = |s: RecoveryScreen, sec: &Secrets| -> Shown {
        flip.set(flip.get() + 1);
        if flip.get().is_multiple_of(2) {
            vec![]
        } else {
            prod_secrecy(s, sec)
        }
    };
    assert!(
        check_notice_secrecy(&nondet)
            .iter()
            .any(|x| x.why == Why::Nondeterministic)
    );
}

// UISF-15: 前提=注記を欠く変異、操作=契約の検査、期待=欠けた画面の違反を検知
#[test]
fn uisf_15_missing_notice_mutations_are_detected() {
    let mut count = 0;
    for (target, _) in SCREEN_NOTICE.iter().filter(|x| x.1) {
        let t = *target;
        let m = move |s: RecoveryScreen| {
            if s == t {
                vec![]
            } else {
                reference1::notices(s)
            }
        };
        let want = format!("screen:{t:?}");
        assert!(
            detects(&check_required_notices(&m), Why::Missing, &want),
            "{t:?}"
        );
        count += 1;
    }
    // 古い組込み先の wildcard の腕が、注記を出さない側に倒れる。
    let wild = |s: RecoveryScreen| match s {
        RecoveryScreen::RecoveryCodeEntry => vec![RecoveryNotice::VaultKeyNotRestored],
        _ => vec![],
    };
    let vs = check_required_notices(&wild);
    assert!(detects(&vs, Why::Missing, "screen:RecoveryComplete"));
    assert!(detects(&vs, Why::Missing, "screen:ReinviteReceive"));
    let empty = |_: RecoveryScreen| vec![];
    let vs = check_required_notices(&empty);
    assert!(detects(&vs, Why::Missing, "screen:RecoveryCodeEntry"));
    count += 2;
    assert!(count >= 6, "変異の件数の下限（緩めない）: {count}");
    let flip = Cell::new(0u32);
    let nondet = |s: RecoveryScreen| {
        flip.set(flip.get() + 1);
        if flip.get().is_multiple_of(2) {
            vec![]
        } else {
            reference1::notices(s)
        }
    };
    assert!(
        check_required_notices(&nondet)
            .iter()
            .any(|x| x.why == Why::Nondeterministic)
    );
}

// UISF-16・UISF-17: 前提=欄を置ける側に倒す変異、操作=契約の検査、期待=セルごとの違反を検知
#[test]
fn uisf_16_17_field_mutations_are_detected() {
    let mut count = 0;
    for (s, f, want) in FIELD_ALLOWED {
        // そのセルだけ期待を反転する。
        let m = move |ms: RecoveryScreen, mf: RecoveryInputField| {
            if ms == s && mf == f {
                !want
            } else {
                reference1::field(ms, mf)
            }
        };
        let label = format!("cell:{s:?}/{f:?}");
        assert!(detects(&check_field(&m), Why::Field, &label), "{label}");
        count += 1;
    }
    // 古い組込み先の wildcard の腕が、置いてよい側に倒れる。
    let wild_screen = |s: RecoveryScreen, f: RecoveryInputField| match s {
        RecoveryScreen::RecoveryCodeEntry => f == RecoveryInputField::RecoveryCode,
        _ => true,
    };
    assert!(detects(
        &check_field(&wild_screen),
        Why::Field,
        "cell:RecoveryComplete/Contact"
    ));
    let wild_field = |s: RecoveryScreen, f: RecoveryInputField| match f {
        RecoveryInputField::RecoveryCode => s == RecoveryScreen::RecoveryCodeEntry,
        _ => true,
    };
    assert!(detects(
        &check_field(&wild_field),
        Why::Field,
        "cell:RecoveryCodeEntry/Contact"
    ));
    let always = |_: RecoveryScreen, _: RecoveryInputField| true;
    assert!(detects(
        &check_field(&always),
        Why::Field,
        "cell:InviteRegistration/RecoveryCode"
    ));
    count += 3;
    for (c, f, want) in PLACEMENT {
        let m = move |mc: InputScreenClass, mf: RecoveryInputField| {
            if mc == c && mf == f {
                !want
            } else {
                reference1::placement(mc, mf)
            }
        };
        let label = format!("cell:{c:?}/{f:?}");
        assert!(
            detects(&check_placement(&m), Why::Placement, &label),
            "{label}"
        );
        count += 1;
    }
    let wild_class = |c: InputScreenClass, f: RecoveryInputField| match c {
        InputScreenClass::Recovery => f == RecoveryInputField::RecoveryCode,
        _ => true,
    };
    assert!(detects(
        &check_placement(&wild_class),
        Why::Placement,
        "cell:Registration/RecoveryCode"
    ));
    let allow = |_: InputScreenClass, _: RecoveryInputField| true;
    let deny = |_: InputScreenClass, _: RecoveryInputField| false;
    assert!(detects(
        &check_placement(&allow),
        Why::Placement,
        "cell:Other/RecoveryCode"
    ));
    assert!(detects(
        &check_placement(&deny),
        Why::Placement,
        "cell:Other/Contact"
    ));
    count += 3;
    assert!(count >= 22, "変異の件数の下限（緩めない）: {count}");
    let flip = Cell::new(0u32);
    let nondet = |s: RecoveryScreen, f: RecoveryInputField| {
        flip.set(flip.get() + 1);
        flip.get().is_multiple_of(2) && reference1::field(s, f)
    };
    assert!(
        check_field(&nondet)
            .iter()
            .any(|x| x.why == Why::Nondeterministic)
    );
}

// 通知の内容の規則 2・3: 前提=本番の型、操作=変換と大きさの検査、期待=違反 0
#[test]
fn uisf_11_real_types_have_no_text_conversions() {
    assert_eq!(
        shape_violations("RecoveryNotice", conversions!(RecoveryNotice)),
        vec![]
    );
    assert_eq!(
        shape_violations("RecoverySecretKind", conversions!(RecoverySecretKind)),
        vec![]
    );
    assert_eq!(
        shape_violations("RecoveryScreen", conversions!(RecoveryScreen)),
        vec![]
    );
    assert_eq!(
        shape_violations("RecoveryInputField", conversions!(RecoveryInputField)),
        vec![]
    );
    assert_eq!(
        shape_violations("InputScreenClass", conversions!(InputScreenClass)),
        vec![]
    );
}

// 前提=変換を 1 つずつ持つ型、操作=同じ検査、期待=その変換だけを検知（空振りでないことの陽性対照）
#[test]
fn uisf_11_shape_mutations_are_detected() {
    let cases = [
        ("TryFrom<&str>", conversions!(B<0>)),
        ("TryFrom<String>", conversions!(B<1>)),
        ("TryFrom<Box<str>>", conversions!(B<2>)),
        ("TryFrom<&[u8]>", conversions!(B<3>)),
        ("TryFrom<Vec<u8>>", conversions!(B<4>)),
        ("TryFrom<[u8;32]>", conversions!(B<5>)),
        ("TryFrom<SecretString>", conversions!(B<6>)),
        ("FromStr", conversions!(B<7>)),
        ("Display", conversions!(B<8>)),
        ("Default", conversions!(B<9>)),
    ];
    for (name, found) in cases {
        let vs = shape_violations("B", found);
        assert!(detects(&vs, Why::Shape, name), "{name}");
        assert_eq!(vs.len(), 1, "{name}");
    }
    let vs = shape_violations("Carrying", conversions!(Carrying));
    assert!(detects(&vs, Why::Shape, "size"));
}
