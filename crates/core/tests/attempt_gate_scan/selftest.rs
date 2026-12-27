//! 走査の自己試験。合成の違反・違反でない形を本番の解析結果に足し、実物の変異も掛ける（文字列の上だけ）。

use super::{Unit, crates_dir, judge, real, unit};

/// 合成のファイルを 1 つ足したときの違反。
pub(super) fn added(path: &str, src: &str) -> Vec<String> {
    let extra = unit(path, src).expect("合成例");
    let mut all: Vec<&Unit> = real().iter().collect();
    all.push(&extra);
    judge(&all).bad
}

/// 実物の 1 ファイルを書き換えたときの違反。置換が当たらなければ落とす。
pub(super) fn mutated(path: &str, from: &str, to: &str) -> Vec<String> {
    let src = std::fs::read_to_string(crates_dir().join(path)).expect("実物");
    assert!(src.contains(from), "置換が当たらない {from}");
    let changed = unit(path, &src.replacen(from, to, 1)).expect("変異");
    let all: Vec<&Unit> = real()
        .iter()
        .map(|u| if u.path == path { &changed } else { u })
        .collect();
    judge(&all).bad
}

pub(super) fn expect(src: &str, rule: &str) {
    let bad = added("zz-new/src/lib.rs", src);
    assert!(
        bad.iter().any(|b| b.starts_with(rule)),
        "{rule} が出ない: {src} {bad:?}"
    );
}

#[test]
fn host26_scan_detects_verifiers_without_the_gate() {
    for src in [
        "pub fn verify_x(code: &PresentedRecoveryCode) -> bool {}",
        "pub async fn verify_x(code: &str) -> bool {}",
        "pub trait T { fn redeem_x(&self, v: AuthCodeValue); }",
        "pub fn take(v: SecretString) {}",
        "pub struct Wrap { inner: UserCodeHmac } pub fn take(v: &Wrap) {}",
        "pub struct Outer(Wrap); pub struct Wrap(PresentedRefresh); pub fn take(v: Outer) {}",
        "pub fn take<T: Into<SecretString>>(v: T) {}",
        "pub fn take<T>(v: T) where T: AsRef<SecretString> {}",
        "impl PresentedRefresh { pub fn matches(&self, other: &[u8]) -> bool {} }",
        "pub fn try_verify_x(v: &[u8]) {}",
        "impl S { pub fn new(c: &PresentedRecoveryCode, stored: &[u8]) -> Option<Self> {} }",
        "impl S { pub fn new(c: &PresentedRecoveryCode) -> Result<Self, ()> {} }",
        "impl S { pub async fn new(c: &PresentedRecoveryCode) -> Self {} }",
        // 口の名前に似た型・型引数の名前・戻り値の口は、口を取ると読まない。
        "pub fn verify_x<G: MyAttemptGate>(g: &G) {}",
        "pub fn verify_x<AttemptGate>(g: AttemptGate) {}",
        "pub fn verify_x<'a, AttemptGate>(g: &'a dyn AttemptGate) {}",
        "pub fn verify_x<T: Into<Vec<u8>>, AttemptGate>(g: &dyn AttemptGate) {}",
        "pub fn verify_x<const N: usize, AttemptGate>(g: [&dyn AttemptGate; N]) {}",
        "pub fn verify_x<const N: usize = { 1 }, AttemptGate>(g: &dyn AttemptGate) {}",
        "pub fn verify_x<T, #[a] AttemptGate>(g: T) where T: AttemptGate {}",
        "impl<T, AttemptGate> S<T> { pub fn verify_x(g: &dyn AttemptGate) {} }",
        "pub trait V<T, AttemptGate> { fn verify_x(g: &dyn AttemptGate); }",
        "pub fn verify_x() -> Box<dyn AttemptGate> {}",
        // `self` で受ける形は、動詞でない名前でも候補にする。
        "impl PresentedRecoveryCode { pub fn equals(&self, stored: &[u8]) -> bool {} }",
        "impl PresentedRefresh { pub fn is_same(self, stored: &[u8]) -> bool {} }",
        "impl PresentedRefresh { pub fn value<'a>(&'a mut self) -> &'a str {} }",
        "impl SecretString { pub fn same(mut self: Box<Self>) -> bool {} }",
        // `where` の中の丸括弧を欄の開始と読まない。
        "pub struct S<F> where F: Fn(u8) { c: PresentedRefresh, f: F } pub fn take(v: S<u8>) {}",
    ] {
        expect(src, "G1");
    }
}

#[test]
fn host26_scan_reads_where_and_bounds_of_the_enclosing_item() {
    for src in [
        // `where` の中と型の中の `for<..>` を、trait の実装の `for` と読まない。
        "impl<F> PresentedRefresh where F: for<'a> Fn(&'a u8) { pub fn same(&self) -> bool {} }",
        "impl PresentedRefresh<for<'a> fn(&'a u8)> { pub fn same(&self) -> bool {} }",
        // 囲みの型引数・`where`・指す型の型引数。
        "impl<T: Into<PresentedRefresh>> S<T> { pub fn take(v: T) {} }",
        "impl<T> S<T> where T: AsRef<SecretString> { pub fn take(v: T) {} }",
        "impl S<PresentedRefresh> { pub fn same(&self) -> bool {} }",
        "pub trait T<V: Into<PresentedRefresh>> { fn take(v: V); }",
        "pub struct S<T = PresentedRefresh>(T); pub fn take(v: S) {}",
        // 非公開の型を挟む形。
        "pub struct Outer(Inner); struct Inner(PresentedRefresh); pub fn take(v: Outer) {}",
        // マクロの定義の中の可視性の変数と、繰り返しの後ろの `impl`。
        "macro_rules! m { ($vis:vis) => { $vis fn verify_x() {} }; }",
        "macro_rules! m { ($(#[$m:meta])*) => { $(#[$m])* impl PresentedRefresh { pub fn same(&self) {} } }; }",
        "pub fn _verify_x() {}",
    ] {
        expect(src, "G1");
    }
    for src in [
        "impl<T: Into<AttemptDecision>> From<T> for S {}",
        "impl<T> From<T> for S where T: Into<AttemptDecision> {}",
        "impl<T: From<AttemptDecision>> S<T> { pub fn ask() -> T {} }",
        "pub struct S<T = AttemptDecision>(T);",
    ] {
        expect(src, "G2");
    }
    for src in [
        "impl<T: Into<InviteValueChecked>> From<T> for Ticket {}",
        "impl S<InviteStartAccepted> { pub fn into_ticket(self) -> Ticket {} }",
        "pub trait T: Into<InviteValueChecked> {}",
        "pub struct S<T = InviteValueChecked>(T);",
    ] {
        expect(src, "G3");
    }
}

#[test]
fn host26_scan_reads_raw_identifiers_as_names() {
    for src in [
        "pub struct S { pub r#type: u8, r#fn: u8, r#use: u8 } pub fn verify_x() {}",
        "pub struct S { r#impl: u8, c: PresentedRefresh } pub fn take(v: S) {}",
        "pub fn r#match(v: &[u8]) {}",
        "pub fn r#verify_x() {}",
        "pub fn take(v: r#PresentedRefresh) {}",
        "impl r#type { pub fn same(&self, v: PresentedRefresh) {} }",
    ] {
        expect(src, "G1");
    }
}

#[test]
fn host26_scan_counts_aliases_of_presented_secrets() {
    for src in [
        "pub type Code = PresentedRefresh; pub fn take(v: Code) {}",
        "type Code = PresentedRefresh; pub fn take(v: &Code) {}",
        "use a::PresentedRefresh as Code; pub fn take(v: Code) {}",
        "use a::{b, c::{self as d, PresentedRefresh as Code}}; pub fn take(v: Code) {}",
        "use a::SecretString as Raw; pub fn take(v: Raw) {}",
        "pub type Raw = Option<SecretString>; pub fn take(v: Raw) {}",
        "use a::PresentedRefresh as A1; type B1 = A1; use self::B1 as C1; pub fn take(v: C1) {}",
        "use a::PresentedRefresh as Code; pub struct W { c: Code } pub fn take(v: W) {}",
        "pub struct W(PresentedRefresh); pub type V = W; pub fn take(v: V) {}",
        "use a::PresentedRefresh as Code; impl Code { pub fn same(&self) -> bool {} }",
    ] {
        expect(src, "G1");
    }
}

#[test]
fn host26_scan_counts_every_presented_value_type() {
    for ty in [
        "PresentedSession",
        "PendingAuthzKey",
        "RegistrationBinding",
        "BrowserBinding",
        "UntrustedExternalInput",
        "IdToken",
        "ApiKeyValue",
        "CallbackParams",
        "PresentedToken",
    ] {
        expect(&format!("pub fn take(v: &{ty}) {{}}"), "G1");
    }
}

#[test]
fn host26_scan_detects_gates_held_outside_the_arguments() {
    for src in [
        // 囲みの `impl`・`trait` の型引数・`where`・継承。
        "impl<G: AttemptGate> Guard<G> { pub async fn enter(&self) -> Option<Ticket> {} }",
        "impl<G: AttemptGate> Guard<G> { pub fn enter<AttemptGate>(&self) -> Ticket {} }",
        "impl<G> Guard<G> where G: Send + AttemptGate { pub fn enter(&self) -> Ticket {} }",
        "pub trait Door<G: AttemptGate> { fn enter(&self) -> Ticket; }",
        "pub trait SubGate: AttemptGate {}",
        // 口を欄・型引数の境界に持つ公開の型（非公開の型を挟む形を含む）。
        "pub struct Guard { gate: Box<dyn AttemptGate> }",
        "pub struct Guard<G: AttemptGate> { gate: G }",
        "pub struct Guard<G> where G: AttemptGate { gate: G }",
        "pub struct Guard(Inner); struct Inner(Box<dyn a::AttemptGate>);",
        // 口の別名は、口を取る関数の判定から名前を隠す。
        "use a::AttemptGate as Port; pub fn enter<G: Port>(g: &G) -> Ticket {}",
        "type Port = dyn AttemptGate; pub fn enter(g: &Port) -> Ticket {}",
        "pub trait Host { type Gate: AttemptGate; }",
        // 口を戻り値で渡す公開の関数・公開の trait のメソッド。
        "pub trait HostPorts { fn gate(&self) -> &impl AttemptGate; }",
        "pub fn gate() -> Box<dyn AttemptGate> {}",
        "pub trait HostPorts { fn gate(&self) -> Option<Arc<dyn a::AttemptGate>>; }",
        "impl Host { pub fn gate<G>(&self) -> &G where G: AttemptGate {} }",
        // 同じ名前の型引数があっても、パスで指す口と、指す型の型引数は隠れない。
        "pub fn enter<AttemptGate>(g: &dyn a::AttemptGate) -> Ticket {}",
        "impl Door<u8, AttemptGate> { pub fn enter<G: AttemptGate>(g: &G) -> Ticket {} }",
    ] {
        expect(src, "G3");
    }
    for src in [
        "use a::AttemptGate;",
        "use a::AttemptGate as _;",
        "struct Guard { gate: Box<dyn AttemptGate> }",
        "pub(crate) struct Guard<G: AttemptGate> { gate: G }",
        "impl<G: AttemptGate> Guard<G> { pub(crate) fn enter(&self) -> Ticket {} }",
        "pub(crate) fn gate() -> Box<dyn AttemptGate> {}",
    ] {
        let bad = added("zz-new/src/lib.rs", src);
        assert!(bad.is_empty(), "{src} {bad:?}");
    }
}

#[test]
fn host26_scan_detects_verifiers_exposed_as_values_or_renamed() {
    for src in [
        "pub use inner::same as verify_x;",
        "pub use inner::{a, b::{same as check_y}};",
        "pub const F: fn(&PresentedRefresh) -> bool = same;",
        "pub static F: &(dyn Fn(PresentedRecoveryCode) -> bool + Sync) = &same;",
        "pub trait T { const F: fn(&SecretString) -> bool; }",
        "pub fn same() -> impl Fn(&PresentedRefresh) -> bool {}",
        "pub fn same() -> Box<dyn FnOnce(u8, Option<AuthCodeValue>) -> bool> {}",
        "pub fn same() -> for<'a> fn(&'a PresentedRefresh) -> bool {}",
        "type Same = fn(&PresentedRefresh) -> bool; pub fn same() -> Same {}",
        "pub struct Table { pub same: fn(&PresentedRefresh) -> bool }",
        "pub fn make() -> Option<PresentedRefresh> {}",
        "pub fn make() -> &'static SecretString {}",
        "pub static LAST: Option<PresentedRefresh> = None;",
    ] {
        expect(src, "G1");
    }
    for src in [
        "use inner::same as verify_x;",
        "pub use inner::same as other;",
        "const F: fn(&PresentedRefresh) -> bool = same;",
        "pub fn make() -> impl Fn(u8) -> bool {}",
        "pub const N: Option<u8> = None;",
    ] {
        let bad = added("zz-new/src/lib.rs", src);
        assert!(bad.is_empty(), "{src} {bad:?}");
    }
}

#[test]
fn host26_scan_keeps_private_names_inside_their_module() {
    let root = unit("zz-new/src/x.rs", "type Code = PresentedRefresh;").expect("別名");
    let judged = |path: &str| {
        let user = unit(path, "pub fn take(v: Code) {}").expect("利用側");
        let mut all: Vec<&Unit> = real().iter().collect();
        all.extend([&root, &user]);
        judge(&all).bad
    };
    // 子孫の module からは見え、無関係の module の同じ名前は別の型。
    assert!(!judged("zz-new/src/x/y.rs").is_empty());
    assert!(judged("zz-new/src/xy.rs").is_empty());
}

#[test]
fn host26_scan_detects_answers_leaving_the_port() {
    for src in [
        "pub fn ask() -> AttemptDecision {}",
        "impl AttemptDecision { pub fn allow() -> Self {} }",
        "pub fn take(d: AttemptDecision) {}",
        "pub struct S { d: AttemptDecision }",
        "pub enum E { D(Option<AttemptDecision>) }",
        "type D = AttemptDecision;",
        "use a::AttemptDecision as D;",
        "pub use a::AttemptDecision;",
        "pub const D: AttemptDecision = x;",
        "impl From<AttemptDecision> for S {}",
        "pub trait T { type D: Into<bool>; } impl T for S { type D = AttemptDecision; }",
    ] {
        expect(src, "G2");
    }
}

#[test]
fn host26_scan_detects_new_proof_of_passing() {
    for src in [
        "pub async fn verify_y<G: AttemptGate + ?Sized>(g: &G) -> Result<Ticket, ()> {}",
        "pub fn issue() -> InviteValueChecked {}",
        "pub fn issue() -> InviteStartAccepted {}",
        "pub fn take(v: &InviteStartAccepted) {}",
        "pub struct Holder { v: InviteValueChecked }",
        "impl Clone for InviteValueChecked {}",
        "#[derive(Clone)] pub struct InviteStartAccepted { _p: () }",
        "#[derive(Debug, serde::Deserialize)] pub struct InviteValueChecked { _p: () }",
        "#[derive(Serialize)] pub struct InviteStartAccepted { _p: () }",
        "#[derive(a::Debug)] pub struct InviteStartAccepted { _p: () }",
        "#[cfg_attr(x, derive(Zeroable))] pub struct InviteStartAccepted { _p: () }",
        "pub use a::InviteStartAccepted;",
        "pub struct GatePassed;",
        "pub struct AdmittedAttempt;",
        "pub struct AttemptGateToken;",
        "pub struct OTPPassed;",
        "pub struct Gate2Passed;",
        "pub trait AdmittedUser {}",
        "pub type GatePassed = u8;",
        "pub use a::Other as GatePassed;",
        "pub type AttemptGateToken = u8;",
        "use a::Other as AttemptGate;",
        "type AttemptGate = Other;",
        "struct AttemptGate;",
        "impl InviteValueChecked { pub fn into_ticket(self) -> Ticket {} }",
        "impl InviteStartAccepted { pub fn duplicate(&self) -> Ticket {} }",
    ] {
        expect(src, "G3");
    }
    expect("pub trait InviteLookup {}", "G4");
    expect("pub use a::InviteLookup;", "G4");
}

#[test]
fn host26_scan_detects_markers_that_anyone_can_build() {
    for src in [
        "pub struct InviteValueChecked;",
        "pub struct InviteValueChecked {}",
        "pub struct InviteValueChecked();",
        "pub struct InviteValueChecked { pub _p: () }",
        "pub struct InviteStartAccepted(pub (u8, u8));",
        "pub struct InviteStartAccepted(pub (crate::X, u8));",
        "pub enum InviteStartAccepted { V(()) }",
        "pub struct InviteValueChecked<F> where F: Fn(u8) { pub f: F }",
    ] {
        expect(src, "G3");
    }
    for src in [
        "pub struct InviteValueChecked { pub(crate) _p: () }",
        "pub struct InviteStartAccepted(());",
        "#[derive(Debug)] pub struct InviteStartAccepted(());",
        "pub struct InviteValueChecked<F> where F: Fn(u8) { pub(crate) f: F }",
    ] {
        let bad = added("zz-new/src/lib.rs", src);
        assert!(bad.is_empty(), "{src} {bad:?}");
    }
}

#[test]
fn host26_scan_ignores_allowed_forms() {
    for src in [
        "pub(crate) fn verify_x(code: &PresentedRecoveryCode) {}",
        "pub(super) fn verify_x(code: &PresentedRecoveryCode) {}",
        "fn verify_x(code: &PresentedRecoveryCode) {}",
        "#[cfg(test)] mod t { pub fn verify_x() {} }",
        "#[cfg(test)] pub fn verify_x() {}",
        "// pub fn verify_x() {}\n/* pub fn verify_y() {} */",
        "const S: &str = \"pub fn verify_x() {}\";",
        "pub fn checked_add(a: u8) {}",
        "use a::AttemptDecision; fn f() { match x { AttemptDecision::Allow => {} } }",
        "pub(crate) fn ask() -> AttemptDecision {}",
        "impl S { pub fn new(c: PresentedRecoveryCode) -> Self {} }",
        "impl S { pub fn equals(&self, stored: &[u8]) -> bool {} }",
        "use a::Other as Code; type Plain = u8; pub fn take(v: Code, w: Plain) {}",
        "impl<T: for<'a> Fn(&'a u8)> a::Tr for S<T> where T: for<'a> Fn(&'a u8) {}",
        "pub struct S { pub r#type: u8, pub r#use: u8 }",
    ] {
        let bad = added("zz-new/src/lib.rs", src);
        assert!(bad.is_empty(), "{src} {bad:?}");
    }
    for src in [
        "pub async fn verify_x<G: AttemptGate + ?Sized>(g: &G, c: &PresentedRecoveryCode) {}",
        "pub fn verify_x(g: &impl AttemptGate, c: &PresentedRecoveryCode) {}",
        "pub fn verify_x(g: &dyn crate::attempt_gate::AttemptGate) {}",
        "pub fn verify_x<G>(g: &G) where G: Send + AttemptGate {}",
    ] {
        // 口つきの関数は G1 に出ない（固定の一覧に無いので G3 には出る）。
        let bad = added("zz-new/src/lib.rs", src);
        assert!(
            !bad.is_empty() && bad.iter().all(|b| b.starts_with("G3")),
            "{src} {bad:?}"
        );
    }
}

#[test]
fn host26_scan_skips_test_only_files() {
    let decl = unit(
        "zz-new/src/lib.rs",
        "#[cfg(test)] mod a; #[cfg(test)] mod t { mod b; }",
    )
    .expect("宣言");
    let hidden = "pub fn verify_x() {}";
    let a = unit("zz-new/src/a.rs", hidden).expect("a");
    let b = unit("zz-new/src/t/b.rs", hidden).expect("b");
    let mut all: Vec<&Unit> = real().iter().collect();
    all.extend([&decl, &a, &b]);
    assert!(judge(&all).bad.is_empty());
    for src in [
        "#![cfg(test)] pub fn verify_x() {}",
        "#![allow(dead_code)] #![cfg(test)] pub fn verify_x() {}",
    ] {
        assert!(added("zz-new/src/a.rs", src).is_empty(), "{src}");
    }
}

#[test]
fn host26_scan_keeps_files_that_production_also_declares() {
    let lib = "zz-new/src/lib.rs";
    // (宣言のファイルの並び, 本番から届くファイル)。
    let cases: [(&[(&str, &str)], &str); 7] = [
        (
            &[(
                lib,
                "#[cfg(test)] mod a; #[cfg(not(test))] mod a { mod b; }",
            )],
            "zz-new/src/a/b.rs",
        ),
        (
            &[(lib, "#[cfg(test)] mod a; #[cfg(not(test))] mod a;")],
            "zz-new/src/a.rs",
        ),
        (
            &[(
                lib,
                "#[cfg(test)] mod t { mod b; } #[cfg(not(test))] mod t { mod b { mod c; } }",
            )],
            "zz-new/src/t/b/c.rs",
        ),
        (
            &[
                (
                    lib,
                    "#[cfg(test)] mod t { mod b; } #[cfg(not(test))] mod t;",
                ),
                ("zz-new/src/t.rs", "mod b;"),
            ],
            "zz-new/src/t/b.rs",
        ),
        (
            &[
                (lib, "mod a;"),
                ("zz-new/src/main.rs", "#[cfg(test)] mod a;"),
            ],
            "zz-new/src/a.rs",
        ),
        // 根でない `lib.rs`・`main.rs` の子は、自分の名前のディレクトリにある。
        (
            &[("zz-new/src/x/lib.rs", "#[cfg(test)] mod a;")],
            "zz-new/src/x/a.rs",
        ),
        (
            &[("zz-new/src/x/main.rs", "#[cfg(test)] mod a;")],
            "zz-new/src/x/a.rs",
        ),
    ];
    for (decls, path) in cases {
        let mut extra: Vec<Unit> = decls
            .iter()
            .map(|(p, src)| unit(p, src).expect("宣言"))
            .collect();
        extra.push(unit(path, "pub fn verify_x() {}").expect("本番"));
        let mut all: Vec<&Unit> = real().iter().collect();
        all.extend(&extra);
        let bad = judge(&all).bad;
        assert!(bad.iter().any(|b| b.contains(path)), "{decls:?} {bad:?}");
    }
}

#[test]
fn host26_scan_keeps_production_code_next_to_test_code() {
    for src in [
        "#[cfg(test)] fn a() {} pub fn verify_x() {}",
        "#[cfg(test)] macro_rules! m { () => {} } pub fn verify_x() {} const K: u8 = 0;",
        "#[cfg(test)] thread_local! { static A: u8 = 0; } pub fn verify_x() {} const K: u8 = 0;",
        "#[cfg(test)] m!(a, b); pub fn verify_x() {}",
        // マクロの中の属性・型引数の属性・`safe` の付く宣言。
        "m! { #[cfg(test)] pub fn verify_x() {} }",
        "m!(a, { #[cfg(test)] pub fn verify_x() {} });",
        "macro_rules! m { () => { #[cfg(test)] pub fn verify_x() {} }; }",
        "pub fn verify_x<#[cfg(test)] T>(v: u8) {} const K: u8 = 0;",
        "unsafe extern \"C\" { pub safe fn verify_x(); }",
        "struct S { #[cfg(test)] a: u8, b: u8 } pub fn verify_x() {}",
    ] {
        expect(src, "G1");
    }
}

#[test]
fn host26_scan_fails_closed_on_unreadable_sources() {
    for src in [
        "include!(\"x.rs\");",
        "#[path = \"x.rs\"] mod x;",
        "#[cfg_attr(unix, path = \"x.rs\")] mod x;",
        // 別ファイルの場所を取り違えて本番のファイルを外しうる形。
        "mod a { #[cfg(test)] mod t; }",
        "mod a { #[cfg(test)] mod t { mod x; } }",
        "#[cfg(test)] mod t { mod u { mod x; } }",
        "#[cfg(test)] #[path = \"x.rs\"] mod t;",
        "#[cfg(test)] #[cfg_attr(unix, path = \"x.rs\")] mod t;",
        "#[cfg(test)] mod t { #[path = \"x.rs\"] mod b; }",
        "mod a { #![path = \"x\"] mod b; }",
        "m! { mod a; }",
        "macro_rules! m { ($n:ident) => { mod $n; }; }",
        "use std::include as inc;",
        // 試験の mod が crate の根を指す形。
        "#[cfg(test)] mod lib;",
        "#[cfg(test)] mod main;",
        "#[cfg(test)] mod bin;",
        "#[cfg(test)] mod bin { mod x; }",
        // ファイル全体に掛からない `#![cfg(test)]`。
        "m!(#![cfg(test)]); pub fn verify_x() {}",
        "m![#![cfg(test)]]; pub fn verify_x() {}",
        "use a::b; #![cfg(test)] pub fn verify_x() {}",
        "pub fn verify_x() {} mod t { #![cfg(test)] }",
        // 終わりを決められない試験の項目。
        "mod a { #[cfg(test)] const K: u8 } pub fn verify_x() {}",
        "pub fn verify_x() {} const C: char = '\\x",
        "macro_rules! m { ($n:ident $a:tt) => { pub fn $n $a {} }; }",
        "pub fn f( {",
        "pub struct S<F> where F: Fn(u8)",
        "/* open",
    ] {
        assert!(unit("zz-new/src/lib.rs", src).is_err(), "{src}");
    }
    // `src/bin` の直下は、それぞれが crate の根。
    assert!(unit("zz-new/src/bin/x.rs", "#[cfg(test)] mod a;").is_err());
}

#[test]
fn host26_scan_detects_mutations_of_the_real_gated_function() {
    let file = "core/src/invitation.rs";
    let sig = "pub async fn check_invite_value<G: AttemptGate + ?Sized>(";
    let bad = mutated(file, sig, "pub async fn check_invite_value<G: ?Sized>(");
    assert!(bad.iter().any(|b| b.starts_with("G1")), "{bad:?}");
    assert!(
        bad.iter().any(|b| b.contains("-gated check_invite_value")),
        "{bad:?}"
    );
    let hidden = "pub async fn check_invite_value<'a, AttemptGate, G: AttemptGate + ?Sized>(";
    let bad = mutated(file, sig, hidden);
    assert!(bad.iter().any(|b| b.starts_with("G1")), "{bad:?}");
    let bad = mutated(
        file,
        "format: &InviteValueFormat,\n) -> Result<InviteValueChecked, InviteInvalid> {",
        "format: &InviteValueFormat,\n) -> AttemptDecision {",
    );
    assert!(bad.iter().any(|b| b.starts_with("G2")), "{bad:?}");
    let bad = mutated(
        file,
        "pub(crate) trait InviteLookup",
        "pub trait InviteLookup",
    );
    assert!(bad.iter().any(|b| b.starts_with("G4")), "{bad:?}");
}

#[test]
fn host26_scan_reads_functions_inside_macros() {
    // 関数宣言の形でない `fn 名` は、マクロに渡す名前として読む。
    let dsl = "m! { fn audit / audit_report where [A + B] { a::cases, } }";
    assert!(added("zz-new/src/lib.rs", dsl).is_empty());
    let pattern = "macro_rules! m { (fn $name:ident / $report:ident where [$($b:tt)+] { $h:ident }) => { pub async fn $report<S>(f: S) where S: $($b)+ {} }; }";
    assert!(added("zz-new/src/lib.rs", pattern).is_empty());
    for src in [
        // マクロの中に書いた本物の公開関数と、検証の動詞で始まる名前。
        "m! { fn audit / audit_report where [A] { a::cases, } pub fn verify_x() {} }",
        "macro_rules! m { ($n:ident) => { pub fn $n(c: &PresentedRefresh) {} }; }",
        "macro_rules! m { () => { pub fn verify_x() {} }; }",
        "m! { fn verify_x / x_report where [A] { a::cases, } }",
    ] {
        expect(src, "G1");
    }
}

#[test]
fn host26_scan_detects_gate_implementations() {
    for src in [
        "pub struct S; impl AttemptGate for S {}",
        "pub(crate) struct S; impl AttemptGate for S {}",
        "struct S; impl AttemptGate for S {}",
        "impl<T> AttemptGate for T {}",
        "impl<G: X> AttemptGate for &G {}",
        "impl<G: X> AttemptGate for Box<G> {}",
        "impl a::AttemptGate for S { async fn admit(&self, k: AttemptKind, p: Option<&PrincipalId>) -> AttemptDecision { d() } }",
        "#[cfg(feature = \"x\")] impl AttemptGate for S {}",
        "#[cfg(any(test, feature = \"x\"))] impl AttemptGate for S {}",
        "macro_rules! m { () => { impl a::AttemptGate for S {} }; }",
        // `impl` が項目の始まりと読めず、解析した実装に入らない形。
        "macro_rules! m { ($($t:ty),*) => { $(impl AttemptGate for $t {})* }; }",
        "m!(x, impl AttemptGate for S {});",
        "trait_impls! { S => impl AttemptGate for S {} }",
        // 空の `<>` を挟む形。
        "impl AttemptGate<> for S {}",
        "impl AttemptGate::<> for S {}",
        "impl a::AttemptGate::<> for S {}",
    ] {
        expect(src, "G5");
    }
}

#[test]
fn host26_scan_detects_places_that_build_allow() {
    for src in [
        "fn f() { let d = AttemptDecision::Allow; }",
        "fn f() -> AttemptDecision { AttemptDecision::Allow }",
        "fn f() { match x { _ => AttemptDecision::Allow, } }",
        "fn f() { matches!(d, AttemptDecision::Allow); }",
        "fn f() { d == AttemptDecision::Allow; }",
        "fn f(d: AttemptDecision) { Self::Allow; }",
        "fn f() { <AttemptDecision>::Allow; }",
        "use a::AttemptDecision::Allow;",
        "use a::AttemptDecision::*;",
        "use a::AttemptDecision::{self, *};",
        "use a::attempt_gate::*;",
        "use a::{b, attempt_gate::{self, *}};",
        "#[derive(Default)] enum AttemptDecision { Deny }",
        "#[derive(Debug, serde::Deserialize)] enum AttemptDecision { Deny }",
        // `=>` が続いても腕でない形。マクロの呼び出しと、値を作るガード。
        "macro_rules! pick { ($a:expr => $b:expr) => { $a }; } fn f() { pick!(AttemptDecision::Allow => ()); }",
        "fn f() { match k { _ if let d = AttemptDecision::Allow => d, } }",
        "fn f() { match k { _ if let d = || AttemptDecision::Allow => d(), } }",
        "fn f() { pick! { AttemptDecision::Allow => () } }",
        "fn f() { pick![x, AttemptDecision::Allow => ()]; }",
        "fn f() { pick! { { AttemptDecision::Allow => () } } }",
        "fn f() { pick!(match x { AttemptDecision::Allow => () }); }",
    ] {
        expect(src, "G6");
    }
}

#[test]
fn host26_scan_ignores_test_gates_and_match_arms() {
    for src in [
        "#[cfg(test)] impl AttemptGate for S {}",
        "#[cfg(test)] mod t { impl AttemptGate for S {} fn f() { let d = AttemptDecision::Allow; } }",
        "fn f() { match x { AttemptDecision::Allow => {} AttemptDecision::Deny => {} } }",
        "fn f() { match x { AttemptDecision::Deny => {} a::AttemptDecision::Allow => {} } }",
        "fn f() { match !x { AttemptDecision::Deny => 0, AttemptDecision::Allow => 1, } }",
        "pub(crate) fn ask() -> AttemptDecision { AttemptDecision::Deny }",
        "enum Other { Allow } fn f() { Other::Allow; }",
        "use a::attempt_gate::{AttemptDecision, AttemptKind}; use b::*;",
    ] {
        let bad = added("zz-new/src/lib.rs", src);
        assert!(bad.is_empty(), "{src} {bad:?}");
    }
    let decl = unit("zz-new/src/lib.rs", "#[cfg(test)] mod fake;").expect("宣言");
    let fake = unit("zz-new/src/fake.rs", "impl AttemptGate for S {}").expect("試験の実装");
    let mut all: Vec<&Unit> = real().iter().collect();
    all.extend([&decl, &fake]);
    assert!(judge(&all).bad.is_empty());
}

#[test]
fn host26_scan_detects_mutations_of_the_real_port() {
    let file = "core/src/attempt_gate.rs";
    let has = |bad: Vec<String>, want: &str| {
        assert!(bad.iter().any(|b| b.contains(want)), "{want} {bad:?}");
    };
    // 本体が許可を書かない形でも、既定の本体と別のメソッドは G5 で落ちる。
    has(
        mutated(
            file,
            "+ Send;\n}",
            "+ Send { async { AttemptDecision::Deny } }\n}",
        ),
        "G5 core/src/attempt_gate.rs default body admit",
    );
    has(
        mutated(
            file,
            "    fn admit(\n",
            "    fn other(&self) -> bool { false }\n    fn admit(\n",
        ),
        "G5 core/src/attempt_gate.rs method other",
    );
    has(
        mutated(file, "    Deny,\n}", "    Deny,\n    Skip,\n}"),
        "G6 core/src/attempt_gate.rs variants",
    );
    has(
        mutated(
            file,
            "#[derive(Debug, Clone, Copy, PartialEq, Eq)]\n#[must_use]",
            "#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]\n#[must_use]",
        ),
        "G6 core/src/attempt_gate.rs derive",
    );
    // 試験だけの宣言を外すと、代替実装が本番に数えられる。
    has(
        mutated(
            file,
            "#[cfg(test)]\npub(crate) mod fake;",
            "pub(crate) mod fake;",
        ),
        "G5 core/src/attempt_gate/fake.rs impl AttemptGate",
    );
    has(
        mutated(
            "core/src/invitation.rs",
            "match gate.admit(AttemptKind::Invitation, None).await {",
            "match AttemptDecision::Allow {",
        ),
        "G6 core/src/invitation.rs builds Allow",
    );
}
