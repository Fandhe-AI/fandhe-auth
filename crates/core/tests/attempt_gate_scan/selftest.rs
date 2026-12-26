//! 走査の自己試験。合成の違反・違反でない形を本番の解析結果に足し、実物の変異も掛ける（文字列の上だけ）。

use super::{Unit, crates_dir, judge, real, unit};

/// 合成のファイルを 1 つ足したときの違反。
fn added(path: &str, src: &str) -> Vec<String> {
    let extra = unit(path, src).expect("合成例");
    let mut all: Vec<&Unit> = real().iter().collect();
    all.push(&extra);
    judge(&all).bad
}

/// 実物の 1 ファイルを書き換えたときの違反。置換が当たらなければ落とす。
fn mutated(path: &str, from: &str, to: &str) -> Vec<String> {
    let src = std::fs::read_to_string(crates_dir().join(path)).expect("実物");
    assert!(src.contains(from), "置換が当たらない {from}");
    let changed = unit(path, &src.replacen(from, to, 1)).expect("変異");
    let all: Vec<&Unit> = real()
        .iter()
        .map(|u| if u.path == path { &changed } else { u })
        .collect();
    judge(&all).bad
}

fn expect(src: &str, rule: &str) {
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
        "pub use a::InviteStartAccepted;",
        "pub struct GatePassed;",
        "pub struct AdmittedAttempt;",
        "pub struct AttemptGateToken;",
        "use a::Other as AttemptGate;",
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
        assert!(bad.iter().all(|b| b.starts_with("G3")), "{src} {bad:?}");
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
    assert!(added("zz-new/src/a.rs", "#![cfg(test)] pub fn verify_x() {}").is_empty());
}

#[test]
fn host26_scan_keeps_production_code_next_to_test_code() {
    for src in [
        "#[cfg(test)] fn a() {} pub fn verify_x() {}",
        "#[cfg(test)] macro_rules! m { () => {} } pub fn verify_x() {} const K: u8 = 0;",
        "#[cfg(test)] thread_local! { static A: u8 = 0; } pub fn verify_x() {} const K: u8 = 0;",
        "#[cfg(test)] m!(a, b); pub fn verify_x() {}",
        "pub fn verify_x() {} mod t { #![cfg(test)] }",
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
        "pub fn f( {",
        "pub struct S<F> where F: Fn(u8)",
        "/* open",
    ] {
        assert!(unit("zz-new/src/lib.rs", src).is_err(), "{src}");
    }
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
