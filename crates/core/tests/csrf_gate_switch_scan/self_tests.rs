//! 規則ごとの陽性・陰性の対照と fail-closed の試験。仕込みは文字列で与え、実際の属性・コードとして書かない。

use super::{CORE_MANIFEST, GATE, GATE_INTERIM, LIB, RECEIVER, Tree, scan};

const GATE_BODY: &str = r#"
pub(crate) struct CsrfGateRequest<'a> {
    pub(crate) method: &'a str,
    pub(crate) path: &'a str,
    pub(crate) sec_fetch_site: Option<&'a str>,
    pub(crate) origin: Option<&'a str>,
    pub(crate) sec_fetch_mode: Option<&'a str>,
    pub(crate) sec_fetch_dest: Option<&'a str>,
}
#[derive(Debug, Clone)]
pub(crate) struct CsrfGatePolicy {
    allowed_origins: Vec<String>,
    excluded_paths: Vec<String>,
}
impl CsrfGatePolicy {
    pub(crate) fn new(a: Vec<String>, e: Vec<String>) -> Self { Self { allowed_origins: a, excluded_paths: e } }
}
pub(crate) enum CsrfGateDecision { Allow, NotChecked, Reject }
pub(crate) fn decide(policy: &CsrfGatePolicy, request: &CsrfGateRequest<'_>) -> CsrfGateDecision {
    // 環境変数 env::var("X") はコメントの中なので数えない。
    CsrfGateDecision::Reject
}
#[cfg(test)]
mod test_receiver;
#[cfg(test)]
mod tests;
"#;

const RECEIVER_BODY: &str = r"
use super::decide;
impl TestReceiver {
    pub(super) fn handle(&mut self) -> u16 {
        if let Some(s) = decide(&self.policy, &req).rejection_status() {
            return s;
        }
        (route.handler)(&mut self.store);
        204
    }
}
";

const LIB_BODY: &str =
    "#[cfg_attr(not(test), expect(dead_code, reason = \"x\"))]\nmod csrf_gate;\n";
const MANIFEST: &str = "[package]\nname = \"x\"\n\n[dependencies]\nsubtle = \"2\"\n";

fn good() -> Tree {
    let f = |p: &str, b: &str| (p.to_owned(), b.to_owned());
    let mut src = vec![
        f(GATE, GATE_BODY),
        f(RECEIVER, RECEIVER_BODY),
        f("crates/core/src/csrf_gate/tests.rs", "fn t() {}\n"),
        f(GATE_INTERIM, "// 枠だけ\n"),
        f(LIB, LIB_BODY),
    ];
    for c in ["secret", "db-tests", "client", "plugin-oidc"] {
        src.push(f(&format!("crates/{c}/src/lib.rs"), "pub fn a() {}\n"));
    }
    Tree {
        src,
        manifests: vec![f(CORE_MANIFEST, MANIFEST)],
    }
}

fn edit(t: &mut Tree, path: &str, from: &str, to: &str) {
    let e = t
        .src
        .iter_mut()
        .chain(t.manifests.iter_mut())
        .find(|(p, _)| p == path)
        .expect("path");
    assert!(e.1.contains(from), "pattern missing: {from}");
    e.1 = e.1.replacen(from, to, 1);
}

fn rules(t: &Tree) -> Vec<&'static str> {
    scan(t)
        .expect("scan ok")
        .into_iter()
        .map(|x| x.rule)
        .collect()
}

fn assert_hits(rule: &str, path: &str, from: &str, to: &str) {
    let mut t = good();
    edit(&mut t, path, from, to);
    assert!(
        rules(&t).contains(&rule.to_owned().as_str()),
        "{rule} not detected for {to}"
    );
}

#[test]
fn baseline_is_clean() {
    assert_eq!(scan(&good()).expect("scan ok"), vec![]);
}

#[test]
fn k1_detects_feature_switches() {
    let g = "pub(crate) enum CsrfGateDecision";
    assert_hits(
        "K1",
        GATE,
        g,
        "#[cfg(feature = \"x\")]\npub(crate) enum CsrfGateDecision",
    );
    assert_hits(
        "K1",
        LIB,
        "mod csrf_gate;",
        "#[cfg(feature = \"x\")]\nmod csrf_gate;",
    );
    for name in ["no-csrf", "gate_off", "skip_check", "same-site"] {
        assert_hits(
            "K1",
            CORE_MANIFEST,
            "[dependencies]",
            &format!("[features]\n{name} = []\n\n[dependencies]"),
        );
    }
    assert_hits(
        "K1",
        CORE_MANIFEST,
        "[dependencies]",
        "[features] # c\nno-csrf = []\n\n[dependencies]",
    );
    let mut t = good();
    edit(
        &mut t,
        CORE_MANIFEST,
        "[dependencies]",
        "[features]\nstd = []\n\n[dependencies]",
    );
    assert!(!rules(&t).contains(&"K1"));
}

#[test]
fn k2_detects_cfg_switches() {
    let g = "pub(crate) enum CsrfGateDecision";
    for pred in [
        "debug_assertions",
        "any(test, debug_assertions)",
        "not(test)",
        "unix",
    ] {
        assert_hits(
            "K2",
            GATE,
            g,
            &format!("#[cfg({pred})]\npub(crate) enum CsrfGateDecision"),
        );
    }
    assert_hits(
        "K2",
        GATE,
        "CsrfGateDecision::Reject\n}",
        "if cfg!(debug_assertions) { return CsrfGateDecision::Allow; }\nCsrfGateDecision::Reject\n}",
    );
    assert_hits(
        "K2",
        GATE,
        g,
        "#[cfg_attr(test, derive(Debug))]\npub(crate) enum CsrfGateDecision",
    );
    assert_hits(
        "K2",
        GATE,
        "#[cfg(test)]\nmod tests;",
        "#[cfg(any(test, debug_assertions))]\nmod tests;",
    );
    assert_hits(
        "K2",
        LIB,
        "cfg_attr(not(test), expect(",
        "cfg_attr(debug_assertions, expect(",
    );
    assert_hits(
        "K2",
        LIB,
        "cfg_attr(not(test), expect(dead_code, reason = \"x\"))]",
        "cfg_attr(not(test), cfg(unix))]",
    );
    for bad in [
        "cfg_attr(not(test), allow(dead_code), cfg(any()))]",
        "cfg_attr(not(test), expect(dead_code), cfg(false))]",
        "cfg_attr(not(test), expect(dead_code), path = \"x.rs\")]",
    ] {
        assert_hits(
            "K2",
            LIB,
            "cfg_attr(not(test), expect(dead_code, reason = \"x\"))]",
            bad,
        );
    }
    assert_hits(
        "K2",
        GATE_INTERIM,
        "// 枠だけ\n",
        "#[cfg(test)]\nfn bypass() {}\n",
    );
    let mut t = good();
    t.manifests.push((
        "crates/core/build.rs".into(),
        "fn main() { println!(\"cargo:rustc-cfg=x\"); }".into(),
    ));
    assert!(rules(&t).contains(&"K2"));
}

#[test]
fn k2_detects_cfg_test_outside_mod_declaration() {
    assert_hits(
        "K2",
        GATE,
        "pub(crate) fn decide(policy: &CsrfGatePolicy, request: &CsrfGateRequest<'_>) -> CsrfGateDecision {",
        "#[cfg(test)]\nfn bypass() {}\npub(crate) fn decide(policy: &CsrfGatePolicy, request: &CsrfGateRequest<'_>) -> CsrfGateDecision {",
    );
}

#[test]
fn k3_detects_lib_path_and_features_comment() {
    assert_hits(
        "K3",
        LIB,
        "mod csrf_gate;",
        "#[path = \"x.rs\"]\nmod csrf_gate;",
    );
}

#[test]
fn k3_detects_env_and_external_input() {
    for bad in [
        "std::env::var(\"X\")",
        "option_env!(\"X\")",
        "env!(\"X\")",
        "std::fs::read(\"p\")",
        "File::open(\"p\")",
        "include_str!(\"p\")",
        "std::env::var_os(\"X\")",
    ] {
        assert_hits(
            "K3",
            GATE,
            "CsrfGateDecision::Reject\n}",
            &format!("let _ = {bad};\nCsrfGateDecision::Reject\n}}"),
        );
    }
    assert_hits(
        "K3",
        GATE,
        "#[cfg(test)]\nmod tests;",
        "#[path = \"x.rs\"]\nmod tests;",
    );
}

#[test]
fn k4_detects_runtime_settings() {
    assert_hits(
        "K4",
        GATE,
        "excluded_paths: Vec<String>,\n}",
        "excluded_paths: Vec<String>,\n    enabled: bool,\n}",
    );
    assert_hits(
        "K4",
        GATE,
        "pub(crate) origin: Option<&'a str>,",
        "pub(crate) origin: Option<&'a str>,\n    pub(crate) skip: bool,",
    );
    assert_hits(
        "K4",
        GATE,
        "NotChecked, Reject",
        "NotChecked, Reject, Disabled",
    );
    assert_hits(
        "K4",
        GATE,
        "request: &CsrfGateRequest<'_>)",
        "request: &CsrfGateRequest<'_>, on: bool)",
    );
    assert_hits(
        "K4",
        GATE,
        "pub(crate) enum CsrfGateDecision",
        "impl Default for CsrfGatePolicy { fn default() -> Self { Self::new(vec![], vec![]) } }\npub(crate) enum CsrfGateDecision",
    );
    assert_hits(
        "K4",
        GATE,
        "#[derive(Debug, Clone)]",
        "#[derive(Debug, Default)]",
    );
    assert_hits(
        "K4",
        GATE,
        "    pub(crate) fn new(",
        "    pub(crate) fn off(&mut self) {}\n    pub(crate) fn new(",
    );
    for g in [
        "static S: AtomicBool = AtomicBool::new(true);",
        "static S: u8 = 0;",
        "thread_local! { static T: u8 = 0; }",
        "fn f(_: &std::sync::Mutex<u8>) {}",
    ] {
        assert_hits(
            "K4",
            GATE,
            "pub(crate) enum CsrfGateDecision",
            &format!("{g}\npub(crate) enum CsrfGateDecision"),
        );
    }
    assert_hits(
        "K4",
        GATE,
        "pub(crate) enum CsrfGateDecision",
        "fn no_csrf() {}\npub(crate) enum CsrfGateDecision",
    );
    assert_hits(
        "K4",
        RECEIVER,
        "(route.handler)",
        "let skip_gate = 0;\n        (route.handler)",
    );
}

#[test]
fn k4_allows_legitimate_settings_and_comments() {
    let mut t = good();
    edit(
        &mut t,
        GATE,
        "CsrfGateDecision::Reject\n}",
        "let _p = CsrfGatePolicy::new(vec![String::new()], vec![\"/token\".into()]);\nCsrfGateDecision::Reject\n}",
    );
    assert_eq!(scan(&t).expect("scan ok"), vec![]);
}

#[test]
fn k5_detects_receivers_outside_test_side() {
    assert_hits(
        "K5",
        GATE,
        "#[cfg(test)]\nmod test_receiver;",
        "mod test_receiver;",
    );
    assert_hits(
        "K5",
        GATE,
        "#[cfg(test)]\nmod test_receiver;",
        "#[cfg(any(test, debug_assertions))]\nmod test_receiver;",
    );
    assert_hits(
        "K5",
        GATE,
        "#[cfg(test)]\nmod test_receiver;",
        "#[cfg(test)]\npub mod test_receiver;",
    );
    assert_hits(
        "K5",
        GATE,
        "#[cfg(test)]\nmod tests;",
        "#[cfg(test)]\nmod tests { }",
    );
    assert_hits(
        "K5",
        GATE,
        "#[cfg(test)]\nmod tests;",
        "#[cfg(test)]\n#[inline]\nmod tests;",
    );
    let mut t = good();
    t.src.push((
        "crates/core/src/csrf_gate/receiver.rs".into(),
        "fn x() {}".into(),
    ));
    assert!(rules(&t).contains(&"K5"), "undeclared file");
    let mut t = good();
    t.src.push((
        "crates/backend/src/server.rs".into(),
        "use std::net::TcpListener;".into(),
    ));
    assert!(rules(&t).contains(&"K5"), "socket in production crate");
    let mut t = good();
    t.src.push((
        "crates/client/src/x.rs".into(),
        "use fandhe_auth_core::TestReceiver;".into(),
    ));
    assert!(rules(&t).contains(&"K5"), "test receiver outside gate tree");
    assert_hits(
        "K5",
        GATE,
        "pub(crate) enum CsrfGateDecision",
        "use test_receiver::TestReceiver;\npub(crate) enum CsrfGateDecision",
    );
    assert_hits(
        "K5",
        RECEIVER,
        "if let Some(s) = decide(&self.policy, &req).rejection_status() {\n            return s;\n        }",
        "let d = 0;",
    );
    // CSRF-7: 結果を捨てて無条件に handler を呼ぶ受付。
    assert_hits(
        "K5",
        RECEIVER,
        "if let Some(s) = decide(&self.policy, &req).rejection_status() {\n            return s;\n        }",
        "let _ = decide(&self.policy, &req);",
    );
    // 結果を読むが拒否で抜けない受付。
    assert_hits("K5", RECEIVER, "return s;", "let _ = s;");
    assert_hits(
        "K5",
        RECEIVER,
        "if let Some(s) = decide(&self.policy, &req).rejection_status() {\n            return s;\n        }\n        (route.handler)(&mut self.store);",
        "(route.handler)(&mut self.store);\n        let d = decide(&self.policy, &req);",
    );
    assert_hits(
        "K5",
        RECEIVER,
        "if let Some(s) = decide(&self.policy, &req).rejection_status() {",
        "let e = decide(&self.policy, &req);\n        if let Some(s) = decide(&self.policy, &req).rejection_status() {",
    );
    // CSRF-7: 拒否処理を常に偽の条件で無効にする受付・else で迂回する受付。
    let hd = "if let Some(s) = decide(&self.policy, &req).rejection_status() {\n            return s;\n        }";
    assert_hits(
        "K5",
        RECEIVER,
        hd,
        "if let Some(s) = decide(&self.policy, &req).rejection_status() {\n            if 1 == 2 {\n                return s;\n            }\n        }",
    );
    assert_hits(
        "K5",
        RECEIVER,
        hd,
        "if 1 == 2 {\n            if let Some(s) = decide(&self.policy, &req).rejection_status() {\n                return s;\n            }\n        }",
    );
    assert_hits(
        "K5",
        RECEIVER,
        hd,
        "if let Some(s) = decide(&self.policy, &req).rejection_status() {\n            return s;\n        } else {\n            let _ = 0;\n        }",
    );
    assert_hits(
        "K5",
        RECEIVER,
        "if let Some(s) = decide(&self.policy, &req).rejection_status() {",
        "if let Some(s) = decide(&self.policy, &req).rejection_status().filter(|_| false) {",
    );
}

#[test]
fn comments_are_not_counted() {
    let mut t = good();
    edit(
        &mut t,
        GATE,
        "pub(crate) enum CsrfGateDecision",
        "// cfg(feature = \"x\") env::var no_csrf TcpListener\n/* #[cfg(debug_assertions)] */\npub(crate) enum CsrfGateDecision",
    );
    assert_eq!(scan(&t).expect("scan ok"), vec![]);
}

#[test]
fn fail_closed_when_structure_is_unreadable() {
    let mut t = good();
    t.src.retain(|(p, _)| p != GATE);
    assert!(scan(&t).is_err(), "missing gate file");
    let mut t = good();
    t.src.retain(|(p, _)| p != RECEIVER);
    assert!(scan(&t).is_err(), "missing receiver");
    let mut t = good();
    t.manifests.clear();
    assert!(scan(&t).is_err(), "missing manifest");
    let mut t = good();
    edit(
        &mut t,
        GATE,
        "pub(crate) struct CsrfGatePolicy",
        "pub(crate) struct Renamed",
    );
    assert!(scan(&t).is_err(), "policy definition missing");
    let mut t = good();
    edit(
        &mut t,
        GATE,
        "pub(crate) fn decide",
        "pub(crate) fn renamed",
    );
    assert!(scan(&t).is_err(), "decide missing");
    let mut t = good();
    edit(&mut t, RECEIVER, "fn handle", "fn other");
    assert!(scan(&t).is_err(), "handle missing");
    let mut t = good();
    edit(&mut t, LIB, "mod csrf_gate;", "mod other;");
    assert!(scan(&t).is_err(), "lib.rs mod missing");
    let mut t = good();
    t.src.clear();
    assert!(scan(&t).is_err(), "empty tree");
}
