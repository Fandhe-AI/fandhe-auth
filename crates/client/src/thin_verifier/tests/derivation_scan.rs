//! 許可リストの導出経路の走査（`TASK-322` 3/6。`OCL-50`・`OCL-59` の (b)・`SIGN-6`）。
//! client crate の本番ファイルに、許可リストを discovery から導く経路と、外から方針を作る口が無いことを数える。
//! 発見的な走査で、通っても `OCL-50`・`OCL-59` を満たしたことにならない（`ACPT-7`・`CG-2`）。
//! 人のレビュー（`TASK-83`）の代わりにならない。失敗の表示は規則 ID・パス・行番号・件数だけにする。

use std::fs;
use std::path::{Path, PathBuf};

/// 試験のファイルか（名前が `tests.rs`・`_tests.rs` 終わり、またはパスに `tests` を含む）。
fn is_test_path(rel: &Path) -> bool {
    let name = rel.file_name().and_then(|n| n.to_str()).unwrap_or("");
    name == "tests.rs"
        || name.ends_with("_tests.rs")
        || rel.components().any(|c| c.as_os_str() == "tests")
}

fn collect(dir: &Path, root: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            collect(&p, root, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            let rel = p.strip_prefix(root).unwrap().to_path_buf();
            if !is_test_path(&rel) {
                out.push(rel);
            }
        }
    }
}

/// 本番の行を (行番号, 行) で返す。`#[cfg(test)]` の次の項目とコメント行を除き、後ろは打ち切らない。
fn production_lines(src: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].trim();
        if t.starts_with("#[cfg(test)]") {
            i += 1;
            while i < lines.len() && lines[i].trim().starts_with("#[") {
                i += 1;
            }
            let mut depth: i32 = 0;
            let mut seen = false;
            while i < lines.len() {
                let l = lines[i];
                depth += l.matches('{').count() as i32 - l.matches('}').count() as i32;
                seen |= l.contains('{');
                i += 1;
                if (!seen && l.trim_end().ends_with(';')) || (seen && depth <= 0) {
                    break;
                }
            }
            continue;
        }
        if !t.starts_with("//") {
            out.push((i + 1, lines[i].to_string()));
        }
        i += 1;
    }
    out
}

/// D1: discovery のメタデータの名指し。
fn d1(lines: &[(usize, String)]) -> Vec<usize> {
    const WORDS: [&str; 4] = [
        "_alg_values_supported",
        "openid-configuration",
        "oauth-authorization-server",
        "discovery",
    ];
    lines
        .iter()
        .filter(|(_, l)| {
            let l = l.to_lowercase();
            WORDS.iter().any(|w| l.contains(w))
        })
        .map(|(n, _)| *n)
        .collect()
}

/// D2: 文字列から `AllowedAlg` を作る呼び出し（定義の行は数えない）。
/// `Self::`・型の別名を経る呼び出しも拾うため、型名を問わない。
fn d2(lines: &[(usize, String)]) -> Vec<usize> {
    lines
        .iter()
        .filter(|(_, l)| l.contains("from_exact_name") && !l.contains("fn from_exact_name"))
        .map(|(n, _)| *n)
        .collect()
}

/// D3: 許可リスト・方針・照合済みの発行者を外から作る trait の実装と derive。
fn d3(lines: &[(usize, String)]) -> Vec<usize> {
    const TRAITS: [&str; 7] = [
        "Default",
        "FromStr",
        "From<",
        "TryFrom<",
        "FromIterator<",
        "Deserialize",
        "Extend<",
    ];
    lines
        .iter()
        .enumerate()
        .filter(|(i, (_, l))| {
            let imp = l.contains("impl")
                && (l.contains("for AllowedAlg")
                    || l.contains("for VerifierPolicy")
                    || l.contains("for PolicyValues")
                    || l.contains("for RegisteredAlgs")
                    || l.contains("for VerifiedIssuer")
                    || l.contains("for IatFutureTolerance")
                    || l.contains("for PolicyKind"))
                && TRAITS.iter().any(|t| l.contains(t));
            let der = l.contains("#[derive(")
                && (l.contains("Deserialize") || l.contains("Default"))
                && derive_target_is(
                    &lines[*i..],
                    &[
                        "AllowedAlg",
                        "VerifierPolicy",
                        "PolicyValues",
                        "RegisteredAlgs",
                        "VerifiedIssuer",
                        "IatFutureTolerance",
                        "PolicyKind",
                    ],
                );
            imp || der
        })
        .map(|(_, (n, _))| *n)
        .collect()
}

/// D4（`TASK-322` 5/6。`OCL-53`）: `ExpectedIssuer` を `new` の外から作る口。
/// 型の定義の行は数えず、構築の式・外から作る trait の実装・derive を数える。
/// 検出するのは型名を書いた構築式（`ExpectedIssuer(` 等）に限る。`impl ExpectedIssuer` 内の
/// `Self(` による構築は走査しない限界で、`new` 以外の口は人のレビュー（TASK-83）で確かめる。
fn d4(lines: &[(usize, String)]) -> Vec<usize> {
    const TRAITS: [&str; 6] = [
        "Default",
        "FromStr",
        "From<",
        "TryFrom<",
        "FromIterator<",
        "Deserialize",
    ];
    lines
        .iter()
        .enumerate()
        .filter(|(i, (_, l))| {
            let ctor = l.contains("ExpectedIssuer(") && !l.contains("struct ExpectedIssuer");
            let imp = l.contains("impl")
                && l.contains("for ExpectedIssuer")
                && TRAITS.iter().any(|t| l.contains(t));
            let der = l.contains("#[derive(")
                && (l.contains("Deserialize") || l.contains("Default"))
                && derive_target_is(&lines[*i..], &["ExpectedIssuer"]);
            ctor || imp || der
        })
        .map(|(_, (n, _))| *n)
        .collect()
}

/// derive の直後の型定義が `targets` のいずれかかを見る（対象外の型は拒否しない）。
pub(super) fn derive_target_is(rest: &[(usize, String)], targets: &[&str]) -> bool {
    for (_, l) in rest {
        let t = l.trim_start();
        if let Some(pos) = t.find("struct ").or_else(|| t.find("enum ")) {
            let name = t[pos..].split_whitespace().nth(1).unwrap_or("");
            let name = name.split(['<', '(', '{', ';']).next().unwrap_or("");
            return targets.contains(&name);
        }
    }
    false
}

pub(super) fn scan_all() -> Vec<(PathBuf, Vec<(usize, String)>)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect(&root, &root, &mut files);
    files
        .into_iter()
        .map(|rel| {
            let src = fs::read_to_string(root.join(&rel)).unwrap();
            let lines = production_lines(&src);
            (rel, lines)
        })
        .collect()
}

#[test]
fn coverage_guard_sees_the_production_files() {
    let all = scan_all();
    let names: Vec<String> = all.iter().map(|(p, _)| p.display().to_string()).collect();
    assert!(
        names.iter().any(|n| n == "thin_verifier.rs"),
        "files={}",
        names.len()
    );
    assert!(names.iter().any(|n| n == "lib.rs"), "files={}", names.len());
    assert!(
        !names.iter().any(|n| n.contains("tests")),
        "test file scanned"
    );
}

#[test]
fn ocl50_d1_no_discovery_metadata_in_production() {
    for (rel, lines) in scan_all() {
        let hits = d1(&lines);
        assert!(hits.is_empty(), "D1 {} lines={hits:?}", rel.display());
    }
}

/// 期待の表: 呼び出しは `thin_verifier.rs` の 1 件（ヘッダの `alg` の解釈。許可リストを作る経路ではない）。
/// 増えたら人のレビューでこの表を直すまで失敗する（`TASK-324` が登録の設定を読む経路を足すときなど）。
#[test]
fn ocl50_d2_from_exact_name_call_sites_match_the_expected_table() {
    let mut found = Vec::new();
    for (rel, lines) in scan_all() {
        for n in d2(&lines) {
            found.push((rel.display().to_string(), n));
        }
    }
    let files: Vec<&str> = found.iter().map(|(f, _)| f.as_str()).collect();
    assert_eq!(files, ["thin_verifier.rs"], "D2 sites={found:?}");
}

#[test]
fn ocl50_d3_no_external_constructors_for_allowlist_or_policy() {
    for (rel, lines) in scan_all() {
        let hits = d3(&lines);
        assert!(hits.is_empty(), "D3 {} lines={hits:?}", rel.display());
    }
}

#[test]
fn ocl53_d4_expected_issuer_has_no_constructor_outside_new() {
    for (rel, lines) in scan_all() {
        let hits = d4(&lines);
        assert!(hits.is_empty(), "D4 {} lines={hits:?}", rel.display());
    }
}

#[test]
fn ocl53_d4_positive_controls() {
    assert_eq!(d4(&numbered("let i = ExpectedIssuer(v);")).len(), 1);
    assert_eq!(
        d4(&numbered("pub(crate) struct ExpectedIssuer(String);")).len(),
        0
    );
    assert_eq!(d4(&numbered("impl FromStr for ExpectedIssuer {")).len(), 1);
    assert_eq!(d4(&numbered("impl ExpectedIssuer {")).len(), 0);
    assert_eq!(
        d4(&numbered(
            "#[derive(Default)]\npub struct ExpectedIssuer(String);"
        ))
        .len(),
        1
    );
    assert_eq!(
        d4(&numbered("#[derive(Default)]\npub struct Other(String);")).len(),
        0
    );
}

/// D5（`TASK-322` 6/6。`OCL-53`）: 開発の構成の入口 `new_development` が本番の行に出る数。
/// 起動の口へ結線して `cfg(test)` を外すと落ちる。外すのは人が許可リスト（`DPOL-32`）を記録した後で、表を直す。
fn d5(lines: &[(usize, String)]) -> Vec<usize> {
    lines
        .iter()
        .filter(|(_, l)| l.contains("new_development"))
        .map(|(n, _)| *n)
        .collect()
}

#[test]
fn ocl53_d5_development_entry_is_not_in_production_lines() {
    for (rel, lines) in scan_all() {
        let hits = d5(&lines);
        assert!(hits.is_empty(), "D5 {} lines={hits:?}", rel.display());
    }
}

#[test]
fn ocl53_d5_positive_controls() {
    let open = "pub(crate) fn new_development(v: String) -> Self {\n    Self(v)\n}\n";
    assert_eq!(d5(&production_lines(open)).len(), 1);
    let gated = format!("#[cfg(test)]\n{open}fn real() {{}}\n");
    assert_eq!(d5(&production_lines(&gated)).len(), 0);
    assert_eq!(production_lines(&gated).len(), 1);
}

/// D6（`TASK-320`）: 認可の開始の本番ファイルが、許可リストと鍵の型・署名方式の欄に触れない。
/// D1 の語を使わずにメタデータから方式を導く形を数える（`OCL-54`・`SIGN-6`）。
fn d6(lines: &[(usize, String)]) -> Vec<usize> {
    const WORDS: [&str; 7] = [
        "AllowedAlg",
        "VerifierPolicy",
        "PolicyValues",
        "RegisteredAlgs",
        "JwkEntry",
        "_alg",
        "alg_values",
    ];
    lines
        .iter()
        .filter(|(_, l)| WORDS.iter().any(|w| l.contains(w)))
        .map(|(n, _)| *n)
        .collect()
}

/// 認可の開始の本番ファイルか。開始した値の公開の口（`pending_port.rs`）を含む。
fn is_authorization_start(rel: &Path) -> bool {
    rel.starts_with("authorization_start")
        || rel == Path::new("authorization_start.rs")
        || rel == Path::new("pending_port.rs")
}

#[test]
fn ocl54_d6_authorization_start_does_not_touch_the_allowlist() {
    let mut seen = 0;
    for (rel, lines) in scan_all() {
        if is_authorization_start(&rel) {
            seen += 1;
            assert!(!lines.is_empty());
            let hits = d6(&lines);
            assert!(hits.is_empty(), "D6 {} lines={hits:?}", rel.display());
        }
    }
    assert_eq!(seen, 9, "D6 target files");
}

#[test]
fn ocl54_d6_positive_controls() {
    assert_eq!(d6(&numbered("let a: AllowedAlg;")).len(), 1);
    assert_eq!(d6(&numbered("p: VerifierPolicy,")).len(), 1);
    assert_eq!(d6(&numbered("v: PolicyValues,")).len(), 1);
    assert_eq!(d6(&numbered("r: RegisteredAlgs,")).len(), 1);
    assert_eq!(d6(&numbered("keys: Vec<JwkEntry>,")).len(), 1);
    assert_eq!(d6(&numbered("id_token_signing_alg: String,")).len(), 1);
    assert_eq!(d6(&numbered("meta.alg_values")).len(), 1);
    assert_eq!(d6(&numbered("// AllowedAlg")).len(), 0);
}

/// D7（`TASK-320`。`OCL-59` の (a)）: 照合に関わる型・口の名前。
const CALLBACK_TYPES: [&str; 18] = [
    "RequestState",
    "Nonce",
    "CodeVerifier",
    "PendingAuthorization",
    "CallbackParams",
    "CodeExchange",
    "ExchangedTokens",
    "PartiallyMatched",
    "IdTokenVerifyPort",
    "BrowserBindingValue",
    "StateSetCookieValue",
    "CallbackOutcome",
    "PendingKey",
    "CallbackGuard",
    "BegunAuthorization",
    "PeekOutcome",
    "ConsumeOutcome",
    "PendingAuthorizationStore",
];

/// D7: 素の `pub`（`pub(..)` は除く）の行が、照合の型・口の名前を出す。
fn d7_bare_pub(lines: &[(usize, String)]) -> Vec<usize> {
    lines
        .iter()
        .filter(|(_, l)| {
            l.trim_start().starts_with("pub ") && CALLBACK_TYPES.iter().any(|t| l.contains(t))
        })
        .map(|(n, _)| *n)
        .collect()
}

/// D7: 公開のモジュールの行が、照合の値・型に触れる。
fn d7_public_module(lines: &[(usize, String)]) -> Vec<usize> {
    lines
        .iter()
        .filter(|(_, l)| {
            ["nonce", "code_verifier"]
                .iter()
                .chain(CALLBACK_TYPES.iter())
                .any(|w| l.contains(w))
        })
        .map(|(n, _)| *n)
        .collect()
}

/// D7: 値の名前まで見る公開のモジュールのファイルか（`pending_port.rs` は `D-2026-12-30-12` の (3)(a)）。
fn is_public_module(rel: &Path) -> bool {
    rel == Path::new("pending_port.rs")
        || rel == Path::new("refresh_coalesce.rs")
        || rel.starts_with("refresh_coalesce")
}

/// D7: crate の公開の口の宣言。
fn d7_exports(lines: &[(usize, String)]) -> Vec<&str> {
    lines
        .iter()
        .map(|(_, l)| l.trim())
        .filter(|l| l.starts_with("pub mod ") || l.starts_with("pub use "))
        .collect()
}

#[test]
fn ocl59_d7_callback_matching_is_not_exposed() {
    let mut public_files = 0;
    for (rel, lines) in scan_all() {
        let hits = d7_bare_pub(&lines);
        assert!(hits.is_empty(), "D7 {} lines={hits:?}", rel.display());
        if rel == Path::new("lib.rs") {
            assert_eq!(
                d7_exports(&lines),
                ["pub mod pending_port;", "pub mod refresh_coalesce;"],
                "D7 exports"
            );
        }
        if is_public_module(&rel) {
            public_files += 1;
            let hits = d7_public_module(&lines);
            assert!(hits.is_empty(), "D7 {} lines={hits:?}", rel.display());
        }
    }
    assert_eq!(public_files, 7, "D7 public module files");
}

// 公開の口のモジュールの本番の行に値の名前の行を足すと、同じ判定で落ちる。
#[test]
fn ocl59_d7_a_value_name_in_the_port_module_is_detected() {
    let all = scan_all();
    let (rel, lines) = all
        .iter()
        .find(|(rel, _)| rel == Path::new("pending_port.rs"))
        .unwrap();
    assert!(is_public_module(rel));
    assert!(d7_public_module(lines).is_empty());
    for line in ["pub fn nonce(&self) {}", "pub fn code_verifier(&self) {}"] {
        let mut broken = lines.clone();
        broken.extend(numbered(line));
        assert_eq!(d7_public_module(&broken).len(), 1, "{line}");
    }
}

#[test]
fn ocl59_d7_positive_controls() {
    assert_eq!(
        d7_bare_pub(&numbered("pub trait CodeExchangePort {")).len(),
        1
    );
    assert_eq!(
        d7_bare_pub(&numbered("    pub fn f(p: PendingAuthorization)")).len(),
        1
    );
    assert_eq!(
        d7_bare_pub(&numbered("pub(crate) trait CodeExchangePort {")).len(),
        0
    );
    assert_eq!(d7_public_module(&numbered("fn f(nonce: &str) {}")).len(), 1);
    assert_eq!(d7_public_module(&numbered("fn f(value: &str) {}")).len(), 0);
    let exports = numbered("pub mod a;\npub use b::C;\nmod d;");
    assert_eq!(d7_exports(&exports), ["pub mod a;", "pub use b::C;"]);
}

/// D7: 公開のモジュール `pending_port.rs` の本番の行の全部（空行とコメントを除く）。
/// 上の D7 は決めた語しか見ないので、`state` などの別の名前の取り出し口はここで落とす。
/// 表を直すのは公開の形を変えるときで、`D-2026-12-30-10` の (3)(c) の範囲の見直しが要る。
const PENDING_PORT_SURFACE: &str = include_str!("pending_port_surface.txt");

/// 行の前後の空白を落とし、空行を除いて並べる。
fn surface(lines: &[(usize, String)]) -> Vec<&str> {
    lines
        .iter()
        .map(|(_, l)| l.trim())
        .filter(|l| !l.is_empty())
        .collect()
}

/// 開始した値の口の型の名前。公開のモジュールの外の `impl` も公開の口を増やせる。
const PORT_TYPES: [&str; 10] = [
    "PendingStartKey",
    "SealedPending",
    "PendingPut",
    "PendingPeek",
    "PendingConsume",
    "PendingStoreFailed",
    "PendingContext",
    "PendingSealFailed",
    "PendingStartStore",
    "PendingSealPort",
];

/// 口の型の `impl` の見出し。複数行の見出しは `{` のある行までつなげる。
fn port_impls(lines: &[(usize, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (i, (_, first)) in lines.iter().enumerate() {
        if !first.trim().starts_with("impl") {
            continue;
        }
        let mut head = String::new();
        for (_, l) in &lines[i..] {
            if !head.is_empty() {
                head.push(' ');
            }
            head.push_str(l.trim());
            if l.contains('{') {
                break;
            }
        }
        if PORT_TYPES.iter().any(|t| head.contains(t)) {
            out.push(head);
        }
    }
    out
}

#[test]
fn ocl59_d7_pending_port_surface_is_pinned() {
    // `production_lines` は `#[cfg(test)]` の後ろを読み飛ばすので、口のファイルに `cfg` を置かせない。
    let raw = include_str!("../../pending_port.rs");
    assert!(
        !raw.lines()
            .any(|l| !l.trim_start().starts_with("//") && l.contains("cfg")),
        "D7 cfg in the port module"
    );
    let all = scan_all();
    let port: Vec<&[(usize, String)]> = all
        .iter()
        .filter(|(rel, _)| rel == Path::new("pending_port.rs"))
        .map(|(_, lines)| lines.as_slice())
        .collect();
    assert_eq!(port.len(), 1, "D7 surface file");
    let expected: Vec<&str> = PENDING_PORT_SURFACE.lines().collect();
    assert_eq!(surface(port[0]), expected, "D7 surface");
    // 公開のモジュールの外で口の型に `impl` を足せるのは、下の 2 つだけ（試験のファイルは対象外）。
    let outside: Vec<(String, String)> = all
        .iter()
        .filter(|(rel, _)| rel != Path::new("pending_port.rs"))
        .flat_map(|(rel, lines)| {
            port_impls(lines)
                .into_iter()
                .map(move |l| (rel.display().to_string(), l))
        })
        .collect();
    assert_eq!(
        outside,
        [
            (
                "authorization_start/pending_store/sealed.rs".to_owned(),
                "impl PendingContext {".to_owned()
            ),
            (
                "authorization_start/pending_store.rs".to_owned(),
                "impl PendingStartKey {".to_owned()
            ),
        ],
        "D7 impls outside the public module"
    );
    // その 2 つの `impl` があるファイルに、素の `pub` の行は置かない。
    for (rel, lines) in &all {
        if rel.starts_with("authorization_start/pending_store")
            || rel == Path::new("authorization_start/pending_store.rs")
        {
            let bare: Vec<usize> = lines
                .iter()
                .filter(|(_, l)| l.trim_start().starts_with("pub "))
                .map(|(n, _)| *n)
                .collect();
            assert!(bare.is_empty(), "D7 {} lines={bare:?}", rel.display());
        }
    }
}

#[test]
fn ocl59_d7_surface_positive_controls() {
    let lines = numbered("pub fn state(&self) {}\n\n  // c\n    Extra(SecretString),");
    assert_eq!(
        surface(&lines),
        ["pub fn state(&self) {}", "Extra(SecretString),"]
    );
    let impls = numbered("impl fmt::Display for SealedPending {\nimpl Other {");
    assert_eq!(
        port_impls(&impls),
        ["impl fmt::Display for SealedPending {"]
    );
    let split = numbered("impl\n    fmt::Display for SealedPending\n{");
    assert_eq!(
        port_impls(&split),
        ["impl fmt::Display for SealedPending {"]
    );
}

/// D8（`TASK-320`。`OCL-59` の (a)）: 照合と口の呼び出しの形。
const CALLBACK_CALLS: [&str; 8] = [
    ".state.matches(",
    ".browser_binding.matches(",
    ".issuer.as_str()",
    "at_hash(&",
    ".nonce.matches(",
    ".exchange(",
    ".verify_id_token(",
    ".consume_once(",
];

fn d8(lines: &[(usize, String)], call: &str) -> usize {
    lines.iter().filter(|(_, l)| l.contains(call)).count()
}

/// 期待の表: 各呼び出しは `callback.rs` の 1 件だけ。増えたら人のレビューでこの表を直すまで失敗する。
#[test]
fn ocl59_d8_matching_call_sites_match_the_expected_table() {
    let all = scan_all();
    for call in CALLBACK_CALLS {
        let found: Vec<(String, usize)> = all
            .iter()
            .map(|(rel, lines)| (rel.display().to_string(), d8(lines, call)))
            .filter(|(_, n)| *n > 0)
            .collect();
        assert_eq!(
            found,
            [("authorization_start/callback.rs".to_owned(), 1)],
            "D8 {call}"
        );
    }
}

#[test]
fn ocl59_d8_positive_controls() {
    let lines = numbered("x.exchange(r);\ny.exchange(r);\nfn exchange(&self);\n// z.exchange(r)");
    assert_eq!(d8(&lines, ".exchange("), 2);
    assert_eq!(d8(&numbered("a.compare_exchange(0, 1)"), ".exchange("), 0);
    assert_eq!(
        d8(&numbered("v != self.issuer.as_str()"), ".issuer.as_str()"),
        1
    );
    assert_eq!(d8(&numbered("let e = at_hash(&t, s);"), "at_hash(&"), 1);
    assert_eq!(
        d8(&numbered("fn at_hash(access_token: &S) {}"), "at_hash(&"),
        0
    );
}

/// 改行の位置で結果が変わらないように、空白を除いてつなげる。
pub(super) fn without_spaces(lines: &[(usize, String)]) -> String {
    lines
        .iter()
        .flat_map(|(_, l)| l.chars())
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// D9（`TASK-320`）: `RequestState`・`Nonce` の `expose` の呼び出しは、認可要求の URL の引数の 2 箇所と、
/// 保存の値を暗号の口に渡す平文を作る 2 箇所（`pending_store/sealed.rs`。`D-2026-12-30-8` の (3)(a)）だけ。
/// 平文を作る 2 箇所は URL の例外とは別の範囲で、同じ記録の 2026-12-30 の追記にある。
/// 比較用の `digest_eq` が内側の値を取り出す箇所は、D9 の対象外。
/// Cookie の名前を導く `state_tag` と保存の鍵を導く `state_store_key` の取り出しも対象外で、`make secret-expose` が受け持つ。
/// 例外の範囲は `docs/records/authz-request-url-state-nonce-exception.md`。増やすなら範囲の見直しが要る。
/// 別名の変数からの取り出しは見えない（件数の増加は `make secret-expose` が受け持つ）。`TASK-83` の代わりにならない。
fn d9_uses(lines: &[(usize, String)]) -> usize {
    const WORDS: [&str; 4] = [
        "state.expose",
        "nonce.expose",
        "RequestState::expose",
        "Nonce::expose",
    ];
    let src = without_spaces(lines);
    WORDS.iter().map(|w| src.matches(w).count()).sum()
}

/// D9: URL の引数の名前と値の対が、それぞれ出る数。
fn d9_arguments(lines: &[(usize, String)]) -> [usize; 2] {
    let src = without_spaces(lines);
    [r#"("state",state.expose())"#, r#"("nonce",nonce.expose())"#].map(|w| src.matches(w).count())
}

#[test]
fn ocl47_d9_state_and_nonce_are_exposed_only_for_the_url_parameters() {
    let all = scan_all();
    let found: Vec<(String, usize)> = all
        .iter()
        .map(|(rel, lines)| (rel.display().to_string(), d9_uses(lines)))
        .filter(|(_, n)| *n > 0)
        .collect();
    let expected = [
        ("authorization_start/pending_store/sealed.rs".to_owned(), 2),
        ("authorization_start.rs".to_owned(), 2),
    ];
    assert_eq!(found, expected, "D9");
    let arguments: Vec<[usize; 2]> = all
        .iter()
        .filter(|(rel, _)| rel == Path::new("authorization_start.rs"))
        .map(|(_, lines)| d9_arguments(lines))
        .collect();
    assert_eq!(arguments, [[1, 1]], "D9 arguments");
    let plaintext: Vec<usize> = all
        .iter()
        .filter(|(rel, _)| rel == Path::new("authorization_start/pending_store/sealed.rs"))
        .map(|(_, lines)| {
            without_spaces(lines)
                .matches("encode(&[FORMAT_VERSION,state.expose(),nonce.expose(),")
                .count()
        })
        .collect();
    assert_eq!(plaintext, [1], "D9 sealed plaintext");
}

#[test]
fn ocl47_d9_positive_controls() {
    let ok = numbered(
        "(\"state\", state.expose()),\n(\"nonce\",\n    nonce\n    .expose()),\n// state.expose()",
    );
    assert_eq!(d9_uses(&ok), 2);
    assert_eq!(d9_arguments(&ok), [1, 1]);
    let third = numbered(
        "(\"state\", state.expose()),\n(\"nonce\", nonce.expose()),\nlet s = self.state.expose();",
    );
    assert_eq!(d9_uses(&third), 3);
    let swapped = numbered("(\"state\", nonce.expose()),\n(\"nonce\", state.expose()),");
    assert_eq!(d9_arguments(&swapped), [0, 0]);
    assert_eq!(d9_uses(&numbered("RequestState::expose(&s)")), 1);
    assert_eq!(d9_uses(&numbered("Nonce::expose(&n)")), 1);
    assert_eq!(d9_uses(&numbered("code_verifier.expose()")), 0);
    assert_eq!(
        d9_uses(&numbered("#[cfg(test)]\nfn t() {\n    state.expose();\n}")),
        0
    );
}

/// D10（`TASK-320`。`SECR-11`）: 認可の開始の本番ファイルに、ログと標準出力への書き出しが無い。
fn d10(lines: &[(usize, String)]) -> Vec<usize> {
    const WORDS: [&str; 13] = [
        "tracing", "log::", "log!", "print!", "println!", "dbg!", "trace!", "debug!", "info!",
        "warn!", "error!", "stdout", "stderr",
    ];
    lines
        .iter()
        .filter(|(_, l)| WORDS.iter().any(|w| l.contains(w)))
        .map(|(n, _)| *n)
        .collect()
}

#[test]
fn secr11_d10_authorization_start_writes_no_log() {
    let mut seen = 0;
    for (rel, lines) in scan_all() {
        if is_authorization_start(&rel) {
            seen += 1;
            assert!(!lines.is_empty());
            let hits = d10(&lines);
            assert!(hits.is_empty(), "D10 {} lines={hits:?}", rel.display());
        }
    }
    assert_eq!(seen, 9, "D10 target files");
}

#[test]
fn secr11_d10_positive_controls() {
    for line in [
        "use tracing::Level;",
        "log::logger();",
        "log!(l, s);",
        "print!(s);",
        "println!(s);",
        "eprint!(s);",
        "eprintln!(s);",
        "dbg!(s);",
        "trace!(s);",
        "debug!(s);",
        "info!(s);",
        "warn!(s);",
        "error!(s);",
        "std::io::stdout();",
        "std::io::stderr();",
    ] {
        assert_eq!(d10(&numbered(line)).len(), 1, "{line}");
    }
    assert_eq!(d10(&numbered("// println!(s)")).len(), 0);
    assert_eq!(d10(&numbered("write!(hex, \"{b:02x}\")?;")).len(), 0);
}

/// D11（`TASK-324` 3/6。`OCL-54`・`SIGN-6`・`SIGN-50`）: 許可する方式・方針と照合済みの発行者を作る入口。
/// (語, その定義の行の語)。
const ENTRY_WORDS: [(&str, Option<&str>); 9] = [
    ("RegisteredAlgs::new", None),
    ("RegisteredAlgs(", Some("struct RegisteredAlgs")),
    ("from_registration", Some("fn from_registration")),
    ("PolicyValues::new", None),
    ("IdTokenVerifier::new", None),
    ("VerifierPolicy::new", None),
    // 許容幅は組込み先の設定の値だけを使う（本番の呼び出しは 0 件）。
    ("IatFutureTolerance::new", None),
    ("VerifiedIssuer(", Some("struct VerifiedIssuer")),
    ("into_verifier_policy", Some("fn into_verifier_policy")),
];

/// D11: 定義の行を除き、語を含む行の数。
fn d11(lines: &[(usize, String)], word: &str, definition: Option<&str>) -> usize {
    lines
        .iter()
        .filter(|(_, l)| l.contains(word) && !definition.is_some_and(|d| l.contains(d)))
        .count()
}

/// (ファイル, 件数) のうち、件数が 0 でないもの。
pub(super) fn counts(
    all: &[(PathBuf, Vec<(usize, String)>)],
    count: impl Fn(&[(usize, String)]) -> usize,
) -> Vec<(String, usize)> {
    all.iter()
        .map(|(rel, lines)| (rel.display().to_string(), count(lines)))
        .filter(|(_, n)| *n > 0)
        .collect()
}

/// 期待の表: 方針を作る本番の呼び出しは 2 件。登録の方式 1 つを引数で受ける `id_token.rs` と、
/// `from_registration` が作った値だけを渡す `policy_values.rs`（`into_verifier_policy`）。
/// `VerifiedIssuer(` の構築は、発行者を照合する `provider_metadata.rs` の 1 件だけ。
/// 増えたら、渡す値の出どころが登録の設定かを人のレビューで確かめて表を直すまで失敗する。
#[test]
fn ocl54_sign6_d11_allowlist_entry_points_match_the_expected_table() {
    let all = scan_all();
    for (word, definition) in ENTRY_WORDS {
        let found = counts(&all, |lines| d11(lines, word, definition));
        let expected: &[(&str, usize)] = match word {
            "VerifierPolicy::new" => &[("policy_values.rs", 1), ("thin_verifier/id_token.rs", 1)],
            "VerifiedIssuer(" => &[("authorization_start/provider_metadata.rs", 1)],
            _ => &[],
        };
        let found: Vec<(&str, usize)> = found.iter().map(|(f, n)| (f.as_str(), *n)).collect();
        assert_eq!(found, expected, "D11 {word}");
    }
    // 型の中では型名を書かずに作れるので、型を定義するファイルは `Self` の形も数える。
    // `Self(` は他の型の構築にも当たるため、対象のファイルを絞る。期待は `policy_values.rs` の 1 件だけで、
    // `VerifiedIssuer` を定義する `provider_metadata.rs` は 0 件（照合を通らない構築子を足すと落ちる）。
    let own_files: [(&str, &[&str]); 2] = [
        (
            "Self(",
            &[
                "policy_values.rs",
                "authorization_start/provider_metadata.rs",
            ],
        ),
        (
            "Self::new(",
            &[
                "policy_values.rs",
                "thin_verifier.rs",
                "thin_verifier/id_token.rs",
            ],
        ),
    ];
    for (word, files) in own_files {
        let mut found = counts(&all, |lines| d11(lines, word, None));
        found.retain(|(f, _)| files.contains(&f.as_str()));
        assert_eq!(found, [("policy_values.rs".to_owned(), 1)], "D11 {word}");
    }
}

#[test]
fn ocl54_sign6_d11_positive_controls() {
    for (word, definition) in ENTRY_WORDS {
        let call = format!("let x = {word}(v);");
        assert_eq!(d11(&numbered(&call), word, definition), 1, "{word}");
        let comment = format!("// {call}");
        assert_eq!(d11(&numbered(&comment), word, definition), 0, "{word}");
        let gated = format!("#[cfg(test)]\nfn t() {{\n    {call}\n}}\n");
        assert_eq!(d11(&numbered(&gated), word, definition), 0, "{word}");
        if let Some(d) = definition {
            let line = format!("pub(crate) {d}(x: u8)");
            assert_eq!(d11(&numbered(&line), word, definition), 0, "{word}");
        }
    }
    // 関数値として渡す形
    let passed = numbered("xs.map(RegisteredAlgs::new)");
    assert_eq!(d11(&passed, "RegisteredAlgs::new", None), 1);
}

/// D12（`TASK-324` 3/6。`OCL-54`・`SIGN-6`）: 名前と `AllowedAlg` の対応を書く語。
const ALG_WORDS: [&str; 4] = ["::Es256", "::Rs256", "\"ES256\"", "\"RS256\""];

/// D12: 列挙子を取り込んで型名なしで書く形。
const ALG_IMPORTS: [&str; 2] = ["AllowedAlg::{", "AllowedAlg::*"];

fn d12(lines: &[(usize, String)], word: &str) -> usize {
    lines.iter().map(|(_, l)| l.matches(word).count()).sum()
}

/// 期待の表: 各語は `from_exact_name` の本体の 1 件だけ。取り込みは 0 件。
#[test]
fn ocl54_sign6_d12_alg_names_are_mapped_in_one_place() {
    let all = scan_all();
    for word in ALG_WORDS {
        let found = counts(&all, |lines| d12(lines, word));
        assert_eq!(found, [("thin_verifier.rs".to_owned(), 1)], "D12 {word}");
    }
    for word in ALG_IMPORTS {
        let found = counts(&all, |lines| d12(lines, word));
        assert!(found.is_empty(), "D12 {word} sites={found:?}");
    }
}

#[test]
fn ocl54_sign6_d12_positive_controls() {
    let mapping = numbered("\"ES256\" => AllowedAlg::Es256,\n\"RS256\" => Self::Rs256,");
    for word in ALG_WORDS {
        assert_eq!(d12(&mapping, word), 1, "{word}");
    }
    let imports = numbered("use x::AllowedAlg::{Es256};\nuse x::AllowedAlg::*;");
    for word in ALG_IMPORTS {
        assert_eq!(d12(&imports, word), 1, "{word}");
    }
    assert_eq!(d12(&numbered("// AllowedAlg::Es256"), "::Es256"), 0);
}

/// D13（`SIGN-50`）: アクセストークンの `typ` の綴りを書く語。
const ACCESS_TYP_WORD: &str = "\"at+jwt\"";

fn d13(lines: &[(usize, String)]) -> usize {
    lines
        .iter()
        .map(|(_, l)| l.matches(ACCESS_TYP_WORD).count())
        .sum()
}

/// 期待の表: 綴りは `TokenKind::typ` の 1 件だけ。他の本番の行に契約の値の写しを置かない。
#[test]
fn sign50_d13_access_typ_is_spelled_in_one_place() {
    let found = counts(&scan_all(), d13);
    assert_eq!(found, [("thin_verifier.rs".to_owned(), 1)], "D13");
}

#[test]
fn sign50_d13_positive_controls() {
    let copy = "const TYP: &str = \"at+jwt\";";
    assert_eq!(d13(&numbered(copy)), 1);
    assert_eq!(d13(&numbered(&format!("// {copy}"))), 0);
    let gated = format!("#[cfg(test)]\nfn t() {{\n    {copy}\n}}\n");
    assert_eq!(d13(&numbered(&gated)), 0);
}

pub(super) fn numbered(src: &str) -> Vec<(usize, String)> {
    production_lines(src)
}

#[test]
fn detectors_flag_positive_controls() {
    assert_eq!(
        d1(&numbered(
            "let a = meta.id_token_signing_alg_values_supported;"
        ))
        .len(),
        1
    );
    assert_eq!(d1(&numbered("// discovery")).len(), 0);
    assert_eq!(
        d2(&numbered("AllowedAlg::from_exact_name(&doc.alg)")).len(),
        1
    );
    assert_eq!(d2(&numbered("fn from_exact_name(name: &str)")).len(), 0);
    assert_eq!(d2(&numbered("Self::from_exact_name(x)")).len(), 1);
    assert_eq!(d2(&numbered("Alg::from_exact_name(x)")).len(), 1);
    // 関数値渡し・改行を挟む呼び出しも検出する
    assert_eq!(
        d2(&numbered("xs.filter_map(AllowedAlg::from_exact_name)")).len(),
        1
    );
    assert_eq!(d2(&numbered("AllowedAlg::from_exact_name\n(&x)")).len(), 1);
    assert_eq!(d3(&numbered("impl FromStr for AllowedAlg {")).len(), 1);
    assert_eq!(d3(&numbered("impl AllowedAlg {")).len(), 0);
    assert_eq!(
        d3(&numbered(
            "#[derive(Debug, Deserialize)]\npub struct AllowedAlg;"
        ))
        .len(),
        1
    );
    assert_eq!(
        d3(&numbered(
            "#[derive(Default)]\n#[non_exhaustive]\npub struct VerifierPolicy {"
        ))
        .len(),
        1
    );
    assert_eq!(
        d3(&numbered("impl From<Settings> for PolicyValues {")).len(),
        1
    );
    assert_eq!(d3(&numbered("impl PolicyValues {")).len(), 0);
    assert_eq!(
        d3(&numbered("impl From<Duration> for IatFutureTolerance {")).len(),
        1
    );
    assert_eq!(
        d3(&numbered(
            "#[derive(Default)]\npub(crate) struct IatFutureTolerance(i64);"
        ))
        .len(),
        1
    );
    assert_eq!(d3(&numbered("impl Default for PolicyKind {")).len(), 1);
    assert_eq!(
        d3(&numbered(
            "#[derive(Default)]\npub(crate) enum PolicyKind {"
        ))
        .len(),
        1
    );
    assert_eq!(
        d3(&numbered(
            "#[derive(Default)]\npub(crate) struct PolicyValues {"
        ))
        .len(),
        1
    );
    assert_eq!(
        d3(&numbered("impl From<Vec<AllowedAlg>> for RegisteredAlgs {")).len(),
        1
    );
    assert_eq!(d3(&numbered("impl RegisteredAlgs {")).len(), 0);
    assert_eq!(
        d3(&numbered(
            "#[derive(Default)]\npub(crate) struct RegisteredAlgs(Vec<AllowedAlg>);"
        ))
        .len(),
        1
    );
    assert_eq!(
        d3(&numbered("impl From<ExpectedIssuer> for VerifiedIssuer {")).len(),
        1
    );
    assert_eq!(d3(&numbered("impl VerifiedIssuer {")).len(), 0);
    for der in ["Default", "Deserialize"] {
        let src = format!("#[derive({der})]\npub(crate) struct VerifiedIssuer(ExpectedIssuer);");
        assert_eq!(d3(&numbered(&src)).len(), 1, "{der}");
    }
    // 対象外の型の derive は拒否しない
    assert_eq!(
        d3(&numbered(
            "#[derive(Default, Deserialize)]\npub struct Other;"
        ))
        .len(),
        0
    );
}

#[test]
fn cfg_test_exclusion_does_not_truncate_the_rest() {
    let src = "#[cfg(test)]\nmod t;\nfn real() { AllowedAlg::from_exact_name(&x) }\n";
    assert_eq!(d2(&production_lines(src)).len(), 1);
    let blk = "#[cfg(test)]\n#[allow(dead_code)]\nfn t() {\n    AllowedAlg::from_exact_name(&x);\n}\nfn r() {}\n";
    assert_eq!(d2(&production_lines(blk)).len(), 0);
    assert_eq!(production_lines(blk).len(), 1);
}
