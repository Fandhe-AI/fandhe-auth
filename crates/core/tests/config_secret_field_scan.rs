//! 設定の型が秘密値を直接持たないことの走査（`HOST-20`・`SECR-30`。TASK-726 の 8/10）。
//!
//! 対象は `src/auth_config.rs` と `src/auth_config/*.rs`（試験のファイルも除かない）。次が 0 件で合格する。
//! - S1: `AuthConfig` の欄の型が `Duration`・`Option<Duration>`・`u8`・`u32` でも `delivered_code_alphabet: String` でも
//!   `phone_only_invitation: PhoneOnlyInvitation` でも `provider_issuer: Option<IssuerSetting>` でもない
//! - S2: `AuthConfig` の欄の名前が秘密を示す語を含む（型によらない。大文字小文字を区別せず、語の `_` が無い綴りも数える）
//! - S3: 下の 4 つの型のほかに型の定義がある
//! - S4: `ValidConfig`・`ConfigError` の欄か、`ConfigErrorKind` の列挙子の形が想定と違う
//! - U: 検査不能（型が無い・2 つ以上ある・欄が 0 件・読めない行と型の定義の候補・ブロックコメント・下位のディレクトリ）
//!
//! 外す口は置かない（`DPOL-30`〜`DPOL-32`）。失敗の表示はファイル・行・規則名だけ（行が 0 なら全体）。
//! 限界: 整数や時間への符号化、同じ名前に付け替えた別の型、マクロで作る欄、他の module の設定の型は見えない。
//! 人のレビュー（`TASK-83`）の代わりにならず、`HOST-20` を確定にしない（`ACPT-7`）。

use std::fs;
use std::path::Path;

use fandhe_auth_core::auth_config::{AuthConfig, ConfigError, ConfigErrorKind, ValidConfig};

const EXPECTED: [(&str, &str); 4] = [
    ("struct", "AuthConfig"),
    ("struct", "ValidConfig"),
    ("struct", "ConfigError"),
    ("enum", "ConfigErrorKind"),
];

// ここか `ALPHABET` に足すときは、`{:?}`・`{:#?}`・`serde` の出力の照合の試験も足す（`HOST-20`）。
const ALLOWED_TYPES: [&str; 4] = ["Duration", "Option<Duration>", "u8", "u32"];

/// 秘密値でない文字列の欄（`validate` が数字の並び以外を拒否する）。
const ALPHABET: (&str, &str) = ("delivered_code_alphabet", "String");

/// 電話番号だけの招待の扱い。値を持たない列挙で、秘密を入れられない。
const PHONE_POLICY: (&str, &str) = ("phone_only_invitation", "PhoneOnlyInvitation");

/// 発行者の URL の欄。公開する値で、`validate` が userinfo つきの値を拒否し、型の `Debug` は値を出さない。
const PROVIDER_ISSUER: (&str, &str) = ("provider_issuer", "Option<IssuerSetting>");

/// `token`・`key` は既存の寿命の欄の名前に当たるので入れない。
const SECRET_WORDS: [&str; 10] = [
    "secret",
    "password",
    "passwd",
    "passphrase",
    "private_key",
    "pepper",
    "kek",
    "credential",
    "connection_string",
    "dsn",
];

#[derive(Debug, PartialEq, Eq)]
struct Violation {
    file: String,
    line: usize,
    rule: &'static str,
}

fn violation(file: &str, line: usize, rule: &'static str) -> Violation {
    Violation {
        file: file.to_owned(),
        line,
        rule,
    }
}

fn is_ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

fn without_visibility(line: &str) -> &str {
    if let Some(rest) = line.strip_prefix("pub ") {
        rest
    } else if let Some(rest) = line.strip_prefix("pub(") {
        rest.split_once(") ").map_or(line, |(_, r)| r)
    } else {
        line
    }
}

/// 型の定義の行なら（キーワード, 名前, 名前より後）。
fn definition(line: &str) -> Option<(&str, &str, &str)> {
    let (keyword, rest) = without_visibility(line.trim()).split_once(' ')?;
    if !matches!(keyword, "struct" | "enum" | "union" | "type") {
        return None;
    }
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    let (name, tail) = rest.split_at(end);
    is_ident(name).then_some((keyword, name, tail))
}

/// 型を定義するキーワードを語として含むか。`definition` が読めない形を U にするために使う。
fn has_definition_keyword(line: &str) -> bool {
    line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|word| matches!(word, "struct" | "enum" | "union" | "type"))
}

/// 欄の名前が秘密を示す語を含むか。`privateKey` のような綴りも数える。
fn is_secret_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    SECRET_WORDS
        .iter()
        .any(|w| name.contains(w) || name.contains(&w.replace('_', "")))
}

fn is_skipped(line: &str) -> bool {
    line.trim().is_empty() || line.trim_start().starts_with("//")
}

/// `名前: 型,` の 1 行。型の括弧が行内で閉じないものは読めない。
fn field(line: &str) -> Option<(&str, &str)> {
    let (name, ty) = without_visibility(line.trim()).split_once(": ")?;
    let ty = ty.strip_suffix(',')?;
    let count = |set: &str| ty.chars().filter(|&c| set.contains(c)).count();
    (is_ident(name) && count("<([") == count(">)]")).then_some((name, ty))
}

/// 欄（列挙子）1 行の違反の規則。
fn body_line(owner: &str, line: &str) -> Vec<&'static str> {
    if owner == "ConfigErrorKind" {
        let bare = line.trim().strip_suffix(',').is_some_and(is_ident);
        return match (bare, line.trim_start().starts_with('#')) {
            (true, _) => vec![],
            (false, true) => vec!["U"],
            (false, false) => vec!["S4"],
        };
    }
    let Some((name, ty)) = field(line) else {
        return vec!["U"];
    };
    let mut rules = Vec::new();
    match owner {
        "AuthConfig" => {
            if !ALLOWED_TYPES.contains(&ty)
                && ![ALPHABET, PHONE_POLICY, PROVIDER_ISSUER].contains(&(name, ty))
            {
                rules.push("S1");
            }
            if is_secret_name(name) {
                rules.push("S2");
            }
        }
        "ValidConfig" if (name, ty) != ("config", "AuthConfig") => rules.push("S4"),
        "ConfigError"
            if !matches!(
                (name, ty),
                ("item", "&'static str") | ("kind", "ConfigErrorKind")
            ) =>
        {
            rules.push("S4");
        }
        _ => {}
    }
    rules
}

/// （ファイル名, ソース）の一式の違反。
fn violations(files: &[(&str, &str)]) -> Vec<Violation> {
    let mut hits = Vec::new();
    let mut seen = [0usize; EXPECTED.len()];
    for &(file, src) in files {
        let lines: Vec<&str> = src.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            if is_skipped(line) {
                continue;
            }
            // ブロックコメントは定義や欄を隠せるので読まない。
            if line.contains("/*") {
                hits.push(violation(file, i + 1, "U"));
            }
            let Some((keyword, name, tail)) = definition(line) else {
                // 改行や属性で分かれた定義は読めないので通さない。
                if has_definition_keyword(line) {
                    hits.push(violation(file, i + 1, "U"));
                }
                continue;
            };
            let Some(at) = EXPECTED.iter().position(|&e| e == (keyword, name)) else {
                hits.push(violation(file, i + 1, "S3"));
                continue;
            };
            seen[at] += 1;
            let end = lines[i..].iter().position(|&l| l == "}").map(|n| i + n);
            let Some(end) = end.filter(|_| tail == " {") else {
                hits.push(violation(file, i + 1, "U"));
                continue;
            };
            let mut members = 0;
            for (j, body) in lines.iter().enumerate().take(end).skip(i + 1) {
                if is_skipped(body) {
                    continue;
                }
                members += 1;
                for rule in body_line(name, body) {
                    hits.push(violation(file, j + 1, rule));
                }
            }
            if members == 0 {
                hits.push(violation(file, i + 1, "U"));
            }
        }
    }
    for (&(_, name), count) in EXPECTED.iter().zip(seen) {
        if count != 1 {
            hits.push(violation(name, 0, "U"));
        }
    }
    hits
}

/// `auth_config/` の中で走査するファイル。名前による除外は置かない。
fn is_target(name: &str) -> bool {
    name.ends_with(".rs")
}

/// 対象のファイルの（名前, ソース）。
fn target_sources() -> Vec<(String, String)> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let read = |path: &Path| fs::read_to_string(path).expect("readable source");
    let mut out = vec![(
        "auth_config.rs".to_owned(),
        read(&src.join("auth_config.rs")),
    )];
    for entry in fs::read_dir(src.join("auth_config")).expect("readable directory") {
        let path = entry.expect("directory entry").path();
        assert!(!path.is_dir(), "U: subdirectory under auth_config");
        let name = path.file_name().and_then(|n| n.to_str()).expect("name");
        if is_target(name) {
            out.push((format!("auth_config/{name}"), read(&path)));
        }
    }
    out
}

/// HOST-20: 本体の設定の型に、秘密値を直接持つ欄は 0 件。
#[test]
fn config_types_hold_no_secret_field() {
    let sources = target_sources();
    let files: Vec<_> = sources
        .iter()
        .map(|(name, src)| (name.as_str(), src.as_str()))
        .collect();
    let found = violations(&files);
    assert!(found.is_empty(), "{found:#?}");
    // 例外の欄が改名されたら、例外の定義を見直す。
    for (name, ty) in [ALPHABET, PHONE_POLICY, PROVIDER_ISSUER] {
        let exception = format!("{name}: {ty},");
        assert!(
            sources[0].1.lines().any(|l| l.trim() == exception),
            "no {name}"
        );
    }
}

/// 必須の欄を埋め、発行者に `issuer` を渡した設定。
fn filled(issuer: &str) -> AuthConfig {
    let minute = std::time::Duration::from_secs(60);
    AuthConfig::new()
        .with_max_partition(minute)
        .with_first_passkey_grant_ttl(minute * 10)
        .with_status_probe_interval(minute)
        .with_status_snapshot_max_age(minute * 2)
        .with_external_login_flow_ttl(minute * 5)
        .with_outbox_lease(minute)
        .with_rp_iat_future_tolerance(minute)
        .with_client_assertion_max_lifetime(minute)
        .with_provider_issuer(issuer)
}

/// HOST-20・SECR-23: 検査前と検査後の `Debug` に、発行者の欄の値が出ない（`serde` の出力は下の型の確認で 0）。
#[test]
fn issuer_value_is_not_in_debug_output() {
    let raw = concat!("https://user", ":", "leak-marker@issuer.example.test");
    let unchecked = filled(raw);
    assert_eq!(unchecked.provider_issuer(), Some(raw));
    let accepted = "https://leak-marker.example.test";
    let valid = filled(accepted).validate().expect("accepted");
    assert_eq!(valid.config().provider_issuer(), Some(accepted));
    for shown in [
        format!("{unchecked:?}"),
        format!("{unchecked:#?}"),
        format!("{valid:?}"),
        format!("{valid:#?}"),
    ] {
        assert!(shown.contains("provider_issuer"), "{shown}");
        assert!(!shown.contains("leak-marker"), "{shown}");
        assert!(!shown.contains("example.test"), "{shown}");
    }
}

/// HOST-20・SECR-23: 拒否の表示に渡した値が出ず、userinfo つきの URL は `ValidConfig` に入らない。
#[test]
fn rejected_issuer_is_not_echoed() {
    let config = filled(concat!(
        "https://user",
        ":",
        "leak-marker@issuer.example.test"
    ));
    let error = config.validate().expect_err("userinfo is rejected");
    assert_eq!(
        (error.item(), error.kind()),
        ("provider_issuer", ConfigErrorKind::NotAllowed)
    );
    for shown in [
        format!("{error}"),
        format!("{error:?}"),
        format!("{error:#?}"),
    ] {
        assert!(!shown.contains("leak-marker"), "{shown}");
    }
}

/// 4 つの型がそろった違反の無いソース。
const CLEAN: &str = "\
pub struct AuthConfig {
    /// struct Hidden { password: String, }
    ttl: Duration,
    delivered_code_alphabet: String,
}
pub struct ValidConfig {
    config: AuthConfig,
}
pub struct ConfigError {
    item: &'static str,
    kind: ConfigErrorKind,
}
pub enum ConfigErrorKind {
    Unset,
}
";

fn rules(src: &str) -> Vec<&'static str> {
    violations(&[("t.rs", src)])
        .into_iter()
        .map(|v| v.rule)
        .collect()
}

/// `CLEAN` の `from` を `to` に置き換えたソースの違反。
fn mutated(from: &str, to: &str) -> Vec<&'static str> {
    assert!(CLEAN.contains(from), "{from}");
    rules(&CLEAN.replacen(from, to, 1))
}

fn with_field(line: &str) -> Vec<&'static str> {
    mutated("ttl: Duration,", line)
}

#[test]
fn clean_source_has_no_violation() {
    assert!(rules(CLEAN).is_empty());
    for ty in ALLOWED_TYPES {
        assert!(with_field(&format!("a: {ty},")).is_empty(), "{ty}");
    }
    for name in [
        "logout_token_lifetime",
        "api_key_max_lifetime",
        "first_passkey_grant_ttl",
    ] {
        assert!(with_field(&format!("{name}: Duration,")).is_empty());
    }
}

#[test]
fn test_named_files_are_scanned_too() {
    for name in ["validate.rs", "tests.rs", "x_tests.rs"] {
        assert!(is_target(name), "{name}");
    }
    assert!(!is_target("notes.md"));
}

#[test]
fn s1_rejects_every_other_type() {
    for ty in [
        "String",
        "Option<String>",
        "Vec<u8>",
        "[u8; 32]",
        "SecretString",
        "Option<SecretString>",
        "DbUrl",
        "Nested",
    ] {
        assert_eq!(with_field(&format!("a: {ty},")), ["S1"], "{ty}");
    }
    assert_eq!(
        mutated("alphabet: String", "alphabet: SecretString"),
        ["S1"]
    );
    assert_eq!(with_field("pub(crate) a: String,"), ["S1"]);
    assert_eq!(with_field("issuer: Option<String>,"), ["S1"]);
    assert_eq!(with_field("provider_issuer: Option<String>,"), ["S1"]);
    assert_eq!(with_field("other: Option<IssuerSetting>,"), ["S1"]);
    assert!(with_field("provider_issuer: Option<IssuerSetting>,").is_empty());
}

#[test]
fn s2_rejects_secret_names_whatever_the_type() {
    for word in SECRET_WORDS {
        assert_eq!(
            with_field(&format!("a_{word}_ttl: Duration,")),
            ["S2"],
            "{word}"
        );
    }
}

#[test]
fn s2_ignores_letter_case_and_word_separators() {
    for name in [
        "A_SECRET_TTL",
        "clientSecret",
        "Password_ttl",
        "privateKey",
        "connectionString",
    ] {
        assert_eq!(with_field(&format!("{name}: Duration,")), ["S2"], "{name}");
    }
}

#[test]
fn unrecognized_definitions_are_rejected() {
    for added in [
        "pub struct\nExtra {\n    password: String,\n}",
        "enum\nExtra {",
        "struct  Extra {",
        "struct\tExtra {",
        "#[derive(Debug)] struct Extra {",
        "fn f() { struct Extra; }",
    ] {
        assert_eq!(rules(&format!("{CLEAN}{added}\n")), ["U"], "{added}");
    }
}

#[test]
fn s3_rejects_additional_types() {
    for added in [
        "struct Extra(String);",
        "pub struct Extra;",
        "    pub(crate) struct Extra<T> {",
        "enum Extra {",
        "union Extra {",
        "type Extra = String;",
    ] {
        assert_eq!(rules(&format!("{CLEAN}{added}\n")), ["S3"], "{added}");
    }
}

#[test]
fn s4_rejects_changed_result_and_error_types() {
    let valid = "config: AuthConfig,";
    assert_eq!(
        mutated(valid, "config: AuthConfig,\n    raw: String,"),
        ["S4"]
    );
    assert_eq!(mutated("item: &'static str,", "item: String,"), ["S4"]);
    for variant in ["Bad(String),", "Bad { v: String },", "Bad = 1,"] {
        assert_eq!(mutated("Unset,", variant), ["S4"], "{variant}");
    }
}

#[test]
fn unreadable_shapes_are_rejected() {
    assert_eq!(mutated("struct ValidConfig", "struct Other"), ["S3", "U"]);
    let twice = format!("{CLEAN}{CLEAN}");
    assert_eq!(rules(&twice), ["U"; 4]);
    for line in [
        "#[cfg(any())]\n    ttl: Duration,",
        "ttl:\n        Duration,",
        "ttl: Map<u8,",
        "ttl: Duration, // note",
        "/* ttl */ ttl: Duration,",
    ] {
        assert!(with_field(line).contains(&"U"), "{line}");
    }
    let empty = "config: AuthConfig,\n";
    assert_eq!(mutated(&format!("    {empty}"), ""), ["U"]);
    assert!(mutated("AuthConfig {", "AuthConfig<T> {").contains(&"U"));
    assert!(mutated("    Unset,", "    #[default]\n    Unset,").contains(&"U"));
}

/// 実装の無さを、実装すると包括 impl と衝突して曖昧になりコンパイルが落ちる形で確かめる。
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

// HOST-20・SECR-30: 設定の型は `serde` で出力できない。
assert_not_impl!(AuthConfig: serde::Serialize);
assert_not_impl!(ValidConfig: serde::Serialize);
assert_not_impl!(ConfigError: serde::Serialize);
assert_not_impl!(ConfigErrorKind: serde::Serialize);
