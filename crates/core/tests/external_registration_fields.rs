//! `ExternalRegistration` の欄に秘密値の型が無いことの静的な確かめ（TASK-800 4/6。AUDB-83 (5) の型の面。HOST-3・PLG-38）。
//!
//! 欄の型の許可リストで見る発見的な走査で、人のレビュー（TASK-83）の代わりにならない。
//! 型を `TASK-743` で置き換えるときは、この許可リストの直しが要る（人が確かめる点）。

const SOURCE: &str = include_str!("../src/external_login/registration.rs");

const ALLOWED: [&str; 4] = [
    "ConnectionId",
    "PluginId",
    "ExternalAuthMethod",
    "BTreeMap<String, String>",
];

/// `pub struct ExternalRegistration {` から閉じ括弧までの欄の（名前, 型）を返す。見つからなければ `None`。
fn fields(src: &str) -> Option<Vec<(String, String)>> {
    let head = "pub struct ExternalRegistration {";
    let body = &src[src.find(head)? + head.len()..];
    let body = &body[..body.find('}')?];
    Some(
        body.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with("//"))
            .filter_map(|l| {
                let (n, t) = l.split_once(':')?;
                Some((
                    n.trim().to_owned(),
                    t.trim().trim_end_matches(',').to_owned(),
                ))
            })
            .collect(),
    )
}

fn violations(src: &str) -> Result<Vec<String>, &'static str> {
    let fs = fields(src).ok_or("struct not found")?;
    if fs.is_empty() {
        return Err("no fields found");
    }
    let mut bad = Vec::new();
    if fs.len() != ALLOWED.len() {
        bad.push(format!(
            "field count = {} (want {})",
            fs.len(),
            ALLOWED.len()
        ));
    }
    for (n, t) in &fs {
        if !ALLOWED.contains(&t.as_str()) {
            bad.push(format!("field {n}: type not in the allow list"));
        }
    }
    Ok(bad)
}

#[test]
fn registration_fields_have_only_allowed_types() {
    assert_eq!(violations(SOURCE), Ok(Vec::new()));
}

#[test]
fn a_secret_typed_field_is_detected() {
    let synthetic = "pub struct ExternalRegistration {\n    a: ConnectionId,\n    b: PluginId,\n    c: ExternalAuthMethod,\n    d: BTreeMap<String, String>,\n    e: SecretString,\n}\n";
    let bad = violations(synthetic).expect("parsed");
    assert_eq!(bad.len(), 2);
}

#[test]
fn an_empty_or_missing_struct_is_an_error_not_a_pass() {
    assert!(violations("fn main() {}").is_err());
    assert!(violations("pub struct ExternalRegistration {\n}\n").is_err());
}
