//! 保存する接続の登録の欄に秘密値の型が無いことの静的な確かめ（`AUDB-83` (5) の型の面。`HOST-3`・`HOST-4`・`PLG-38`）。
//!
//! `ExternalRegistration` が持つ型を全部たどり、欄の（名前, 型）が下の表と完全に一致することを見る。欄を足す・型を
//! 変えるときはこの表を直し、秘密値でないことを人が確かめる。発見的な走査で、人のレビュー（`TASK-83`）の代わりにならない。

const REGISTRATION: &str = include_str!("../src/external_login/registration.rs");
const CONFIG: &str = include_str!("../src/external_login/connection_validate.rs");
const OIDC: &str = include_str!("../src/external_login/oidc_connection_check.rs");
const OAUTH: &str = include_str!("../src/external_login/oauth_connection_check.rs");
const SAML: &str = include_str!("../src/external_login/saml_connection_check.rs");
const ALLOWLIST: &str = include_str!("../src/outbound_http/allowlist.rs");

type Table = &'static [(&'static str, &'static str)];

const OPT: &str = "Option<String>";
const LIST: &str = "Vec<String>";
const SEND: (&str, &str) = ("client_secret_method", "Option<ClientSecretMethod>");

/// （読むソース, 宣言の行, 欄の表）。
const DECLARATIONS: &[(&str, &str, Table)] = &[
    (
        REGISTRATION,
        "pub struct ExternalRegistration {",
        &[("config", "ConnectionConfig")],
    ),
    (
        CONFIG,
        "pub struct ConnectionConfig {",
        &[
            ("connection_id", "ConnectionId"),
            ("plugin_id", "PluginId"),
            ("method", "MethodConfig"),
        ],
    ),
    (
        OIDC,
        "pub struct OidcConnectionConfig {",
        &[
            ("issuer", OPT),
            ("client_id", OPT),
            ("id_token_signing_alg", OPT),
            ("jwks_uri", OPT),
            ("token_endpoint", OPT),
            ("code_challenge_methods", LIST),
            SEND,
            ("authorization_endpoint", OPT),
            ("redirect_uri", OPT),
            ("allowed_scopes", LIST),
        ],
    ),
    (
        OAUTH,
        "pub struct OAuthConnectionConfig {",
        &[
            ("client_id", OPT),
            ("authorization_endpoint", OPT),
            ("token_endpoint", OPT),
            ("userinfo_endpoint", OPT),
            ("code_challenge_methods", LIST),
            ("subject_source", "Option<SubjectSource>"),
            SEND,
            ("redirect_uri", OPT),
            ("identity_namespace", OPT),
            ("allowed_scopes", LIST),
        ],
    ),
    (
        SAML,
        "pub struct SamlConnectionConfig {",
        &[
            ("idp_entity_id", OPT),
            ("idp_verification_key", OPT),
            ("signing_alg", OPT),
            ("sp_audience", OPT),
            ("acs_url", OPT),
            ("authn_context_map", "BTreeMap<String, String>"),
        ],
    ),
    (
        ALLOWLIST,
        "pub struct OutboundAllowlist {",
        &[
            ("connection_id", "ConnectionId"),
            ("destinations", "Vec<Destination>"),
        ],
    ),
    (
        ALLOWLIST,
        "struct Destination {",
        &[("host", "String"), ("port", "u16"), ("path", "String")],
    ),
];

/// `head` の行から閉じ括弧までの欄の（名前, 型）を返す。宣言がちょうど 1 つ見つからなければ `None`。
fn fields(src: &str, head: &str) -> Option<Vec<(String, String)>> {
    let starts: Vec<usize> = src
        .match_indices(head)
        .map(|(i, _)| i)
        .filter(|&i| i == 0 || src[..i].ends_with('\n') || src[..i].ends_with("pub(crate) "))
        .collect();
    let [start] = starts.as_slice() else {
        return None;
    };
    let body = &src[start + head.len()..];
    let body = &body[..body.find("\n}")?];
    body.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with("#["))
        .map(|l| {
            let (n, t) = l.split_once(':')?;
            let n = n.trim().trim_start_matches("pub(crate) ");
            Some((n.to_owned(), t.trim().trim_end_matches(',').to_owned()))
        })
        .collect()
}

fn matches_table(src: &str, head: &str, table: Table) -> bool {
    fields(src, head).is_some_and(|found| {
        found
            .iter()
            .map(|(n, t)| (n.as_str(), t.as_str()))
            .eq(table.iter().copied())
    })
}

#[test]
fn registration_fields_have_only_allowed_types() {
    for (src, head, table) in DECLARATIONS {
        assert!(matches_table(src, head, table), "{head}");
    }
}

/// 方式ごとの設定と許可リスト以外の値を、方式の列挙に直接持たせていないこと。
#[test]
fn method_variants_hold_only_the_listed_types() {
    let head = "pub(crate) enum MethodConfig {";
    let start = CONFIG.find(head).expect("enum") + head.len();
    let body = &CONFIG[start..start + CONFIG[start..].find("\n}").expect("end")];
    let lines: Vec<&str> = body
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
        .collect();
    assert_eq!(
        lines,
        [
            "Oidc {",
            "config: OidcConnectionConfig,",
            "allowlist: OutboundAllowlist,",
            "},",
            "OAuth {",
            "config: OAuthConnectionConfig,",
            "allowlist: OutboundAllowlist,",
            "},",
            "Saml(SamlConnectionConfig),",
        ]
    );
}

#[test]
fn an_added_secret_typed_field_is_detected() {
    let synthetic = "pub struct ExternalRegistration {\n    config: ConnectionConfig,\n    e: SecretString,\n}\n";
    let head = "pub struct ExternalRegistration {";
    assert!(!matches_table(
        synthetic,
        head,
        &[("config", "ConnectionConfig")]
    ));
}

#[test]
fn an_empty_or_missing_struct_is_not_a_pass() {
    let head = "pub struct ExternalRegistration {";
    let table: Table = &[("config", "ConnectionConfig")];
    assert!(!matches_table("fn main() {}", head, table));
    assert!(!matches_table(
        "pub struct ExternalRegistration {\n}\n",
        head,
        table
    ));
}
