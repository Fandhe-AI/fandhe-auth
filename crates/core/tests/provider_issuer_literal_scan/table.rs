//! 本番の文字列のうち `://` を含むものの固定の表。行の内容と理由の区分は案で人の確認待ち。

const LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// （ファイル, リテラル, 件数, 理由）。
pub const TABLE: [(&str, &str, usize, &str); 13] = [
    (
        "client/src/thin_verifier.rs",
        LOGOUT_EVENT,
        1,
        "標準のイベント識別子",
    ),
    (
        "core/src/external_login/connection_validate.rs",
        "{scheme}://{authority}",
        1,
        "渡された値の組み直し",
    ),
    (
        "core/src/jws_verify/claim_sets/logout.rs",
        LOGOUT_EVENT,
        1,
        "標準のイベント識別子",
    ),
    (
        "core/src/logout_token.rs",
        LOGOUT_EVENT,
        1,
        "標準のイベント識別子",
    ),
    (
        "core/src/outbound_http.rs",
        "{scheme}://{authority}",
        1,
        "渡された値の組み直し",
    ),
    (
        "core/src/outbound_http/allowlist.rs",
        "https://",
        1,
        "scheme だけ",
    ),
    (
        "core/src/rp_config.rs",
        "http://localhost",
        1,
        "origin の検査で剥がす接頭辞",
    ),
    (
        "core/src/rp_config.rs",
        "https://localhost",
        1,
        "origin の検査で剥がす接頭辞",
    ),
    (
        "plugin-oidc/src/google.rs",
        "https://accounts.google.com",
        1,
        "外部 IdP の issuer",
    ),
    (
        "plugin-oidc/src/google.rs",
        "https://www.googleapis.com/oauth2/v3/certs",
        1,
        "外部 IdP の JWKS",
    ),
    (
        "plugin-oidc/src/google.rs",
        "https://accounts.google.com/o/oauth2/v2/auth",
        1,
        "外部 IdP の認可",
    ),
    (
        "plugin-oidc/src/google.rs",
        "https://oauth2.googleapis.com/token",
        1,
        "外部 IdP の token",
    ),
    (
        "plugin-oidc/src/google.rs",
        "https://accounts.google.com/.well-known/openid-configuration",
        1,
        "外部 IdP の discovery",
    ),
];
