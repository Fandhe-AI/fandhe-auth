//! 登録値に使う `https` の URL の形の検査（`jwks_uri` と issuer で共用。〔提案〕の締め）。

/// `https://` で始まり、ホストがあり、userinfo・クエリ・フラグメント・空白・制御文字・`\\` を含まないなら `true`。
///
/// `\\` はブラウザが `/` と読むので、見かけと違うホストへ行く形になる。
/// 長さと宛先の許可（`HOST-8`）は確かめない。
pub(crate) fn is_plain_https_url(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("https://") else {
        return false;
    };
    if value
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
        || rest.contains(['?', '#'])
    {
        return false;
    }
    let authority = rest.split('/').next().unwrap_or("");
    !(authority.is_empty() || authority.contains('@') || authority.starts_with(':'))
}

#[cfg(test)]
mod tests {
    use super::is_plain_https_url;

    #[test]
    fn rejects_port_without_host_and_uppercase_scheme() {
        assert!(is_plain_https_url("https://idp.example:8443/a@b"));
        for bad in [
            "https://:443",
            "HTTPS://idp.example",
            "https://a.example\\.b.example/x",
            "https://idp.example/\u{7}",
        ] {
            assert!(!is_plain_https_url(bad), "{bad:?}");
        }
    }
}
