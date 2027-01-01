//! 開発プロファイルの選択と localhost の判定（`OPRV-8`・`OPRV-73`・`DPOL-32` の例外 (i)。TASK-302 の 3/4）。名前は仮称（提案）。
//! 例外 (i) に含める利用者の決定は `D-2026-12-12-17` の (3)(c) にある（`D-2026-12-12-15` の (3)(b)・`D-2026-12-12-16` の (3)(b)）。
//! 未了なのは `DPOL-32` の走査の許可リストへの掲載と走査の拡張で、`#3570`・`TASK-273` で行う。許可リストへ載せるのは利用者の決定の記録の後。
//!
//! [`ProviderProfile::Development`] が、http の例外を受け付ける唯一の入口である。許すのは scheme を `http` にすることだけで、
//! userinfo・host・port・path の検査は外れない。`Default` を持たず、bool の引数・feature・環境変数も置かない。
//! crate の外へ出さない。`Development` は [`ProviderProfile::development_for_issuer`] だけが作り、発行者（`iss`）の host が localhost の
//! ときに限る（作れなければ `None`）。変種の中身は module の外から作れないので、直接 `Development` を組み立てる経路は無い。
//! 暫定: `ValidConfig` への結線（設定から `iss` を受けて本構成を選ぶ口）は未実装で、`TASK-273`・#3570 で足す。
//! 結線までは `development_for_issuer` を `#[cfg(test)]` にとどめ、本番の経路から `Development` を作れないようにする（呼ばないことを型で強いる）。
//! TODO(#3570・TASK-273): `ValidConfig` から `development_for_issuer` を呼ぶ結線を足すときに `cfg(test)` を外し、`ValidConfig` 経由に限る。

use crate::url_syntax;

/// 起動時の設定で 1 か所だけ選ぶプロファイル。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProviderProfile {
    /// 本番。https だけを受け付ける。
    Production,
    /// 開発。localhost の名前に限り http も受け付ける。module の外からは作れない（[`DevToken`]）。
    Development(DevToken),
}

/// `Development` を module の外から直接作らせないための印。欄が private なので、この module の外では値を作れない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DevToken(());

impl ProviderProfile {
    /// 発行者（`iss`）の URL の host が localhost の名前のときだけ `Development` を返す。それ以外・解釈できない形・
    /// ユーザー情報つきは `None`（本番の発行者では開発を選べない。`DPOL-32`）。
    ///
    /// 結線（#3570・TASK-273）までは試験だけが呼べる（`cfg(test)`）。
    #[cfg(test)]
    pub(crate) fn development_for_issuer(iss: &str) -> Option<Self> {
        issuer_host_is_localhost(iss).then_some(Self::Development(DevToken(())))
    }

    /// 開発のプロファイルか。
    pub(crate) fn is_development(&self) -> bool {
        matches!(self, Self::Development(_))
    }
}

#[cfg(test)]
fn issuer_host_is_localhost(iss: &str) -> bool {
    let Some((scheme, rest)) = iss.split_once("://") else {
        return false;
    };
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")) {
        return false;
    }
    if !iss.bytes().all(url_syntax::char_ok) {
        return false;
    }
    let (authority, tail) = url_syntax::split_authority(rest);
    if !url_syntax::percent_encoding_ok(tail) || url_syntax::has_userinfo(authority) {
        return false;
    }
    let Some((host, port)) = url_syntax::split_host_port(authority) else {
        return false;
    };
    port.is_none_or(url_syntax::port_ok) && is_localhost_host(host)
}

/// 生の host（port・角括弧を含まない）が localhost の名前か。
///
/// `localhost` か、`.localhost` で終わる完全なラベルの名前。ASCII の大文字小文字は区別しない。
/// 末尾のドット・IP リテラル・名前の一部の一致は拒否する。`iss`・`redirect_uri` の検査でも同じものを使う（`OPRV-73`）。
pub(crate) fn is_localhost_host(host: &str) -> bool {
    if host.is_empty() || !host.is_ascii() || host.ends_with('.') || !url_syntax::host_ok(host) {
        return false;
    }
    let lower = host.to_ascii_lowercase();
    lower == "localhost" || lower.ends_with(".localhost")
}

#[cfg(test)]
mod tests {
    use super::{ProviderProfile, is_localhost_host};

    #[test]
    fn oprv73_localhost_names_are_accepted() {
        for h in [
            "localhost",
            "LOCALHOST",
            "LocalHost",
            "a.localhost",
            "A.B.LOCALHOST",
        ] {
            assert!(is_localhost_host(h), "{h}");
        }
    }

    #[test]
    fn oprv73_other_names_are_rejected() {
        for h in [
            "localhost.",
            "a.localhost.",
            "localhost.example.com",
            "examplelocalhost",
            "xlocalhost",
            "localhost.localdomain",
            "127.0.0.1",
            "[::1]",
            "::1",
            "0.0.0.0",
            "",
            ".localhost",
            "a..localhost",
            "localhost:80",
            "u@localhost",
            "local%68ost",
            "\u{ff4c}ocalhost",
            "\u{212a}localhost",
        ] {
            assert!(!is_localhost_host(h), "{h:?}");
        }
    }

    #[test]
    fn dpol32_development_only_for_localhost_issuer() {
        for iss in [
            "http://localhost",
            "https://localhost:8443",
            "http://a.localhost:3000/path",
            "HTTP://LOCALHOST",
            "http://localhost:0443",
            "http://localhost:65535",
            "http://localhost?x",
            "http://localhost#f",
            "http://localhost/a@b",
        ] {
            let p = ProviderProfile::development_for_issuer(iss);
            assert!(p.is_some_and(|p| p.is_development()), "{iss}");
        }
    }

    #[test]
    fn dpol32_development_not_created_for_non_localhost_issuer() {
        for iss in [
            "https://auth.example.com",
            "http://localhost.example.com",
            "http://examplelocalhost",
            "http://a.localhost.",
            "http://192.168.1.10",
            "https://192.168.1.10",
            "http://0.0.0.0",
            "http://localhost@evil.example",
            "http://127.0.0.1",
            "http://[::1]",
            "http://u@localhost",
            "http://localhost:0",
            "http://localhost:",
            "http://localhost:99999",
            "http://localhost:000",
            "http://localhost:065536",
            "http://localhost:80:90",
            "http://localhost.",
            "http://[::1]:80",
            "http://localhost/a b",
            "http://localhost/a%zz",
            "ftp://localhost",
            "localhost",
            "",
            "http://",
        ] {
            assert!(
                ProviderProfile::development_for_issuer(iss).is_none(),
                "{iss:?}"
            );
        }
    }

    #[test]
    fn profiles_are_distinct() {
        let dev = ProviderProfile::development_for_issuer("http://localhost").unwrap();
        assert_ne!(ProviderProfile::Production, dev);
        assert!(!ProviderProfile::Production.is_development());
    }
}
