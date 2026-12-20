//! 開発プロファイルの選択と localhost の判定（`OPRV-8`・`OPRV-73`・`DPOL-32` の例外 (i)。TASK-302 の 3/4）。名前は仮称（提案）。
//!
//! [`ProviderProfile::Development`] が、http の例外を受け付ける唯一の入口である。許すのは scheme を `http` にすることだけで、
//! userinfo・host・port・path の検査は外れない。`Default` を持たず、bool の引数・feature・環境変数も置かない。
//! crate の外へ出さない。開発を選べるのを発行者の URL が localhost のときに限る検査と `ValidConfig` への結線は `TASK-273`。
//! TODO(#3570): 発行者の URL が localhost のときだけ `Development` を選べる検査を足す。

use crate::url_syntax;

/// 起動時の設定で 1 か所だけ選ぶプロファイル。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProviderProfile {
    /// 本番。https だけを受け付ける。
    Production,
    /// 開発。localhost の名前に限り http も受け付ける。
    Development,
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
    fn profiles_are_distinct() {
        assert_ne!(ProviderProfile::Production, ProviderProfile::Development);
    }
}
