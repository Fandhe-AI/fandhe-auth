//! Plugin が返す誤りの型（仮称 `PluginError`）。種別だけを持ち、外部の応答の本文・トークン・原因の誤りは運ばない。
//!
//! 根拠: `PLG-38`・`PLG-32`・`SECR-11`・`SECR-23`・`HOST-5`・`D-2026-11-21-8`。
//! 名前・種別の集合はすべて仮称で〔提案〕、人の確認待ち（`D-2026-11-21-9` の (4)(n)）。
//! 型があることは `PLG-38` を満たしたことを意味しない（CG-2・ACPT-7）。
//!
//! 境界: I/O を持たない（`DPOL-1`）。利用者に見える応答には使わず、外向きは `CompleteError` の 1 種類に畳む。
//! 判断の経緯と書き手の案は `docs/records/task-741-complete-error.md` の 3/6 を見る。
//!
//! ```
//! // 陽性対照: 公開の型は名指しでき、作れる
//! use fandhe_auth_core::external_login::PluginError;
//! let e = PluginError::Signature;
//! assert!(matches!(e, PluginError::Signature));
//! ```
//! ```compile_fail
//! // PLG-38: 外から wildcard なしで網羅できない（non_exhaustive）
//! use fandhe_auth_core::external_login::PluginError;
//! fn _m(e: PluginError) -> u8 {
//!     match e {
//!         PluginError::Signature => 0,
//!         PluginError::Issuer => 1,
//!         PluginError::Nonce => 2,
//!         PluginError::Claim => 3,
//!         PluginError::IdpUnavailable => 4,
//!         PluginError::InvalidResponse => 5,
//!     }
//! }
//! ```
//! ```compile_fail
//! // PLG-38: 外部の文字列から作れない
//! use fandhe_auth_core::external_login::PluginError;
//! let _ = PluginError::from(String::new());
//! ```

use core::fmt;

/// Plugin の検証・通信の失敗の種別（〔提案〕。名前・粒度は仮で、人の確認待ち）。
///
/// 欄を持たない（文字列・`Box<dyn Error>`・外部の値を運ばない。`PLG-38`・`SECR-11`）。
/// `PartialEq`・`Eq` は Plugin の試験で比べるために持つ。利用者には見せない点が `CompleteError` と違う。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PluginError {
    /// 署名の検証の失敗。
    Signature,
    /// `iss` の不一致。
    Issuer,
    /// `nonce` の不一致・欠落。
    Nonce,
    /// そのほかの主張の検証の失敗（`aud`・期限など）。
    Claim,
    /// 外部 IdP の障害・通信の失敗。
    IdpUnavailable,
    /// 外部の応答の形が受けられない。
    InvalidResponse,
}

impl fmt::Display for PluginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Signature => "external login plugin: signature verification failed",
            Self::Issuer => "external login plugin: issuer mismatch",
            Self::Nonce => "external login plugin: nonce mismatch",
            Self::Claim => "external login plugin: claim verification failed",
            Self::IdpUnavailable => "external login plugin: identity provider unavailable",
            Self::InvalidResponse => "external login plugin: invalid response",
        })
    }
}

impl std::error::Error for PluginError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound_http::OutboundError;
    use PluginError as P;

    const ALL: [P; 6] = [
        P::Signature,
        P::Issuer,
        P::Nonce,
        P::Claim,
        P::IdpUnavailable,
        P::InvalidResponse,
    ];

    // wildcard なしの match。列挙子を足すとここがコンパイルで落ち、ALL と試験の見直しを強いる。
    fn index(p: P) -> usize {
        match p {
            P::Signature => 0,
            P::Issuer => 1,
            P::Nonce => 2,
            P::Claim => 3,
            P::IdpUnavailable => 4,
            P::InvalidResponse => 5,
        }
    }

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

    assert_not_impl!(PluginError: Default);
    assert_not_impl!(PluginError: core::str::FromStr);
    assert_not_impl!(PluginError: From<String>);
    assert_not_impl!(PluginError: From<&'static str>);
    assert_not_impl!(PluginError: From<OutboundError>);

    #[test]
    fn plg_38_all_variants_are_listed_once() {
        let mut seen = [false; ALL.len()];
        for p in ALL {
            let i = index(p);
            assert!(!seen[i], "duplicate index");
            seen[i] = true;
        }
        assert!(seen.iter().all(|s| *s));
    }

    #[test]
    fn plg_38_display_and_debug_are_fixed_per_kind() {
        let marker = format!("marker-{}", 6 * 7);
        for (i, a) in ALL.iter().enumerate() {
            let (d, g) = (a.to_string(), format!("{a:?}"));
            assert!(!d.is_empty() && !g.is_empty());
            assert!(!d.contains(&marker) && !g.contains(&marker));
            assert_eq!(d, a.to_string());
            assert_eq!(g, format!("{a:?}"));
            for b in &ALL[i + 1..] {
                assert_ne!(d, b.to_string());
                assert_ne!(g, format!("{b:?}"));
            }
        }
    }

    #[test]
    fn plg_38_error_carries_no_source() {
        for p in ALL {
            assert!(std::error::Error::source(&p).is_none());
        }
    }

    #[test]
    fn plg_38_error_is_send_sync_static() {
        fn ok<T: std::error::Error + Send + Sync + 'static>() {}
        ok::<PluginError>();
    }
}
