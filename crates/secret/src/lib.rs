//! 秘密値の型を置く crate。秘密値の型は本 crate に 1 つだけ置く（SECR-31・SECR-15）。
//!
//! - `{:?}`・`{:#?}` は固定文字列を出し、値・長さ・ハッシュ・一部を出さない（SECR-11）。
//!   `Display` は実装しない（SECR-12）。
//! - 値の取り出しは [`SecretString::expose`] だけに限る（SECR-16）。`Deref`・`AsRef`・`From<_> for String` は実装しない。
//! - HTTP・DB・非同期ランタイムに依存しない小さな crate とし、他の crate から広く使われる（DPOL-41・LIB-2）。
//!   workspace 内の依存先が空であることは `make crate-deps`、禁止の crate が 0 件であることは `make lib-deps` で確かめる。
//! - crate 名 `fandhe-auth-secret`・置き場 `crates/secret` は TASK-2 の決定に従う（`D-2026-10-27-8`）。
//!
//! 現状は文字列の秘密値（トークン・assertion 等）だけ。バイト列の秘密値は今は持たない。要る TASK が出たら、
//! 実装を 1 つに保つ（SECR-31）形を人に伺ってから足す（未定）。`zeroize`（SECR-22）は後続（TASK-517）。

#![forbid(unsafe_code)]

/// 文字列の秘密値。`Debug` は固定文字列で、値・長さ・ハッシュを出さない（SECR-11）。
/// 構築は [`SecretString::new`]、取り出しは [`SecretString::expose`] だけ（SECR-14・SECR-16）。
/// `Display`・`Serialize`・`PartialEq`・`Deref`・`AsRef<str>`・`Borrow<str>`・`From<SecretString> for String`・
/// 公開の欄は持たない（SECR-12・SECR-17）。
///
/// ```
/// use fandhe_auth_secret::SecretString;
/// let v: String = std::iter::repeat_n('x', 8).collect();
/// let s = SecretString::new(v.clone());
/// assert_eq!(s.expose(), v);
/// ```
///
/// 取り出しの経路は `expose` だけで、次はどれもコンパイルできない（SECR-16）。
///
/// ```compile_fail
/// use fandhe_auth_secret::SecretString;
/// let s = SecretString::new(std::iter::repeat_n('x', 8).collect::<String>());
/// let _ = &s.inner;
/// ```
///
/// ```compile_fail
/// use fandhe_auth_secret::SecretString;
/// let s = SecretString::new(std::iter::repeat_n('x', 8).collect::<String>());
/// let _: &str = &*s;
/// ```
///
/// ```compile_fail
/// use fandhe_auth_secret::SecretString;
/// let s = SecretString::new(std::iter::repeat_n('x', 8).collect::<String>());
/// let _: &str = s.as_ref();
/// ```
///
/// ```compile_fail
/// use fandhe_auth_secret::SecretString;
/// let s = SecretString::new(std::iter::repeat_n('x', 8).collect::<String>());
/// let _: &str = std::borrow::Borrow::<str>::borrow(&s);
/// ```
///
/// ```compile_fail
/// use fandhe_auth_secret::SecretString;
/// let s = SecretString::new(std::iter::repeat_n('x', 8).collect::<String>());
/// let _ = String::from(s);
/// ```
///
/// ```compile_fail
/// use fandhe_auth_secret::SecretString;
/// let s = SecretString::new(std::iter::repeat_n('x', 8).collect::<String>());
/// let _ = format!("{}", s);
/// ```
///
/// ```compile_fail
/// use fandhe_auth_secret::SecretString;
/// let s = SecretString::new(std::iter::repeat_n('x', 8).collect::<String>());
/// let _ = s.to_string();
/// ```
///
/// ```compile_fail
/// use fandhe_auth_secret::SecretString;
/// let s = SecretString::new(std::iter::repeat_n('x', 8).collect::<String>());
/// let _ = ToString::to_string(&s);
/// ```
///
/// ```compile_fail
/// use fandhe_auth_secret::SecretString;
/// let s = SecretString::new(std::iter::repeat_n('x', 8).collect::<String>());
/// let _ = s == s.clone();
/// ```
#[derive(Clone)]
pub struct SecretString {
    inner: String,
}

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            inner: value.into(),
        }
    }

    /// 値を明示的に取り出す唯一の経路（SECR-16）。ハッシュ化・署名・外への送信の直前だけで呼び、
    /// 戻り値をログ・誤り・記録に渡さない。
    pub fn expose(&self) -> &str {
        &self.inner
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

/// 試験の「`Display` が無い」検査が効くことの陽性対照（SECR-12）。公開 API の文書には出さない。
/// `Display` を持つ型では同じ形が曖昧になり落ちる。
///
/// ```compile_fail
/// trait AmbiguousIfDisplay<A> {
///     fn probe() {}
/// }
/// struct Marker;
/// impl<T: ?Sized> AmbiguousIfDisplay<()> for T {}
/// impl<T: ?Sized + std::fmt::Display> AmbiguousIfDisplay<Marker> for T {}
/// let _ = <String as AmbiguousIfDisplay<_>>::probe;
/// ```
#[cfg(doctest)]
#[doc(hidden)]
pub mod display_positive_control {}

#[cfg(test)]
mod tests {
    use super::SecretString;

    #[derive(Debug)]
    struct Holder {
        _s: SecretString,
    }

    // SECR-11・SECR-13: Debug（通常・整形）に値・長さが出ない。派生 Debug の入れ物でも同じ。
    #[test]
    fn debug_is_fixed() {
        let s = SecretString::new("value-0123456789");
        assert_eq!(format!("{s:?}"), "SecretString(<redacted>)");
        assert_eq!(format!("{s:#?}"), "SecretString(<redacted>)");
        let h = Holder { _s: s.clone() };
        assert!(!format!("{h:?}").contains("0123"));
        assert_eq!(s.expose(), "value-0123456789");
    }

    // SECR-11: 長さの異なる 2 値で {:?}・{:#?} が同一の固定文字列（len=N の形を採らない）。
    #[test]
    fn debug_is_same_for_values_of_different_length() {
        let a: String = (0..32u8).map(|i| char::from(b'a' + i % 26)).collect();
        let b: String = (0..47u8).map(|i| char::from(b'A' + i % 26)).collect();
        assert_ne!(a.len(), b.len());
        let outs = [a, b].into_iter().flat_map(|v| {
            let head = v[..4].to_owned();
            let tail = v[v.len() - 4..].to_owned();
            let s = SecretString::new(v.clone());
            [format!("{s:?}"), format!("{s:#?}")]
                .map(|o| (o, v.clone(), head.clone(), tail.clone()))
        });
        for (out, v, head, tail) in outs {
            assert_eq!(out, "SecretString(<redacted>)");
            assert!(!out.contains(&v));
            assert!(!out.contains(&head));
            assert!(!out.contains(&tail));
            assert!(!out.contains("len"));
            assert!(!out.chars().any(|c| c.is_ascii_digit()));
        }
    }

    // SECR-12: Display を実装しない（{} と to_string() で文字列にできない）。
    // Display を実装すると下の包括 impl と衝突して曖昧になり、コンパイルが落ちる。
    #[test]
    fn display_is_not_implemented() {
        #[allow(dead_code)]
        trait AmbiguousIfDisplay<A> {
            fn probe() {}
        }
        #[allow(dead_code)]
        struct Marker;
        impl<T: ?Sized> AmbiguousIfDisplay<()> for T {}
        impl<T: ?Sized + std::fmt::Display> AmbiguousIfDisplay<Marker> for T {}
        let _ = <SecretString as AmbiguousIfDisplay<_>>::probe;
    }

    // SECR-14・SECR-16: 構築した値は expose で同じ内容を取り出せ、clone 後も同じ。
    #[test]
    fn expose_returns_held_value() {
        let v: String = std::iter::repeat_n('q', 12).collect();
        let from_string = SecretString::new(v.clone());
        let from_str = SecretString::new(v.as_str());
        assert_eq!(from_string.expose(), v);
        assert_eq!(from_str.expose(), v);
        let cloned = from_string.clone();
        assert_eq!(cloned.expose(), from_string.expose());
    }
}
