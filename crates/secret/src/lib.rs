//! 秘密値の型を置く crate。秘密値の型は本 crate に 1 つだけ置く（SECR-31・SECR-15）。
//!
//! - `{:?}`・`{:#?}` は固定文字列を出し、値・長さ・ハッシュ・一部を出さない（SECR-11）。
//!   `Display` は実装しない（SECR-12）。
//! - 値の取り出しは [`SecretString::expose`] だけに限る（SECR-16）。`Deref`・`AsRef`・`From<_> for String` は実装しない。
//! - HTTP・DB・非同期ランタイムに依存しない小さな crate とし、他の crate から広く使われる（DPOL-41・LIB-2）。
//!   workspace 内の依存先が空であることは `make crate-deps`、禁止の crate が 0 件であることは `make lib-deps` で確かめる。
//! - `serde` feature（既定で無効）は `Deserialize` だけを実装し、`Serialize` は実装しない（SECR-17）。
//!   誤りの文言は固定で、入力の値を含めない。
//! - crate 名 `fandhe-auth-secret`・置き場 `crates/secret` は TASK-2 の決定に従う（`D-2026-10-27-8`）。
//!
//! 現状は文字列の秘密値（トークン・assertion 等）だけ。バイト列の秘密値は今は持たない。要る TASK が出たら、
//! 実装を 1 つに保つ（SECR-31）形を人に伺ってから足す（未定）。破棄時は `Drop` で最善努力の消去をする（SECR-22）。

#![forbid(unsafe_code)]

// TASK-517: 破棄後の領域を読む試験の道具。試験の build の Linux だけに入れる。
#[cfg(all(test, target_os = "linux"))]
mod freed_region;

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

/// 破棄時にバッファを 0 で上書きする最善努力の消去（SECR-22）。
/// 最適化への耐性は保証しない。呼び出し元に残る元の値や `expose()` から作った複製には及ばない。
/// コアダンプ・スワップへの書き出しは確かめ方が未定で、SECR-22 の期待に含めない（防ぐという意味ではない）。
impl Drop for SecretString {
    fn drop(&mut self) {
        wipe(&mut std::mem::take(&mut self.inner).into_bytes());
    }
}

/// 長さでなく容量の全体を 0 にする。容量の範囲内なので再確保しない。
fn wipe(buf: &mut Vec<u8>) {
    buf.clear();
    buf.resize(buf.capacity(), 0);
    std::hint::black_box(buf.as_mut_slice());
}

/// `Deserialize` の誤りの文言。serde の型違いの誤りは入力の値を含むため、元の誤りを捨てて固定にする（SECR-17・SECR-11）。
/// 書式の層（デシリアライザー）が出す誤りと作業領域の消去はこの型の外にある（SECR-22 は最善努力）。
#[cfg(feature = "serde")]
const DESERIALIZE_ERROR: &str = "invalid value for a secret string";

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for SecretString {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        <String as serde::Deserialize>::deserialize(d)
            .map(SecretString::new)
            .map_err(|_| <D::Error as serde::de::Error>::custom(DESERIALIZE_ERROR))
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

/// 試験の「`Serialize` が無い」検査が効くことの陽性対照（SECR-17）。`String` は `Serialize` を持つので曖昧になり落ちる。
///
/// ```
/// fn needs<T: serde::Serialize>() {}
/// needs::<String>();
/// ```
///
/// ```compile_fail
/// fn needs<T: serde::Serialize>() {}
/// needs::<fandhe_auth_secret::SecretString>();
/// ```
///
/// ```compile_fail
/// trait AmbiguousIfSerialize<A> {
///     fn probe() {}
/// }
/// struct Marker;
/// impl<T: ?Sized> AmbiguousIfSerialize<()> for T {}
/// impl<T: ?Sized + serde::Serialize> AmbiguousIfSerialize<Marker> for T {}
/// let _ = <String as AmbiguousIfSerialize<_>>::probe;
/// ```
#[cfg(all(doctest, feature = "serde"))]
#[doc(hidden)]
pub mod serialize_controls {}

/// 試験の「`Deref` が無い」検査が効くことの陽性対照（SECR-16）。`String` は `Deref` を持つので曖昧になり落ちる。
///
/// ```compile_fail
/// trait AmbiguousIfDeref<A> {
///     fn probe() {}
/// }
/// struct Marker;
/// impl<T: ?Sized> AmbiguousIfDeref<()> for T {}
/// impl<T: ?Sized + std::ops::Deref> AmbiguousIfDeref<Marker> for T {}
/// let _ = <String as AmbiguousIfDeref<_>>::probe;
/// ```
#[cfg(doctest)]
#[doc(hidden)]
pub mod deref_positive_control {}

#[cfg(test)]
mod tests {
    use super::{SecretString, wipe};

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

    // 試験専用の入れ物（SECR-10・SECR-29・SECR-32）。派生 Debug は欄を読まないので `_` 始まり／dead_code 許可にする。
    #[derive(Debug)]
    #[allow(dead_code)]
    struct Wrapped(SecretString);

    #[derive(Debug)]
    struct Nested {
        _single: SecretString,
        _maybe: Option<SecretString>,
        _list: Vec<SecretString>,
        _pair: (&'static str, SecretString),
        _map: std::collections::HashMap<&'static str, SecretString>,
        _inner: Wrapped,
    }

    // 値 1 つから、SecretString を包む入れ物の `{:?}`・`{:#?}` の出力を作る。
    // 戻りは (入れ物の名前, 出力, 入れた SecretString の数)。HashMap は値側だけに置き 1 要素にする。
    fn container_outputs(v: &str) -> Vec<(&'static str, String, usize)> {
        let s = || SecretString::new(v);
        let mut out = Vec::new();
        let mut push = |name: &'static str, n: usize, a: String, b: String| {
            out.push((name, a, n));
            out.push((name, b, n));
        };
        let some = Some(s());
        push("option", 1, format!("{some:?}"), format!("{some:#?}"));
        let list = vec![s(), s()];
        push("vec", 2, format!("{list:?}"), format!("{list:#?}"));
        let tuple = (s(), s());
        push("tuple", 2, format!("{tuple:?}"), format!("{tuple:#?}"));
        let map = std::collections::HashMap::from([("key", s())]);
        push("map", 1, format!("{map:?}"), format!("{map:#?}"));
        let wrapped = Wrapped(s());
        push(
            "tuple-struct",
            1,
            format!("{wrapped:?}"),
            format!("{wrapped:#?}"),
        );
        let nested = Nested {
            _single: s(),
            _maybe: Some(s()),
            _list: vec![s(), s()],
            _pair: ("label", s()),
            _map: std::collections::HashMap::from([("key", s())]),
            _inner: Wrapped(s()),
        };
        push("nested", 7, format!("{nested:?}"), format!("{nested:#?}"));
        out
    }

    fn sample_values() -> [String; 2] {
        [
            (0..32u8).map(|i| char::from(b'a' + i % 26)).collect(),
            (0..47u8).map(|i| char::from(b'A' + i % 26)).collect(),
        ]
    }

    // SECR-11・SECR-13・SECR-30: Option・Vec・タプル・HashMap・構造体の欄に入れても、
    // 値・先頭・末尾・長さが出ず、SecretString の Debug が入れた数だけ呼ばれている。
    #[test]
    fn wrapped_debug_has_no_value_or_length() {
        for v in sample_values() {
            let head = &v[..4];
            let tail = &v[v.len() - 4..];
            for (name, out, count) in container_outputs(&v) {
                assert!(!out.contains(&v), "{name}: value");
                assert!(!out.contains(head), "{name}: head");
                assert!(!out.contains(tail), "{name}: tail");
                assert!(!out.contains("len"), "{name}: len");
                assert!(!out.chars().any(|c| c.is_ascii_digit()), "{name}: digit");
                assert_eq!(
                    out.matches("SecretString(<redacted>)").count(),
                    count,
                    "{name}: redacted count"
                );
            }
        }
    }

    // SECR-11: 長さの異なる 2 値で、同じ入れ物の出力が完全に同じ（長さが出ない）。
    #[test]
    fn wrapped_debug_is_same_for_values_of_different_length() {
        let [a, b] = sample_values();
        assert_ne!(a.len(), b.len());
        let (oa, ob) = (container_outputs(&a), container_outputs(&b));
        assert_eq!(oa.len(), 12);
        assert_eq!(oa, ob);
    }

    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    // 照合だけに使う符号化。本 crate の依存を 0 のまま保つため、依存を足さずに試験内に置く（SECR-31・DPOL-41）。
    fn base64_with(data: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let n =
                chunk.iter().fold(0u32, |a, b| (a << 8) | u32::from(*b)) << (8 * (3 - chunk.len()));
            for k in 0..4 {
                if k <= chunk.len() {
                    out.push(char::from(alphabet[((n >> (18 - 6 * k)) & 63) as usize]));
                } else if pad {
                    out.push('=');
                }
            }
        }
        out
    }

    // SECR-14 の値の 4 つの形。base64・base64url はパディングあり・なし、16 進は小文字・大文字に分ける。
    fn value_forms(v: &str) -> [(&'static str, String); 7] {
        let b = v.as_bytes();
        [
            ("raw", v.to_owned()),
            ("base64 padded", base64_with(b, B64, true)),
            ("base64 unpadded", base64_with(b, B64, false)),
            ("base64url padded", base64_with(b, B64URL, true)),
            ("base64url unpadded", base64_with(b, B64URL, false)),
            ("hex lower", b.iter().map(|x| format!("{x:02x}")).collect()),
            ("hex upper", b.iter().map(|x| format!("{x:02X}")).collect()),
        ]
    }

    // `out` に現れた形の名前。失敗の文言に値を出さないため、名前だけを返す。
    fn matched_forms(out: &str, v: &str) -> Vec<&'static str> {
        value_forms(v)
            .into_iter()
            .filter(|(_, form)| out.contains(form.as_str()))
            .map(|(name, _)| name)
            .collect()
    }

    // `sample_values` だけでは base64 と base64url が同じ文字列になるため、3 文字目ごとに `~`・`?` を置いて
    // 62・63 番目の文字（`+`・`/` と `-`・`_`）を出す値を足す。34 文字でパディングは 2 つ。
    fn match_values() -> [String; 3] {
        let [a, b] = sample_values();
        let c = (0..34u8)
            .map(|i| match i % 6 {
                2 => '~',
                5 => '?',
                _ => char::from(b'a' + i % 26),
            })
            .collect();
        [a, b, c]
    }

    // SECR-14: 派生 Debug の親型の出力に、値の 4 つの形（7 通り）のどれも現れない。
    #[test]
    fn wrapped_debug_matches_no_value_form() {
        for v in match_values() {
            let outs = container_outputs(&v);
            assert_eq!(outs.len(), 12);
            for (name, out, _) in outs {
                let hits = matched_forms(&out, &v);
                assert!(hits.is_empty(), "{name}: {hits:?}");
            }
        }
    }

    // 手書きの既知解（`value_forms` を通さない）。(値, 符号化済みの文字列, 当たる形)。直列化の試験も使う。
    pub(super) const FIXED_VECTORS: [(&str, &str, &[&str]); 10] = [
        ("ab~c", "ab~c", &["raw"]),
        ("ab~c", "YWJ+Yw==", &["base64 padded", "base64 unpadded"]),
        ("ab~c", "YWJ+Yw", &["base64 unpadded"]),
        (
            "ab~c",
            "YWJ-Yw==",
            &["base64url padded", "base64url unpadded"],
        ),
        ("ab~c", "YWJ-Yw", &["base64url unpadded"]),
        ("ab~c", "61627e63", &["hex lower"]),
        ("ab~c", "61627E63", &["hex upper"]),
        ("ab?d", "YWI/ZA", &["base64 unpadded"]),
        ("ab?d", "YWI_ZA", &["base64url unpadded"]),
        ("ab~c", "SecretString(<redacted>)", &[]),
    ];

    // SECR-14 の照合の検出力: 手書きの既知解（`value_forms` を通さない）を形ごとに検出する。
    // パディングありの出力はなしの形も含むため、2 つ当たる。
    #[test]
    fn matcher_detects_each_form_from_fixed_vectors() {
        for (v, encoded, expected) in FIXED_VECTORS {
            let out = format!("Holder {{ s: {encoded} }}");
            assert_eq!(matched_forms(&out, v), expected, "{encoded}");
        }
    }

    // SECR-14 の照合の検出力: 生の文字列のまま std の入れ物に入れた Debug は「値そのもの」で検出する。
    // 3 つ目の値は 7 通りが全て異なり、形の取り違えを隠さない。
    #[test]
    fn matcher_detects_raw_value_in_containers() {
        let values = match_values();
        for v in &values {
            for out in [
                format!("{:?}", Some(v)),
                format!("{:#?}", vec![v]),
                format!("{:?}", ("label", v)),
            ] {
                assert_eq!(matched_forms(&out, v), ["raw"]);
            }
        }
        let distinct: std::collections::HashSet<String> = value_forms(&values[2])
            .into_iter()
            .map(|(_, f)| f)
            .collect();
        assert_eq!(distinct.len(), 7);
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

    // SECR-16: `str`／`String` 以外を対象とする暗黙の取り出し（Deref・AsRef・Borrow・Into）が無い。
    // どれかの実装が足されると、下の包括 impl と衝突して曖昧になりコンパイルが落ちる。
    macro_rules! assert_not_impl_bound {
        ($t:ty: $($bound:tt)+) => {{
            #[allow(dead_code)]
            trait AmbiguousIfImpl<A> {
                fn probe() {}
            }
            #[allow(dead_code)]
            struct Marker;
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            impl<T: ?Sized + $($bound)+> AmbiguousIfImpl<Marker> for T {}
            let _ = <$t as AmbiguousIfImpl<_>>::probe;
        }};
    }

    #[test]
    fn no_implicit_extraction_beyond_str() {
        use std::borrow::{Borrow, Cow};
        use std::ffi::OsStr;
        use std::ops::Deref;
        use std::path::Path;
        assert_not_impl_bound!(SecretString: Deref);
        assert_not_impl_bound!(SecretString: AsRef<[u8]>);
        assert_not_impl_bound!(SecretString: AsRef<String>);
        assert_not_impl_bound!(SecretString: AsRef<OsStr>);
        assert_not_impl_bound!(SecretString: AsRef<Path>);
        assert_not_impl_bound!(SecretString: Borrow<[u8]>);
        assert_not_impl_bound!(SecretString: Borrow<String>);
        assert_not_impl_bound!(SecretString: Into<String>);
        assert_not_impl_bound!(SecretString: Into<Vec<u8>>);
        assert_not_impl_bound!(SecretString: Into<Box<str>>);
        assert_not_impl_bound!(SecretString: Into<Cow<'static, str>>);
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

    // SECR-22: wipe は容量全体を同じ場所で 0 にする（長さの外の古い値も消える）。
    #[test]
    fn wipe_zeroes_whole_capacity_in_place() {
        let mut buf: Vec<u8> = Vec::with_capacity(64);
        buf.extend((0..47u8).map(|i| i | 1));
        buf.truncate(20);
        let (ptr, cap) = (buf.as_ptr(), buf.capacity());
        assert!(buf.iter().any(|b| *b != 0));
        wipe(&mut buf);
        assert_eq!(buf.as_ptr(), ptr);
        assert_eq!(buf.capacity(), cap);
        assert_eq!(buf.len(), cap);
        assert!(buf.iter().all(|b| *b == 0));
    }

    // SECR-22: 容量 0 でも panic しない。
    #[test]
    fn wipe_accepts_empty_vec() {
        let mut buf: Vec<u8> = Vec::new();
        wipe(&mut buf);
        assert!(buf.is_empty());
    }

    // SECR-22: SecretString は Drop を実装している。
    #[test]
    fn secret_string_implements_drop() {
        #[allow(drop_bounds)]
        fn probe<T: Drop>() {}
        probe::<SecretString>();
    }

    // SECR-22: 複製の片方を破棄しても、もう片方の値は残る。
    #[test]
    fn dropping_a_clone_keeps_the_other_value() {
        let v: String = std::iter::repeat_n('z', 16).collect();
        let a = SecretString::new(v.clone());
        let b = a.clone();
        drop(a);
        assert_eq!(b.expose(), v);
    }

    // 自分自身の dev 依存が効かなくなると serde 用の試験が黙って消えるので、有効なことを確かめる。
    #[test]
    fn serde_feature_is_enabled_in_tests() {
        const { assert!(cfg!(feature = "serde")) };
    }

    // SECR-17: Serialize を実装しない。実装すると下の包括 impl と衝突して曖昧になり、コンパイルが落ちる。
    #[cfg(feature = "serde")]
    #[test]
    fn serialize_is_not_implemented() {
        #[allow(dead_code)]
        trait AmbiguousIfSerialize<A> {
            fn probe() {}
        }
        #[allow(dead_code)]
        struct Marker;
        impl<T: ?Sized> AmbiguousIfSerialize<()> for T {}
        impl<T: ?Sized + serde::Serialize> AmbiguousIfSerialize<Marker> for T {}
        let _ = <SecretString as AmbiguousIfSerialize<_>>::probe;
    }

    // SECR-17: JSON 文字列から借用・reader・所有の各経路で受け取れる。
    #[cfg(feature = "serde")]
    #[test]
    fn deserialize_accepts_json_string() {
        let v = "ab~c?d\\u00e9";
        let json = serde_json::to_string(v).unwrap();
        let a: SecretString = serde_json::from_str(&json).unwrap();
        let b: SecretString = serde_json::from_reader(json.as_bytes()).unwrap();
        let c: SecretString =
            serde_json::from_value(serde_json::Value::String(v.to_owned())).unwrap();
        for s in [a, b, c] {
            assert_eq!(s.expose(), v);
            assert_eq!(format!("{s:?}"), "SecretString(<redacted>)");
        }
    }

    // SECR-17: 標準の入れ物の中でも受け取れる。
    #[cfg(feature = "serde")]
    #[test]
    fn deserialize_in_std_containers() {
        let o: Option<SecretString> = serde_json::from_str("null").unwrap();
        assert!(o.is_none());
        let o: Option<SecretString> = serde_json::from_str("\"x1\"").unwrap();
        assert_eq!(o.unwrap().expose(), "x1");
        let v: Vec<SecretString> = serde_json::from_str("[\"a1\",\"b2\"]").unwrap();
        assert_eq!(
            v.iter().map(SecretString::expose).collect::<Vec<_>>(),
            ["a1", "b2"]
        );
        let m: std::collections::HashMap<String, SecretString> =
            serde_json::from_str("{\"k\":\"c3\"}").unwrap();
        assert_eq!(m["k"].expose(), "c3");
    }

    // SECR-17・SECR-11: 型違いの入力の誤りは固定の文言で、入力の値を含まない。
    #[cfg(feature = "serde")]
    #[test]
    fn deserialize_error_has_no_input_value() {
        let inputs = [
            "12345678",
            "1.5e3",
            "true",
            "null",
            "[\"s3cr3tvalue\"]",
            "{\"k\":\"s3cr3tvalue\"}",
        ];
        for input in inputs {
            let e = serde_json::from_str::<SecretString>(input).unwrap_err();
            for out in [e.to_string(), format!("{e:?}")] {
                assert!(out.contains(super::DESERIALIZE_ERROR), "{input}: {out}");
                for needle in ["s3cr3tvalue", "12345678", "1.5e3", "invalid type"] {
                    assert!(!out.contains(needle), "{input}");
                }
            }
        }
    }

    // SECR-17: 上の検査が値を見つけられることの陽性対照（String の誤りは入力の値を含む）。
    #[cfg(feature = "serde")]
    #[test]
    fn error_check_detects_value_in_serde_error() {
        let e = serde_json::from_str::<String>("12345678")
            .unwrap_err()
            .to_string();
        assert_eq!(matched_forms(&e, "12345678"), ["raw"]);
    }

    // SECR-17・TASK-516 (3/4): 応答・ログ・監査の経路の直列化（4/4 が 4 形式の照合を足す）。
    #[cfg(feature = "serde")]
    mod serialize_paths;
}
