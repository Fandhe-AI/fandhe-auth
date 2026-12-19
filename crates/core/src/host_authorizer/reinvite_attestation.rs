//! 再招待の「人による確認」に付ける注記の構造化の型と検証（TASK-456 2/8。HAPR-10・HAPR-9）。
//!
//! 注記は確認の方法の列挙と ID だけで、自由文の欄を持たない。ID は ASCII の英数字・`-`・`_` の 1〜64 文字で、
//! 構造に合わない値は作り口で拒む（書き換え・切り詰めはしない）。拒否は値を持たない 1 種類。
//! 注記は承認の証拠ではなく、判定の関数（`judge_human_approval` 等）に渡さない（HAPR-9）。
//! ID に秘密値・個人情報を入れない前提で、`Debug` は値を出さない。文字集合の検査では誤入力そのものは見つけられない。
//! 保存・監査の記録・入口は後続の段（TODO(#551)）。名前・公開範囲は仮称で人の確認待ち（`D-2026-12-11-5` の (5)(c)。`ACPT-7`）。

use core::fmt;

use super::human_approval::HumanConfirmationMethod;

/// ID の長さの上限。ASCII だけを許すため、バイト数と文字数は同じ。
const MAX_ID_LEN: usize = 64;

/// 注記の ID。ASCII の英数字・`-`・`_` の 1〜64 文字（HAPR-10）。
///
/// `Default`・文字列からの `From`・`FromStr` と `Display` は置かない。
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct AttestationId(String);

impl AttestationId {
    /// 構造に合うときだけ作る。長さを先に見て、確保は検査の後に行う。
    pub(crate) fn new(value: &str) -> Result<Self, AttestationRejected> {
        let ok = !value.is_empty()
            && value.len() <= MAX_ID_LEN
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if ok {
            Ok(Self(value.to_owned()))
        } else {
            Err(AttestationRejected)
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AttestationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AttestationId(..)")
    }
}

/// 再招待の注記。確認の方法と ID の 2 欄だけで、確認の `bool` は含めない。
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ReinviteAttestation {
    method: HumanConfirmationMethod,
    id: AttestationId,
}

impl ReinviteAttestation {
    pub(crate) fn new(method: HumanConfirmationMethod, id: AttestationId) -> Self {
        Self { method, id }
    }

    pub(crate) fn method(&self) -> HumanConfirmationMethod {
        self.method
    }

    pub(crate) fn id(&self) -> &AttestationId {
        &self.id
    }
}

impl fmt::Debug for ReinviteAttestation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReinviteAttestation(..)")
    }
}

/// 注記の構造に合わない入力。値・長さ・理由を持たない 1 種類。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AttestationRejected;

impl fmt::Display for AttestationRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("attestation rejected")
    }
}

impl core::error::Error for AttestationRejected {}

#[cfg(test)]
mod tests {
    use super::*;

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

    assert_not_impl!(AttestationId: Default);
    assert_not_impl!(AttestationId: From<String>);
    assert_not_impl!(AttestationId: From<&'static str>);
    assert_not_impl!(AttestationId: core::str::FromStr);
    assert_not_impl!(AttestationId: fmt::Display);
    assert_not_impl!(ReinviteAttestation: Default);
    assert_not_impl!(HumanConfirmationMethod: From<&'static str>);
    assert_not_impl!(HumanConfirmationMethod: core::str::FromStr);

    fn ok(s: &str) -> bool {
        AttestationId::new(s).is_ok()
    }

    #[test]
    fn hapr_10_length_bounds() {
        assert!(!ok(""));
        assert!(ok("a"));
        assert!(ok(&"a".repeat(64)));
        assert!(!ok(&"a".repeat(65)));
    }

    #[test]
    fn hapr_10_every_ascii_byte() {
        let accepted: Vec<u8> = (0u8..=0x7f)
            .filter(|b| ok(&char::from(*b).to_string()))
            .collect();
        assert_eq!(accepted.len(), 64);
        assert!(
            accepted
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        );
    }

    #[test]
    fn hapr_10_control_chars_rejected_anywhere() {
        for c in ['\0', '\t', '\n', '\r', '\x1b', '\x7f', '\u{85}'] {
            for s in [
                format!("{c}ab"),
                format!("a{c}b"),
                format!("ab{c}"),
                c.to_string(),
            ] {
                assert!(!ok(&s), "{s:?}");
            }
        }
    }

    #[test]
    fn hapr_10_non_ascii_and_symbols_rejected() {
        for s in [
            "ＡＢＣ",
            "あいう",
            "é",
            "a\u{200b}b",
            "a\u{202e}b",
            " a",
            "a ",
            ".",
            "a/b",
            "a;b",
            "a\"b",
            "a'b",
            "<a>",
        ] {
            assert!(!ok(s), "{s:?}");
        }
    }

    #[test]
    fn hapr_10_accepted_value_unchanged() {
        let id = AttestationId::new("Abc-123_x").unwrap();
        assert_eq!(id.as_str(), "Abc-123_x");
    }

    #[test]
    fn hapr_10_all_methods_build_attestation() {
        for m in [
            HumanConfirmationMethod::InPerson,
            HumanConfirmationMethod::Phone,
            HumanConfirmationMethod::VideoCall,
        ] {
            let a = ReinviteAttestation::new(m, AttestationId::new("id-1").unwrap());
            assert_eq!(a.method(), m);
            assert_eq!(a.id().as_str(), "id-1");
        }
    }

    #[test]
    fn hapr_10_two_fields_only() {
        let a = ReinviteAttestation::new(
            HumanConfirmationMethod::Phone,
            AttestationId::new("x").unwrap(),
        );
        let ReinviteAttestation { method, id } = a;
        assert_eq!(method, HumanConfirmationMethod::Phone);
        assert_eq!(id.as_str(), "x");
    }

    #[test]
    fn hapr_9_debug_and_rejection_hide_values() {
        let secret = "SeCrEt-value_42";
        let id = AttestationId::new(secret).unwrap();
        let a = ReinviteAttestation::new(HumanConfirmationMethod::InPerson, id.clone());
        for s in [
            format!("{id:?}"),
            format!("{id:#?}"),
            format!("{a:?}"),
            format!("{a:#?}"),
        ] {
            assert!(!s.contains(secret) && !s.contains("42"), "{s}");
        }
        let err = AttestationId::new("bad\nvalue").unwrap_err();
        let s = format!("{err} {err:?}");
        assert!(!s.contains("bad") && !s.contains("value"));
    }
}
