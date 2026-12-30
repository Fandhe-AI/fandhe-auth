//! 外部ログインの完了の誤り（仮称 `CompleteError`）。内部の分類と、外向きの一様な表示を分ける。
//!
//! 根拠: `PLG-32`・`PLG-38`・`THRT-25`・`SECR-11`・`SECR-23`・`HOST-10`・`HOST-13`・`DPOL-30`〜`DPOL-32`。
//! 名前・列挙子・粒度はすべて仮称で〔提案〕、人の確認待ち（`D-2026-11-21-9` の (4)(n)）。
//! 型があることは `PLG-32` を満たしたことを意味しない（CG-2・ACPT-7）。
//!
//! 境界: 状態コード・本文・ヘッダ・応答時間は組込み先の実行の受け持ち。ここは分類と 1 種類の外向きの値だけを持つ。
//! 内部の分類 [`CompleteRejectReason`] は `pub(crate)` で、外向きの [`CompleteError`] からは crate の外へ分類を出さない。
//! 判断の経緯と書き手の案は `docs/records/task-741-complete-error.md` の 2/6 を見る。
//!
//! 外から作れないこと・分類を名指しできないことは次で確かめる（`compile_fail` は別の誤りでも合格になるため、
//! 同じ形で公開の型を名指しする合格の例を先に置く。stable の rustdoc は誤りコードを照合しない）。
//!
//! ```
//! // 陽性対照: 公開の型は名指しできる
//! use fandhe_auth_core::external_login::CompleteError;
//! fn _takes(_: Option<CompleteError>) {}
//! ```
//! ```compile_fail
//! // PLG-32: 構造体リテラルで作れない（欄が非公開）
//! use fandhe_auth_core::external_login::CompleteError;
//! let _ = CompleteError { reason: todo!() };
//! ```
//! ```compile_fail
//! // PLG-32: Default で作れない
//! use fandhe_auth_core::external_login::CompleteError;
//! let _ = CompleteError::default();
//! ```
//! ```compile_fail
//! // PLG-32: 2 つの誤りを == で見分けられない
//! use fandhe_auth_core::external_login::CompleteError;
//! fn _eq(a: CompleteError, b: CompleteError) -> bool { a == b }
//! ```
//! ```compile_fail
//! // PLG-32: 分類を外から取り出せない
//! use fandhe_auth_core::external_login::CompleteError;
//! fn _r(e: CompleteError) { let _ = e.reason(); }
//! ```
//! ```compile_fail
//! // PLG-32: 分類の型を外から名指しできない
//! use fandhe_auth_core::external_login::CompleteRejectReason;
//! ```

use core::fmt;

/// 完了の拒否の内部の分類（〔提案〕。名前・粒度は仮で、人の確認待ち）。
///
/// crate の外に出さない（`BeginRejectReason` と同じ扱い）。欄を持たず、文字列の値・`Display`・`From`・`FromStr`・`Default` も
/// 持たない（秘密値・外部の文字列を運ばない。`PLG-38`・`SECR-11`）。監査へは列挙子のまま渡し、文字列にするのは送り出すときだけ
/// （監査のラベルの値はここに置かない。`HOST-10`・`HOST-13`）。外向きの応答には使わない（`THRT-25`）。
// TODO(#5524): AuthEvent の外部ログインの完了の失敗へ列挙子で渡す。それまでは試験だけが使う。
// TODO(TASK-752): 連結・本人の段（連結済み・最初の passkey の許可の拒否・本人が無効）は生む処理ができてから足す。
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until AuthEvent carries the completion failure (#5524); constructed only on paths without a production caller (#8217)"
    )
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CompleteRejectReason {
    /// 進行中の状態が無い・見つからない（`PLG-3`・`PLG-32`。`flow_store`・`TASK-793`）。
    StateMissing,
    /// 消費済みの `state` の再提示（`PLG-3`。`flow_store`・`TASK-793`）。
    StateConsumed,
    /// 期限切れ（`PLG-4`・`PLG-32`。`flow_store`）。
    StateExpired,
    /// 別のブラウザ。結び付けの値の不一致（`PLG-2` の (1)。`binding`）。
    BindingMismatch,
    /// 別の処理の `state`（`PLG-2` の (2)）。期待する処理 ID の口が未定で、その照合はまだ無い（TODO(#7169)）。
    /// `evidence_match` は、別の流れの接続の状態の印を渡されたときにこの分類を使う。
    FlowMismatch,
    /// 別の接続のコールバック（`PLG-1`・`PLG-2` の (3)。`completion_target`）。
    ConnectionMismatch,
    /// 別の目的（`PLG-2` の (4)。`completion_target`）。
    PurposeMismatch,
    /// 未登録の接続（`PLG-32`）。
    ConnectionUnknown,
    /// 無効化された接続（`PLG-40`・`PLG-32`。`TASK-746`）。
    ConnectionDisabled,
    /// Plugin の検証の失敗。署名・`iss`・`nonce`・外部 IdP の障害を 1 段に畳む（`PLG-32`・`PLG-38`）。
    // TODO(#5524): `PluginError` の種別を監査の理由コードへ運ぶかは `AuthEvent` の形と一緒に決める。外部の文字列・原因の誤りは運ばない。
    PluginRejected,
    /// 根拠の欠落（`PLG-43`。`TASK-743`）。
    EvidenceMissing,
    /// 値の不一致（`PLG-43`。`TASK-743`）。
    EvidenceMismatch,
    /// 方式の取り違え（`PLG-43`。`TASK-743`）。
    MethodConfused,
    /// 記述子の方式と接続の方式の不一致（`PLG-43`。`TASK-743`）。
    DescriptorMethodMismatch,
    /// 保存・秘密の取得・乱数・時間切れの失敗。種別は残さず、外向きは拒否と同じ（`AUDB-5`・`HOST-10`）。
    DependencyUnavailable,
    /// 保存した状態を復号した中身が、形・版・保存の鍵・期限のどれかで合わない（`AUDB-73`。`flow_seal`）。
    StateUnreadable,
}

/// 完了の誤り。`Display`・`Debug` とも分類によらず同じで、接続 ID・`state`・外部の応答を含まない（`PLG-32`・`PLG-38`・`THRT-25`）。
///
/// `#[non_exhaustive]` を付けない理由: 欄が非公開で、crate の外から構造体リテラルで作れないため。
///
/// `PartialEq`・`Eq`・`Hash`・`Default`・`From`・`FromStr` を実装しない。実装すると非公開の分類の欄で比べられ、
/// crate の外から 2 種類の誤りを見分けられる。`source()` は `None` で、原因の誤りを運ばない。
#[derive(Clone, Copy)]
pub struct CompleteError {
    reason: CompleteRejectReason,
}

impl CompleteError {
    /// 分類から作る。crate の外には出さない。
    // 本番で呼ぶのは完了の入口（`complete`）とその各段と、`linked_login`。どれも本番の呼び出し元はまだ無い（#8217）。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "constructed only on the completion entry path, which has no production caller until #8217"
        )
    )]
    pub(crate) fn new(reason: CompleteRejectReason) -> Self {
        Self { reason }
    }

    /// 内部の分類。外向きの応答には使わない。
    // TODO(#5524): AuthEvent へ列挙子で渡す。それまでは試験だけが使う。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "kept crate-private until AuthEvent carries the completion failure (#5524); only tests call this yet"
        )
    )]
    pub(crate) fn reason(&self) -> CompleteRejectReason {
        self.reason
    }
}

impl fmt::Display for CompleteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("external login could not be completed")
    }
}

impl fmt::Debug for CompleteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CompleteError")
    }
}

impl std::error::Error for CompleteError {}

#[cfg(test)]
mod tests {
    use super::*;
    use CompleteRejectReason as R;

    const ALL: [R; 16] = [
        R::StateMissing,
        R::StateConsumed,
        R::StateExpired,
        R::BindingMismatch,
        R::FlowMismatch,
        R::ConnectionMismatch,
        R::PurposeMismatch,
        R::ConnectionUnknown,
        R::ConnectionDisabled,
        R::PluginRejected,
        R::EvidenceMissing,
        R::EvidenceMismatch,
        R::MethodConfused,
        R::DescriptorMethodMismatch,
        R::DependencyUnavailable,
        R::StateUnreadable,
    ];

    // wildcard なしの match。列挙子を足すとここがコンパイルで落ち、ALL と試験の見直しを強いる。
    fn index(r: R) -> usize {
        match r {
            R::StateMissing => 0,
            R::StateConsumed => 1,
            R::StateExpired => 2,
            R::BindingMismatch => 3,
            R::FlowMismatch => 4,
            R::ConnectionMismatch => 5,
            R::PurposeMismatch => 6,
            R::ConnectionUnknown => 7,
            R::ConnectionDisabled => 8,
            R::PluginRejected => 9,
            R::EvidenceMissing => 10,
            R::EvidenceMismatch => 11,
            R::MethodConfused => 12,
            R::DescriptorMethodMismatch => 13,
            R::DependencyUnavailable => 14,
            R::StateUnreadable => 15,
        }
    }

    // 実装があると候補が 2 つになり推論できずコンパイルが落ちる（uniform_failure の試験と同じ手法）。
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

    assert_not_impl!(CompleteError: PartialEq);
    assert_not_impl!(CompleteError: Eq);
    assert_not_impl!(CompleteError: core::hash::Hash);
    assert_not_impl!(CompleteError: Default);
    assert_not_impl!(CompleteError: From<CompleteRejectReason>);
    assert_not_impl!(CompleteError: From<crate::external_login::PluginError>);
    assert_not_impl!(CompleteError: core::str::FromStr);
    assert_not_impl!(CompleteRejectReason: fmt::Display);
    assert_not_impl!(CompleteRejectReason: Default);
    assert_not_impl!(CompleteRejectReason: core::str::FromStr);

    #[test]
    fn plg_32_all_variants_are_listed_once() {
        let mut seen = [false; ALL.len()];
        for r in ALL {
            let i = index(r);
            assert!(!seen[i], "duplicate index");
            seen[i] = true;
        }
        assert!(seen.iter().all(|s| *s));
    }

    #[test]
    fn plg_32_internal_reason_is_kept_and_distinct() {
        for (i, a) in ALL.iter().enumerate() {
            assert_eq!(CompleteError::new(*a).reason(), *a);
            for b in &ALL[i + 1..] {
                assert_ne!(
                    CompleteError::new(*a).reason(),
                    CompleteError::new(*b).reason()
                );
            }
        }
    }

    #[test]
    fn plg_32_external_form_is_identical_for_every_reason() {
        let first = CompleteError::new(ALL[0]);
        let (d, g) = (first.to_string(), format!("{first:?}"));
        for r in ALL {
            let e = CompleteError::new(r);
            assert_eq!(e.to_string(), d);
            assert_eq!(format!("{e:?}"), g);
            assert!(!d.contains(&format!("{r:?}")) && !g.contains(&format!("{r:?}")));
        }
    }

    #[test]
    fn plg_38_error_carries_no_source() {
        for r in ALL {
            assert!(std::error::Error::source(&CompleteError::new(r)).is_none());
        }
    }

    #[test]
    fn plg_32_error_is_send_sync_static() {
        fn ok<T: std::error::Error + Send + Sync + 'static>() {}
        ok::<CompleteError>();
    }
}
