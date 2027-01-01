//! 外部ログインの結果（仮称 `AcceptedLogin`）。本人（または本人なし）と認証根拠だけを持つ（`PLG-18`）。
//!
//! 外へ見せる面はその 2 つで、crate 内だけで引き当てた鍵も持つ（最初の passkey の許可の再発行の入力。`IDLK-22`）。
//!
//! 役割: 外部 Identity の確認と、サービスの利用許可を型で分ける。利用許可は組込み先の判定で、この型から導かない。
//! 所属・権限・組織・ロールの欄と、許可を表す値への変換を置かない。根拠は `PLG-18`・`PLG-11`・`IDLK-18`。
//!
//! 状態: 名前・置き場・公開の範囲は仮で〔提案〕。この module があることは `PLG-18` を満たしたことを意味しない（`ACPT-7`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until publication (#8217); only tests use this yet"
    )
)]

use core::fmt;

use super::FlowPurpose;
use super::complete_error::{CompleteError, CompleteRejectReason};
use super::evidence_match::EvidenceMatched;
use crate::db_contract::PrincipalId;
use crate::external_assertion::{AuthEvidence, EvidenceKind, ExternalIdentityKey};

/// 本人の引き当ての結果。
pub(crate) enum AcceptedUser {
    /// 連結された本人がいる。
    Linked(PrincipalId),
    /// 本人なし。
    NoLinkedUser,
}

/// 外部ログインの結果。
///
/// `Debug` は認証根拠の種別だけを出し、本人 ID と本人の有無は出さない（`IDLK-18`・`SECR-23`）。
///
/// この値（引き当てた本人を含む）は、crate の中でもセッションの確立につなげない。停止した本人の拒否が
/// まだ無い（#2327・#2328 が入るまで）。
#[must_use]
pub(crate) struct AcceptedLogin {
    user: AcceptedUser,
    /// 引き当てた鍵。本人がいるときだけ持つ。
    linked_identity: Option<ExternalIdentityKey>,
    evidence: AuthEvidence,
}

impl AcceptedLogin {
    /// 照合の印と引き当ての成功の値から作る。認証根拠は種別だけを写し、観測値は運ばない。
    /// 鍵は本人がいるときだけ照合した結果から写す。認証の強さは運ばない（#8018）。
    ///
    /// 印は本体の照合の成功だけが作るので、照合していない結果からは作れない（`PLG-43`）。
    /// `linked` の誤りを `None` に畳まないことは、呼び出し元（`linked_login`）が受け持つ。
    ///
    /// # Errors
    ///
    /// 流れの目的がログインでなければ `PurposeMismatch`。
    pub(crate) fn new(
        matched: &EvidenceMatched<'_, '_>,
        linked: Option<PrincipalId>,
    ) -> Result<Self, CompleteError> {
        if !matches!(matched.flow_state().purpose(), FlowPurpose::Login) {
            return Err(CompleteError::new(CompleteRejectReason::PurposeMismatch));
        }
        let assertion = matched.assertion();
        Ok(Self::assemble(
            assertion.evidence().kind(),
            linked.map(|principal| (principal, assertion.identity_key())),
        ))
    }

    /// 組み立てだけ。照合を経ない道になるので、この module の外へ出さない。
    fn assemble(kind: EvidenceKind, linked: Option<(PrincipalId, ExternalIdentityKey)>) -> Self {
        let (user, linked_identity) = match linked {
            Some((principal, identity)) => (AcceptedUser::Linked(principal), Some(identity)),
            None => (AcceptedUser::NoLinkedUser, None),
        };
        Self {
            user,
            linked_identity,
            evidence: AuthEvidence::new(kind),
        }
    }

    /// 連結された本人を引き当てた鍵。本人なしでは `None`。
    pub(crate) fn linked_identity(&self) -> Option<&ExternalIdentityKey> {
        self.linked_identity.as_ref()
    }

    /// 本人の引き当ての結果。
    pub(crate) fn user(&self) -> &AcceptedUser {
        &self.user
    }

    /// 認証根拠。
    pub(crate) fn evidence(&self) -> &AuthEvidence {
        &self.evidence
    }
}

impl fmt::Debug for AcceptedLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptedLogin")
            .field("evidence_kind", &self.evidence.kind())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db_contract::{
        PresentedRecoveryCode, PresentedReinvitation, RecoveryCompletion, RecoveryStart,
        ReinvitationRedemption,
    };
    use crate::external_assertion::ExternalAssertion;
    use crate::external_login::evidence_match_tests::{
        CONN, ISSUER, with_matched, with_matched_for, with_oauth_matched,
    };
    use crate::host_authorizer::{Decision, HostAuthorized};
    use crate::recovery_code_redeem::{
        RecoveryConfirmationAccepted, RecoveryRequestId, VerifiedRecoveryCode,
    };
    use crate::recovery_means::RecoveryMeans;

    // 実装があると候補が 2 つになり推論できずコンパイルが落ちる（complete_error の試験と同じ手法）。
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

    // PLG-18: 許可を表す値へ変換できず、外から組み立てる口も直列化の口も持たない。
    assert_not_impl!(AcceptedLogin: Into<Decision>);
    assert_not_impl!(AcceptedLogin: Into<HostAuthorized<'static>>);
    assert_not_impl!(AcceptedLogin: Into<bool>);
    assert_not_impl!(&'static AcceptedLogin: Into<Decision>);
    assert_not_impl!(&'static AcceptedLogin: Into<HostAuthorized<'static>>);
    assert_not_impl!(&'static AcceptedLogin: Into<bool>);
    assert_not_impl!(AcceptedLogin: Default);
    assert_not_impl!(AcceptedLogin: core::str::FromStr);
    assert_not_impl!(AcceptedLogin: fmt::Display);
    assert_not_impl!(AcceptedLogin: serde::Serialize);
    assert_not_impl!(AcceptedLogin: serde::de::DeserializeOwned);
    assert_not_impl!(AcceptedUser: Into<Decision>);
    assert_not_impl!(AcceptedUser: Into<HostAuthorized<'static>>);
    assert_not_impl!(AcceptedUser: Into<bool>);
    assert_not_impl!(&'static AcceptedUser: Into<Decision>);
    assert_not_impl!(&'static AcceptedUser: Into<HostAuthorized<'static>>);
    assert_not_impl!(&'static AcceptedUser: Into<bool>);
    assert_not_impl!(AcceptedUser: Default);
    assert_not_impl!(AcceptedUser: core::str::FromStr);
    assert_not_impl!(AcceptedUser: fmt::Display);
    assert_not_impl!(AcceptedUser: serde::Serialize);
    assert_not_impl!(AcceptedUser: serde::de::DeserializeOwned);

    macro_rules! assert_no_recovery_input_from {
        ($($from:ty),+) => {$(
            assert_not_impl!($from: TryInto<PresentedRecoveryCode>);
            assert_not_impl!($from: TryInto<PresentedReinvitation>);
            assert_not_impl!($from: TryInto<ReinvitationRedemption>);
            assert_not_impl!($from: TryInto<RecoveryStart>);
            assert_not_impl!($from: TryInto<RecoveryCompletion>);
            assert_not_impl!($from: TryInto<RecoveryMeans>);
            assert_not_impl!($from: TryInto<VerifiedRecoveryCode>);
            assert_not_impl!($from: TryInto<RecoveryConfirmationAccepted>);
            assert_not_impl!($from: TryInto<RecoveryRequestId>);
        )+};
    }

    // IDLK-16: 外部ログインの結果から、復旧の入力へ `From`・`TryFrom` で変換できない。
    // 復旧の入力の型を足すときは `reauth_gate/stale_session_tests/external_recovery_tests.rs` の一覧にも足す。
    assert_no_recovery_input_from!(
        AcceptedLogin,
        AcceptedUser,
        &'static AcceptedLogin,
        &'static AcceptedUser
    );

    const KINDS: [EvidenceKind; 3] = [EvidenceKind::Oidc, EvidenceKind::OAuth, EvidenceKind::Saml];
    const SUBJECT: &str = "subj-marker-8e3f";

    // PLG-43: 照合を通していない結果から作れない。
    assert_not_impl!(AcceptedLogin: From<ExternalAssertion>);
    assert_not_impl!(AcceptedLogin: From<&'static ExternalAssertion>);

    fn principal() -> PrincipalId {
        PrincipalId::new(b"princ-marker-2a9c".to_vec()).unwrap()
    }

    /// 本番の OIDC の照合を通した印から作る。
    fn accepted(linked: Option<PrincipalId>) -> AcceptedLogin {
        with_matched(SUBJECT, |matched| {
            AcceptedLogin::new(matched, linked).expect("login purpose")
        })
    }

    fn linked_with_key() -> Option<(PrincipalId, ExternalIdentityKey)> {
        let key = with_matched(SUBJECT, |matched| matched.assertion().identity_key());
        Some((principal(), key))
    }

    // PLG-18: 試験名の `user_and_evidence` は、外へ見せる面の 2 つを指す。`linked_identity` は crate 内だけの鍵
    // （`IDLK-22`）で、`PLG-18` が置かないと定める所属・権限・組織の欄ではない。
    #[test]
    fn plg_18_result_has_only_user_and_evidence() {
        // `..` なしの分解と wildcard なしの match。欄・列挙子を足すとコンパイルが落ちる。
        let AcceptedLogin {
            user,
            linked_identity,
            evidence,
        } = accepted(Some(principal()));
        let _: AuthEvidence = evidence;
        let _: Option<ExternalIdentityKey> = linked_identity;
        match user {
            AcceptedUser::Linked(id) => {
                let _: PrincipalId = id;
            }
            AcceptedUser::NoLinkedUser => panic!("expected a linked user"),
        }
    }

    #[test]
    fn plg_43_matched_mark_yields_the_result_without_observed_values() {
        let linked = accepted(Some(principal()));
        assert!(matches!(linked.user(), AcceptedUser::Linked(id) if *id == principal()));
        let unlinked = accepted(None);
        assert!(matches!(unlinked.user(), AcceptedUser::NoLinkedUser));
        for result in [linked, unlinked] {
            assert_eq!(result.evidence().kind(), EvidenceKind::Oidc);
            assert!(result.evidence().verified().is_none());
        }
    }

    #[test]
    fn plg_43_oauth_mark_yields_the_oauth_evidence_kind() {
        let result = with_oauth_matched(SUBJECT, |matched| {
            AcceptedLogin::new(matched, None).expect("login purpose")
        });
        assert_eq!(result.evidence().kind(), EvidenceKind::OAuth);
        assert!(result.evidence().verified().is_none());
    }

    // SAML の印は作れないので、全種別の写しは組み立ての側で見る。
    #[test]
    fn plg_18_linked_principal_and_evidence_are_kept() {
        for kind in KINDS {
            let result = AcceptedLogin::assemble(kind, linked_with_key());
            assert!(matches!(result.user(), AcceptedUser::Linked(id) if *id == principal()));
            assert_eq!(result.evidence().kind(), kind);
        }
    }

    #[test]
    fn plg_18_no_linked_user_keeps_evidence_only() {
        for kind in KINDS {
            let result = AcceptedLogin::assemble(kind, None);
            assert!(matches!(result.user(), AcceptedUser::NoLinkedUser));
            assert_eq!(result.evidence().kind(), kind);
        }
    }

    // IDLK-22: 鍵は本人がいるときだけ持ち、照合した結果の鍵と同じ。
    #[test]
    fn idlk_22_identity_key_is_kept_only_for_a_linked_user() {
        with_matched(SUBJECT, |matched| {
            let key = matched.assertion().identity_key();
            let linked = AcceptedLogin::new(matched, Some(principal())).expect("login");
            assert!(linked.linked_identity() == Some(&key));
            let unlinked = AcceptedLogin::new(matched, None).expect("login");
            assert!(unlinked.linked_identity().is_none());
        });
    }

    // IDLK-22: ログイン以外の目的の印からは作れない。`Login` は陽性対照。
    #[test]
    fn idlk_22_only_a_login_purpose_yields_the_result() {
        for (purpose, admitted) in [
            (FlowPurpose::Login, true),
            (FlowPurpose::Link, false),
            (FlowPurpose::StepUp, false),
        ] {
            for linked in [None, Some(principal())] {
                let got = with_matched_for(purpose, SUBJECT, |matched| {
                    AcceptedLogin::new(matched, linked)
                });
                match got {
                    Ok(_) => assert!(admitted, "{purpose:?}"),
                    Err(e) => {
                        assert!(!admitted, "{purpose:?}");
                        assert_eq!(e.reason(), CompleteRejectReason::PurposeMismatch);
                    }
                }
            }
        }
    }

    // PLG-43・PLG-18: 引数は照合の印と引き当ての結果だけ。
    #[test]
    fn plg_18_constructor_takes_no_permission() {
        let _: fn(
            &EvidenceMatched<'_, '_>,
            Option<PrincipalId>,
        ) -> Result<AcceptedLogin, CompleteError> = AcceptedLogin::new;
    }

    #[test]
    fn idlk_18_debug_hides_principal_and_identity() {
        let linked = accepted(Some(principal()));
        let unlinked = accepted(None);
        // 本人 ID はバイト列なので、10 進の並びの形も見る。
        let decimal = format!("{:?}", b"princ-marker-2a9c".to_vec());
        let decimal = decimal.trim_matches(['[', ']']);
        for (a, b) in [
            (format!("{linked:?}"), format!("{unlinked:?}")),
            (format!("{linked:#?}"), format!("{unlinked:#?}")),
        ] {
            assert_eq!(a, b);
            assert!(a.contains("Oidc"));
            let compact: String = a.chars().filter(|c| !c.is_whitespace()).collect();
            assert!(!compact.contains(&decimal.replace(' ', "")));
            for marker in ["princ-marker-2a9c", SUBJECT, ISSUER, CONN] {
                assert!(!a.contains(marker));
            }
        }
    }
}
