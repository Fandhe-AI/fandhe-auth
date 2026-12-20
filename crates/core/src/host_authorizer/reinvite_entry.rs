//! 管理者の再招待の本文から、確認の明示・方法・注記の ID を受ける入口（TASK-456 4/8。HAPR-8・HAPR-10・LIFE-40）。
//!
//! 本体は HTTP を受けない。組込み先が本文をデコードして [`AdminReinviteBody`] に載せ、[`accept_admin_body`] に渡す。
//! 無い欄は `None` のまま渡し、既定値で補わない。確認が真でない・方法が無い・ID が無い／構造に合わないは、
//! どれも値を持たない 1 種類の [`ReinviteEntryRejected`] になる。組込み先は `400` に写す。
//! 方法の語から列挙への変換は組込み先の担当で、知らない語は別の方法に読み替えず `None` で渡す。
//! 通っても承認ではない。認可の印・本人のセッション・再認証の窓の判定が別に要る（HAPR-1・HOST-16）。
//! 判定へは `bool` と方法だけを渡し（[`ReinviteConfirmation::approval_input`]）、注記は監査の保存にだけ渡す（HAPR-9）。
//! 入口は 2 つだけ（HAPR-8）。管理者の本文の [`accept_admin_body`] と、運用コマンドの attest の [`accept_ops_attest`]。
//! 名前・公開範囲は仮称で人の確認待ち（`D-2026-12-11-5` の (5)(c)。`ACPT-7`）。

use core::fmt;

use super::human_approval::{HumanApprovalInput, HumanConfirmationMethod};
use super::reinvite_attestation::{AttestationId, ReinviteAttestation};

/// 管理者の再招待の本文からデコードした値。無い欄は `None`。
pub(crate) struct AdminReinviteBody<'a> {
    pub(crate) human_confirmed: Option<bool>,
    pub(crate) method: Option<HumanConfirmationMethod>,
    pub(crate) attestation_id: Option<&'a str>,
}

impl fmt::Debug for AdminReinviteBody<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AdminReinviteBody(..)")
    }
}

/// 検査を通った確認の明示と注記。欄は非公開で、入口の関数だけが作る。
pub(crate) struct ReinviteConfirmation {
    human_confirmed: bool,
    attestation: ReinviteAttestation,
}

impl ReinviteConfirmation {
    /// 判定の入力。`bool` と方法だけを載せ、注記の ID は渡さない（HAPR-9）。
    pub(crate) fn approval_input(
        &self,
        human_session: bool,
        recently_authenticated: bool,
    ) -> HumanApprovalInput {
        HumanApprovalInput {
            human_session,
            recently_authenticated,
            human_confirmed: self.human_confirmed,
            method: Some(self.attestation.method()),
        }
    }

    /// 受け取った確認の真偽。固定の値ではない。
    pub(crate) fn human_confirmed(&self) -> bool {
        self.human_confirmed
    }

    /// 監査の保存に渡す注記。
    pub(crate) fn attestation(&self) -> &ReinviteAttestation {
        &self.attestation
    }
}

impl fmt::Debug for ReinviteConfirmation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReinviteConfirmation(..)")
    }
}

/// 入口の検査を通らなかった入力。値・理由を持たない 1 種類。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReinviteEntryRejected;

impl fmt::Display for ReinviteEntryRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("reinvite entry rejected")
    }
}

impl core::error::Error for ReinviteEntryRejected {}

/// 管理者の再招待の本文を受ける入口。管理者・対象は引数に取らず、拒否は一律になる（LIFE-40）。
pub(crate) fn accept_admin_body(
    body: AdminReinviteBody<'_>,
) -> Result<ReinviteConfirmation, ReinviteEntryRejected> {
    confirm(body.human_confirmed, body.method, body.attestation_id)
}

/// 運用コマンドの attest からデコードした値。無い欄は `None`。引数の解析・語から列挙への変換は組込み先の担当。
pub(crate) struct OpsAttestInput<'a> {
    pub(crate) human_confirmed: Option<bool>,
    pub(crate) method: Option<HumanConfirmationMethod>,
    pub(crate) attestation_id: Option<&'a str>,
}

impl fmt::Debug for OpsAttestInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpsAttestInput(..)")
    }
}

/// 運用コマンドの attest を受ける入口。管理者の入口と同じ検査・同じ型を返す。
/// - フラグが無いときは `None` で渡す。真で補わない。
/// - 通っても承認ではない（HOST-16）。呼べる資格情報の制限は `TASK-457`、発行条件は `TASK-265`。
pub(crate) fn accept_ops_attest(
    input: OpsAttestInput<'_>,
) -> Result<ReinviteConfirmation, ReinviteEntryRejected> {
    confirm(input.human_confirmed, input.method, input.attestation_id)
}

/// 入口に共通の検査。全部そろい、確認が真のときだけ通す。
fn confirm(
    human_confirmed: Option<bool>,
    method: Option<HumanConfirmationMethod>,
    attestation_id: Option<&str>,
) -> Result<ReinviteConfirmation, ReinviteEntryRejected> {
    let (Some(true), Some(method), Some(id)) = (human_confirmed, method, attestation_id) else {
        return Err(ReinviteEntryRejected);
    };
    let id = AttestationId::new(id).map_err(|_| ReinviteEntryRejected)?;
    Ok(ReinviteConfirmation {
        human_confirmed: true,
        attestation: ReinviteAttestation::new(method, id),
    })
}

#[cfg(test)]
mod tests {
    use super::super::human_approval::{HumanApprovalOutcome, judge_human_approval};
    use super::super::{
        ActorId, AdminAction, AuthorizeError, Decision, HostAuthorizer, ResourceId,
        authorize_admin_action,
    };
    use super::*;
    use crate::audit_writer::AuditEvent;
    use crate::db_contract::PrincipalId;
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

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

    assert_not_impl!(ReinviteConfirmation: Default);
    assert_not_impl!(ReinviteConfirmation: From<bool>);
    assert_not_impl!(ReinviteConfirmation: Clone);
    assert_not_impl!(AdminReinviteBody<'static>: Default);
    assert_not_impl!(OpsAttestInput<'static>: Default);
    assert_not_impl!(ReinviteEntryRejected: Default);

    const METHODS: [HumanConfirmationMethod; 3] = [
        HumanConfirmationMethod::InPerson,
        HumanConfirmationMethod::Phone,
        HumanConfirmationMethod::VideoCall,
    ];

    struct AlwaysAllow;

    impl HostAuthorizer for AlwaysAllow {
        async fn authorize(
            &self,
            _: &ActorId,
            _: AdminAction,
            _: &ResourceId,
        ) -> Result<Decision, AuthorizeError> {
            Ok(Decision::Allow)
        }
    }

    fn run<T>(f: impl Future<Output = T>) -> T {
        let mut f = pin!(f);
        match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("not ready"),
        }
    }

    fn body<'a>(
        c: Option<bool>,
        m: Option<HumanConfirmationMethod>,
        id: Option<&'a str>,
    ) -> AdminReinviteBody<'a> {
        AdminReinviteBody {
            human_confirmed: c,
            method: m,
            attestation_id: id,
        }
    }

    fn good(m: HumanConfirmationMethod) -> ReinviteConfirmation {
        accept_admin_body(body(Some(true), Some(m), Some("id-1"))).unwrap()
    }

    #[test]
    fn hapr_8_valid_body_passes_for_every_method() {
        for m in METHODS {
            let c = good(m);
            assert!(c.human_confirmed());
            assert_eq!(c.attestation().method(), m);
            assert_eq!(c.attestation().id().as_str(), "id-1");
        }
        for id in ["a".to_string(), "a".repeat(64)] {
            let c = accept_admin_body(body(Some(true), Some(METHODS[0]), Some(&id))).unwrap();
            assert_eq!(c.attestation().id().as_str(), id);
        }
    }

    #[test]
    fn hapr_8_only_true_with_method_and_valid_id_passes() {
        let long = "a".repeat(65);
        let confirms = [None, Some(false), Some(true)];
        let methods = [None, Some(METHODS[0]), Some(METHODS[1]), Some(METHODS[2])];
        let ids: [Option<&str>; 7] = [
            None,
            Some(""),
            Some("ok_Id-9"),
            Some(&long),
            Some("a\nb"),
            Some("a b"),
            Some("あ"),
        ];
        for c in confirms {
            for m in methods {
                for id in ids {
                    let expect_ok = c == Some(true) && m.is_some() && id == Some("ok_Id-9");
                    assert_eq!(
                        accept_admin_body(body(c, m, id)).is_ok(),
                        expect_ok,
                        "{c:?} {m:?} {id:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn hapr_10_rejection_is_one_value_without_input() {
        let secret = "Sec-ret_77\n";
        let a = accept_admin_body(body(Some(true), Some(METHODS[0]), Some(secret))).unwrap_err();
        let b = accept_admin_body(body(None, None, None)).unwrap_err();
        assert_eq!(a, b);
        let s = format!("{a} {a:?} {a:#?}");
        assert!(!s.contains("Sec") && !s.contains("77"), "{s}");
    }

    #[test]
    fn hapr_9_debug_hides_id() {
        let c = good(METHODS[1]);
        let b = body(Some(true), Some(METHODS[1]), Some("id-secret-5"));
        for s in [format!("{c:?}"), format!("{c:#?}"), format!("{b:?}")] {
            assert!(!s.contains("secret") && !s.contains("id-"), "{s}");
        }
    }

    #[test]
    fn hapr_9_input_carries_bools_and_method_only() {
        let c = good(METHODS[2]);
        let i = c.approval_input(true, false);
        assert!(i.human_session && !i.recently_authenticated && i.human_confirmed);
        assert_eq!(i.method, Some(METHODS[2]));
    }

    #[test]
    fn host_16_entry_alone_is_not_approval() {
        let a = ActorId::new("actor-1").unwrap();
        let r = ResourceId::new("res-1").unwrap();
        let mark = run(authorize_admin_action(
            &AlwaysAllow,
            &a,
            AdminAction::Reinvite,
            &r,
        ))
        .unwrap();
        for m in METHODS {
            let c = good(m);
            assert!(matches!(
                judge_human_approval(&mark, c.approval_input(true, true)),
                HumanApprovalOutcome::ConditionsMet
            ));
            for (s, w) in [(false, true), (true, false), (false, false)] {
                assert!(matches!(
                    judge_human_approval(&mark, c.approval_input(s, w)),
                    HumanApprovalOutcome::Refused(_)
                ));
            }
        }
    }

    #[test]
    fn aaud_19_accepted_value_yields_audit_event() {
        let actor = PrincipalId::new(vec![1]).unwrap();
        let target = PrincipalId::new(vec![2]).unwrap();
        for m in METHODS {
            let c = good(m);
            let ev = AuditEvent::reinvite_issued(
                actor.clone(),
                target.clone(),
                c.human_confirmed(),
                c.attestation(),
                7,
            );
            let ev = ev.unwrap();
            let conf = ev.entry().confirmation().unwrap();
            assert!(conf.confirmed());
            assert_eq!(conf.id().as_str(), "id-1");
        }
    }

    fn ops<'a>(
        c: Option<bool>,
        m: Option<HumanConfirmationMethod>,
        id: Option<&'a str>,
    ) -> OpsAttestInput<'a> {
        OpsAttestInput {
            human_confirmed: c,
            method: m,
            attestation_id: id,
        }
    }

    #[test]
    fn hapr_8_ops_attest_passes_for_every_method() {
        for m in METHODS {
            let c = accept_ops_attest(ops(Some(true), Some(m), Some("id-1"))).unwrap();
            assert!(c.human_confirmed());
            assert_eq!(c.attestation().method(), m);
            assert_eq!(c.attestation().id().as_str(), "id-1");
        }
    }

    #[test]
    fn hapr_8_ops_attest_matches_admin_entry_for_all_inputs() {
        let long = "a".repeat(65);
        let ids: [Option<&str>; 7] = [
            None,
            Some(""),
            Some("ok_Id-9"),
            Some(&long),
            Some("a\nb"),
            Some("a b"),
            Some("あ"),
        ];
        let methods = [None, Some(METHODS[0]), Some(METHODS[1]), Some(METHODS[2])];
        for c in [None, Some(false), Some(true)] {
            for m in methods {
                for id in ids {
                    let a = accept_admin_body(body(c, m, id));
                    let o = accept_ops_attest(ops(c, m, id));
                    let expect_ok = c == Some(true) && m.is_some() && id == Some("ok_Id-9");
                    assert_eq!(o.is_ok(), expect_ok, "{c:?} {m:?} {id:?}");
                    match (a, o) {
                        (Ok(a), Ok(o)) => {
                            assert_eq!(a.human_confirmed(), o.human_confirmed());
                            assert_eq!(a.attestation().method(), o.attestation().method());
                            assert_eq!(
                                a.attestation().id().as_str(),
                                o.attestation().id().as_str()
                            );
                        }
                        (Err(a), Err(o)) => assert_eq!(a, o),
                        _ => panic!("入口で結果が違う: {c:?} {m:?} {id:?}"),
                    }
                }
            }
        }
    }

    #[test]
    fn hapr_8_ops_attest_without_flag_or_false_is_rejected() {
        for m in METHODS {
            for c in [None, Some(false)] {
                assert!(accept_ops_attest(ops(c, Some(m), Some("id-1"))).is_err());
            }
        }
    }

    #[test]
    fn hapr_9_ops_attest_hides_id() {
        let i = ops(Some(true), Some(METHODS[0]), Some("id-secret-5"));
        for s in [format!("{i:?}"), format!("{i:#?}")] {
            assert!(!s.contains("secret") && !s.contains("id-"), "{s}");
        }
        let e =
            accept_ops_attest(ops(Some(true), Some(METHODS[0]), Some("Sec-ret_77\n"))).unwrap_err();
        let s = format!("{e} {e:?}");
        assert!(!s.contains("Sec") && !s.contains("77"), "{s}");
    }

    #[test]
    fn host_16_ops_attest_alone_is_not_approval() {
        let a = ActorId::new("actor-1").unwrap();
        let r = ResourceId::new("res-1").unwrap();
        let mark = run(authorize_admin_action(
            &AlwaysAllow,
            &a,
            AdminAction::Reinvite,
            &r,
        ))
        .unwrap();
        for m in METHODS {
            let c = accept_ops_attest(ops(Some(true), Some(m), Some("id-1"))).unwrap();
            assert!(matches!(
                judge_human_approval(&mark, c.approval_input(true, true)),
                HumanApprovalOutcome::ConditionsMet
            ));
            for (s, w) in [(false, true), (true, false), (false, false)] {
                assert!(matches!(
                    judge_human_approval(&mark, c.approval_input(s, w)),
                    HumanApprovalOutcome::Refused(_)
                ));
            }
        }
    }
}
