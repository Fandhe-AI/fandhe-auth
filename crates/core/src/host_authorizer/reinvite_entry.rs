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
    use crate::audit_writer::AuditWriter;
    use crate::db_contract::PrincipalId;
    use crate::db_contract::{AuditStore, NewAuditEntry, StoreError};
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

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

    // HAPR-10・HAPR-9・D-2026-12-12-13: 構造に合わない注記の拒否を分類ごとに 100 件ずつ流す〔モック〕。
    // 欠陥は 1 件に 1 つだけ。分類 1 は ID の連番、分類 5・6 は方法の巡回で 100 件の差を付け、各件を 2 つの入口に流す。
    // 語から列挙への変換と `400` への写しは組込み先の担当で、ここは `None` で届く契約までを確かめる。
    // 発行の口までの件数は `reinvite_issue` の試験が数える。ここの「発行」は判定が条件を満たした件数。
    // 拒否で保存先の呼び出しが 0 回であることは `reinvite_issue/tests/store_tests.rs` が見る（本文の拒否は代表の 1 件）。
    const ALLOWED: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const N: usize = 100;

    #[derive(Clone)]
    struct Case {
        confirmed: Option<bool>,
        method: Option<HumanConfirmationMethod>,
        id: Option<String>,
    }

    #[derive(Clone, Copy)]
    enum Entry {
        Admin,
        Ops,
    }

    #[derive(Default, Debug, PartialEq, Eq)]
    struct Counts {
        rejected: usize,
        accepted: usize,
        conditions_met: usize,
        events: usize,
        appended: usize,
    }

    struct CountingStore(Arc<AtomicUsize>);

    impl AuditStore for CountingStore {
        fn append_audit_entry(
            &self,
            _: &NewAuditEntry,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            self.0.fetch_add(1, Ordering::SeqCst);
            core::future::ready(Ok(()))
        }
    }

    fn call(e: Entry, c: &Case) -> Result<ReinviteConfirmation, ReinviteEntryRejected> {
        match e {
            Entry::Admin => accept_admin_body(body(c.confirmed, c.method, c.id.as_deref())),
            Entry::Ops => accept_ops_attest(ops(c.confirmed, c.method, c.id.as_deref())),
        }
    }

    /// 入口 → 判定 → 監査の組み立て → 追記の順に通し、各段を数える。
    fn drive(e: Entry, cases: &[Case]) -> Counts {
        let a = ActorId::new("actor-1").unwrap();
        let r = ResourceId::new("res-1").unwrap();
        let mark = run(authorize_admin_action(
            &AlwaysAllow,
            &a,
            AdminAction::Reinvite,
            &r,
        ))
        .unwrap();
        let stored = Arc::new(AtomicUsize::new(0));
        let writer = AuditWriter::new(CountingStore(stored.clone()));
        let mut n = Counts::default();
        for (i, c) in cases.iter().enumerate() {
            let conf = match call(e, c) {
                Err(err) => {
                    assert_eq!(err, ReinviteEntryRejected, "case {i}");
                    n.rejected += 1;
                    continue;
                }
                Ok(conf) => conf,
            };
            n.accepted += 1;
            if !matches!(
                judge_human_approval(&mark, conf.approval_input(true, true)),
                HumanApprovalOutcome::ConditionsMet
            ) {
                continue;
            }
            n.conditions_met += 1;
            let actor = PrincipalId::new(vec![1, i as u8]).unwrap();
            let target = PrincipalId::new(vec![2, i as u8]).unwrap();
            let ev = AuditEvent::reinvite_issued(
                actor,
                target,
                conf.human_confirmed(),
                conf.attestation(),
                7,
            );
            if let Some(ev) = ev {
                n.events += 1;
                run(writer.record(&ev)).unwrap();
            }
        }
        n.appended = stored.load(Ordering::SeqCst);
        n
    }

    fn method_at(i: usize) -> Option<HumanConfirmationMethod> {
        Some(METHODS[i % METHODS.len()])
    }

    fn with_id(i: usize, id: String) -> Case {
        Case {
            confirmed: Some(true),
            method: method_at(i),
            id: Some(id),
        }
    }

    fn disallowed_chars() -> Vec<char> {
        let mut v: Vec<char> = (0x20u8..=0x7e)
            .filter(|b| !ALLOWED.contains(b))
            .map(char::from)
            .collect();
        v.extend([
            'é', 'あ', 'Ａ', 'ｱ', '€', '→', '\u{200b}', '\u{202e}', '\u{feff}',
        ]);
        v
    }

    fn control_chars() -> Vec<char> {
        (0u32..=0x1f)
            .chain([0x7f])
            .chain(0x80..=0x9f)
            .filter_map(char::from_u32)
            .collect()
    }

    /// 欠陥の文字を先頭・中間・末尾のどこかに 1 つ入れた、互いに別の ID を作る。
    fn with_one_char(i: usize, ch: char) -> String {
        match i % 3 {
            0 => format!("{ch}x{i}"),
            1 => format!("x{i}{ch}y"),
            _ => format!("x{i}{ch}"),
        }
    }

    fn out_of_charset_cases() -> Vec<Case> {
        let bad = disallowed_chars();
        (0..N)
            .map(|i| with_id(i, with_one_char(i, bad[i % bad.len()])))
            .collect()
    }

    fn control_char_cases() -> Vec<Case> {
        let ctl = control_chars();
        (0..N)
            .map(|i| with_id(i, with_one_char(i, ctl[(i * 7) % ctl.len()])))
            .collect()
    }

    fn over_long_cases() -> Vec<Case> {
        (0..N)
            .map(|i| {
                let id = (0..65 + i)
                    .map(|k| char::from(ALLOWED[(i + k) % ALLOWED.len()]))
                    .collect();
                with_id(i, id)
            })
            .collect()
    }

    fn missing_method_cases() -> Vec<Case> {
        (0..N)
            .map(|i| Case {
                confirmed: Some(true),
                method: None,
                id: Some(format!("rec-{i:03}")),
            })
            .collect()
    }

    fn missing_id_cases() -> Vec<Case> {
        (0..N)
            .map(|i| Case {
                confirmed: Some(true),
                method: method_at(i),
                id: None,
            })
            .collect()
    }

    fn empty_id_cases() -> Vec<Case> {
        (0..N).map(|i| with_id(i, String::new())).collect()
    }

    fn assert_none_pass(cases: &[Case]) {
        assert_eq!(cases.len(), N);
        for e in [Entry::Admin, Entry::Ops] {
            let n = drive(e, cases);
            let zero = Counts {
                rejected: N,
                ..Counts::default()
            };
            assert_eq!(n, zero);
        }
    }

    #[test]
    fn hapr_10_method_outside_enum_arrives_absent_and_is_rejected_100_each_entry() {
        assert_none_pass(&missing_method_cases());
    }

    #[test]
    fn hapr_10_out_of_charset_id_rejected_100_each_entry() {
        assert_none_pass(&out_of_charset_cases());
    }

    #[test]
    fn hapr_10_over_64_id_rejected_100_each_entry() {
        assert_none_pass(&over_long_cases());
    }

    #[test]
    fn hapr_10_control_char_id_rejected_100_each_entry() {
        assert_none_pass(&control_char_cases());
    }

    #[test]
    fn hapr_10_missing_attestation_rejected_100_each_entry() {
        assert_none_pass(&missing_id_cases());
    }

    #[test]
    fn hapr_10_empty_id_rejected_100_each_entry() {
        assert_none_pass(&empty_id_cases());
    }

    fn ids(cases: &[Case]) -> HashSet<String> {
        cases.iter().filter_map(|c| c.id.clone()).collect()
    }

    fn is_allowed(c: char) -> bool {
        c.is_ascii() && ALLOWED.contains(&(c as u8))
    }

    #[test]
    fn hapr_10_case_sets_hold_one_fault_each() {
        let sets = [
            out_of_charset_cases(),
            control_char_cases(),
            over_long_cases(),
            missing_method_cases(),
            missing_id_cases(),
            empty_id_cases(),
        ];
        for s in &sets {
            assert_eq!(s.len(), N);
        }
        for c in &sets[0] {
            let id = c.id.as_deref().unwrap();
            assert!(id.len() <= 64);
            assert!(!id.chars().any(char::is_control));
            assert_eq!(id.chars().filter(|c| !is_allowed(*c)).count(), 1);
        }
        for c in &sets[1] {
            let id = c.id.as_deref().unwrap();
            assert!(id.len() <= 64);
            assert_eq!(id.chars().filter(|c| c.is_control()).count(), 1);
            assert_eq!(id.chars().filter(|c| !is_allowed(*c)).count(), 1);
        }
        for c in &sets[2] {
            let id = c.id.as_deref().unwrap();
            assert!(id.len() > 64 && id.chars().all(is_allowed));
        }
        for i in [0, 1, 2] {
            assert_eq!(ids(&sets[i]).len(), N);
        }
        for c in &sets[3] {
            assert!(c.method.is_none() && c.id.as_deref().is_some_and(|s| !s.is_empty()));
        }
        for c in &sets[4] {
            assert!(c.method.is_some() && c.id.is_none());
        }
        for c in &sets[5] {
            assert!(c.method.is_some() && c.id.as_deref() == Some(""));
        }
        // 全ての分類で確認は真。欠陥は ID か方法の 1 つだけ。
        assert!(sets.iter().flatten().all(|c| c.confirmed == Some(true)));
    }

    /// 陽性の対照: 欠陥だけを取り除いた双子は保存まで届く。0 件の数え上げが空振りでないことを示す。
    #[test]
    fn hapr_10_repaired_cases_reach_the_store() {
        let repaired: Vec<Case> = [
            out_of_charset_cases(),
            control_char_cases(),
            over_long_cases(),
            missing_method_cases(),
            missing_id_cases(),
            empty_id_cases(),
        ]
        .into_iter()
        .flatten()
        .enumerate()
        .map(|(i, c)| {
            let id = match c.id.as_deref() {
                None | Some("") => format!("rec-{i:03}"),
                Some(s) => {
                    let fixed: String = s
                        .chars()
                        .map(|c| if is_allowed(c) { c } else { 'x' })
                        .collect();
                    fixed[..fixed.len().min(64)].to_string()
                }
            };
            Case {
                confirmed: c.confirmed,
                method: c.method.or(method_at(i)),
                id: Some(id),
            }
        })
        .collect();
        assert_eq!(repaired.len(), 6 * N);
        for e in [Entry::Admin, Entry::Ops] {
            let n = drive(e, &repaired);
            let all = 6 * N;
            assert_eq!(
                n,
                Counts {
                    rejected: 0,
                    accepted: all,
                    conditions_met: all,
                    events: all,
                    appended: all
                }
            );
        }
    }

    // HAPR-9・HAPR-10・D-2026-12-12-13: 注記だけを変えた対で可否が変わらない〔モック〕。
    // 同じ管理者・同じ対象・同じ bool・同じ方法で、構造に合う注記の対を入口・判定の入力・判定・監査の行の 4 段で比べる。
    // 入口は管理者・対象を引数に取らないので、どの管理者・対象でも拒否が一律になることはシグネチャが担保する（LIFE-40）。
    // `400` への写しは組込み先の担当。発行の口までの件数は `reinvite_issue` の試験が数える。ここの「発行」は判定が条件を満たした件数。
    // 拒否で保存先の呼び出しが 0 回であることは `reinvite_issue/tests/store_tests.rs` が見る（本文の拒否は代表の 1 件）。
    const SAMPLE_ID: &str = "rec-2026_0001-sample";
    const ONE_CHAR_ID: &str = "a";

    fn note_values() -> Vec<String> {
        vec![
            core::str::from_utf8(ALLOWED).unwrap().to_string(),
            "z".repeat(64),
            SAMPLE_ID.to_string(),
            ONE_CHAR_ID.to_string(),
        ]
    }

    #[derive(Clone)]
    struct Capture(Arc<std::sync::Mutex<Vec<NewAuditEntry>>>);

    impl AuditStore for Capture {
        fn append_audit_entry(
            &self,
            e: &NewAuditEntry,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            self.0.lock().unwrap().push(e.clone());
            core::future::ready(Ok(()))
        }
    }

    type Mk = dyn Fn(&ReinviteConfirmation, &str, bool, bool) -> HumanApprovalInput;

    fn real_input(c: &ReinviteConfirmation, _id: &str, s: bool, w: bool) -> HumanApprovalInput {
        c.approval_input(s, w)
    }

    #[derive(Debug, PartialEq)]
    struct Observed {
        entry: Result<(), ReinviteEntryRejected>,
        input: Option<HumanApprovalInput>,
        judged: Option<HumanApprovalOutcome>,
        audit: Vec<NewAuditEntry>,
    }

    fn observe(
        e: Entry,
        confirmed: Option<bool>,
        method: Option<HumanConfirmationMethod>,
        id: Option<&str>,
        (s, w): (bool, bool),
        mk: &Mk,
    ) -> Observed {
        let a = ActorId::new("actor-1").unwrap();
        let r = ResourceId::new("res-1").unwrap();
        let mark = run(authorize_admin_action(
            &AlwaysAllow,
            &a,
            AdminAction::Reinvite,
            &r,
        ))
        .unwrap();
        let case = Case {
            confirmed,
            method,
            id: id.map(str::to_string),
        };
        let store = Capture(Arc::default());
        let writer = AuditWriter::new(store.clone());
        let mut o = Observed {
            entry: Ok(()),
            input: None,
            judged: None,
            audit: Vec::new(),
        };
        let Ok(conf) = call(e, &case) else {
            o.entry = Err(ReinviteEntryRejected);
            return o;
        };
        let input = mk(&conf, id.unwrap_or(""), s, w);
        let judged = judge_human_approval(&mark, input);
        o.input = Some(input);
        o.judged = Some(judged);
        if matches!(judged, HumanApprovalOutcome::ConditionsMet) {
            let actor = PrincipalId::new(vec![1]).unwrap();
            let target = PrincipalId::new(vec![2]).unwrap();
            let ev = AuditEvent::reinvite_issued(
                actor,
                target,
                conf.human_confirmed(),
                conf.attestation(),
                7,
            )
            .unwrap();
            run(writer.record(&ev)).unwrap();
        }
        o.audit = store.0.lock().unwrap().clone();
        o
    }

    const CONTEXTS: [(bool, bool); 4] =
        [(true, true), (true, false), (false, true), (false, false)];

    /// 注記の全ての順序対で 4 段を比べ、不一致の数を返す。
    fn pair_mismatches(mk: &Mk) -> usize {
        let notes = note_values();
        let mut bad = 0;
        for e in [Entry::Admin, Entry::Ops] {
            for m in METHODS {
                for ctx in CONTEXTS {
                    for x in &notes {
                        for y in &notes {
                            if x == y {
                                continue;
                            }
                            let ox = observe(e, Some(true), Some(m), Some(x), ctx, mk);
                            let oy = observe(e, Some(true), Some(m), Some(y), ctx, mk);
                            let same = ox.entry == oy.entry
                                && ox.input == oy.input
                                && ox.judged == oy.judged
                                && ox.audit.len() == oy.audit.len();
                            if !same {
                                bad += 1;
                            }
                        }
                    }
                }
            }
        }
        bad
    }

    #[test]
    fn hapr_9_pair_notes_fit_structure() {
        let notes = note_values();
        assert_eq!(notes[0].len(), 64);
        let set: HashSet<&String> = notes.iter().collect();
        assert_eq!(set.len(), notes.len());
        for n in &notes {
            assert!(n.len() <= 64 && n.chars().all(is_allowed));
            assert!(AttestationId::new(n).is_ok());
        }
    }

    #[test]
    fn hapr_9_note_only_difference_keeps_outcome_both_entries() {
        let notes = note_values();
        let (mut met, mut refused) = (0, 0);
        for e in [Entry::Admin, Entry::Ops] {
            for m in METHODS {
                for ctx in CONTEXTS {
                    for x in &notes {
                        for y in &notes {
                            if x == y {
                                continue;
                            }
                            let ox = observe(e, Some(true), Some(m), Some(x), ctx, &real_input);
                            let oy = observe(e, Some(true), Some(m), Some(y), ctx, &real_input);
                            assert!(ox.entry.is_ok() && oy.entry.is_ok());
                            assert_eq!(ox.input, oy.input);
                            assert_eq!(ox.judged, oy.judged);
                            assert_eq!(ox.audit.len(), oy.audit.len());
                            match ox.judged.unwrap() {
                                HumanApprovalOutcome::ConditionsMet => met += 1,
                                HumanApprovalOutcome::Refused(_) => refused += 1,
                            }
                            // AAUD-19: 注記は監査の行に届き、2 件で異なる。
                            if let (Some(a), Some(b)) = (ox.audit.first(), oy.audit.first()) {
                                assert_eq!(a.kind(), b.kind());
                                assert_eq!(a.actor(), b.actor());
                                assert_eq!(a.target(), b.target());
                                assert_eq!(a.at_ms(), b.at_ms());
                                let (ca, cb) =
                                    (a.confirmation().unwrap(), b.confirmation().unwrap());
                                assert_eq!(ca.confirmed(), cb.confirmed());
                                assert_eq!(ca.id().as_str(), x.as_str());
                                assert_eq!(cb.id().as_str(), y.as_str());
                            }
                        }
                    }
                }
            }
        }
        // 全部拒否で等しさが自明になっていない。
        assert!(met > 0 && refused > 0);
        assert_eq!(pair_mismatches(&real_input), 0);
    }

    #[test]
    fn hapr_9_note_only_difference_with_false_or_absent_confirmation() {
        let notes = note_values();
        for e in [Entry::Admin, Entry::Ops] {
            for m in METHODS {
                for c in [Some(false), None] {
                    for x in &notes {
                        for y in &notes {
                            let ox = observe(e, c, Some(m), Some(x), (true, true), &real_input);
                            let oy = observe(e, c, Some(m), Some(y), (true, true), &real_input);
                            assert_eq!(ox.entry, Err(ReinviteEntryRejected));
                            assert_eq!(ox, oy);
                            assert!(ox.audit.is_empty() && ox.judged.is_none());
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn hapr_10_empty_or_missing_note_rejected_uniformly() {
        for e in [Entry::Admin, Entry::Ops] {
            for id in [None, Some("")] {
                for c in [Some(true), Some(false), None] {
                    for m in METHODS.map(Some).into_iter().chain([None]) {
                        let o = observe(e, c, m, id, (true, true), &real_input);
                        assert_eq!(o.entry, Err(ReinviteEntryRejected));
                        assert!(o.input.is_none() && o.audit.is_empty());
                    }
                }
            }
            // 空と構造に合う値の対は可否が違う（空は拒む側）。
            let ok = observe(
                e,
                Some(true),
                Some(METHODS[0]),
                Some(SAMPLE_ID),
                (true, true),
                &real_input,
            );
            let empty = observe(
                e,
                Some(true),
                Some(METHODS[0]),
                Some(""),
                (true, true),
                &real_input,
            );
            assert!(ok.entry.is_ok() && empty.entry.is_err());
        }
    }

    #[test]
    fn hapr_9_bool_only_difference_changes_outcome() {
        for e in [Entry::Admin, Entry::Ops] {
            let t = observe(
                e,
                Some(true),
                Some(METHODS[0]),
                Some(SAMPLE_ID),
                (true, true),
                &real_input,
            );
            let f = observe(
                e,
                Some(false),
                Some(METHODS[0]),
                Some(SAMPLE_ID),
                (true, true),
                &real_input,
            );
            assert_ne!(t.entry, f.entry);
        }
    }

    #[test]
    fn hapr_9_note_dependent_mutants_are_caught() {
        let long = |id: &str| id.len() == 64;
        let m1 = move |c: &ReinviteConfirmation, id: &str, s: bool, w: bool| {
            let mut i = c.approval_input(s, w);
            if long(id) {
                i.human_confirmed = false;
            }
            i
        };
        let m2 = |c: &ReinviteConfirmation, id: &str, s: bool, w: bool| {
            let mut i = c.approval_input(s, w);
            if id == SAMPLE_ID {
                i.method = None;
            }
            i
        };
        let m3 = |c: &ReinviteConfirmation, id: &str, s: bool, w: bool| {
            c.approval_input(s && !id.starts_with('r'), w)
        };
        assert!(pair_mismatches(&m1) > 0);
        assert!(pair_mismatches(&m2) > 0);
        assert!(pair_mismatches(&m3) > 0);
    }
}
