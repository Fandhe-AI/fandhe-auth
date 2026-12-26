//! 引き継ぐ再認証の入口の単体試験（`SESS-12`）。値は実行時に作り、失敗の文言に出さない。
//! 模擬の保存先は〔モック〕で、`SESS-12` の充足や確定の根拠にしない（`ACPT-7`）。

use std::time::Duration;

use fandhe_auth_secret::SecretString;

use super::completion_tests::{
    Call, EXPIRY, Model, Request, Unsupported, authenticated_at, authentication_of, block_on,
    foreign_value, grant_standard, lifetime_of_ms, lifetime_until_expiry, person, presented,
    renew_by_reauthentication, run,
};
use super::recovery_rejection_tests::{
    EndingPath, complete_if_on_path, login_on_path, prepare_recovery,
};
use super::rejection_tests::TRIALS;
use super::{
    ReauthTrigger, SessionAuthError, SessionReauthError, reauthenticate_session, session_value_hash,
};
use crate::db_contract::{
    ChangeKind, Rejection, SessionRenewal, SessionScope, SessionStore, StoreError,
};
use crate::dpop::thumbprint::Sha256Port;
use crate::ports::fixed::FixedRng;
use crate::ports::{Rng, RngError};
use crate::reauth_gate::rejection::ReauthGateRejection;
use crate::reauth_gate::require_fresh;

const TRIGGERS: [ReauthTrigger; 2] = [ReauthTrigger::MaxAgeZero, ReauthTrigger::LoginRequested];
/// 再認証の時刻。`Model::add` の行の認証時刻（100）より後。
const VERIFIED_AT: i64 = 500;
/// 入れ替えの呼び出し列（先に読まず 1 回だけ。`AUDB-2`）。
const RENEWED: [Call; 1] = [Call::Renew([ChangeKind::Reauthentication])];

struct RingSha;

impl Sha256Port for RingSha {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        let d = ring::digest::digest(&ring::digest::SHA256, input);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }
}

struct FailingRng;

impl Rng for FailingRng {
    fn fill(&self, _: &mut [u8]) -> Result<(), RngError> {
        Err(RngError::Unavailable)
    }
}

fn reauth<S: SessionStore>(
    store: &S,
    trigger: ReauthTrigger,
    old: &SecretString,
    at_ms: i64,
) -> Result<SecretString, SessionReauthError> {
    block_on(reauthenticate_session(
        store,
        &FixedRng::new(7),
        &RingSha,
        trigger,
        &presented(old),
        at_ms,
    ))
}

fn model_with(value: &SecretString) -> Model {
    let model = Model::default();
    model.add_standard(value, 1, EXPIRY, false);
    model
}

/// 行が増えず系譜 ID が変わらなければ `true`。
fn keeps_rows(model: &Model, before: &[Vec<u8>]) -> bool {
    model.lineages() == before
}

// SESS-12・AAUD-36: どちらのきっかけでも、行を作らない操作を 1 回だけ呼ぶ。記録は再認証の 1 件だけで、失効・発行を含まない。
#[test]
fn both_triggers_renew_without_a_new_session() {
    for trigger in TRIGGERS {
        let old = foreign_value(80);
        let model = model_with(&old);
        let before = model.lineages();
        let new = reauth(&model, trigger, &old, VERIFIED_AT).expect("renewed");
        assert!(model.take_calls() == RENEWED, "one renewal only");
        assert!(keeps_rows(&model, &before), "no new row");
        assert!(new.expose() != old.expose(), "new value");
        assert!(
            authenticated_at(&model, &new, VERIFIED_AT) == Ok(person(1)),
            "new value works"
        );
        assert!(
            authenticated_at(&model, &old, VERIFIED_AT) == Err(SessionAuthError::Invalid),
            "old value is rejected"
        );
        assert!(
            authentication_of(&model, &new, VERIFIED_AT).auth_time_ms() == Some(VERIFIED_AT),
            "auth_time advanced"
        );
    }
}

// 陰性対照: 行を足す保存先は、上の「行が増えない」検査で捕まる。
#[test]
fn a_store_that_adds_a_row_is_detected() {
    let old = foreign_value(81);
    let model = Model::adding_row_on_renewal();
    model.add_standard(&old, 1, EXPIRY, false);
    let before = model.lineages();
    reauth(&model, ReauthTrigger::MaxAgeZero, &old, VERIFIED_AT).expect("renewed");
    assert!(!keeps_rows(&model, &before), "must be detected");
}

// 陰性対照: 完了の入口（新しいセッション）を通すと、呼び出し列と行の検査が捉える。
#[test]
fn the_completion_entry_is_detected_as_a_new_session() {
    let old = foreign_value(82);
    let model = model_with(&old);
    let before = model.lineages();
    run(
        &model,
        Some(&old),
        Request {
            rng: &FixedRng::new(7),
            lineage: 9,
            principal: 1,
            at_ms: VERIFIED_AT,
            lifetime: lifetime_until_expiry(VERIFIED_AT),
        },
    )
    .expect("completed");
    assert!(model.take_calls() != RENEWED, "not a renewal");
    assert!(!keeps_rows(&model, &before), "new row");
}

#[test]
fn rng_failure_does_not_call_the_store() {
    let old = foreign_value(83);
    let model = model_with(&old);
    let r = block_on(reauthenticate_session(
        &model,
        &FailingRng,
        &RingSha,
        ReauthTrigger::MaxAgeZero,
        &presented(&old),
        VERIFIED_AT,
    ));
    assert!(
        r.err() == Some(SessionReauthError::Random(RngError::Unavailable)),
        "rng error"
    );
    assert!(model.take_calls().is_empty(), "store untouched");
    assert!(
        authentication_of(&model, &old, VERIFIED_AT).auth_time_ms() == Some(100),
        "unchanged"
    );
}

#[test]
fn unusable_sessions_are_invalid_and_stay_unchanged() {
    let unknown = foreign_value(84);
    let revoked = foreign_value(85);
    let expired = foreign_value(86);
    let model = Model::default();
    model.add_standard(&revoked, 1, EXPIRY, true);
    model.add_standard(&expired, 1, VERIFIED_AT, false);
    let before = model.lineages();
    for old in [&unknown, &revoked, &expired] {
        let r = reauth(&model, ReauthTrigger::LoginRequested, old, VERIFIED_AT);
        assert!(r.err() == Some(SessionReauthError::Invalid), "invalid");
        assert!(keeps_rows(&model, &before), "no new row");
    }
    assert!(
        authentication_of(&model, &expired, VERIFIED_AT - 1).auth_time_ms() == Some(100),
        "unchanged"
    );
}

// 同じ旧い値での 2 回目は拒否される。
#[test]
fn the_old_value_cannot_be_used_twice() {
    let old = foreign_value(87);
    let model = model_with(&old);
    reauth(&model, ReauthTrigger::MaxAgeZero, &old, VERIFIED_AT).expect("first");
    let second = reauth(&model, ReauthTrigger::MaxAgeZero, &old, VERIFIED_AT);
    assert!(
        second.err() == Some(SessionReauthError::Invalid),
        "rejected"
    );
}

#[test]
fn store_failures_return_no_value_and_are_not_retried() {
    for e in [
        StoreError::Unknown,
        StoreError::Retryable,
        StoreError::Rejected(Rejection::AlreadyRegistered),
    ] {
        let old = foreign_value(88);
        let model = Model::failing_renewal(e);
        model.add_standard(&old, 1, EXPIRY, false);
        let r = reauth(&model, ReauthTrigger::MaxAgeZero, &old, VERIFIED_AT);
        assert!(r.err() == Some(SessionReauthError::Store(e)), "store error");
        assert!(model.take_calls() == RENEWED, "no retry and no fallback");
        assert!(
            authenticated_at(&model, &old, VERIFIED_AT) == Ok(person(1)),
            "unchanged"
        );
    }
}

// THRT-25: 書き込みの拒否は同じ `Invalid` にし、再試行しない。
#[test]
fn an_expired_rejection_at_the_write_is_invalid() {
    let old = foreign_value(93);
    let model = Model::failing_renewal(StoreError::Rejected(Rejection::Expired));
    model.add_standard(&old, 1, EXPIRY, false);
    let r = reauth(&model, ReauthTrigger::MaxAgeZero, &old, VERIFIED_AT);
    assert!(r.err() == Some(SessionReauthError::Invalid), "invalid");
    assert!(model.take_calls() == RENEWED, "no retry");
}

// HOST-23: 操作を上書きしない保存先では失敗し、値を渡さない。
#[test]
fn a_store_without_renewal_fails_closed() {
    let old = foreign_value(89);
    let store = Unsupported(Model::default());
    store.0.add_standard(&old, 1, EXPIRY, false);
    let r = reauth(&store, ReauthTrigger::MaxAgeZero, &old, VERIFIED_AT);
    assert!(
        r.err() == Some(SessionReauthError::Store(StoreError::Unknown)),
        "rejected"
    );
    assert!(store.0.take_calls().is_empty(), "nothing written");
    assert!(
        authenticated_at(&store.0, &old, VERIFIED_AT) == Ok(person(1)),
        "unchanged"
    );
}

#[test]
fn debug_output_is_fixed() {
    let hash = session_value_hash(&foreign_value(90), &RingSha).expect("non-empty");
    let renewal = SessionRenewal::new(hash, VERIFIED_AT);
    assert!(format!("{renewal:?}") == "SessionRenewal(..)", "fixed");
    let error = SessionReauthError::Random(RngError::Unavailable);
    assert!(format!("{error:?}") == "Random(Unavailable)", "fixed");
}

/// 件数の試験の seed の始まり。`reauth` の固定の seed と他の試験の値に重ねない。
const COUNT_SEED: u64 = 200_000;

/// 旧い値の件数。単位は試行。
#[derive(Default, PartialEq, Eq, Debug)]
struct OldValueTally {
    old_succeeded: u64,
    other_refusals: u64,
    current_succeeded: u64,
    renewed_differs: u64,
}

/// `renewals` 回の再認証の後に、最初の値で認証と再認証を試みる。
fn old_value_tally(
    trigger: ReauthTrigger,
    renewals: u64,
    make: impl Fn() -> Model,
) -> OldValueTally {
    const LATER_AT: i64 = 9_000;
    let mut t = OldValueTally::default();
    for trial in 0..TRIALS {
        let model = make();
        let seed = COUNT_SEED + trial * 4;
        let first = foreign_value(seed);
        model.add_standard(&first, 1, EXPIRY, false);
        let renew = |value: &SecretString, seed: u64, at_ms: i64| {
            block_on(reauthenticate_session(
                &model,
                &FixedRng::new(seed),
                &RingSha,
                trigger,
                &presented(value),
                at_ms,
            ))
        };
        let mut current = renew(&first, seed + 1, VERIFIED_AT).expect("renewed");
        for n in 2..=renewals {
            current = renew(&current, seed + n, VERIFIED_AT).expect("renewed");
        }
        t.renewed_differs += u64::from(current.expose() != first.expose());
        t.current_succeeded += u64::from(
            [VERIFIED_AT, LATER_AT]
                .iter()
                .all(|at| authenticated_at(&model, &current, *at) == Ok(person(1))),
        );
        let auth = [VERIFIED_AT, LATER_AT].map(|at| authenticated_at(&model, &first, at));
        let again = renew(&first, seed + 3, LATER_AT);
        t.old_succeeded += u64::from(auth.iter().any(Result::is_ok) || again.is_ok());
        t.other_refusals += u64::from(
            auth.iter()
                .any(|r| matches!(r, Err(e) if *e != SessionAuthError::Invalid))
                || matches!(&again, Err(e) if *e != SessionReauthError::Invalid),
        );
    }
    t
}

// SESS-12・THRT-25: 再認証の後、1 回前と 2 回前の値の成功は 0 件で、現在の値は成功する。
#[test]
fn old_values_never_succeed_after_reauthentication() {
    let want = OldValueTally {
        old_succeeded: 0,
        other_refusals: 0,
        current_succeeded: TRIALS,
        renewed_differs: TRIALS,
    };
    for trigger in TRIGGERS {
        for renewals in [1, 2] {
            let got = old_value_tally(trigger, renewals, Model::default);
            assert!(got == want, "{trigger:?} {renewals}: {got:?}");
        }
    }
}

// 陰性対照: 旧い値を残す保存先では、同じ集計が旧い値の成功を数える。
#[test]
fn a_store_keeping_old_values_is_detected() {
    for trigger in TRIGGERS {
        for renewals in [1, 2] {
            let got = old_value_tally(trigger, renewals, Model::keeping_old_on_renewal);
            assert!(got.old_succeeded == TRIALS, "{trigger:?} {renewals}");
        }
    }
}

// SESS-12: 同じセッションで再認証を続けても、毎回、最新の値だけが通る。
#[test]
fn every_reauthentication_in_a_row_ends_all_older_values() {
    let model = Model::default();
    let mut values = vec![foreign_value(COUNT_SEED - 1)];
    model.add_standard(&values[0], 1, EXPIRY, false);
    for n in 0..TRIALS {
        let latest = values.last().expect("non-empty");
        let new = renew_by_reauthentication(&model, latest, COUNT_SEED + 1_000 + n, VERIFIED_AT);
        assert!(
            authenticated_at(&model, &new, VERIFIED_AT) == Ok(person(1)),
            "#{n}: latest"
        );
        assert!(
            values.iter().all(|v| {
                authenticated_at(&model, v, VERIFIED_AT) == Err(SessionAuthError::Invalid)
            }),
            "#{n}: older"
        );
        values.push(new);
    }
}

/// 有効な復旧セッションの再認証を試み、拒否されて何も変わらなければ `true`。
fn recovery_is_rejected_unchanged(model: &Model, trigger: ReauthTrigger) -> bool {
    let sent = prepare_recovery(model, 0);
    let before = model.lineages();
    let auth_time = authentication_of(model, &sent, VERIFIED_AT).auth_time_ms();
    model.take_calls();
    let r = reauth(model, trigger, &sent, VERIFIED_AT);
    // 通った場合は旧い値が消えるので、行を読む前に打ち切る。
    if r.err() != Some(SessionReauthError::Invalid) {
        return false;
    }
    let calls = model.take_calls();
    let auth = authentication_of(model, &sent, VERIFIED_AT);
    calls == RENEWED
        && keeps_rows(model, &before)
        && auth.scope() == Some(SessionScope::RecoveryPasskeyRegistration)
        && auth.auth_time_ms() == auth_time
        // 元の値は passkey の登録に使うので、生きたまま。
        && authenticated_at(model, &sent, VERIFIED_AT) == Ok(person(1))
}

// SESS-12・LIFE-29: 復旧セッションの再認証は、どちらのきっかけでも拒否して何も変えない。
#[test]
fn a_recovery_session_is_not_reauthenticated() {
    for trigger in TRIGGERS {
        assert!(
            recovery_is_rejected_unchanged(&Model::default(), trigger),
            "{trigger:?}"
        );
    }
}

// 陰性対照: 復旧のスコープを通常と読む保存先では、上の検査が違反になる。
#[test]
fn a_store_reading_recovery_as_standard_is_detected() {
    for trigger in TRIGGERS {
        let model = Model::reading_recovery_as_standard();
        assert!(
            !recovery_is_rejected_unchanged(&model, trigger),
            "{trigger:?}"
        );
    }
}

// AUDB-49: スコープ未保存のセッションは制限の無いセッションとして扱わない。
#[test]
fn a_session_without_a_scope_is_rejected() {
    let old = foreign_value(91);
    let model = Model::default();
    model.add(&old, 1, EXPIRY, false);
    let r = reauth(&model, ReauthTrigger::MaxAgeZero, &old, VERIFIED_AT);
    assert!(r.err() == Some(SessionReauthError::Invalid), "invalid");
    assert!(model.take_calls() == RENEWED, "one refused write");
    assert!(
        authentication_of(&model, &old, VERIFIED_AT).auth_time_ms() == Some(100),
        "nothing written"
    );
}

// SESS-12・LIFE-29: passkey の登録が完了した後も、復旧の値は再認証できない。
#[test]
fn a_completed_recovery_session_is_not_reauthenticated() {
    for model in [Model::default(), Model::ignoring_revocation()] {
        let sent = prepare_recovery(&model, 0);
        complete_if_on_path(&model, EndingPath::Completed, &sent);
        model.take_calls();
        let r = reauth(&model, ReauthTrigger::LoginRequested, &sent, VERIFIED_AT);
        assert!(r.err() == Some(SessionReauthError::Invalid), "invalid");
        assert!(model.take_calls() == RENEWED, "one refused write");
    }
}

// SESS-12 の (6): 復旧の後は新しいログインで、別の系譜・別の値になり、そのセッションは再認証できる。
#[test]
fn a_new_login_after_recovery_can_be_reauthenticated() {
    let model = Model::default();
    let sent = prepare_recovery(&model, 0);
    complete_if_on_path(&model, EndingPath::CompletedThenLogin, &sent);
    let before = model.lineages();
    let current = login_on_path(&model, EndingPath::CompletedThenLogin, &sent, 0);
    assert!(model.lineages().len() == before.len() + 1, "new lineage");
    assert!(current.expose() != sent.expose(), "new value");
    grant_standard(&model, &current, VERIFIED_AT);
    reauth(&model, ReauthTrigger::MaxAgeZero, &current, VERIFIED_AT).expect("renewed");
}

// OPRV-25・SESS-12: `max_age=0` と `prompt=login` のどちらでも、完了の入口で作った行の `auth_time` が再認証の時刻へ進み、
// 行は増えず、書き込みは再認証の記録 1 件を持つ 1 回だけ。画面・署名カウンタ・`max_age` の判定は見ない（TASK-281）。
#[test]
fn oprv25_both_triggers_advance_auth_time_and_leave_one_record() {
    const CREATED_AT: i64 = 100;
    const LATER_AT: i64 = CREATED_AT + 1_800_000;
    const ABSOLUTE_EXPIRY: i64 = CREATED_AT + 3_600_000;
    for trigger in TRIGGERS {
        let model = Model::default();
        // seed は `reauth` の固定値と重ねない（同じ値は重複で拒否される）。
        let request = Request {
            rng: &FixedRng::new(11),
            lineage: 11,
            principal: 1,
            at_ms: CREATED_AT,
            lifetime: lifetime_of_ms(
                u64::try_from(ABSOLUTE_EXPIRY - CREATED_AT).expect("positive"),
            ),
        };
        let old = run(&model, None, request).expect("completed");
        grant_standard(&model, &old, CREATED_AT);
        let before = model.lineages();
        let auth_time = authentication_of(&model, &old, CREATED_AT).auth_time_ms();
        model.take_calls();
        let new = reauth(&model, trigger, &old, LATER_AT).expect("renewed");
        assert!(
            model.take_calls() == RENEWED,
            "{trigger:?}: one record only"
        );
        assert!(keeps_rows(&model, &before), "{trigger:?}: no new row");
        let after = authentication_of(&model, &new, LATER_AT).auth_time_ms();
        assert!(
            auth_time == Some(CREATED_AT) && after == Some(LATER_AT),
            "{trigger:?}: auth_time advanced to the completion"
        );
        // SESS-12・SESS-18: 絶対期限は作成時刻が起点のままで、再認証で延びも縮みもしない。
        assert!(
            authenticated_at(&model, &new, ABSOLUTE_EXPIRY - 1) == Ok(person(1)),
            "{trigger:?}: valid before the expiry"
        );
        assert!(
            authenticated_at(&model, &new, ABSOLUTE_EXPIRY) == Err(SessionAuthError::Invalid),
            "{trigger:?}: expired at the original expiry"
        );
    }
}

/// 再認証の鮮度の関門を通した結果を、本人か外向きの拒否で返す。
fn gate(model: &Model, value: &SecretString, at_ms: i64) -> Result<bool, ReauthGateRejection> {
    let window = Some(Duration::from_millis(300));
    block_on(require_fresh(model, &presented(value), at_ms, window))
        .map(|holder| holder.into_principal() == person(1))
        .map_err(|refusal| refusal.fold())
}

// SESS-45: 専用のエラーで拒否してもセッションは失効せず、本人の再認証の後は関門を通る。
#[test]
fn sess45_the_dedicated_error_keeps_the_session() {
    let old = foreign_value(94);
    let model = model_with(&old);
    let before = model.lineages();
    assert!(gate(&model, &old, 399) == Ok(true), "inside the window");
    model.take_calls();
    assert!(
        matches!(
            gate(&model, &old, 400),
            Err(ReauthGateRejection::ReauthRequired(_))
        ),
        "dedicated error"
    );
    assert!(model.take_calls() == [Call::Authenticate], "read only");
    assert!(keeps_rows(&model, &before), "same rows");
    assert!(
        authenticated_at(&model, &old, 400) == Ok(person(1)),
        "still signed in"
    );

    let new = reauth(&model, ReauthTrigger::LoginRequested, &old, VERIFIED_AT).expect("renewed");
    assert!(gate(&model, &new, VERIFIED_AT) == Ok(true), "fresh again");
}

// 対照: 失効済みのセッションには再認証を促さない。
#[test]
fn sess45_a_revoked_session_is_not_asked_to_reauthenticate() {
    let revoked = foreign_value(95);
    let model = Model::default();
    model.add_standard(&revoked, 1, EXPIRY, true);
    for at_ms in [399, 400] {
        assert!(
            gate(&model, &revoked, at_ms) == Err(ReauthGateRejection::SessionInvalid),
            "invalid"
        );
    }
}
