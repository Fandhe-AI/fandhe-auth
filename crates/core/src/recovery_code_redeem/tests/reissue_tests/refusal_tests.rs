//! 再認証なしと復旧セッションの再発行が成功しないことを、件数を重ねて確かめる試験（`LIFE-28`・`LIFE-29`・`SESS-38`）。
//! 「再認証なし」は、窓を過ぎた通常のセッションと、鮮度の起点の無いセッション。
//! 保存先は〔モック〕で、充足や確定の根拠にしない（`ACPT-7`）。表示はラベル・時刻・件数だけ（`SECR-23`）。

use fandhe_auth_secret::SecretString;

use super::super::{RedeemModelStore, ReissueMode};
use super::{reissue, store_with, verifiable};
use crate::db_contract::SessionScope;
use crate::ports::fixed::FixedRng;
use crate::reauth_gate::ReauthGateRefusal;
use crate::reauth_gate::fake_tests::{AUTH_AT, FRESH, WINDOW};
use crate::recovery_code_reissue::{RecoveryCodeReissueError, reissue_recovery_codes_with_session};
use crate::session_value::ActiveAuthentication;
use crate::session_value::completion_tests::{
    EXPIRY as SESSION_EXPIRY, Model, Request, authenticated_at, authentication_of, begin_recovery,
    block_on, foreign_value, grant_standard, lifetime_until_expiry, person, presented, run_with,
};
use crate::session_value::rejection_tests::{TRIALS, finish};

const HUNDRED: usize = TRIALS as usize;

/// 本番の開始で作る、本人 1 の復旧セッション。認証の時刻は開始の時刻。
fn recovery_session(model: &Model) -> SecretString {
    let value = foreign_value(7);
    begin_recovery(model, &value, 1, AUTH_AT);
    value
}

/// 本人 1 の通常のログインのセッション。
fn standard_session(model: &Model) -> SecretString {
    let value = finish(model, None, 1, 1, 1);
    grant_standard(model, &value, AUTH_AT);
    value
}

/// 本人 1 の、鮮度の起点を持たない通常のスコープのセッション。
fn originless_session(model: &Model) -> SecretString {
    let value = run_with(
        model,
        None,
        ActiveAuthentication::Absent,
        Request {
            rng: &FixedRng::new(1),
            lineage: 1,
            principal: 1,
            at_ms: AUTH_AT,
            lifetime: lifetime_until_expiry(AUTH_AT),
        },
    )
    .expect("completed");
    grant_standard(model, &value, AUTH_AT);
    value
}

/// 本番の入口を `TRIALS` 回呼び、（成功, `refusal` の拒否, それ以外）の件数を返す。
fn attempts(
    model: &Model,
    store: &RedeemModelStore,
    value: &SecretString,
    now_ms: i64,
    refusal: ReauthGateRefusal,
) -> (usize, usize, usize) {
    let want = RecoveryCodeReissueError::Gate(refusal);
    let (mut ok, mut refused, mut other) = (0, 0, 0);
    for trial in 0..TRIALS {
        model.keep_active(now_ms);
        // 組の間と最初の発行の間で乱数の初期値を重ねない（1 組は 16 回使う）。
        let rng = FixedRng::new(10_000 + trial * 16);
        match block_on(reissue_recovery_codes_with_session(
            model,
            store,
            &presented(value),
            &rng,
            now_ms,
            WINDOW,
        )) {
            Ok(_) => ok += 1,
            Err(e) if e == want => refused += 1,
            Err(_) => other += 1,
        }
    }
    (ok, refused, other)
}

/// 旧い 8 本を本番の入口で発行してから試し、全件が `refusal` で、保存先とセッションが変わらないことを確かめる。
fn assert_all_refused(
    label: &str,
    model: &Model,
    session: fn(&Model) -> SecretString,
    scope: SessionScope,
    auth_time_ms: Option<i64>,
    now_ms: i64,
    refusal: ReauthGateRefusal,
) {
    let store = store_with(ReissueMode::Replace);
    let old = reissue(&store, 1, 0);
    assert!(store.state.lock().unwrap().rows.len() == 8);
    let value = session(model);

    let got = attempts(model, &store, &value, now_ms, refusal);
    assert!(got == (0, HUNDRED, 0), "{label} at {now_ms}: {got:?}");

    let usable = verifiable(&store, 1, &old);
    assert!(usable == 8, "{label} at {now_ms}: {usable} usable");
    let rows = store.state.lock().unwrap().rows.len();
    assert!(rows == 8, "{label} at {now_ms}: {rows} rows");
    assert!(store.used() == 0 && store.sessions() == 0 && store.counts().2 == 0);
    // SESS-45: 拒否はセッションを失効させず、認証の時刻とスコープを変えない。
    assert!(
        authenticated_at(model, &value, now_ms) == Ok(person(1)),
        "{label} at {now_ms}: session"
    );
    let auth = authentication_of(model, &value, now_ms);
    assert!(
        auth.auth_time_ms() == auth_time_ms && auth.scope() == Some(scope),
        "{label} at {now_ms}: authentication"
    );
}

// LIFE-28・LIFE-29: 復旧セッションの再発行は、窓の内外によらず 100 件とも拒否し、旧い 8 本は使えるまま。
#[test]
fn a_recovery_session_never_reissues() {
    for now in [AUTH_AT, FRESH, FRESH + 1, SESSION_EXPIRY - 1] {
        assert_all_refused(
            "recovery",
            &Model::default(),
            recovery_session,
            SessionScope::RecoveryPasskeyRegistration,
            Some(AUTH_AT),
            now,
            ReauthGateRefusal::RecoverySession,
        );
    }
}

// LIFE-28・SESS-38: 窓を過ぎた通常のセッションは、ちょうど窓の時刻から 100 件とも拒否する。
#[test]
fn a_stale_session_never_reissues() {
    for now in [FRESH + 1, FRESH + 2, SESSION_EXPIRY - 1] {
        assert_all_refused(
            "stale",
            &Model::default(),
            standard_session,
            SessionScope::Standard,
            Some(AUTH_AT),
            now,
            ReauthGateRefusal::ReauthRequired,
        );
    }
}

// SESS-38: 鮮度の起点の無いセッションは、時刻によらず 100 件とも拒否する。
#[test]
fn a_session_without_an_origin_never_reissues() {
    for now in [AUTH_AT, FRESH, FRESH + 1] {
        assert_all_refused(
            "originless",
            &Model::default(),
            originless_session,
            SessionScope::Standard,
            None,
            now,
            ReauthGateRefusal::ReauthRequired,
        );
    }
}

/// 最初の発行の後に `value` で試し、（件数, 旧い 8 本のうち段 1 を通る数）を返す。
fn accepted_case(model: &Model, value: &SecretString) -> ((usize, usize, usize), usize) {
    let store = store_with(ReissueMode::Replace);
    let old = reissue(&store, 1, 0);
    let got = attempts(
        model,
        &store,
        value,
        FRESH,
        ReauthGateRefusal::RecoverySession,
    );
    (got, verifiable(&store, 1, &old))
}

// SESS-40: 陽性対照。窓の内の通常のセッションは 100 件とも成功し、同じ集計がそれを報告する。
#[test]
fn a_fresh_standard_session_reissues_in_the_same_tally() {
    let model = Model::default();
    let value = standard_session(&model);
    assert!(accepted_case(&model, &value) == ((HUNDRED, 0, 0), 0));
}

// AUDB-6: 復旧のスコープを通常と読む保存先では、窓の内の復旧セッションの成功を同じ集計が報告する。
#[test]
fn the_refusal_tally_reports_a_store_that_widens_the_recovery_scope() {
    let model = Model::reading_recovery_as_standard();
    let value = recovery_session(&model);
    assert!(accepted_case(&model, &value) == ((HUNDRED, 0, 0), 0));
}
