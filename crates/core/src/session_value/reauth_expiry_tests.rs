//! 再認証が絶対期限を延ばさないことを、本番の作成と再認証の入口で確かめる（TASK-223。`SESS-18`）。
//! 保存先は模擬〔モック〕で、充足や確定の根拠にしない（`ACPT-7`）。値は実行時に作る。

use fandhe_auth_secret::SecretString;

use super::completion_tests::{
    Model, Request, attempt_reauthentication, authenticated_at, authentication_of, block_on,
    grant_standard, person, presented, renew_by_reauthentication, run,
};
use super::lifetime::SessionAbsoluteLifetime;
use super::{
    SessionAuthError, SessionReauthError, authenticate_presented_session,
    record_passkey_reauthentication,
};
use crate::auth_config::AuthConfig;
use crate::ports::fixed::FixedRng;

const CREATED_AT: i64 = 1_700_000_000_000;
const HOUR: i64 = 3_600_000;

/// 期限からの差（ミリ秒）。負だけが有効。
const OFFSETS: [i64; 5] = [-1_000, -1, 0, 1, 1_000];

/// 値を替える入口（`Renew`）と、時刻だけを記録する入口（`Record`）。
#[derive(Debug, Clone, Copy)]
enum Entry {
    Renew,
    Record,
}

const ENTRIES: [Entry; 2] = [Entry::Renew, Entry::Record];

impl Entry {
    /// 再認証し、以後使う値を返す。`seed` はモデルごとに重ねない。
    fn reauthenticate(
        self,
        model: &Model,
        value: SecretString,
        seed: u64,
        at_ms: i64,
    ) -> SecretString {
        match self {
            Entry::Renew => renew_by_reauthentication(model, &value, seed, at_ms),
            Entry::Record => {
                attempt_reauthentication(model, &value, at_ms).expect("recorded");
                value
            }
        }
    }
}

/// 既定の設定の S_max。
fn default_lifetime() -> SessionAbsoluteLifetime {
    SessionAbsoluteLifetime::from_config(&AuthConfig::new()).expect("default")
}

/// 本番の作成の入口で作り、通常のスコープを保存した本人 1 の値。
fn create(model: &Model) -> SecretString {
    let request = Request {
        rng: &FixedRng::new(1),
        lineage: 1,
        principal: 1,
        at_ms: CREATED_AT,
        lifetime: default_lifetime(),
    };
    let value = run(model, None, request).expect("completed");
    grant_standard(model, &value, CREATED_AT);
    value
}

/// 再認証の前後の読み出しと、元の期限の前後の照会の結果。
struct Observed {
    reauth_at: i64,
    auth_time: [i64; 2],
    expiry: [i64; 2],
    /// `OFFSETS` のうち受理された差。
    accepted: Vec<i64>,
    /// 期待した本人の受理でも `Invalid` でもない件数。
    unexpected: usize,
}

/// 作成から 23 時間後に再認証し、「作成時刻 + S_max」の前後で照会する。
fn reauth_after_23_hours(model: &Model, entry: Entry) -> Observed {
    let lifetime_ms = default_lifetime().as_millis();
    let reauth_at = CREATED_AT + 23 * HOUR;
    let original = CREATED_AT + lifetime_ms;
    assert!(reauth_at < original, "23 hours is inside the default S_max");
    let value = create(model);
    let auth_before = authentication_of(model, &value, CREATED_AT).auth_time_ms();
    let expiry_before = model.expiry_of(&value);
    let value = entry.reauthenticate(model, value, 1_000, reauth_at);
    let auth_after = authentication_of(model, &value, reauth_at).auth_time_ms();
    let mut accepted = Vec::new();
    let mut unexpected = 0;
    for offset in OFFSETS {
        match authenticated_at(model, &value, original + offset) {
            Ok(principal) if principal == person(1) => accepted.push(offset),
            Err(SessionAuthError::Invalid) => {}
            _ => unexpected += 1,
        }
    }
    Observed {
        reauth_at,
        auth_time: [auth_before, auth_after],
        expiry: [expiry_before, model.expiry_of(&value)],
        accepted,
        unexpected,
    }
}

// SESS-18 の (3)・SESS-13: `auth_time` は進み、期限は作成時刻が起点のままで、ちょうどから拒否する。
#[test]
fn reauthentication_advances_auth_time_but_not_the_expiry() {
    let original = CREATED_AT + default_lifetime().as_millis();
    for entry in ENTRIES {
        let got = reauth_after_23_hours(&Model::default(), entry);
        assert_eq!(got.auth_time, [CREATED_AT, got.reauth_at], "{entry:?}");
        assert_eq!(got.expiry, [original; 2], "{entry:?}");
        assert_eq!(got.accepted, [-1_000, -1], "{entry:?}");
        assert_eq!(got.unexpected, 0, "{entry:?}");
    }
}

// SESS-18: 期限の直前まで再認証を繰り返しても、期限は動かない。
#[test]
fn repeated_reauthentication_keeps_the_expiry() {
    let original = CREATED_AT + default_lifetime().as_millis();
    for entry in ENTRIES {
        let model = Model::default();
        let mut value = create(&model);
        let times = [CREATED_AT + HOUR, CREATED_AT + 23 * HOUR, original - 1];
        for (seed, at_ms) in (1_000..).zip(times) {
            value = entry.reauthenticate(&model, value, seed, at_ms);
            let auth_time = authentication_of(&model, &value, at_ms).auth_time_ms();
            assert_eq!(auth_time, at_ms, "{entry:?}");
            assert_eq!(model.expiry_of(&value), original, "{entry:?} {at_ms}");
        }
        for now_ms in [original, original + 1_000] {
            assert!(
                authenticated_at(&model, &value, now_ms) == Err(SessionAuthError::Invalid),
                "{entry:?} {now_ms}"
            );
        }
    }
}

// SESS-18・THRT-25: 期限の前に認証した結果を持っていても、期限ちょうどの記録は拒否して `auth_time` と期限を変えない。
#[test]
fn recording_at_the_expiry_is_refused_and_keeps_auth_time_and_expiry() {
    let original = CREATED_AT + default_lifetime().as_millis();
    let model = Model::default();
    let value = create(&model);
    let request = presented(&value);
    let session = block_on(authenticate_presented_session(
        &model,
        Some(&request),
        original - 1,
    ))
    .expect("live");
    let refused = block_on(record_passkey_reauthentication(&model, &session, original));
    assert!(refused == Err(SessionReauthError::Invalid), "refused");
    let auth_time = authentication_of(&model, &value, original - 1).auth_time_ms();
    assert_eq!(auth_time, CREATED_AT);
    assert_eq!(model.expiry_of(&value), original);
}

// SESS-18 の陰性対照: 再認証で期限を延ばす保存先は、期限の読み出しと期限の後の要求の両方で見つかる。
#[test]
fn a_store_extending_the_expiry_is_detected() {
    let lifetime_ms = default_lifetime().as_millis();
    for entry in ENTRIES {
        let model = Model::restarting_expiry_on_reauth(lifetime_ms);
        let got = reauth_after_23_hours(&model, entry);
        assert_eq!(got.expiry[1], got.reauth_at + lifetime_ms, "{entry:?}");
        assert_eq!(got.accepted, OFFSETS, "{entry:?}");
    }
}
