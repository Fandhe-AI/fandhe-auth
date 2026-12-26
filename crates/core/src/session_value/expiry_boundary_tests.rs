//! 絶対期限の境界を、本番の作成の入口で作った行と照会の入口で確かめる（TASK-223。`SESS-18`）。
//! 保存先は模擬〔モック〕で、充足や確定の根拠にしない（`ACPT-7`）。値は実行時に作る。

use fandhe_auth_secret::SecretString;

use super::completion_tests::{
    ExpiryFlaw, Model, Request, authenticated_at, block_on, foreign_value, lifetime_of_ms, person,
    run,
};
use super::lifetime::SessionAbsoluteLifetime;
use super::{SessionAuthError, authenticate_presented_session};
use crate::auth_config::AuthConfig;
use crate::ports::fixed::FixedRng;

const CREATED_AT: i64 = 1_700_000_000_000;

/// 期限からの差（ミリ秒）。負だけが有効。
const OFFSETS: [i64; 5] = [-1_000, -1, 0, 1, 1_000];

/// 既定の設定の長さと、締めた長さ（1 時間）。
fn lifetimes() -> [SessionAbsoluteLifetime; 2] {
    let default = SessionAbsoluteLifetime::from_config(&AuthConfig::new()).expect("default");
    [default, lifetime_of_ms(3_600_000)]
}

/// 本人 1 の完了。`seed` は乱数と系譜 ID を兼ねる。
fn create(
    model: &Model,
    old: Option<&SecretString>,
    seed: u8,
    at_ms: i64,
    lifetime: SessionAbsoluteLifetime,
) -> SecretString {
    let rng = FixedRng::new(u64::from(seed));
    let request = Request {
        rng: &rng,
        lineage: seed,
        principal: 1,
        at_ms,
        lifetime,
    };
    run(model, old, request).expect("completed")
}

/// 照会の結果が期待と違う差の一覧。
fn mismatches(model: &Model, lifetime: SessionAbsoluteLifetime) -> Vec<i64> {
    let value = create(model, None, 1, CREATED_AT, lifetime);
    let expiry = CREATED_AT + lifetime.as_millis();
    OFFSETS
        .into_iter()
        .filter(|&offset| {
            let expected = if offset < 0 {
                Ok(person(1))
            } else {
                Err(SessionAuthError::Invalid)
            };
            model.keep_active(expiry + offset);
            authenticated_at(model, &value, expiry + offset) != expected
        })
        .collect()
}

/// SESS-18: 有効なのは `now < 作成時刻 + S_max` のときだけ。
#[test]
fn session_is_valid_only_before_the_expiry() {
    for lifetime in lifetimes() {
        assert_eq!(mismatches(&Model::default(), lifetime), Vec::<i64>::new());
    }
}

/// SESS-18: 期限の判定を崩した保存先は、この確かめで見つかる。
#[test]
fn a_store_with_a_broken_expiry_check_is_detected() {
    for lifetime in lifetimes() {
        let inclusive = Model::with_expiry_flaw(ExpiryFlaw::Inclusive);
        assert_eq!(mismatches(&inclusive, lifetime), [0]);
        let ignored = Model::with_expiry_flaw(ExpiryFlaw::Ignored);
        assert_eq!(mismatches(&ignored, lifetime), [0, 1, 1_000]);
    }
}

/// SESS-18・THRT-25: 期限切れは失効済み・未知の値と同じ結果で、値の無い要求も認証なし。
#[test]
fn expired_session_is_no_authentication_like_revoked_and_unknown() {
    for lifetime in lifetimes() {
        let model = Model::default();
        let expired = create(&model, None, 1, CREATED_AT, lifetime);
        // 後から作って回転で失効させる。確かめる時刻では期限内。
        let revoked = create(&model, None, 2, CREATED_AT + 10_000, lifetime);
        let current = create(&model, Some(&revoked), 3, CREATED_AT + 20_000, lifetime);
        let unknown = foreign_value(4);
        for offset in [0, 1_000] {
            let now_ms = CREATED_AT + lifetime.as_millis() + offset;
            model.keep_active(now_ms);
            for value in [&expired, &revoked, &unknown] {
                let got = authenticated_at(&model, value, now_ms);
                assert!(got == Err(SessionAuthError::Invalid), "same rejection");
            }
            let missing = block_on(authenticate_presented_session(&model, None, now_ms));
            assert!(
                matches!(missing, Err(SessionAuthError::Missing)),
                "no value"
            );
            let got = authenticated_at(&model, &current, now_ms);
            assert!(got == Ok(person(1)), "not yet expired");
        }
    }
}
