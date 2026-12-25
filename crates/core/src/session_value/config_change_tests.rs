//! 絶対期限の長さの設定の変更が、既存のセッションの期限に当たらないことを確かめる（TASK-223。`SESS-24`）。
//! 本番の検査・作成・照会・再認証の入口を使う。値は実行時に作る。
//! 保存先は模擬〔モック〕で、充足や確定の根拠にしない（`ACPT-7`）。

use std::time::Duration;

use fandhe_auth_secret::SecretString;

use super::SessionAuthError;
use super::completion_tests::{
    CREATED_AT, Model, OFFSETS, Request, attempt_reauthentication, authenticated_at,
    grant_standard, probe, renew_by_reauthentication, run,
};
use super::lifetime::SessionAbsoluteLifetime;
use crate::auth_config::AuthConfig;
use crate::ports::fixed::FixedRng;

const HOUR: Duration = Duration::from_secs(3_600);
const DAY: Duration = Duration::from_secs(24 * 3_600);

/// 設定を変える時刻（旧いセッションの作成の 10 分後）。
const CHANGED_AT: i64 = CREATED_AT + 600_000;

/// 変更の前後の長さ。長くする向きと短くする向き。
const CHANGES: [(Duration, Duration); 2] = [(HOUR, DAY), (DAY, HOUR)];

/// その時点の設定から、本番の検査を通した長さを作る。
fn lifetime(config: &AuthConfig) -> SessionAbsoluteLifetime {
    SessionAbsoluteLifetime::from_config(config).expect("within the limit")
}

/// 長さ `length` の設定。
fn configured(length: Duration) -> AuthConfig {
    AuthConfig::new().with_session_absolute_lifetime(length)
}

/// 本人 1 の完了。`seed` は乱数と系譜 ID を兼ねる。
fn create(
    model: &Model,
    old: Option<&SecretString>,
    seed: u8,
    at_ms: i64,
    config: &AuthConfig,
) -> SecretString {
    let rng = FixedRng::new(u64::from(seed));
    let request = Request {
        rng: &rng,
        lineage: seed,
        principal: 1,
        at_ms,
        lifetime: lifetime(config),
    };
    run(model, old, request).expect("completed")
}

/// 変更の前に作った行と後に作った行の期限と、照会の結果。
struct Observed {
    /// 旧いセッションの期限（変更の前と後の読み出し）。
    old_expiry: [i64; 2],
    new_expiry: i64,
    /// `OFFSETS` のうち受理された差。旧は「作成時刻 + 変更前の長さ」が基準。
    old_accepted: Vec<i64>,
    new_accepted: Vec<i64>,
    /// 期待した本人の受理でも `Invalid` でもない件数。
    unexpected: usize,
}

/// 変更の前後にセッションを 1 つずつ作る。`on_change` は設定を変えたときの保存先の振る舞い。
fn observe(
    model: &Model,
    before: Duration,
    after: Duration,
    on_change: impl FnOnce(&Model),
) -> Observed {
    let config = configured(before);
    let old = create(model, None, 1, CREATED_AT, &config);
    let expiry_before = model.expiry_of(&old);
    let config = config.with_session_absolute_lifetime(after);
    on_change(model);
    let new = create(model, None, 2, CHANGED_AT, &config);
    let expiry_after = model.expiry_of(&old);
    let new_expiry = model.expiry_of(&new);
    let original = CREATED_AT + millis(before);
    let (old_accepted, old_unexpected) = probe(model, &old, original);
    let (new_accepted, new_unexpected) = probe(model, &new, CHANGED_AT + millis(after));
    Observed {
        old_expiry: [expiry_before, expiry_after],
        new_expiry,
        old_accepted,
        new_accepted,
        unexpected: old_unexpected + new_unexpected,
    }
}

fn millis(length: Duration) -> i64 {
    i64::try_from(length.as_millis()).expect("fits")
}

// SESS-24: 新しい長さは変更の後に作ったセッションだけに当たり、既存の期限は延びも縮みもしない。
#[test]
fn a_changed_lifetime_applies_only_to_sessions_created_afterwards() {
    for (before, after) in CHANGES {
        let got = observe(&Model::default(), before, after, |_| {});
        assert_eq!(
            got.old_expiry,
            [CREATED_AT + millis(before); 2],
            "{after:?}"
        );
        assert_eq!(got.new_expiry, CHANGED_AT + millis(after), "{after:?}");
        assert_eq!(got.old_accepted, [-1_000, -1], "{after:?}");
        assert_eq!(got.new_accepted, [-1_000, -1], "{after:?}");
        assert_eq!(got.unexpected, 0, "{after:?}");
    }
}

/// 変更の後の再認証の結果。
struct Reauthenticated {
    /// 変更の後に作った別のセッションの期限（変更が効いていることの確認）。
    new_expiry: i64,
    reauth_at: i64,
    /// 旧いセッションの再認証の後の期限。
    expiry: i64,
    /// 元の期限を基準にした照会の結果（`probe`）。
    probed: (Vec<i64>, usize),
}

/// 旧いセッションを作り、設定を変えて別のセッションを 1 つ作ってから、旧いセッションを再認証する。
fn reauthenticate_after_change(
    model: &Model,
    before: Duration,
    after: Duration,
    renews_value: bool,
) -> Reauthenticated {
    let config = configured(before);
    let mut value = create(model, None, 1, CREATED_AT, &config);
    grant_standard(model, &value, CREATED_AT);
    let config = config.with_session_absolute_lifetime(after);
    let new = create(model, None, 2, CHANGED_AT, &config);
    let original = CREATED_AT + millis(before);
    let reauth_at = CHANGED_AT + (original - CHANGED_AT) / 2;
    if renews_value {
        value = renew_by_reauthentication(model, &value, 1_000, reauth_at);
    } else {
        attempt_reauthentication(model, &value, reauth_at).expect("recorded");
    }
    Reauthenticated {
        new_expiry: model.expiry_of(&new),
        reauth_at,
        expiry: model.expiry_of(&value),
        probed: probe(model, &value, original),
    }
}

// SESS-24・SESS-18: 変更の後の再認証は、値を替える入口でも時刻だけの入口でも新しい長さを取り込まない。
#[test]
fn reauthentication_after_the_change_keeps_the_old_expiry() {
    for (before, after) in CHANGES {
        for renews_value in [true, false] {
            let got = reauthenticate_after_change(&Model::default(), before, after, renews_value);
            let case = format!("{after:?} {renews_value}");
            assert_eq!(got.new_expiry, CHANGED_AT + millis(after), "{case}");
            assert_eq!(got.expiry, CREATED_AT + millis(before), "{case}");
            assert_eq!(got.probed, (vec![-1_000, -1], 0), "{case}");
        }
    }
}

// SESS-24 の陰性対照: 再認証で新しい長さを取り込む保存先は、どちらの入口でも期限の読み出しと照会の両方で見つかる。
#[test]
fn a_store_adopting_the_new_lifetime_on_reauthentication_is_detected() {
    for (before, after) in CHANGES {
        for renews_value in [true, false] {
            let model = Model::restarting_expiry_on_reauth(millis(after));
            let got = reauthenticate_after_change(&model, before, after, renews_value);
            let case = format!("{after:?} {renews_value}");
            assert_eq!(got.expiry, got.reauth_at + millis(after), "{case}");
            let accepted: &[i64] = if after > before { &OFFSETS } else { &[] };
            assert_eq!(got.probed, (accepted.to_vec(), 0), "{case}");
        }
    }
}

// SESS-24・SESS-10: 変更の後のログインし直しは新しい行だけが新しい長さを持ち、旧い行の期限は動かない。
#[test]
fn logging_in_again_after_the_change_leaves_the_old_row_as_it_was() {
    for (before, after) in CHANGES {
        let model = Model::default();
        let config = configured(before);
        let old = create(&model, None, 1, CREATED_AT, &config);
        let config = config.with_session_absolute_lifetime(after);
        let new = create(&model, Some(&old), 2, CHANGED_AT, &config);
        assert_eq!(
            model.expiry_of(&new),
            CHANGED_AT + millis(after),
            "{after:?}"
        );
        assert_eq!(
            model.expiry_of(&old),
            CREATED_AT + millis(before),
            "{after:?}"
        );
        assert!(
            authenticated_at(&model, &old, CHANGED_AT) == Err(SessionAuthError::Invalid),
            "old value {after:?}"
        );
    }
}

// SESS-24 の陰性対照: 変更を既存の行に当てる保存先は、期限の読み出しと照会の両方で見つかる。
#[test]
fn a_store_applying_the_change_to_existing_rows_is_detected() {
    for (before, after) in CHANGES {
        let delta = millis(after) - millis(before);
        let got = observe(&Model::default(), before, after, |m| {
            m.shift_expiries(delta)
        });
        assert_eq!(got.old_expiry[1], got.old_expiry[0] + delta, "{after:?}");
        let accepted: &[i64] = if delta > 0 { &OFFSETS } else { &[] };
        assert_eq!(got.old_accepted, accepted, "{after:?}");
        assert_eq!(got.unexpected, 0, "{after:?}");
    }
}
