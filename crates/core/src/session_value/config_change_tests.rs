//! 絶対期限の長さと無操作の期限の設定の変更が、既存のセッションに当たらないことを確かめる
//! （TASK-223・TASK-224。`SESS-24`・`SESS-19`）。
//! 本番の検査・作成・照会・再認証の入口を使う。値は実行時に作る。
//! 保存先は模擬〔モック〕で、充足や確定の根拠にしない（`ACPT-7`）。

use std::time::Duration;

use fandhe_auth_secret::SecretString;

use super::completion_tests::{
    CREATED_AT, Model, OFFSETS, RingSha, attempt_reauthentication, authenticated_at, block_on,
    grant_standard, person, presented, probe, renew_by_reauthentication,
};
use super::lifetime::SessionAbsoluteLifetime;
use super::{ActiveAuthentication, CompletedLogin, SessionAuthError, complete_login_session};
use crate::auth_config::AuthConfig;
use crate::db_contract::SessionLineageId;
use crate::ports::fixed::FixedRng;

const HOUR: Duration = Duration::from_secs(3_600);
const HALF_DAY: Duration = Duration::from_secs(12 * 3_600);
const DAY: Duration = Duration::from_secs(24 * 3_600);

/// 設定を変える時刻（旧いセッションの作成の 10 分後）。
const CHANGED_AT: i64 = CREATED_AT + 600_000;

/// 変更の前後の長さ。長くする向きと短くする向き。
const CHANGES: [(Duration, Duration); 4] =
    [(HOUR, DAY), (DAY, HOUR), (HALF_DAY, DAY), (DAY, HALF_DAY)];

/// 無操作の期限の変更の前後。短い方も最後の操作の時刻を更新する間隔より長い。
const IDLE_CHANGES: [(Duration, Duration); 2] = [
    (Duration::from_secs(30 * 60), HOUR),
    (HOUR, Duration::from_secs(30 * 60)),
];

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
    let login = CompletedLogin {
        lineage: SessionLineageId::new(vec![seed]).expect("lineage"),
        principal: person(1),
        completed_at_ms: at_ms,
        now_ms: at_ms,
        active_authentication: ActiveAuthentication::Verified,
        lifetime: lifetime(config),
        idle_timeout: config.session_idle_timeout(),
    };
    let old = old.map(presented);
    let rng = FixedRng::new(u64::from(seed));
    block_on(complete_login_session(
        model,
        &rng,
        &RingSha,
        old.as_ref(),
        login,
    ))
    .expect("completed")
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

/// 変更の前後の設定でセッションを 1 つずつ作る。`on_change` は設定を変えたときの保存先の振る舞い。
fn observe(
    model: &Model,
    before: &AuthConfig,
    after: &AuthConfig,
    on_change: impl FnOnce(&Model),
) -> Observed {
    let old = create(model, None, 1, CREATED_AT, before);
    let expiry_before = model.expiry_of(&old);
    on_change(model);
    let new = create(model, None, 2, CHANGED_AT, after);
    let expiry_after = model.expiry_of(&old);
    let new_expiry = model.expiry_of(&new);
    let original = CREATED_AT + lifetime(before).as_millis();
    let (old_accepted, old_unexpected) = probe(model, &old, original);
    let changed = CHANGED_AT + lifetime(after).as_millis();
    let (new_accepted, new_unexpected) = probe(model, &new, changed);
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
        let got = observe(
            &Model::default(),
            &configured(before),
            &configured(after),
            |_| {},
        );
        assert_eq!(
            got.old_expiry,
            [CREATED_AT + millis(before); 2],
            "{before:?} {after:?}"
        );
        assert_eq!(
            got.new_expiry,
            CHANGED_AT + millis(after),
            "{before:?} {after:?}"
        );
        assert_eq!(got.old_accepted, [-1_000, -1], "{before:?} {after:?}");
        assert_eq!(got.new_accepted, [-1_000, -1], "{before:?} {after:?}");
        assert_eq!(got.unexpected, 0, "{before:?} {after:?}");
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
    // 短くする向きでも、新しい長さを取り込んだ期限が元の期限より前になる時刻にする。
    let reauth_at = CHANGED_AT + (original - CHANGED_AT) / 4;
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
            let case = format!("{before:?} {after:?} {renews_value}");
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
            let case = format!("{before:?} {after:?} {renews_value}");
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
            "{before:?} {after:?}"
        );
        assert_eq!(
            model.expiry_of(&old),
            CREATED_AT + millis(before),
            "{before:?} {after:?}"
        );
        model.keep_active(CHANGED_AT);
        assert!(
            authenticated_at(&model, &old, CHANGED_AT) == Err(SessionAuthError::Invalid),
            "old value {before:?} {after:?}"
        );
    }
}

// SESS-24 の陰性対照: 変更を既存の行に当てる保存先は、期限の読み出しと照会の両方で見つかる。
#[test]
fn a_store_applying_the_change_to_existing_rows_is_detected() {
    for (before, after) in CHANGES {
        let delta = millis(after) - millis(before);
        let got = observe(
            &Model::default(),
            &configured(before),
            &configured(after),
            |m| m.shift_expiries(delta),
        );
        assert_eq!(
            got.old_expiry[1],
            got.old_expiry[0] + delta,
            "{before:?} {after:?}"
        );
        let accepted: &[i64] = if delta > 0 { &OFFSETS } else { &[] };
        assert_eq!(got.old_accepted, accepted, "{before:?} {after:?}");
        assert_eq!(got.unexpected, 0, "{before:?} {after:?}");
    }
}

/// 絶対期限 12 時間で、無操作の期限だけが `idle` の設定。
fn idle_configured(idle: Duration) -> AuthConfig {
    configured(HALF_DAY).with_session_idle_timeout(idle)
}

// SESS-24: 無操作の期限の設定を変えても、絶対期限は動かない。照会は無操作の期限に掛からない形（`probe`）で行う。
#[test]
fn changing_the_idle_timeout_leaves_absolute_expiries_as_they_were() {
    for (before, after) in IDLE_CHANGES {
        let got = observe(
            &Model::default(),
            &idle_configured(before),
            &idle_configured(after),
            |_| {},
        );
        let case = format!("{before:?} {after:?}");
        assert_eq!(got.old_expiry, [CREATED_AT + millis(HALF_DAY); 2], "{case}");
        assert_eq!(got.new_expiry, CHANGED_AT + millis(HALF_DAY), "{case}");
        assert_eq!(got.old_accepted, [-1_000, -1], "{case}");
        assert_eq!(got.new_accepted, [-1_000, -1], "{case}");
        assert_eq!(got.unexpected, 0, "{case}");
    }
}

// SESS-24 の陰性対照: 無操作の期限の差を既存の絶対期限に当てる保存先は、期限の読み出しと照会の両方で見つかる。
#[test]
fn a_store_applying_the_idle_change_to_existing_expiries_is_detected() {
    for (before, after) in IDLE_CHANGES {
        let delta = millis(after) - millis(before);
        let got = observe(
            &Model::default(),
            &idle_configured(before),
            &idle_configured(after),
            |m| m.shift_expiries(delta),
        );
        let case = format!("{before:?} {after:?}");
        assert_eq!(got.old_expiry[1], got.old_expiry[0] + delta, "{case}");
        let accepted: &[i64] = if delta > 0 { &OFFSETS } else { &[] };
        assert_eq!(got.old_accepted, accepted, "{case}");
        assert_eq!(got.unexpected, 0, "{case}");
    }
}

/// [`probe`] の、最後の操作の時刻を進めない形（無操作の期限の境目を見る）。
fn probe_idle(model: &Model, value: &SecretString, deadline: i64) -> (Vec<i64>, usize) {
    let mut accepted = Vec::new();
    let mut unexpected = 0;
    for offset in OFFSETS {
        match authenticated_at(model, value, deadline + offset) {
            Ok(principal) if principal == person(1) => accepted.push(offset),
            Err(SessionAuthError::Invalid) => {}
            _ => unexpected += 1,
        }
    }
    (accepted, unexpected)
}

/// 変更の前に作った行と後に作った行の、無操作の期限の長さと照会の結果。
struct ObservedIdle {
    /// 旧いセッションの長さ（変更の前と後の読み出し）。
    old_length: [i64; 2],
    new_length: i64,
    /// 作成から、旧は変更前・新は変更後の長さの境目での照会。
    from_creation: [(Vec<i64>, usize); 2],
    /// 変更の後の操作から、同じ長さの境目での照会。
    from_operation: [(Vec<i64>, usize); 2],
}

/// 旧いセッションを作り、変更（`on_change`）の後に新しいセッションを作って、無操作の期限を観測する。
fn observe_idle(
    model: &Model,
    before: Duration,
    after: Duration,
    on_change: impl FnOnce(&Model),
) -> ObservedIdle {
    /// 変更の後の操作の時刻。どちらの行の無操作の期限よりも内。
    const OPERATED_AT: i64 = CHANGED_AT + 300_000;
    let old = create(model, None, 1, CREATED_AT, &idle_configured(before));
    let length_before = model.idle_timeout_of(&old);
    on_change(model);
    let new = create(model, None, 2, CHANGED_AT, &idle_configured(after));
    let old_length = [length_before, model.idle_timeout_of(&old)];
    let from_creation = [
        probe_idle(model, &old, CREATED_AT + millis(before)),
        probe_idle(model, &new, CHANGED_AT + millis(after)),
    ];
    model.keep_active(OPERATED_AT);
    ObservedIdle {
        old_length,
        new_length: model.idle_timeout_of(&new),
        from_creation,
        from_operation: [
            probe_idle(model, &old, OPERATED_AT + millis(before)),
            probe_idle(model, &new, OPERATED_AT + millis(after)),
        ],
    }
}

// SESS-19・SESS-24: 無操作の期限の新しい長さは変更の後に作ったセッションだけに当たり、旧いセッションは
// 操作の後も元の長さで切れる。
#[test]
fn a_changed_idle_timeout_applies_only_to_sessions_created_afterwards() {
    for (before, after) in IDLE_CHANGES {
        let got = observe_idle(&Model::default(), before, after, |_| {});
        let case = format!("{before:?} {after:?}");
        let boundary = (vec![-1_000, -1], 0);
        assert_eq!(got.old_length, [millis(before); 2], "{case}");
        assert_eq!(got.new_length, millis(after), "{case}");
        assert_eq!(
            got.from_creation,
            [boundary.clone(), boundary.clone()],
            "{case}"
        );
        assert_eq!(got.from_operation, [boundary.clone(), boundary], "{case}");
    }
}

// SESS-24 の陰性対照: 無操作の期限の変更を既存の行に当てる保存先は、長さの読み出しと照会の両方で見つかる。
#[test]
fn a_store_applying_the_idle_change_to_existing_rows_is_detected() {
    for (before, after) in IDLE_CHANGES {
        let delta = millis(after) - millis(before);
        let got = observe_idle(&Model::default(), before, after, |m| {
            m.shift_idle_timeouts(delta)
        });
        let case = format!("{before:?} {after:?}");
        let accepted: &[i64] = if delta > 0 { &OFFSETS } else { &[] };
        assert_eq!(got.old_length, [millis(before), millis(after)], "{case}");
        assert_eq!(got.from_creation[0], (accepted.to_vec(), 0), "{case}");
        assert_eq!(got.from_operation[0], (accepted.to_vec(), 0), "{case}");
    }
}
