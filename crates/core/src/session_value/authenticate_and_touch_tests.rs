//! `authenticate_and_touch_session` の試験（`SESS-19`・`SESS-20`）。保存先はメモリの模擬〔モック〕で、時刻は引数で渡す。
//! 数値は試験の値で、要件の値ではない。

use std::sync::Mutex;
use std::time::Duration;

use super::authenticate_and_touch::{ValidTouchInterval, authenticate_and_touch_session};
use super::completion_tests::{block_on, foreign_value, presented};
use super::{SessionAuthError, SessionRouteKind};
use crate::auth_config::{AuthConfig, ValidConfig};
use crate::db_contract::{
    AuthenticatedSession, PresentedSession, PrincipalId, PrincipalSessionSummary, Recorded,
    Rejection, SessionAuthentication, SessionId, SessionOriginRevocation, SessionReauthentication,
    SessionRecord, SessionRevocation, SessionScopeAssignment, SessionStore, SessionTouchInterval,
    SessionTouchOutcome, StoreError,
};

/// 行を作った時刻。
const AT: i64 = 1_000_000;
const HOUR_MS: i64 = 3_600_000;

/// T_touch だけを指定した検査済みの設定。`None` は既定値（60 秒）。
fn config(touch: Option<Duration>) -> ValidConfig {
    let m = Duration::from_secs(60);
    let base = AuthConfig::new()
        .with_max_partition(m)
        .with_first_passkey_grant_ttl(m * 10)
        .with_status_probe_interval(m)
        .with_status_snapshot_max_age(m * 2)
        .with_external_login_flow_ttl(m * 5)
        .with_outbox_lease(m)
        .with_rp_iat_future_tolerance(m)
        .with_client_assertion_max_lifetime(m);
    touch
        .map_or_else(
            || base.clone(),
            |t| base.clone().with_session_touch_interval(t),
        )
        .validate()
        .expect("valid config")
}

/// 更新の呼び出しに差し込む動き。
#[cfg(test)]
#[derive(Clone, Copy)]
enum Fault {
    /// 照会の直後に行を失効させる。
    RevokedAfterCheck,
    /// 照会の直後に行の絶対期限が切れる。
    ExpiredAfterCheck,
    /// 1 回目の更新だけ失敗する。`applied` は、失敗を返す前に書けていた形。
    FailOnce { error: StoreError, applied: bool },
}

#[cfg(test)]
struct Row {
    revoked: bool,
    expires_at_ms: i64,
    idle_ms: i64,
    last_active_at_ms: i64,
    /// 記録を書いた回数。
    writes: usize,
}

#[cfg(test)]
impl Row {
    fn live(&self, now_ms: i64) -> bool {
        !self.revoked
            && now_ms < self.expires_at_ms
            && now_ms < self.last_active_at_ms + self.idle_ms
    }

    fn record(&mut self, now_ms: i64) {
        self.last_active_at_ms = now_ms;
        self.writes += 1;
    }
}

#[cfg(test)]
struct Store {
    row: Mutex<Row>,
    fault: Mutex<Option<Fault>>,
    authenticate_error: Option<StoreError>,
    /// `authenticate_session` が受けた時刻。
    checks: Mutex<Vec<i64>>,
    /// `touch_session` が受けた引数（時刻, 間隔）。
    touches: Mutex<Vec<(i64, SessionTouchInterval)>>,
    /// 書いた延長で絶対期限も延ばす（陰性対照）。
    sliding_expiry: bool,
}

#[cfg(test)]
impl Store {
    fn new() -> Self {
        Self {
            row: Mutex::new(Row {
                revoked: false,
                expires_at_ms: AT + 24 * HOUR_MS,
                idle_ms: HOUR_MS,
                last_active_at_ms: AT,
                writes: 0,
            }),
            fault: Mutex::new(None),
            authenticate_error: None,
            checks: Mutex::new(Vec::new()),
            touches: Mutex::new(Vec::new()),
            sliding_expiry: false,
        }
    }

    fn sliding_expiry() -> Self {
        Self {
            sliding_expiry: true,
            ..Self::new()
        }
    }

    fn expires_at(&self) -> i64 {
        self.row.lock().unwrap().expires_at_ms
    }

    fn with_fault(fault: Fault) -> Self {
        let store = Self::new();
        *store.fault.lock().unwrap() = Some(fault);
        store
    }

    fn last_active(&self) -> i64 {
        self.row.lock().unwrap().last_active_at_ms
    }

    fn writes(&self) -> usize {
        self.row.lock().unwrap().writes
    }

    fn touches(&self) -> usize {
        self.touches.lock().unwrap().len()
    }
}

fn session_id() -> SessionId {
    SessionId::new(format!("session-{AT}")).expect("non-empty")
}

#[cfg(test)]
impl SessionStore for Store {
    async fn insert_session(&self, _: Recorded<SessionRecord>) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn authenticate_session(
        &self,
        _: &PresentedSession,
        now_ms: i64,
    ) -> Result<Option<AuthenticatedSession>, StoreError> {
        self.checks.lock().unwrap().push(now_ms);
        if let Some(error) = self.authenticate_error {
            return Err(error);
        }
        let mut row = self.row.lock().unwrap();
        if !row.live(now_ms) {
            return Ok(None);
        }
        match *self.fault.lock().unwrap() {
            Some(Fault::RevokedAfterCheck) => row.revoked = true,
            Some(Fault::ExpiredAfterCheck) => row.expires_at_ms = now_ms,
            _ => {}
        }
        let principal = PrincipalId::new(vec![1]).expect("non-empty");
        Ok(Some(AuthenticatedSession::new(session_id(), principal)))
    }

    async fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
        interval: SessionTouchInterval,
    ) -> Result<SessionTouchOutcome, StoreError> {
        assert!(id.expose() == session_id().expose(), "authenticated id");
        self.touches.lock().unwrap().push((now_ms, interval));
        let mut row = self.row.lock().unwrap();
        let mut fault = self.fault.lock().unwrap();
        if let Some(Fault::FailOnce { error, applied }) = *fault {
            *fault = None;
            if applied {
                row.record(now_ms);
            }
            return Err(error);
        }
        if !row.live(now_ms) {
            return Err(StoreError::Rejected(Rejection::Expired));
        }
        if now_ms < row.last_active_at_ms + interval.as_millis() {
            return Ok(SessionTouchOutcome::Thinned);
        }
        row.record(now_ms);
        if self.sliding_expiry {
            row.expires_at_ms = now_ms + 24 * HOUR_MS;
        }
        Ok(SessionTouchOutcome::Recorded)
    }

    async fn revoke_session(&self, _: Recorded<SessionRevocation>) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn record_session_reauthentication(
        &self,
        _: Recorded<SessionReauthentication>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn session_authentication(
        &self,
        _: &SessionId,
        _: i64,
    ) -> Result<Option<SessionAuthentication>, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn assign_session_scope(
        &self,
        _: Recorded<SessionScopeAssignment>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn list_principal_sessions(
        &self,
        _: &PrincipalId,
        _: Option<&SessionId>,
        _: i64,
    ) -> Result<Vec<PrincipalSessionSummary>, StoreError> {
        Err(StoreError::Unknown)
    }
}

fn interval(config: &ValidConfig) -> ValidTouchInterval {
    ValidTouchInterval::from_valid(config).expect("validated config")
}

fn request(
    store: &Store,
    config: &ValidConfig,
    now_ms: i64,
) -> Result<AuthenticatedSession, SessionAuthError> {
    let value = presented(&foreign_value(1));
    block_on(authenticate_and_touch_session(
        store,
        interval(config),
        Some(&value),
        now_ms,
    ))
}

// SESS-20: T_touch の内の要求は書かずに成功し、ちょうどからは書いて成功する。設定を変えると境目も動く。
#[test]
fn sess_20_writes_are_thinned_up_to_the_configured_interval() {
    let cases = [
        (None, 60_000),
        (Some(Duration::from_secs(30)), 30_000),
        (Some(Duration::from_millis(1)), 1),
    ];
    for (touch, interval) in cases {
        let config = config(touch);
        for (elapsed, writes) in [
            (0, false),
            (interval - 1, false),
            (interval, true),
            (interval + 1, true),
        ] {
            let store = Store::new();
            assert!(request(&store, &config, AT + elapsed).is_ok(), "success");
            let expected = if writes { AT + elapsed } else { AT };
            assert_eq!(store.last_active(), expected, "{interval} {elapsed}");
            assert_eq!(store.touches(), 1, "one call per request");
        }
    }
}

// SESS-20: 設定から作った間隔と、照会と同じ時刻が、そのまま保存先に渡る。
#[test]
fn sess_20_the_configured_interval_reaches_the_store() {
    for touch in [None, Some(Duration::from_secs(30))] {
        let config = config(touch);
        let store = Store::new();
        assert!(request(&store, &config, AT + 5).is_ok());
        let expected = SessionTouchInterval::from_config(config.config()).expect("in range");
        assert!(*store.touches.lock().unwrap() == [(AT + 5, expected)]);
        assert_eq!(*store.checks.lock().unwrap(), [AT + 5], "same time");
    }
}

// SESS-20: 要求の列のどこでも、記録と実際の最後の操作の差は T_touch 以下。
#[test]
fn sess_20_the_record_lags_the_last_request_by_at_most_the_interval() {
    let config = config(None);
    let store = Store::new();
    let mut now = AT;
    let mut thinned = 0;
    for step in [1, 59_998, 1, 1, 30_000, 29_999, 1, 60_001, 59_999, 59_999] {
        now += step;
        assert!(request(&store, &config, now).is_ok());
        let lag = now - store.last_active();
        assert!((0..=60_000).contains(&lag), "lag {lag}");
        thinned += u32::from(lag > 0);
    }
    assert!(thinned > 0 && store.last_active() > AT, "both outcomes");
}

// SESS-20: T_touch の窓（半開）に 1,000 件の要求が来ても、書き込みは 1 回以内。
#[test]
fn sess_20_a_thousand_requests_in_one_interval_write_at_most_once() {
    let config = config(None);
    // (記録から窓の始まりまで, 窓の中の書き込み回数)
    for (offset, expected) in [(60_000, 1), (30_000, 1), (0, 0)] {
        let start = AT + offset;
        let times: Vec<i64> = (0..1_000).map(|k| start + k * 59_999 / 999).collect();
        assert_eq!(times.last(), Some(&(start + 59_999)), "whole window");
        let store = Store::new();
        for &now in &times {
            assert!(request(&store, &config, now).is_ok(), "success");
        }
        let record = times.iter().copied().find(|&t| t >= AT + 60_000);
        let record = if expected == 0 { Some(AT) } else { record };
        assert_eq!(store.writes(), expected, "offset {offset}");
        assert_eq!(Some(store.last_active()), record, "offset {offset}");
        assert_eq!(store.touches(), 1_000, "offset {offset}");

        // 対照: 次の窓の要求は書くので、回数の数え方は増える。
        if offset == 60_000 {
            assert!(request(&store, &config, start + 60_000).is_ok());
            assert_eq!(store.writes(), 2);
        }
    }
}

// SESS-19・SESS-21: 確認の後・更新の前に失効・期限切れになった要求は、ログインしていない扱い。
#[test]
fn sess_19_a_session_ending_between_check_and_update_is_not_logged_in() {
    let config = config(None);
    for fault in [Fault::RevokedAfterCheck, Fault::ExpiredAfterCheck] {
        // 間引きの内と外の両方で同じ結果になる。
        for now in [AT + 1, AT + 120_000] {
            let store = Store::with_fault(fault);
            let result = request(&store, &config, now);
            assert!(matches!(result, Err(SessionAuthError::Invalid)));
            assert_eq!(store.touches(), 1);
            assert_eq!(store.last_active(), AT, "nothing written");
        }
    }
}

// AUDB-28・AUDB-30: 更新の失敗は保存先の障害として返し、認証済みにせず、やり直さない。
#[test]
fn sess_20_a_failed_update_is_a_store_failure_and_is_not_retried() {
    let config = config(None);
    let faults = [
        (StoreError::Unknown, false),
        (StoreError::Unknown, true),
        (StoreError::Retryable, false),
        (StoreError::Rejected(Rejection::AlreadyConsumed), false),
    ];
    for (error, applied) in faults {
        // 1 回目だけ失敗するので、やり直す実装は成功して見える。
        let store = Store::with_fault(Fault::FailOnce { error, applied });
        let result = request(&store, &config, AT + 120_000);
        let Err(failure) = result else {
            panic!("not authenticated");
        };
        assert_eq!(failure, SessionAuthError::Store(error));
        // ログインしていない扱いとは区別できる。
        assert_eq!(failure.unauthenticated_status(SessionRouteKind::Api), None);
        assert_eq!(store.touches(), 1, "no retry");
    }
}

// SESS-19: 確認で拒否した要求は、更新を呼ばない。
#[test]
fn sess_19_a_refused_check_does_not_update() {
    let config = config(None);

    let store = Store::new();
    let missing = block_on(authenticate_and_touch_session(
        &store,
        interval(&config),
        None,
        AT,
    ));
    assert!(matches!(missing, Err(SessionAuthError::Missing)));
    assert_eq!(store.touches(), 0);

    let store = Store::new();
    let expired = request(&store, &config, AT + HOUR_MS);
    assert!(matches!(expired, Err(SessionAuthError::Invalid)));
    assert_eq!(store.touches(), 0);
    assert_eq!(store.last_active(), AT);

    let mut store = Store::new();
    store.authenticate_error = Some(StoreError::Unknown);
    let failed = request(&store, &config, AT);
    assert!(matches!(
        failed,
        Err(SessionAuthError::Store(StoreError::Unknown))
    ));
    assert_eq!(store.touches(), 0);
}

/// `step` ごとに要求を続け、最後の 1 件を元の絶対期限の 1 ms 前に置く。要求ごとに `check` を呼ぶ。
fn keep_requesting(store: &Store, config: &ValidConfig, step: i64, check: impl Fn(&Store, i64)) {
    let last = AT + 24 * HOUR_MS - 1;
    let mut now = AT;
    while now < last {
        now = (now + step).min(last);
        assert!(request(store, config, now).is_ok(), "step {step} at {now}");
        check(store, now);
    }
}

// SESS-19・SESS-18: 期限内の操作を続けても絶対期限は動かず、期限ちょうどからは通らない。
#[test]
fn sess_19_continued_requests_never_move_the_absolute_expiry() {
    let config = config(None);
    let expiry = AT + 24 * HOUR_MS;
    for step in [HOUR_MS - 1, 50 * 60_000, 60_000] {
        let store = Store::new();
        keep_requesting(&store, &config, step, |store, now| {
            assert_eq!(store.expires_at(), expiry, "step {step} at {now}");
        });
        assert!(store.writes() > 0, "the record advances: {step}");
        for now in [expiry, expiry + 1] {
            assert!(now < store.last_active() + HOUR_MS, "not idle: {step}");
            let result = request(&store, &config, now);
            assert!(matches!(result, Err(SessionAuthError::Invalid)), "{step}");
        }
    }
}

// SESS-19 の陰性対照: 延長で絶対期限を延ばす保存先は、期限の読み出しと期限ちょうどの要求の両方で見つかる。
#[test]
fn a_store_sliding_the_absolute_expiry_is_detected() {
    let config = config(None);
    let expiry = AT + 24 * HOUR_MS;
    for step in [HOUR_MS - 1, 50 * 60_000, 60_000] {
        let store = Store::sliding_expiry();
        keep_requesting(&store, &config, step, |_, _| {});
        assert!(store.expires_at() > expiry, "moved: {step}");
        assert!(request(&store, &config, expiry).is_ok(), "{step}");
    }
}

// SESS-20: 実際の最後の操作から数えて、無操作の期限 − T_touch − 1 秒は通り、無操作の期限 + 1 秒は通らない。
// 記録は最後の操作より T_touch まで遅れうるので、その間の境目は記録した時刻が起点になる。
#[test]
fn sess_20_the_idle_expiry_boundaries_hold_from_the_last_request() {
    for (touch, t_touch) in [(None, 60_000), (Some(Duration::from_secs(30)), 30_000)] {
        let config = config(touch);
        // (記録から最後の操作まで, 最後の操作の後の記録)
        for (lag, record) in [(0, AT), (1, AT), (t_touch - 1, AT), (t_touch, AT + t_touch)] {
            let last = AT + lag;
            let used = || {
                let store = Store::new();
                assert!(request(&store, &config, last).is_ok(), "last request");
                assert_eq!(store.last_active(), record, "{t_touch} {lag}");
                store
            };
            let accepted = |now| request(&used(), &config, now).is_ok();

            assert!(
                accepted(last + HOUR_MS - t_touch - 1_000),
                "{t_touch} {lag}"
            );

            let store = used();
            let writes = store.writes();
            let late = request(&store, &config, last + HOUR_MS + 1_000);
            assert!(matches!(late, Err(SessionAuthError::Invalid)), "{lag}");
            assert_eq!((store.last_active(), store.writes()), (record, writes));

            assert!(accepted(record + HOUR_MS - 1), "{t_touch} {lag}");
            assert!(!accepted(record + HOUR_MS), "{t_touch} {lag}");
        }
    }
}
