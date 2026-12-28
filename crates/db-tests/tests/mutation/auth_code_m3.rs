//! 変異 M3-1・M3-2・M3-3: 認可コードの交換を壊した実装（TASK-589 7/8。ADB-3・AUDB-10・AUDB-11）。
//!
//! M3-1 は交換から未消費の条件を外し、M3-2 は再提示で発行物を失効させず、M3-3 はセッションの有効性の確認を別の読みにする。
//! M3-3 は遅延・並行だけでは見えず、書き込みの直前で止める [3] だけが落とす。時間の遅延の口は足さない。
//! 〔モック〕の確認で、AUDB-10・AUDB-11 の確定にも組込み先の合格にも数えない（ACPT-7）。名前は仮称で人の確認待ち。
//! 不合格の理由に段の名前・試行の番号・件数だけを入れ、値を出さない（SECR-23〜27）。

use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use super::{block_on, yield_once};
use fandhe_auth_core::db_contract::{
    AccessTokenJti, AuthCodeBinding, AuthCodeGrant, AuthCodeGrantId, AuthCodeStore, AuthCodeValue,
    ChangeKind, IssuedTokenSet, NewAuthCode, NewRefresh, Recorded, RefreshJti, Rejection,
    SessionId, SessionOriginRevocation, SessionRevocation, SessionStore, SessionTouchInterval,
    SessionTouchOutcome, StoreError,
};
use fandhe_auth_db_tests::contract::{
    auth_code::{
        AuthCodeIssuedReadBack, AuthCodePausedExchange, ExchangePause, IssuedCounts, binding_for,
        cases, recorded_issued, session_validity_cases, test_grant,
    },
    session::SessionExpirySeed,
};
use fandhe_auth_db_tests::runner::{Case, TableRun, run_cases};
use fandhe_auth_secret::SecretString;
use std::future::Future;
use std::sync::Mutex;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// 対照: 1 往復の条件付き交換。
    Conditional,
    /// 変異 M3-1: 未消費の条件を外す。
    DropsUnconsumed,
    /// 変異 M3-2: 再提示を拒否するだけで、発行物を失効させない。
    SkipsReplayRevocation,
    /// 変異 M3-3: セッションの有効性を別の読みで確かめ、書き込みでは見ない。
    SeparateSessionRead,
}

/// 書き込みの 1 往復が掛ける条件。
#[derive(Clone, Copy)]
struct Rules {
    check_consumed: bool,
    revoke_on_replay: bool,
    check_session: bool,
}

impl Mode {
    fn rules(self) -> Rules {
        let all = Rules {
            check_consumed: true,
            revoke_on_replay: true,
            check_session: true,
        };
        match self {
            Mode::Conditional => all,
            Mode::DropsUnconsumed => Rules {
                check_consumed: false,
                ..all
            },
            Mode::SkipsReplayRevocation => Rules {
                revoke_on_replay: false,
                ..all
            },
            Mode::SeparateSessionRead => Rules {
                check_session: false,
                ..all
            },
        }
    }
}

/// 値は `SecretString` で持ち、比較の直前だけ `expose` する（SECR-16）。
struct SessionRow {
    key: SecretString,
    expires_ms: i64,
    revoked: bool,
}

struct CodeRow {
    value: SecretString,
    grant: AuthCodeGrant,
    session: SecretString,
    expires_ms: i64,
    consumed: bool,
    /// 保存した発行物ごとの失効済みの印。値は持たない。
    issued: Vec<bool>,
}

#[derive(Default)]
struct State {
    sessions: Vec<SessionRow>,
    codes: Vec<CodeRow>,
}

struct Sim {
    mode: Mode,
    state: Mutex<State>,
}

fn rejected(r: Rejection) -> StoreError {
    StoreError::Rejected(r)
}

fn copy(s: &SecretString) -> SecretString {
    SecretString::new(s.expose().to_owned())
}

fn session_live(st: &State, key: &SecretString, now: i64) -> bool {
    st.sessions
        .iter()
        .any(|s| s.key.expose() == key.expose() && !s.revoked && now < s.expires_ms)
}

impl State {
    /// 交換の書き込み。`rules` の条件だけを掛ける。
    fn exchange(
        &mut self,
        value: &SecretString,
        presented: &AuthCodeBinding,
        now: i64,
        rules: Rules,
    ) -> Result<AuthCodeGrant, StoreError> {
        let Some(i) = self
            .codes
            .iter()
            .position(|c| c.value.expose() == value.expose())
        else {
            return Err(rejected(Rejection::AlreadyConsumed));
        };
        if rules.check_consumed && self.codes[i].consumed {
            if rules.revoke_on_replay {
                self.codes[i].issued.iter_mut().for_each(|r| *r = true);
            }
            return Err(rejected(Rejection::AlreadyConsumed));
        }
        let session = copy(&self.codes[i].session);
        let session_ok = !rules.check_session || session_live(self, &session, now);
        if now >= self.codes[i].expires_ms || !session_ok {
            return Err(rejected(Rejection::Expired));
        }
        let code = &mut self.codes[i];
        code.consumed = true;
        if !code.grant.matches(presented) {
            return Err(rejected(Rejection::AlreadyConsumed));
        }
        code.issued.push(false);
        Ok(code.grant.clone())
    }

    /// 別の読み。未消費のコードに結び付いたセッションが無効かを返す。
    fn session_invalid_for(&self, value: &SecretString, now: i64) -> bool {
        self.codes
            .iter()
            .find(|c| c.value.expose() == value.expose())
            .is_some_and(|c| !c.consumed && !session_live(self, &c.session, now))
    }
}

impl Sim {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            state: Mutex::default(),
        }
    }

    /// 往復 1 回。lock は await の向こうへ持ち越さない。
    async fn round_trip<R>(&self, f: impl FnOnce(&mut State) -> R + Send) -> R {
        yield_once().await;
        f(&mut self.state.lock().unwrap())
    }

    async fn write(
        &self,
        value: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now: i64,
        rules: Rules,
    ) -> Result<AuthCodeGrant, StoreError> {
        let v = copy(value.secret());
        let p = presented.clone();
        self.round_trip(move |st| st.exchange(&v, &p, now, rules))
            .await
    }

    /// 別の読みの往復（M3-3 のセッション確認）。
    async fn read_session_invalid(&self, value: &AuthCodeValue, now: i64) -> bool {
        let v = copy(value.secret());
        self.round_trip(move |st| st.session_invalid_for(&v, now))
            .await
    }

    /// 読みの後の書き込み。M3-3 はここでセッションを見ない。
    async fn after_read(
        &self,
        value: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now: i64,
        invalid: bool,
    ) -> Result<AuthCodeGrant, StoreError> {
        if self.mode == Mode::SeparateSessionRead && invalid {
            return Err(rejected(Rejection::Expired));
        }
        self.write(value, presented, now, self.mode.rules()).await
    }
}

impl AuthCodeStore for Sim {
    fn issue_auth_code(
        &self,
        code: &NewAuthCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let row = CodeRow {
            value: copy(code.value().secret()),
            grant: code.grant().clone(),
            session: SecretString::new(code.session().expose().to_owned()),
            expires_ms: code.expires_at_ms(),
            consumed: false,
            issued: Vec::new(),
        };
        async move {
            self.round_trip(move |st| {
                if st
                    .codes
                    .iter()
                    .any(|c| c.value.expose() == row.value.expose())
                {
                    Err(rejected(Rejection::AlreadyRegistered))
                } else {
                    st.codes.push(row);
                    Ok(())
                }
            })
            .await
        }
    }

    async fn exchange_auth_code(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
    ) -> Result<AuthCodeGrant, StoreError> {
        let (_, records) = issued.into_parts();
        let ok = records.iter().any(|r| r.kind() == ChangeKind::Issuance)
            && records.iter().any(|r| r.kind() == ChangeKind::Revocation)
            && records
                .iter()
                .all(|r| matches!(r.kind(), ChangeKind::Issuance | ChangeKind::Revocation));
        if !ok {
            return Err(StoreError::Unknown);
        }
        if self.mode == Mode::SeparateSessionRead {
            let invalid = self.read_session_invalid(code, now_ms).await;
            self.after_read(code, presented, now_ms, invalid).await
        } else {
            self.write(code, presented, now_ms, self.mode.rules()).await
        }
    }
}

impl AuthCodePausedExchange for Sim {
    async fn exchange_auth_code_paused(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        _issued: Recorded<&IssuedTokenSet>,
        pause: &ExchangePause,
    ) -> Result<AuthCodeGrant, StoreError> {
        // 条件の読み（1 往復）。M3-3 はこの読みを持ち越す。
        let invalid = self.read_session_invalid(code, now_ms).await;
        pause.arrive();
        pause.released().await;
        self.after_read(code, presented, now_ms, invalid).await
    }
}

impl AuthCodeIssuedReadBack for Sim {
    fn count_issued(
        &self,
        code: &AuthCodeValue,
    ) -> impl Future<Output = Result<IssuedCounts, StoreError>> + Send {
        let v = copy(code.secret());
        async move {
            Ok(self
                .round_trip(move |st| {
                    let issued = st
                        .codes
                        .iter()
                        .find(|c| c.value.expose() == v.expose())
                        .map(|c| c.issued.clone())
                        .unwrap_or_default();
                    let live = issued.iter().filter(|r| !**r).count();
                    IssuedCounts {
                        stored: issued.len(),
                        live_refresh: live,
                        live_access_jti: live,
                    }
                })
                .await)
        }
    }
}

impl SessionExpirySeed for Sim {
    fn seed_session_with_expiry(
        &self,
        id: &SessionId,
        _created_at_ms: i64,
        _auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let row = SessionRow {
            key: SecretString::new(id.expose().to_owned()),
            expires_ms: expires_at_ms,
            revoked: false,
        };
        async move {
            self.round_trip(move |st| st.sessions.push(row)).await;
            Ok(())
        }
    }
}

impl SessionStore for Sim {
    fn insert_session(
        &self,
        _record: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::SessionRecord,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn authenticate_session(
        &self,
        _presented: &fandhe_auth_core::db_contract::PresentedSession,
        _now_ms: i64,
    ) -> impl std::future::Future<
        Output = Result<
            Option<fandhe_auth_core::db_contract::AuthenticatedSession>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn list_principal_sessions(
        &self,
        _: &fandhe_auth_core::db_contract::PrincipalId,
        _: Option<&fandhe_auth_core::db_contract::SessionId>,
        _: i64,
    ) -> impl std::future::Future<
        Output = Result<
            Vec<fandhe_auth_core::db_contract::PrincipalSessionSummary>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn touch_session(
        &self,
        _id: &SessionId,
        _now_ms: i64,
        _interval: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (rev, _) = revocation.into_parts();
        let k = SecretString::new(rev.id().expose().to_owned());
        async move {
            self.round_trip(move |st| {
                match st
                    .sessions
                    .iter_mut()
                    .find(|s| s.key.expose() == k.expose() && !s.revoked)
                {
                    Some(s) => {
                        s.revoked = true;
                        Ok(())
                    }
                    None => Err(rejected(Rejection::AlreadyConsumed)),
                }
            })
            .await
        }
    }

    fn revoke_sessions_by_connection(
        &self,
        _revocation: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn record_session_reauthentication(
        &self,
        _reauthentication: Recorded<fandhe_auth_core::db_contract::SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn session_authentication(
        &self,
        _id: &SessionId,
        _now_ms: i64,
    ) -> impl Future<
        Output = Result<Option<fandhe_auth_core::db_contract::SessionAuthentication>, StoreError>,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn assign_session_scope(
        &self,
        _assignment: Recorded<fandhe_auth_core::db_contract::SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

const M3_1: Mutant = Mutant {
    id: "M3-1",
    shape: Shape::DropsUnconsumedCondition,
    targets: &["ADB-3"],
};
const M3_2: Mutant = Mutant {
    id: "M3-2",
    shape: Shape::SkipsReplayRevocation,
    targets: &["ADB-3"],
};
const M3_3: Mutant = Mutant {
    id: "M3-3",
    shape: Shape::SeparateSessionRead,
    targets: &["ADB-3"],
};

fn conditional() -> Sim {
    Sim::new(Mode::Conditional)
}
fn m3_1() -> Sim {
    Sim::new(Mode::DropsUnconsumed)
}
fn m3_2() -> Sim {
    Sim::new(Mode::SkipsReplayRevocation)
}
fn m3_3() -> Sim {
    Sim::new(Mode::SeparateSessionRead)
}

/// [0] 同時交換、[1] 再提示、[2] 記録の種別の欠落・未知、[3] 失効の後の交換、[4] 書き込みの直前で止めて失効。
fn table() -> Vec<Case<Sim>> {
    let mut v = cases::<Sim>();
    v.extend(session_validity_cases::<Sim>());
    v
}

/// 止める試験（[4]）を含まない表。
fn table_without_pause() -> Vec<Case<Sim>> {
    let mut v = cases::<Sim>();
    v.extend(session_validity_cases::<Sim>().into_iter().take(1));
    v
}

fn failed_positions(r: &TableRun) -> Vec<usize> {
    (0..r.executed())
        .filter(|i| r.outcomes()[*i].failure().is_some())
        .collect()
}

fn run_table(name: &'static str, make: fn() -> Sim) -> TableRun {
    block_on(run_cases(name, make, &table()))
}

fn detect(m: &Mutant, make: fn() -> Sim) -> Detection {
    block_on(run_mutant(
        ("conditional", conditional, &table()),
        (m, make, &table()),
    ))
}

#[test]
fn conditional_passes_all_cases_and_is_undetected_as_mutant() {
    let r = run_table("conditional", conditional);
    assert_eq!((r.executed(), r.failed()), (5, 0));
    let d = block_on(run_mutant(
        ("conditional", conditional, &table()),
        (&M3_3, conditional, &table()),
    ));
    assert_eq!(d, Detection::Undetected { failed: vec![] });
}

#[test]
fn m3_1_is_detected() {
    assert!(matches!(detect(&M3_1, m3_1), Detection::Detected { .. }));
    assert_eq!(failed_positions(&run_table("m3-1", m3_1)), vec![0, 1]);
}

#[test]
fn m3_2_is_detected() {
    assert!(matches!(detect(&M3_2, m3_2), Detection::Detected { .. }));
    assert_eq!(failed_positions(&run_table("m3-2", m3_2)), vec![0, 1]);
}

#[test]
fn m3_3_is_detected_only_by_the_paused_case() {
    assert!(matches!(detect(&M3_3, m3_3), Detection::Detected { .. }));
    // 同時交換・再提示・失効の後の交換は合格し、止めて失効させる [4] だけが落ちる。
    assert_eq!(failed_positions(&run_table("m3-3", m3_3)), vec![4]);
}

#[test]
fn m3_3_is_not_detected_without_the_pause() {
    // 順を譲る並行（join_all）があっても、止める試験が無ければ検知できない。
    let d = block_on(run_mutant(
        ("conditional", conditional, &table_without_pause()),
        (&M3_3, m3_3, &table_without_pause()),
    ));
    assert_eq!(d, Detection::Undetected { failed: vec![] });
}

fn runtime_secret(tag: u8, salt: u64) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = |s: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_u8(tag);
        h.write_u64(salt);
        h.write_u64(s);
        h.finish()
    };
    format!("{:016x}{:016x}", part(1), part(2))
}

const NOW: i64 = 1_700_000_000_000;

fn issued(n: u8) -> IssuedTokenSet {
    IssuedTokenSet::new(
        NewRefresh::new(
            RefreshJti::new(vec![n ^ 0xAA; 16]).expect("refresh jti"),
            SecretString::new(runtime_secret(0xE1, u64::from(n))),
            NOW + 86_400_000,
        )
        .expect("refresh"),
        AccessTokenJti::new(vec![n; 24]).unwrap(),
        NOW + 86_400_000,
    )
}

/// 競合の無い直列の発行 → 交換 → 再提示で得た (最初の交換, 再提示, 再提示後の件数)。
fn serial(make: fn() -> Sim) -> (bool, Result<AuthCodeGrant, StoreError>, IssuedCounts) {
    block_on(async {
        let s = make();
        let session = SessionId::new(runtime_secret(0xE2, 1)).unwrap();
        let code = AuthCodeValue::new(SecretString::new(runtime_secret(0xE3, 2))).unwrap();
        let grant = test_grant(AuthCodeGrantId::new(vec![7; 8]).unwrap(), 7).unwrap();
        let presented = binding_for(&grant);
        s.seed_session_with_expiry(&session, NOW - 1_000, NOW - 1_000, NOW + 3_600_000)
            .await
            .unwrap();
        let new = NewAuthCode::new(
            AuthCodeValue::new(copy(code.secret())).unwrap(),
            grant.clone(),
            session,
            NOW + 60_000,
        );
        s.issue_auth_code(&new).await.unwrap();
        let first = s
            .exchange_auth_code(&code, &presented, NOW, recorded_issued(&issued(0)))
            .await;
        let replay = s
            .exchange_auth_code(&code, &presented, NOW, recorded_issued(&issued(1)))
            .await;
        let counts = s.count_issued(&code).await.unwrap();
        (matches!(first, Ok(g) if g == grant), replay, counts)
    })
}

#[test]
fn m3_3_is_correct_without_a_race_and_others_break_serially() {
    for make in [conditional, m3_3] {
        let (first_ok, replay, c) = serial(make);
        assert!(first_ok);
        assert!(matches!(
            replay,
            Err(StoreError::Rejected(Rejection::AlreadyConsumed))
        ));
        assert_eq!((c.stored, c.live_refresh, c.live_access_jti), (1, 0, 0));
    }
    // M3-1 は再提示が成功し、M3-2 は再提示の後も有効な発行物が残る。
    let (_, replay, _) = serial(m3_1);
    assert!(replay.is_ok());
    let (_, replay, c) = serial(m3_2);
    assert!(matches!(
        replay,
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    ));
    assert_eq!(c.live_refresh, 1);
}

#[test]
fn summary_records_all_three() {
    let mut summary = MutationSummary::default();
    summary.push(&M3_1, detect(&M3_1, m3_1));
    summary.push(&M3_2, detect(&M3_2, m3_2));
    summary.push(&M3_3, detect(&M3_3, m3_3));
    assert_eq!((summary.executed(), summary.undetected()), (3, 0));
}

#[test]
fn failure_reasons_do_not_contain_secret_parts() {
    for (name, make) in [
        ("m3-1", m3_1 as fn() -> Sim),
        ("m3-2", m3_2),
        ("m3-3", m3_3),
    ] {
        for o in run_table(name, make).outcomes().iter() {
            let msg = o.failure().unwrap_or_default().to_string();
            let longest = msg
                .split(|c: char| !c.is_ascii_hexdigit())
                .map(str::len)
                .max()
                .unwrap_or(0);
            // SECR-23〜27: 秘密値（16 進 32 桁）は全体でなく一部（接頭辞・接尾辞）も出さない。
            // 8 桁以上の 16 進の連なりを 1 つも含まない。
            assert!(
                longest < 8,
                "{name}: hex run of {longest} in failure reason"
            );
        }
    }
}
