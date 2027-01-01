//! 完了で値を新しくし旧い値を終わらせる入口の単体試験（`SESS-10`・`SESS-11`）。値は実行時に作る。
//! 模擬の保存先は〔モック〕で、契約の充足や確定の根拠にしない（`ACPT-7`）。
//! 拒否の試験（`rejection_tests`・`recovery_rejection_tests`・`api_key` 側）と共有する。

use std::future::{Future, ready};
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use fandhe_auth_secret::SecretString;

use super::lifetime::SessionAbsoluteLifetime;
use super::record_passkey_reauthentication;
use super::{
    ActiveAuthentication, CompletedLogin, SessionAuthError, SessionCreateError, SessionReauthError,
};
use super::{ReauthTrigger, authenticate_presented_session, reauthenticate_session};
use super::{complete_login_session, session_value_hash};
use crate::auth_config::AuthConfig;
use crate::db_contract::{
    AuthenticatedSession, ChangeKind, CredentialId, NewCredential, NewRecoveryCode,
    OwnSessionRevoked, PresentedRecoveryCode, PresentedSession, PrincipalId,
    PrincipalSessionSummary, Recorded, RecoveryCodeId, RecoveryCompletion, RecoveryFlowStore,
    RecoveryStart, Rejection, SessionAuthentication, SessionHandle, SessionId, SessionLineageId,
    SessionOriginRevocation, SessionReauthentication, SessionRecord, SessionRecordError,
    SessionRenewal, SessionRevocation, SessionScope, SessionScopeAssignment, SessionStore,
    SessionTouchInterval, SessionTouchOutcome, StoreError,
};
use crate::dpop::thumbprint::Sha256Port;
use crate::ports::fixed::FixedRng;
use crate::ports::{Rng, RngError};

pub(super) struct RingSha;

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

pub(crate) const EXPIRY: i64 = 10_000;

/// 期限の試験で使うセッションの作成時刻。
pub(super) const CREATED_AT: i64 = 1_700_000_000_000;

/// 期限からの差（ミリ秒）。負だけが有効。
pub(super) const OFFSETS: [i64; 5] = [-1_000, -1, 0, 1, 1_000];

/// `expiry` の前後の照会で受理された差と、期待した本人の受理でも `Invalid` でもない件数。
pub(super) fn probe(model: &Model, value: &SecretString, expiry: i64) -> (Vec<i64>, usize) {
    probe_each(model, value, expiry, |now_ms| model.keep_active(now_ms))
}

/// [`probe`] の、最後の操作の時刻を進めない形（無操作の期限の境目を見る）。
pub(super) fn probe_idle(model: &Model, value: &SecretString, deadline: i64) -> (Vec<i64>, usize) {
    probe_each(model, value, deadline, |_| {})
}

/// 照会の本体。`before` は各照会の直前に、その照会の時刻で呼ぶ。
fn probe_each(
    model: &Model,
    value: &SecretString,
    deadline: i64,
    before: impl Fn(i64),
) -> (Vec<i64>, usize) {
    let mut accepted = Vec::new();
    let mut unexpected = 0;
    for offset in OFFSETS {
        before(deadline + offset);
        match authenticated_at(model, value, deadline + offset) {
            Ok(principal) if principal == person(1) => accepted.push(offset),
            Err(SessionAuthError::Invalid) => {}
            _ => unexpected += 1,
        }
    }
    (accepted, unexpected)
}

/// 本番の検査（`from_config`）を通した長さ。
pub(crate) fn lifetime_of_ms(millis: u64) -> SessionAbsoluteLifetime {
    let config = AuthConfig::new().with_session_absolute_lifetime(Duration::from_millis(millis));
    SessionAbsoluteLifetime::from_config(&config).expect("within the limit")
}

/// 作成時刻が `at_ms` の行の期限が `EXPIRY` になる長さ。
pub(crate) fn lifetime_until_expiry(at_ms: i64) -> SessionAbsoluteLifetime {
    lifetime_of_ms(u64::try_from(EXPIRY - at_ms).expect("before the expiry"))
}

pub(crate) fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// 行の識別子。値のハッシュの 16 進（値と `SessionId` の関係は未決の仮置き）。
fn row_id(hash: [u8; 32]) -> SessionId {
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    SessionId::new(hex).expect("non-empty")
}

struct Row {
    id: SessionId,
    lineage: Vec<u8>,
    principal: PrincipalId,
    expires_at_ms: i64,
    last_active_at_ms: i64,
    idle_timeout_ms: i64,
    revoked: bool,
    auth_time_ms: Option<i64>,
    scope: Option<SessionScope>,
    handle: Option<SessionHandle>,
}

impl Row {
    fn live(&self, now_ms: i64) -> bool {
        !self.revoked && now_ms < self.expires_at_ms
    }

    /// 無操作の期限内か。認証だけが使う（`SESS-19`）。
    fn within_idle_timeout(&self, now_ms: i64) -> bool {
        self.last_active_at_ms
            .checked_add(self.idle_timeout_ms)
            .is_some_and(|deadline| now_ms < deadline)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Call {
    Authenticate,
    Insert(ChangeKind),
    /// 1 操作の回転。記録の種別を順に持つ。
    Rotate([ChangeKind; 2]),
    /// 引き継ぐ再認証の値の入れ替え。
    Renew([ChangeKind; 1]),
    /// 最後の操作の時刻の更新の呼び出し。
    Touch,
}

const ROTATE: Call = Call::Rotate([ChangeKind::Issuance, ChangeKind::Revocation]);

/// 照会の期限の判定を崩す陰性対照。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ExpiryFlaw {
    /// 期限ちょうどを有効と読む。
    Inclusive,
    /// 期限を見ない。
    Ignored,
}

/// 認証の後・失効の前に操作中の行に起こす変化。
#[derive(Debug, Clone, Copy)]
pub(crate) enum Disturbance {
    Revoked,
    /// 値の入れ替え（`SessionId` が変わる）。
    Replaced,
    /// 絶対期限をこの時刻にする。
    Expired(i64),
    OtherPrincipal,
    Recovery,
    Unassigned,
}

#[derive(Default)]
pub(crate) struct Model {
    rows: Mutex<Vec<Row>>,
    calls: Mutex<Vec<Call>>,
    insert_error: Option<StoreError>,
    rotate_error: Option<StoreError>,
    renew_error: Option<StoreError>,
    /// 通知つきの失効を失敗させる。
    revoke_error: Option<StoreError>,
    /// 失効で残すべき行も含めて同じ本人の全行を失効させる（残るセッションの陰性対照）。
    revokes_whole_principal: bool,
    /// 本人単位の失効が他の本人の行にも及ぶ（陰性対照）。
    reaches_other_principals: bool,
    /// 個別失効が本人を見ない（陰性対照）。
    ignores_owner: bool,
    /// 個別失効が操作中のセッションの条件を見ない（陰性対照）。
    ignores_current: bool,
    /// スコープの照会を失敗させる。
    authentication_error: Option<StoreError>,
    /// 値の入れ替えで行を足す（新しい行を作らないことの陰性対照）。
    adds_row_on_renewal: bool,
    /// 値の入れ替えの後も旧い値を未失効の行として残す（旧い値の拒否の陰性対照）。
    keeps_old_on_renewal: bool,
    /// 失効を無視する（陰性対照）。
    ignores_revocation: bool,
    /// 行の無い提示値を新しい本人の行として採用する（セッション固定の陰性対照）。
    adopts_presented: bool,
    /// 復旧のスコープを通常と読ませる（スコープの検査の陰性対照）。
    reads_recovery_as_standard: bool,
    /// 再認証の記録で復旧のスコープを通常に書き換える（再認証の陰性対照）。
    widens_on_reauthentication: bool,
    /// 照会の期限の判定を崩す（境界の試験の陰性対照）。
    expiry_flaw: Option<ExpiryFlaw>,
    /// 再認証の時刻を期限の起点にし直す（期限が延びないことの陰性対照）。
    restarts_expiry_on_reauth_ms: Option<i64>,
    /// 再認証の記録と値の入れ替えで最後の操作の時刻を進める（操作の定義の陰性対照）。
    touches_on_reauthentication: bool,
}

impl Model {
    pub(crate) fn ignoring_revocation() -> Self {
        Self {
            ignores_revocation: true,
            ..Self::default()
        }
    }

    pub(crate) fn failing_revocation(e: StoreError) -> Self {
        Self {
            revoke_error: Some(e),
            ..Self::default()
        }
    }

    pub(crate) fn revoking_whole_principal() -> Self {
        Self {
            revokes_whole_principal: true,
            ..Self::default()
        }
    }

    pub(crate) fn reaching_other_principals() -> Self {
        Self {
            reaches_other_principals: true,
            ..Self::default()
        }
    }

    pub(crate) fn ignoring_owner() -> Self {
        Self {
            ignores_owner: true,
            ..Self::default()
        }
    }

    /// `value` の行の識別子の写し（試験の読み出し）。
    pub(crate) fn handle_of(&self, value: &SecretString) -> Option<SessionHandle> {
        let id = Self::presented_row(&presented(value));
        let rows = self.rows.lock().unwrap();
        let row = rows.iter().find(|r| r.id.expose() == id.expose());
        row.and_then(|r| r.handle.as_ref()).cloned()
    }

    pub(crate) fn ignoring_current() -> Self {
        Self {
            ignores_current: true,
            ..Self::default()
        }
    }

    /// 認証の後・失効の前に、別の操作が `id` の行を変えた状況を作る。
    pub(crate) fn disturb(&self, id: &SessionId, change: Disturbance) {
        let mut rows = self.rows.lock().unwrap();
        let row = rows
            .iter_mut()
            .find(|r| r.id.expose() == id.expose())
            .expect("row");
        match change {
            Disturbance::Revoked => row.revoked = true,
            Disturbance::Replaced => row.id = row_id([0xAB; 32]),
            Disturbance::Expired(at_ms) => row.expires_at_ms = at_ms,
            Disturbance::OtherPrincipal => row.principal = person(249),
            Disturbance::Recovery => row.scope = Some(SessionScope::RecoveryPasskeyRegistration),
            Disturbance::Unassigned => row.scope = None,
        }
    }

    /// 個別失効の模擬。`current` が同じ本人の有効な通常のセッションのときだけ、本人と識別子が一致する
    /// 未失効の 1 行を失効させ、ほかは一様に拒否する。
    pub(crate) fn end_own_session(
        &self,
        principal: &PrincipalId,
        handle: &SessionHandle,
        current: &SessionId,
        at_ms: i64,
    ) -> Result<OwnSessionRevoked, StoreError> {
        let mut rows = self.rows.lock().unwrap();
        if let Some(e) = self.revoke_error {
            return Err(e);
        }
        if self.ignores_revocation {
            return Ok(OwnSessionRevoked::Other);
        }
        let owns = |r: &Row| r.principal.as_bytes() == principal.as_bytes();
        let current_holds = rows.iter().any(|r| {
            r.id.expose() == current.expose()
                && owns(r)
                && r.live(at_ms)
                && r.scope == Some(SessionScope::Standard)
        });
        if !current_holds && !self.ignores_current {
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        }
        let target = rows
            .iter()
            .position(|r| {
                (owns(r) || self.ignores_owner)
                    && !r.revoked
                    && r.handle.as_ref().is_some_and(|h| h == handle)
            })
            .ok_or(StoreError::Rejected(Rejection::AlreadyConsumed))?;
        for (i, r) in rows.iter_mut().enumerate() {
            if i == target || (self.revokes_whole_principal && owns(r)) {
                r.revoked = true;
            }
        }
        Ok(if rows[target].id.expose() == current.expose() {
            OwnSessionRevoked::Current
        } else {
            OwnSessionRevoked::Other
        })
    }

    pub(crate) fn failing_authentication(e: StoreError) -> Self {
        Self {
            authentication_error: Some(e),
            ..Self::default()
        }
    }

    /// 本人単位の失効の模擬。`keep` は本人の有効な行のときだけ残す。未知の本人は拒否し、何も変えない。
    pub(crate) fn end_other_sessions(
        &self,
        principal: &PrincipalId,
        keep: Option<&SessionId>,
        at_ms: i64,
    ) -> Result<(), StoreError> {
        let mut rows = self.rows.lock().unwrap();
        if let Some(e) = self.revoke_error {
            return Err(e);
        }
        if self.ignores_revocation {
            return Ok(());
        }
        let owns = |r: &Row| r.principal.as_bytes() == principal.as_bytes();
        if !rows.iter().any(owns) {
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        }
        let keep = keep.filter(|k| {
            !self.revokes_whole_principal
                && rows
                    .iter()
                    .any(|r| r.id.expose() == k.expose() && owns(r) && r.live(at_ms))
        });
        for r in rows.iter_mut() {
            let kept = keep.is_some_and(|k| k.expose() == r.id.expose());
            if (owns(r) || self.reaches_other_principals) && !kept {
                r.revoked = true;
            }
        }
        Ok(())
    }

    /// 通知つきの失効の模擬。未知の ID と失効済みは区別せず拒否し、何も変えない。
    pub(crate) fn end_session(&self, id: &SessionId) -> Result<(), StoreError> {
        let mut rows = self.rows.lock().unwrap();
        if let Some(e) = self.revoke_error {
            return Err(e);
        }
        if self.ignores_revocation {
            return Ok(());
        }
        let owner = rows
            .iter()
            .find(|r| r.id.expose() == id.expose() && !r.revoked)
            .map(|r| r.principal.clone())
            .ok_or(StoreError::Rejected(Rejection::AlreadyConsumed))?;
        for r in rows.iter_mut() {
            let same_owner = r.principal.as_bytes() == owner.as_bytes();
            if r.id.expose() == id.expose() || (self.revokes_whole_principal && same_owner) {
                r.revoked = true;
            }
        }
        Ok(())
    }

    pub(super) fn failing_renewal(e: StoreError) -> Self {
        Self {
            renew_error: Some(e),
            ..Self::default()
        }
    }

    pub(super) fn adding_row_on_renewal() -> Self {
        Self {
            adds_row_on_renewal: true,
            ..Self::default()
        }
    }

    pub(crate) fn keeping_old_on_renewal() -> Self {
        Self {
            keeps_old_on_renewal: true,
            ..Self::default()
        }
    }

    pub(crate) fn adopting_presented() -> Self {
        Self {
            adopts_presented: true,
            ..Self::default()
        }
    }

    pub(crate) fn reading_recovery_as_standard() -> Self {
        Self {
            reads_recovery_as_standard: true,
            ..Self::default()
        }
    }

    pub(crate) fn widening_on_reauthentication() -> Self {
        Self {
            widens_on_reauthentication: true,
            ..Self::default()
        }
    }

    pub(super) fn with_expiry_flaw(flaw: ExpiryFlaw) -> Self {
        Self {
            expiry_flaw: Some(flaw),
            ..Self::default()
        }
    }

    pub(super) fn restarting_expiry_on_reauth(lifetime_ms: i64) -> Self {
        Self {
            restarts_expiry_on_reauth_ms: Some(lifetime_ms),
            ..Self::default()
        }
    }

    pub(super) fn touching_on_reauthentication() -> Self {
        Self {
            touches_on_reauthentication: true,
            ..Self::default()
        }
    }

    /// `value` の行の最後の操作の時刻（試験の読み出し）。
    pub(super) fn last_active_of(&self, value: &SecretString) -> i64 {
        let id = Self::presented_row(&presented(value));
        let rows = self.rows.lock().unwrap();
        let row = rows.iter().find(|r| r.id.expose() == id.expose());
        row.expect("row").last_active_at_ms
    }

    /// 照会が行を通すか。どの陰性対照でも失効済みの行は通さない。
    fn answers(&self, r: &Row, now_ms: i64) -> bool {
        match self.expiry_flaw {
            None => r.live(now_ms),
            Some(ExpiryFlaw::Inclusive) => !r.revoked && now_ms <= r.expires_at_ms,
            Some(ExpiryFlaw::Ignored) => !r.revoked,
        }
    }

    /// ほかの陰性対照に失効の無視を重ねる。
    pub(crate) fn also_ignoring_revocation(mut self) -> Self {
        self.ignores_revocation = true;
        self
    }

    fn record(&self, call: Call) {
        self.calls.lock().unwrap().push(call);
    }

    pub(super) fn take_calls(&self) -> Vec<Call> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }

    /// 再認証の 2 操作が書いてよい行か（通常のスコープだけ。変異では復旧も通す）。
    fn reauthenticable(&self, r: &Row) -> bool {
        match r.scope {
            Some(SessionScope::Standard) => true,
            Some(SessionScope::RecoveryPasskeyRegistration) => self.reads_recovery_as_standard,
            None => false,
        }
    }

    /// 通常のスコープを保存済みの行を足す。
    pub(super) fn add_standard(
        &self,
        value: &SecretString,
        principal: u8,
        expires_at_ms: i64,
        revoked: bool,
    ) {
        self.add(value, principal, expires_at_ms, revoked);
        let mut rows = self.rows.lock().unwrap();
        rows.last_mut().expect("added").scope = Some(SessionScope::Standard);
    }

    /// `value` の行の絶対期限（試験の読み出し）。
    pub(super) fn expiry_of(&self, value: &SecretString) -> i64 {
        let id = Self::presented_row(&presented(value));
        let rows = self.rows.lock().unwrap();
        let row = rows.iter().find(|r| r.id.expose() == id.expose());
        row.expect("row").expires_at_ms
    }

    /// 行が持つ無操作の期限の長さ。
    pub(super) fn idle_timeout_of(&self, value: &SecretString) -> i64 {
        let id = Self::presented_row(&presented(value));
        let rows = self.rows.lock().unwrap();
        let row = rows.iter().find(|r| r.id.expose() == id.expose());
        row.expect("row").idle_timeout_ms
    }

    /// 全ての行の最後の操作の時刻を `now_ms` まで進める。
    ///
    /// 絶対期限などを離れた時刻で確かめる試験が、無操作の期限で先に拒否されないようにする（`SESS-19`）。
    pub(crate) fn keep_active(&self, now_ms: i64) {
        for r in self.rows.lock().unwrap().iter_mut() {
            r.last_active_at_ms = r.last_active_at_ms.max(now_ms);
        }
    }

    /// 全ての行の期限を `delta_ms` ずらす（設定の変更を既存の行に当てる保存先の陰性対照）。
    pub(super) fn shift_expiries(&self, delta_ms: i64) {
        for r in self.rows.lock().unwrap().iter_mut() {
            r.expires_at_ms += delta_ms;
        }
    }

    /// 全ての行の無操作の期限の長さを `delta_ms` ずらす（設定の変更を既存の行に当てる保存先の陰性対照）。
    pub(super) fn shift_idle_timeouts(&self, delta_ms: i64) {
        for r in self.rows.lock().unwrap().iter_mut() {
            r.idle_timeout_ms += delta_ms;
        }
    }

    /// 行の系譜 ID（行の順）。行数の確認にも使う。
    pub(super) fn lineages(&self) -> Vec<Vec<u8>> {
        let rows = self.rows.lock().unwrap();
        rows.iter().map(|r| r.lineage.clone()).collect()
    }

    pub(super) fn add(
        &self,
        value: &SecretString,
        principal: u8,
        expires_at_ms: i64,
        revoked: bool,
    ) {
        let hash = session_value_hash(value, &RingSha).expect("non-empty");
        let mut rows = self.rows.lock().unwrap();
        let lineage = vec![200, rows.len() as u8];
        rows.push(Row {
            id: row_id(hash.expose()),
            lineage,
            principal: person(principal),
            expires_at_ms,
            last_active_at_ms: 0,
            idle_timeout_ms: expires_at_ms.max(1),
            revoked,
            auth_time_ms: Some(100),
            scope: None,
            handle: None,
        });
    }
}

impl Model {
    /// 新しい行を足す。重複は拒否し、何も足さない。
    fn push_row(rows: &mut Vec<Row>, row: &SessionRecord) -> Result<(), StoreError> {
        let id = row_id(row.value_hash().expose());
        let lineage = row.lineage().as_bytes().to_vec();
        let handle = row.handle().cloned();
        let same_handle = |r: &Row| match (&r.handle, &handle) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        };
        if rows
            .iter()
            .any(|r| r.id.expose() == id.expose() || r.lineage == lineage || same_handle(r))
        {
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        rows.push(Row {
            id,
            lineage,
            principal: PrincipalId::new(row.principal().as_bytes().to_vec()).unwrap(),
            expires_at_ms: row.expires_at_ms(),
            last_active_at_ms: row.last_active_at_ms(),
            idle_timeout_ms: row.idle_timeout_ms(),
            revoked: false,
            auth_time_ms: row.auth_time_ms(),
            scope: None,
            handle,
        });
        Ok(())
    }

    fn presented_row(presented: &PresentedSession) -> SessionId {
        row_id(
            session_value_hash(presented.secret(), &RingSha)
                .expect("non-empty")
                .expose(),
        )
    }
}

#[cfg(test)]
impl SessionStore for Model {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (row, records) = record.into_parts();
        for r in &records {
            self.record(Call::Insert(r.kind()));
        }
        let result = match self.insert_error {
            Some(e) => Err(e),
            None => Self::push_row(&mut self.rows.lock().unwrap(), &row),
        };
        ready(result)
    }

    // 失効と保存を 1 回のロックの中で行い、失敗なら何も変えない。
    fn rotate_session_with_notice(
        &self,
        presented: &PresentedSession,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (row, records) = record.into_parts();
        let kinds: Vec<ChangeKind> = records.iter().map(|r| r.kind()).collect();
        self.record(Call::Rotate(kinds.try_into().expect("two records")));
        let old = Self::presented_row(presented);
        let mut rows = self.rows.lock().unwrap();
        let result = match self.rotate_error {
            Some(e) => Err(e),
            None => Self::push_row(&mut rows, &row),
        };
        if result.is_ok() && !self.ignores_revocation {
            let now_ms = row.created_at_ms();
            if let Some(r) = rows
                .iter_mut()
                .find(|r| r.id.expose() == old.expose() && r.live(now_ms))
            {
                r.revoked = true;
            }
        }
        if result.is_ok()
            && self.adopts_presented
            && !rows.iter().any(|r| r.id.expose() == old.expose())
        {
            let lineage = vec![201, rows.len() as u8];
            rows.push(Row {
                id: old,
                lineage,
                principal: person(250),
                expires_at_ms: EXPIRY,
                last_active_at_ms: 0,
                idle_timeout_ms: EXPIRY,
                revoked: false,
                auth_time_ms: row.auth_time_ms(),
                scope: None,
                handle: None,
            });
        }
        ready(result)
    }

    // 照合・重複の確認・入れ替えを 1 回のロックの中で行い、失敗なら何も変えない。
    fn renew_session_value(
        &self,
        presented: &PresentedSession,
        renewal: Recorded<SessionRenewal>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (renewal, records) = renewal.into_parts();
        let kinds: Vec<ChangeKind> = records.iter().map(|r| r.kind()).collect();
        self.record(Call::Renew(kinds.try_into().expect("one record")));
        let old = Self::presented_row(presented);
        let new = row_id(renewal.value_hash().expose());
        let mut rows = self.rows.lock().unwrap();
        let duplicate = rows.iter().any(|r| r.id.expose() == new.expose());
        let found = rows.iter().position(|r| {
            r.id.expose() == old.expose() && r.live(renewal.at_ms()) && self.reauthenticable(r)
        });
        let result = match (self.renew_error, found) {
            (Some(e), _) => Err(e),
            (None, None) => Err(StoreError::Rejected(Rejection::Expired)),
            (None, Some(_)) if duplicate => Err(StoreError::Rejected(Rejection::AlreadyRegistered)),
            (None, Some(i)) => {
                let previous = std::mem::replace(&mut rows[i].id, new);
                rows[i].auth_time_ms = rows[i].auth_time_ms.max(Some(renewal.at_ms()));
                if self.touches_on_reauthentication {
                    rows[i].last_active_at_ms = renewal.at_ms();
                }
                if let Some(ms) = self.restarts_expiry_on_reauth_ms {
                    rows[i].expires_at_ms = renewal.at_ms() + ms;
                }
                if self.adds_row_on_renewal {
                    let extra = Row {
                        id: old,
                        lineage: vec![203, rows.len() as u8],
                        principal: rows[i].principal.clone(),
                        expires_at_ms: rows[i].expires_at_ms,
                        last_active_at_ms: rows[i].last_active_at_ms,
                        idle_timeout_ms: rows[i].idle_timeout_ms,
                        revoked: true,
                        auth_time_ms: Some(renewal.at_ms()),
                        scope: None,
                        handle: None,
                    };
                    rows.push(extra);
                }
                if self.keeps_old_on_renewal {
                    let kept = Row {
                        id: previous,
                        lineage: vec![204, rows.len() as u8],
                        principal: rows[i].principal.clone(),
                        expires_at_ms: rows[i].expires_at_ms,
                        last_active_at_ms: rows[i].last_active_at_ms,
                        idle_timeout_ms: rows[i].idle_timeout_ms,
                        revoked: false,
                        auth_time_ms: rows[i].auth_time_ms,
                        scope: rows[i].scope,
                        handle: None,
                    };
                    rows.push(kept);
                }
                Ok(())
            }
        };
        ready(result)
    }

    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        self.record(Call::Authenticate);
        let id = Self::presented_row(presented);
        let found = self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|r| {
                r.id.expose() == id.expose()
                    && self.answers(r, now_ms)
                    && r.within_idle_timeout(now_ms)
            })
            .map(|r| AuthenticatedSession::new(r.id.clone(), r.principal.clone()));
        ready(Ok(found))
    }

    fn touch_session(
        &self,
        _: &SessionId,
        _: i64,
        _: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        self.record(Call::Touch);
        ready(Err(StoreError::Unknown))
    }

    fn revoke_session(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    // 有効な行の `auth_time` だけを大きい方へ進める。値は変えず、期限とスコープは陰性対照の指定時だけ変える。
    fn record_session_reauthentication(
        &self,
        reauthentication: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (a, _) = reauthentication.into_parts();
        let result = match self.rows.lock().unwrap().iter_mut().find(|r| {
            let widened = self.widens_on_reauthentication
                && r.scope == Some(SessionScope::RecoveryPasskeyRegistration);
            r.id.expose() == a.id().expose()
                && r.live(a.at_ms())
                && (widened || self.reauthenticable(r))
        }) {
            Some(r) => {
                r.auth_time_ms = r.auth_time_ms.max(Some(a.at_ms()));
                if self.touches_on_reauthentication {
                    r.last_active_at_ms = a.at_ms();
                }
                if let Some(ms) = self.restarts_expiry_on_reauth_ms {
                    r.expires_at_ms = a.at_ms() + ms;
                }
                if self.widens_on_reauthentication
                    && r.scope == Some(SessionScope::RecoveryPasskeyRegistration)
                {
                    r.scope = Some(SessionScope::Standard);
                }
                Ok(())
            }
            None => Err(StoreError::Rejected(Rejection::Expired)),
        };
        ready(result)
    }

    // 次の 2 操作は `calls` に記録しない（呼び出し列の検査の対象外）。
    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        let found = self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|r| r.id.expose() == id.expose() && r.live(now_ms))
            .map(|r| {
                let scope = match r.scope {
                    Some(SessionScope::RecoveryPasskeyRegistration)
                        if self.reads_recovery_as_standard =>
                    {
                        Some(SessionScope::Standard)
                    }
                    other => other,
                };
                SessionAuthentication::new(r.auth_time_ms, scope)
            });
        ready(match self.authentication_error {
            Some(e) => Err(e),
            None => Ok(found),
        })
    }

    fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (a, _) = assignment.into_parts();
        let result = match self
            .rows
            .lock()
            .unwrap()
            .iter_mut()
            .find(|r| r.id.expose() == a.id().expose() && r.live(a.at_ms()))
        {
            // スコープは 1 回だけ保存する（`AUDB-49`・`LIFE-29`）。
            Some(r) if r.scope.is_some() => Err(StoreError::Rejected(Rejection::AlreadyRegistered)),
            Some(r) => {
                r.scope = Some(a.scope());
                Ok(())
            }
            None => Err(StoreError::Rejected(Rejection::Expired)),
        };
        ready(result)
    }

    fn list_principal_sessions(
        &self,
        principal: &PrincipalId,
        current: Option<&SessionId>,
        now_ms: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        // 模擬の行は作成時刻を持たないため、認証時刻で代える。
        let rows = self.rows.lock().unwrap();
        let listed = rows
            .iter()
            .filter(|r| r.principal.as_bytes() == principal.as_bytes() && r.live(now_ms))
            .map(|r| {
                let at = r.auth_time_ms.unwrap_or_default();
                let is_current = current.is_some_and(|c| c.expose() == r.id.expose());
                let row = PrincipalSessionSummary::new(
                    at,
                    r.auth_time_ms,
                    at,
                    r.expires_at_ms,
                    is_current,
                );
                match &r.handle {
                    Some(handle) => row.with_handle(handle.clone()),
                    None => row,
                }
            })
            .collect();
        ready(Ok(listed))
    }
}

/// 復旧の開始と完了の模擬。復旧セッションの行の発行と使用済み化だけを持つ。
/// コードの消費・passkey・他のセッションの失効・通知は模擬しない（`AUDB-54` の契約テストの範囲）。
#[cfg(test)]
impl RecoveryFlowStore for Model {
    fn start_recovery(
        &self,
        start: Recorded<RecoveryStart>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (start, _) = start.into_parts();
        let mut rows = self.rows.lock().unwrap();
        let lineage = vec![202, rows.len() as u8];
        rows.push(Row {
            id: start.session().clone(),
            lineage,
            principal: PrincipalId::new(start.code().principal().as_bytes().to_vec()).unwrap(),
            expires_at_ms: start.expires_at_ms(),
            last_active_at_ms: start.at_ms(),
            idle_timeout_ms: start.expires_at_ms().saturating_sub(start.at_ms()).max(1),
            revoked: false,
            auth_time_ms: Some(start.at_ms()),
            scope: Some(SessionScope::RecoveryPasskeyRegistration),
            handle: None,
        });
        ready(Ok(()))
    }

    // 使用済みは失効と同じ印で表す（未決。`recovery_flow` の契約の未決の項）。
    fn complete_recovery(
        &self,
        completion: Recorded<RecoveryCompletion>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (c, _) = completion.into_parts();
        let principal = c.credential().principal().as_bytes();
        let result = match self.rows.lock().unwrap().iter_mut().find(|r| {
            r.id.expose() == c.session().expose()
                && r.principal.as_bytes() == principal
                && r.scope == Some(SessionScope::RecoveryPasskeyRegistration)
                && r.live(c.at_ms())
        }) {
            Some(r) => {
                r.revoked = !self.ignores_revocation;
                Ok(())
            }
            None => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        };
        ready(result)
    }
}

/// 復旧コードの秘密部に使う値の seed の始まり。
const CODE_SEED: u64 = 30_000;

/// `value` を復旧セッションの値として開始する。
pub(crate) fn begin_recovery(model: &Model, value: &SecretString, principal: u8, at_ms: i64) {
    let code = PresentedRecoveryCode::new(
        person(principal),
        RecoveryCodeId::new(vec![principal]).expect("code id"),
        foreign_value(CODE_SEED + u64::from(principal)),
    )
    .expect("code");
    let session = Model::presented_row(&presented(value));
    let start = RecoveryStart::new(code, session, EXPIRY, at_ms).expect("start");
    block_on(model.start_recovery(Recorded::new(start, ChangeKind::Issuance))).expect("started");
}

/// `value` の復旧セッションで、本人 `principal` の復旧を完了する。
pub(crate) fn finish_recovery(
    model: &Model,
    value: &SecretString,
    principal: u8,
    at_ms: i64,
) -> Result<(), StoreError> {
    let credential = NewCredential::new(
        person(principal),
        CredentialId::new(vec![principal; 8]).expect("credential id"),
    );
    let code = NewRecoveryCode::new(
        RecoveryCodeId::new(vec![100, principal]).expect("code id"),
        foreign_value(CODE_SEED + 100 + u64::from(principal)),
    )
    .expect("code");
    let session = Model::presented_row(&presented(value));
    let completion =
        RecoveryCompletion::new(session, credential, vec![code], at_ms).expect("completion");
    block_on(model.complete_recovery(Recorded::new(completion, ChangeKind::Revocation)))
}

pub(crate) fn person(n: u8) -> PrincipalId {
    PrincipalId::new(vec![n]).expect("principal id")
}

pub(crate) fn presented(value: &SecretString) -> PresentedSession {
    PresentedSession::new(SecretString::new(value.expose().to_owned())).expect("non-empty")
}

/// 保存先に行を持たない値を作る（未知の値・攻撃者が決めた値の代わり）。
pub(crate) fn foreign_value(seed: u64) -> SecretString {
    let mut issued = super::issue_session_value(&FixedRng::new(seed), &RingSha).expect("issued");
    issued.take_plaintext().expect("plaintext once")
}

pub(crate) struct Request<'a> {
    pub(crate) rng: &'a dyn Rng,
    pub(crate) lineage: u8,
    pub(crate) principal: u8,
    pub(crate) at_ms: i64,
    pub(crate) lifetime: SessionAbsoluteLifetime,
}

pub(crate) fn run(
    model: &Model,
    old: Option<&SecretString>,
    request: Request<'_>,
) -> Result<SecretString, SessionCreateError> {
    run_with(model, old, ActiveAuthentication::Verified, request)
}

/// [`run`] の、鮮度の起点の有無（`active_authentication`）を選べる形。
pub(crate) fn run_with(
    model: &Model,
    old: Option<&SecretString>,
    active_authentication: ActiveAuthentication,
    request: Request<'_>,
) -> Result<SecretString, SessionCreateError> {
    let idle_timeout = AuthConfig::new().session_idle_timeout();
    run_with_idle(model, old, active_authentication, idle_timeout, request)
}

/// [`run_with`] の、無操作の期限の長さ（`idle_timeout`）も選べる形。
pub(super) fn run_with_idle(
    model: &Model,
    old: Option<&SecretString>,
    active_authentication: ActiveAuthentication,
    idle_timeout: Duration,
    request: Request<'_>,
) -> Result<SecretString, SessionCreateError> {
    let old = old.map(presented);
    let login = CompletedLogin {
        lineage: SessionLineageId::new(vec![request.lineage]).expect("lineage"),
        principal: person(request.principal),
        completed_at_ms: request.at_ms,
        now_ms: request.at_ms,
        active_authentication,
        lifetime: request.lifetime,
        idle_timeout,
    };
    block_on(complete_login_session(
        model,
        request.rng,
        &RingSha,
        old.as_ref(),
        login,
    ))
}

/// 本人 1 の完了。`seed` は乱数と系譜 ID を兼ねる。
fn complete(
    model: &Model,
    old: Option<&SecretString>,
    seed: u8,
) -> Result<SecretString, SessionCreateError> {
    run(
        model,
        old,
        Request {
            rng: &FixedRng::new(u64::from(seed)),
            lineage: seed,
            principal: 1,
            at_ms: 100,
            lifetime: lifetime_until_expiry(100),
        },
    )
}

pub(crate) fn authenticated_at(
    model: &Model,
    value: &SecretString,
    now_ms: i64,
) -> Result<PrincipalId, SessionAuthError> {
    let value = presented(value);
    block_on(authenticate_presented_session(model, Some(&value), now_ms))
        .map(|s| s.principal().clone())
}

fn authenticated(model: &Model, value: &SecretString) -> Result<PrincipalId, SessionAuthError> {
    authenticated_at(model, value, 100)
}

/// 認証して得たセッションに通常のスコープを保存する（完了の入口は保存しない）。
pub(crate) fn grant_standard(model: &Model, value: &SecretString, now_ms: i64) {
    let value = presented(value);
    let session =
        block_on(authenticate_presented_session(model, Some(&value), now_ms)).expect("live");
    let assignment = SessionScopeAssignment::standard(session.session().clone(), now_ms);
    block_on(model.assign_session_scope(Recorded::new(assignment, ChangeKind::Issuance)))
        .expect("assigned");
}

/// 本番の入口の引き継ぐ再認証で値を入れ替え、新しい値を返す。`seed` は新しい値の乱数の seed。
pub(crate) fn renew_by_reauthentication(
    model: &Model,
    value: &SecretString,
    seed: u64,
    at_ms: i64,
) -> SecretString {
    model.keep_active(at_ms);
    block_on(reauthenticate_session(
        model,
        &FixedRng::new(seed),
        &RingSha,
        ReauthTrigger::MaxAgeZero,
        &presented(value),
        at_ms,
    ))
    .expect("renewed")
}

/// `value` で認証し、本番の入口で再認証の時刻の記録を試みる。
pub(crate) fn attempt_reauthentication(
    model: &Model,
    value: &SecretString,
    at_ms: i64,
) -> Result<(), SessionReauthError> {
    model.keep_active(at_ms);
    let value = presented(value);
    let session =
        block_on(authenticate_presented_session(model, Some(&value), at_ms)).expect("live");
    block_on(record_passkey_reauthentication(model, &session, at_ms))
}

/// `value` の行の認証時刻とスコープ。
pub(crate) fn authentication_of(
    model: &Model,
    value: &SecretString,
    now_ms: i64,
) -> SessionAuthentication {
    let id = Model::presented_row(&presented(value));
    block_on(model.session_authentication(&id, now_ms))
        .expect("read")
        .expect("live")
}

fn rejected(model: &Model, value: &SecretString) -> bool {
    authenticated(model, value) == Err(SessionAuthError::Invalid)
}

/// 完了を続けて行い、毎回値が新しく、最新の値だけが認証できれば `true`。
fn each_completion_renews(model: &Model) -> bool {
    // seed は系譜 ID も兼ねるので `u8`。
    const ROUNDS: u8 = 100;
    let mut values: Vec<SecretString> = Vec::new();
    for seed in 1..=ROUNDS {
        let new = complete(model, values.last(), seed).expect("completed");
        if values.iter().any(|v| v.expose() == new.expose()) {
            return false;
        }
        values.push(new);
        let (latest, old) = values.split_last().expect("non-empty");
        if authenticated(model, latest) != Ok(person(1)) || !old.iter().all(|v| rejected(model, v))
        {
            return false;
        }
    }
    true
}

// SESS-10: 完了のたびに値が新しくなり、旧い値は認証に成功しない。
#[test]
fn every_completion_renews_the_value_and_ends_the_old_one() {
    assert!(each_completion_renews(&Model::default()), "renewed");
}

// 陰性対照: 失効を無視する保存先では上の検査が違反になる。
#[test]
fn ignored_revocation_is_detected() {
    let model = Model::ignoring_revocation();
    assert!(!each_completion_renews(&model), "must be detected");
}

#[test]
fn completion_without_a_presented_value_revokes_nothing() {
    let model = Model::default();
    let new = complete(&model, None, 1).expect("completed");
    assert!(
        model.take_calls() == [Call::Insert(ChangeKind::Issuance)],
        "insert only"
    );
    assert!(authenticated(&model, &new) == Ok(person(1)), "usable");
}

// SESS-11 の作りの前提: 提示値は新しい値にも行にもならない。
#[test]
fn unusable_presented_values_are_not_adopted() {
    let model = Model::default();
    let unknown = foreign_value(50);
    let expired = foreign_value(51);
    let revoked = foreign_value(52);
    model.add(&expired, 1, 100, false);
    model.add(&revoked, 1, EXPIRY, true);
    for (seed, old) in (1u8..).zip([&unknown, &expired, &revoked]) {
        let new = complete(&model, Some(old), seed).expect("completed");
        assert!(new.expose() != old.expose(), "new value");
        assert!(model.take_calls() == [ROTATE], "one operation");
        assert!(rejected(&model, old), "old value stays unusable");
        model.take_calls();
    }
}

// 復旧の後のログインは、復旧セッションに見立てた行の値を提示した完了で表す。
// AUDB-2: 照会してから失効・保存を分けず、1 操作だけを呼ぶ。
#[test]
fn presented_session_is_rotated_in_one_operation() {
    let model = Model::default();
    let old = foreign_value(60);
    model.add(&old, 1, EXPIRY, false);
    let new = complete(&model, Some(&old), 1).expect("completed");
    assert!(model.take_calls() == [ROTATE], "one operation");
    assert!(rejected(&model, &old), "old value");
    assert!(authenticated(&model, &new) == Ok(person(1)), "new value");
}

// SESS-18: 回転で作る行の期限は今回の完了時刻 + S_max で、旧い行の期限・再認証の時刻を起点にしない。
#[test]
fn rotated_row_expires_from_its_own_creation() {
    // 旧い行の期限が、新しい期限より前と後の両方。
    for old_expiry in [2_000, 50_000_000] {
        let model = Model::default();
        let first = foreign_value(62);
        model.add_standard(&first, 1, old_expiry, false);
        let old = renew_by_reauthentication(&model, &first, 63, 700);
        let new = run(
            &model,
            Some(&old),
            Request {
                rng: &FixedRng::new(1),
                lineage: 1,
                principal: 1,
                at_ms: 1_500,
                lifetime: lifetime_of_ms(3_600_000),
            },
        )
        .expect("completed");
        assert!(model.expiry_of(&new) == 3_601_500, "from this completion");
        assert!(model.expiry_of(&old) == old_expiry, "old row unchanged");
    }
}

#[test]
fn another_principals_presented_session_is_revoked() {
    let model = Model::default();
    let old = foreign_value(61);
    model.add(&old, 2, EXPIRY, false);
    let new = complete(&model, Some(&old), 1).expect("completed");
    assert!(rejected(&model, &old), "old value");
    assert!(
        authenticated(&model, &new) == Ok(person(1)),
        "this principal"
    );
}

#[test]
fn rng_failure_and_expiry_overflow_keep_the_old_session() {
    let model = Model::default();
    let old = foreign_value(64);
    model.add(&old, 1, EXPIRY, false);
    let fixed = FixedRng::new(1);
    let cases: [(&dyn Rng, i64, SessionCreateError); 2] = [
        (
            &FailingRng,
            100,
            SessionCreateError::Random(RngError::Unavailable),
        ),
        (&fixed, i64::MAX, SessionCreateError::ExpiryOverflow),
    ];
    for (rng, at_ms, want) in cases {
        let r = run(
            &model,
            Some(&old),
            Request {
                rng,
                lineage: 1,
                principal: 1,
                at_ms,
                lifetime: lifetime_of_ms(1),
            },
        );
        assert!(r.err() == Some(want), "rejected");
        assert!(model.take_calls().is_empty(), "store untouched");
    }
    assert!(authenticated(&model, &old) == Ok(person(1)), "still valid");
}

#[test]
fn failed_rotation_issues_nothing_and_changes_nothing() {
    for e in [
        StoreError::Unknown,
        StoreError::Retryable,
        StoreError::Rejected(Rejection::AlreadyRegistered),
    ] {
        let model = Model {
            rotate_error: Some(e),
            ..Model::default()
        };
        let old = foreign_value(65);
        model.add(&old, 1, EXPIRY, false);
        let r = complete(&model, Some(&old), 1);
        assert!(r.err() == Some(SessionCreateError::Store(e)), "store error");
        assert!(model.take_calls() == [ROTATE], "no retry and no fallback");
        assert!(authenticated(&model, &old) == Ok(person(1)), "unchanged");
    }
}

#[test]
fn insert_failure_without_a_presented_value_returns_no_value() {
    let model = Model {
        insert_error: Some(StoreError::Unknown),
        ..Model::default()
    };
    let r = complete(&model, None, 1);
    assert!(
        r.err() == Some(SessionCreateError::Store(StoreError::Unknown)),
        "store error"
    );
}

/// 回転と値の入れ替えの操作を持たない保存先（既定の実装）。
pub(super) struct Unsupported(pub(super) Model);

#[cfg(test)]
impl SessionStore for Unsupported {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.insert_session(record)
    }

    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        self.0.authenticate_session(presented, now_ms)
    }

    fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
        interval: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        self.0.touch_session(id, now_ms, interval)
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.revoke_session(revocation)
    }

    fn revoke_sessions_by_connection(
        &self,
        revocation: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.revoke_sessions_by_connection(revocation)
    }

    fn record_session_reauthentication(
        &self,
        reauthentication: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.record_session_reauthentication(reauthentication)
    }

    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        self.0.session_authentication(id, now_ms)
    }

    fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.assign_session_scope(assignment)
    }

    fn list_principal_sessions(
        &self,
        principal: &PrincipalId,
        current: Option<&SessionId>,
        now_ms: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        self.0.list_principal_sessions(principal, current, now_ms)
    }
}

// HOST-23: 回転を実装しない保存先では、提示値のある完了は何も発行せず失敗する。
#[test]
fn a_store_without_rotation_fails_closed() {
    let store = Unsupported(Model::default());
    let old = foreign_value(66);
    store.0.add(&old, 1, EXPIRY, false);
    let old_presented = presented(&old);
    let login = CompletedLogin {
        lineage: SessionLineageId::new(vec![1]).expect("lineage"),
        principal: person(1),
        completed_at_ms: 100,
        now_ms: 100,
        active_authentication: ActiveAuthentication::Verified,
        lifetime: lifetime_until_expiry(100),
        idle_timeout: AuthConfig::new().session_idle_timeout(),
    };
    let r = block_on(complete_login_session(
        &store,
        &FixedRng::new(1),
        &RingSha,
        Some(&old_presented),
        login,
    ));
    assert!(matches!(r, Err(SessionCreateError::Store(_))), "rejected");
    assert!(store.0.take_calls().is_empty(), "nothing written");
    assert!(authenticated(&store.0, &old) == Ok(person(1)), "unchanged");
}

// SESS-29: ログインの完了で作った行に、互いに異なる識別子が付く。
#[test]
fn a_login_row_gets_its_own_handle() {
    let model = Model::default();
    let handle = |n: u64, lineage: u8| {
        let value = rejection_finish(&model, n, lineage);
        let handle = model.handle_of(&value).expect("handle");
        handle.as_str().to_owned()
    };
    assert!(handle(1, 1) != handle(2, 2), "distinct per row");
}

fn rejection_finish(model: &Model, n: u64, lineage: u8) -> SecretString {
    crate::session_value::rejection_tests::finish(model, None, n, lineage, 1)
}

/// 値の分（1 回目）だけ成功し、以後は失敗する乱数。
struct FailsOnSecondDraw(Mutex<usize>);

impl Rng for FailsOnSecondDraw {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        let mut draws = self.0.lock().unwrap();
        *draws += 1;
        if *draws > 1 {
            return Err(RngError::Unavailable);
        }
        FixedRng::new(1).fill(buf)
    }
}

// HOST-2: 識別子の乱数が失敗したら、ストアを呼ばない。
#[test]
fn a_handle_rng_failure_never_calls_the_store() {
    let model = Model::default();
    let login = CompletedLogin {
        lineage: SessionLineageId::new(vec![1]).expect("non-empty"),
        principal: person(1),
        completed_at_ms: 100,
        now_ms: 100,
        active_authentication: ActiveAuthentication::Verified,
        lifetime: lifetime_until_expiry(100),
        idle_timeout: AuthConfig::new().session_idle_timeout(),
    };
    let rng = FailsOnSecondDraw(Mutex::new(0));
    let got = block_on(complete_login_session(&model, &rng, &RingSha, None, login));
    assert!(got.is_err_and(|e| e == SessionCreateError::Random(RngError::Unavailable)));
    assert!(*rng.0.lock().unwrap() == 2, "value, then handle");
    assert!(model.take_calls().is_empty(), "no store call");
}

// SESS-13・IDLK-24: 能動的な認証の有無で `auth_time` の保存が決まり、無いときは作成時刻で埋めない。
// 認証時刻を持つ旧いセッションを提示した入れ替えでも、旧い行の時刻を引き継がない。
#[test]
fn idlk24_the_completion_stores_auth_time_only_for_an_active_authentication() {
    for (active, want) in [
        (ActiveAuthentication::Verified, Some(200)),
        (ActiveAuthentication::Absent, None),
    ] {
        for with_presented in [false, true] {
            let model = Model::default();
            let old = foreign_value(67);
            // 旧い行の認証時刻は 100 で、今回の完了時刻と区別できる。
            model.add(&old, 1, EXPIRY, false);
            let old_presented = presented(&old);
            let login = CompletedLogin {
                lineage: SessionLineageId::new(vec![1]).expect("lineage"),
                principal: person(1),
                completed_at_ms: 200,
                now_ms: 200,
                active_authentication: active,
                lifetime: lifetime_until_expiry(200),
                idle_timeout: AuthConfig::new().session_idle_timeout(),
            };
            let value = block_on(complete_login_session(
                &model,
                &FixedRng::new(1),
                &RingSha,
                with_presented.then_some(&old_presented),
                login,
            ))
            .expect("completed");
            assert_eq!(
                authentication_of(&model, &value, 200).auth_time_ms(),
                want,
                "{active:?} presented={with_presented}"
            );
        }
    }
}

// SESS-18: 作成時刻が現在より後の完了は拒否し、ストアを呼ばず旧いセッションを残す。
#[test]
fn a_completion_created_in_the_future_never_calls_the_store() {
    let model = Model::default();
    let old = foreign_value(68);
    model.add(&old, 1, EXPIRY, false);
    let old_presented = presented(&old);
    let login = CompletedLogin {
        lineage: SessionLineageId::new(vec![1]).expect("lineage"),
        principal: person(1),
        completed_at_ms: 101,
        now_ms: 100,
        active_authentication: ActiveAuthentication::Verified,
        lifetime: lifetime_until_expiry(101),
        idle_timeout: AuthConfig::new().session_idle_timeout(),
    };
    let got = block_on(complete_login_session(
        &model,
        &FixedRng::new(1),
        &RingSha,
        Some(&old_presented),
        login,
    ));
    assert!(got.is_err_and(|e| {
        e == SessionCreateError::InvalidTimes(SessionRecordError::CreatedInFuture)
    }));
    assert!(model.take_calls().is_empty(), "no store call");
    assert!(authenticated(&model, &old) == Ok(person(1)), "unchanged");
}

// SESS-19・SESS-24: 完了の時点の設定の無操作の期限が行に入り、認証はその行の長さで切れる。
#[test]
fn sess_19_the_configured_idle_timeout_is_written_into_the_row() {
    const AT: i64 = 100;
    let idle = Duration::from_secs(30 * 60);
    let config = AuthConfig::new().with_session_idle_timeout(idle);
    let model = Model::default();
    let login = CompletedLogin {
        lineage: SessionLineageId::new(vec![1]).expect("lineage"),
        principal: person(1),
        completed_at_ms: AT,
        now_ms: AT,
        active_authentication: ActiveAuthentication::Verified,
        lifetime: lifetime_of_ms(12 * 60 * 60 * 1_000),
        idle_timeout: config.session_idle_timeout(),
    };
    let rng = FixedRng::new(1);
    let value =
        block_on(complete_login_session(&model, &rng, &RingSha, None, login)).expect("completed");
    assert_eq!(model.idle_timeout_of(&value), 1_800_000);
    assert!(authenticated_at(&model, &value, AT + 1_800_000 - 1) == Ok(person(1)));
    assert!(authenticated_at(&model, &value, AT + 1_800_000) == Err(SessionAuthError::Invalid));
}
