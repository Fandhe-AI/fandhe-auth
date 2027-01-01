//! 登録から削除までの一連（AUDB-45。TASK-606 4/6）を、試験専用の偽の実装で確かめる。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は `AUDB-45` の確定にも組込み先の合格にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    AgentRegistrationRevocation, CredentialAddition, CredentialEnrollment, CredentialId,
    CredentialName, CredentialRevocation, CredentialStore, LeasedOutboxNotice, NewCredential,
    OutboxEntryId, OutboxSenderId, PrincipalHandle, PrincipalId, PrincipalRevocation, Recorded,
    Rejection, RevocationStore, SessionRevocation, SessionScope, StoreError, StoredCredential,
    WebauthnState, WebauthnStateId, WebauthnStateStore,
};
mod credential_session_side;
mod idle_fake;

use credential_session_side::SessionRow;
use fandhe_auth_db_tests::contract::acting_change::{InterleavedOperation, InterleavedOutcome};
use fandhe_auth_db_tests::contract::credential::additional::{
    CredentialInterleavedAddition, additional_cases,
};
use fandhe_auth_db_tests::contract::credential::delete_condition::{
    CredentialInterleavedRevocation, delete_condition_cases,
};
use fandhe_auth_db_tests::contract::credential::deleted_login::deleted_login_cases;
use fandhe_auth_db_tests::contract::credential::lifecycle::{
    CredentialLifecycleSeed, CredentialLifecycleWriteWatch, WatchWindow, lifecycle_cases,
};
use fandhe_auth_db_tests::runner::run_cases;
use idle_fake::{IDLE_FAULTS, Idle};
use std::collections::{HashMap, HashSet};
use std::future::{Future, ready};
use std::num::NonZeroU32;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    /// 名前の変更が契約の外の器にも書く。
    RenameWritesOutside,
    /// 一覧が読み取り専用の窓の中で書き込む。
    ListWrites,
    /// 一覧が未消費の state を消費済みにする。
    ListConsumesState,
    /// 一覧がほかの本人の credential を混ぜる。
    ListMixesPrincipals,
    /// カウンタの更新が本人を照合しない。
    CounterIgnoresPrincipal,
    /// 一覧が失効済みの credential も返す。
    ListKeepsRevoked,
    /// 失効が成功を返すのに印を付けない。
    RevokeDoesNothing,
    /// 失効がその本人の全ての credential に印を付ける。
    RevokeHidesAll,
    /// 追加が操作中のセッションの条件を全部見ない。
    AddIgnoresSession,
    /// 追加が失効の印を見ない。
    AddIgnoresRevoked,
    /// 追加が期限を見ない。
    AddIgnoresExpiry,
    /// 追加がスコープを見ない。
    AddIgnoresScope,
    /// 追加がセッションの本人を照合しない。
    AddIgnoresOwner,
    /// 追加が credential を書いてから拒否する。
    AddWritesThenRefuses,
    /// 追加が登録状態だけ進めてから拒否する。
    AddEnrollsThenRefuses,
    /// 追加が拒否する前に、セッションの持ち主の登録状態を進める。
    AddEnrollsSessionOwnerThenRefuses,
    /// 追加が登録済みの条件を見ない。
    AddIgnoresEnrollment,
    /// 追加が条件より先に ID の重複を見る。
    AddChecksDuplicateFirst,
    /// 追加が ID の一意性を本人ごとにしか見ない。
    AddUniquePerPrincipal,
    /// 追加が条件を読んでから割り込みを挟み、見直さずに書く。
    AddSplitsCheckAndWrite,
    /// 値の入れ替えで `SessionId` が変わらない（正しい実装の別の形）。
    StableIdAcrossRenewal,
    /// 挟んだ追加・削除は何も書かず `Retryable`（正しい実装の別の形）。
    RetryableAfterChange,
    /// [`Fault::RetryableAfterChange`] で `SessionId` を変えない（正しい実装の別の形）。
    StableIdRetryableAfterChange,
    /// 挟んだ追加・削除が、書いてから `Retryable` を返す。
    RetryableAfterWrite,
    /// 挟んだ追加・削除の後は、拒否するべき操作も `Retryable` を返し続ける。
    StaysRetryable,
    /// `SessionId` を変えず、値の入れ替えの後の追加・削除は書かずに成功を返す。
    DropsWriteAfterRenewal,
    /// 削除が操作中のセッションの条件を全部見ない。
    DeleteIgnoresSession,
    /// 削除が失効の印を見ない。
    DeleteIgnoresRevoked,
    /// 削除が期限を見ない。
    DeleteIgnoresExpiry,
    /// 削除がスコープを見ない。
    DeleteIgnoresScope,
    /// 削除がセッションの本人を照合しない。
    DeleteIgnoresOwner,
    /// 削除が認証手段に印を付けてから拒否する。
    DeleteWritesThenRefuses,
    /// 削除が条件を読んでから割り込みを挟み、見直さずに書く。
    DeleteSplitsCheckAndWrite,
    /// 削除どうしは直列で、挟んだ操作に対してだけ確認と書き込みを分ける。
    DeleteSplitsAgainstSession,
    /// 削除の無操作の期限の条件を壊す。
    DeleteIdle(Idle),
    /// 追加の無操作の期限の条件を壊す。
    Idle(Idle),
    /// 無操作の期限だけより先に重複を見る。
    AddChecksDuplicateBeforeIdle,
}

/// 1 回だけ実行を譲る。確認と書き込みを分けた偽の実装で、ほかの削除を割り込ませる。
struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();
    fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            return Poll::Ready(());
        }
        self.0 = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

struct Row {
    principal: Vec<u8>,
    id: Vec<u8>,
    name: Option<CredentialName>,
    count: u32,
}

#[derive(Default)]
struct Inner {
    rows: Vec<Row>,
    revoked: HashSet<Vec<u8>>,
    states: HashMap<Vec<u8>, (bool, WebauthnState)>,
    handles: HashMap<String, Vec<u8>>,
    sessions: Vec<SessionRow>,
    enrollments: HashMap<Vec<u8>, CredentialEnrollment>,
    outside: u64,
    watching: bool,
    /// 値の入れ替えがあった。
    renewed: bool,
    /// [`Fault::StaysRetryable`] で、挟んだ追加があった。
    conflicted: bool,
}

impl Inner {
    /// credential の行を足し、登録状態を登録済みにする。
    fn add_row(&mut self, principal: Vec<u8>, id: Vec<u8>) {
        self.enrollments
            .insert(principal.clone(), CredentialEnrollment::Enrolled);
        self.rows.push(Row {
            principal,
            id,
            name: None,
            count: 0,
        });
    }
}

struct Fake {
    fault: Fault,
    inner: Mutex<Inner>,
}

impl Fake {
    fn new(fault: Fault) -> Self {
        Self {
            fault,
            inner: Mutex::new(Inner::default()),
        }
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().expect("lock")
    }
}

fn rejected(r: Rejection) -> StoreError {
    StoreError::Rejected(r)
}

impl Fake {
    /// 操作中のセッションの条件（本人・未失効・期限内・通常のスコープ。`fault` で外せる）。
    fn session_holds(&self, g: &mut Inner, a: &CredentialAddition) -> bool {
        let fault = self.fault;
        let principal = a.principal().as_bytes();
        let acting = a.acting();
        let idle = match fault {
            Fault::Idle(idle) => idle,
            _ => Idle::Checked,
        };
        fault == Fault::AddIgnoresSession
            || g.sessions.iter_mut().any(|s| {
                s.id.expose() == acting.session().expose()
                    && (fault == Fault::AddIgnoresOwner || s.principal == principal)
                    && (fault == Fault::AddIgnoresRevoked || !s.revoked)
                    && (fault == Fault::AddIgnoresExpiry || acting.at_ms() < s.expires)
                    && (fault == Fault::AddIgnoresScope || s.scope == Some(SessionScope::Standard))
                    && s.idle.admits(idle, acting.at_ms())
            })
    }

    /// 削除の操作中のセッションの条件（`SESS-38`。`fault` で外せる）。
    fn delete_session_holds(&self, g: &mut Inner, c: &CredentialRevocation) -> bool {
        let fault = self.fault;
        let acting = c.acting();
        let idle = match fault {
            Fault::DeleteIdle(idle) => idle,
            _ => Idle::Checked,
        };
        fault == Fault::DeleteIgnoresSession
            || g.sessions.iter_mut().any(|s| {
                s.id.expose() == acting.session().expose()
                    && (fault == Fault::DeleteIgnoresOwner
                        || s.principal == c.principal().as_bytes())
                    && (fault == Fault::DeleteIgnoresRevoked || !s.revoked)
                    && (fault == Fault::DeleteIgnoresExpiry || acting.at_ms() < s.expires)
                    && (fault == Fault::DeleteIgnoresScope
                        || s.scope == Some(SessionScope::Standard))
                    && s.idle.admits(idle, acting.at_ms())
            })
    }

    /// 認証手段に印を付け、残す 1 件を除く本人のセッションを失効させる。
    fn end_credential(&self, g: &mut Inner, c: &CredentialRevocation) -> Result<(), StoreError> {
        let id = c.credential_id().as_bytes();
        let owned = g
            .rows
            .iter()
            .any(|r| r.id == id && r.principal == c.principal().as_bytes());
        if !owned || g.revoked.contains(id) {
            return Err(rejected(Rejection::AlreadyConsumed));
        }
        let ids: Vec<Vec<u8>> = match self.fault {
            Fault::RevokeDoesNothing => Vec::new(),
            Fault::RevokeHidesAll => g
                .rows
                .iter()
                .filter(|r| r.principal == c.principal().as_bytes())
                .map(|r| r.id.clone())
                .collect(),
            _ => vec![id.to_vec()],
        };
        g.revoked.extend(ids);
        let keep = c.keep_session();
        for s in &mut g.sessions {
            if s.principal == c.principal().as_bytes()
                && keep.is_none_or(|k| s.id.expose() != k.expose())
            {
                s.revoked = true;
            }
        }
        Ok(())
    }

    /// `held` があれば、条件を見直さずにその値を使う。
    fn remove_credential(
        &self,
        c: &CredentialRevocation,
        held: Option<bool>,
    ) -> Result<(), StoreError> {
        let mut g = self.lock();
        if !held.unwrap_or_else(|| self.delete_session_holds(&mut g, c)) {
            if self.fault == Fault::DeleteWritesThenRefuses {
                g.revoked.insert(c.credential_id().as_bytes().to_vec());
            }
            if g.conflicted {
                return Err(StoreError::Retryable);
            }
            return Err(rejected(Rejection::AlreadyConsumed));
        }
        if self.fault == Fault::DropsWriteAfterRenewal && g.renewed {
            return Ok(());
        }
        self.end_credential(&mut g, c)
    }

    /// `held` があれば、条件を見直さずにその値を使う。
    fn add_additional(&self, a: &CredentialAddition, held: Option<bool>) -> Result<(), StoreError> {
        let mut g = self.lock();
        let fault = self.fault;
        let id = a.credential_id().as_bytes().to_vec();
        let principal = a.principal().as_bytes().to_vec();
        let acting = a.acting();
        let duplicate = g.rows.iter().any(|r| {
            r.id == id && (fault != Fault::AddUniquePerPrincipal || r.principal == principal)
        });
        let enrolled = fault == Fault::AddIgnoresEnrollment
            || g.enrollments.get(&principal) == Some(&CredentialEnrollment::Enrolled);
        if fault == Fault::AddChecksDuplicateBeforeIdle && duplicate {
            let idle_only = g.sessions.iter_mut().any(|s| {
                s.id.expose() == acting.session().expose()
                    && !s.idle.admits(Idle::Checked, acting.at_ms())
            });
            if idle_only {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
        }
        let session_holds = held.unwrap_or_else(|| self.session_holds(&mut g, a));
        let holds = session_holds && enrolled;
        if fault == Fault::AddChecksDuplicateFirst && duplicate {
            Err(rejected(Rejection::AlreadyRegistered))
        } else if !holds {
            if fault == Fault::AddWritesThenRefuses && !duplicate {
                g.add_row(principal, id);
            } else if fault == Fault::AddEnrollsSessionOwnerThenRefuses {
                let owner = g
                    .sessions
                    .iter()
                    .find(|s| s.id.expose() == acting.session().expose())
                    .map(|s| s.principal.clone());
                if let Some(owner) = owner {
                    g.enrollments.insert(owner, CredentialEnrollment::Enrolled);
                }
            } else if fault == Fault::AddEnrollsThenRefuses {
                g.enrollments
                    .insert(principal, CredentialEnrollment::Enrolled);
            }
            if g.conflicted {
                Err(StoreError::Retryable)
            } else {
                Err(rejected(Rejection::AlreadyConsumed))
            }
        } else if duplicate {
            Err(rejected(Rejection::AlreadyRegistered))
        } else if fault == Fault::DropsWriteAfterRenewal && g.renewed {
            Ok(())
        } else {
            g.add_row(principal, id);
            Ok(())
        }
    }
}

impl CredentialInterleavedAddition for Fake {
    async fn register_additional_credential_with_interleaved_change<'a>(
        &'a self,
        addition: &'a CredentialAddition,
        change: InterleavedOperation<'a>,
    ) -> Result<InterleavedOutcome<()>, StoreError> {
        let held = (self.fault == Fault::AddSplitsCheckAndWrite)
            .then(|| self.session_holds(&mut self.lock(), addition));
        change.await?;
        let outcome = match self.fault {
            Fault::RetryableAfterChange | Fault::StableIdRetryableAfterChange => {
                Err(StoreError::Retryable)
            }
            Fault::StaysRetryable => {
                self.lock().conflicted = true;
                Err(StoreError::Retryable)
            }
            Fault::RetryableAfterWrite => {
                self.add_additional(addition, Some(true))?;
                Err(StoreError::Retryable)
            }
            _ => self.add_additional(addition, held),
        };
        Ok(InterleavedOutcome {
            change_committed_first: true,
            outcome,
        })
    }
}

impl CredentialInterleavedRevocation for Fake {
    async fn revoke_credential_with_interleaved_change<'a>(
        &'a self,
        revocation: Recorded<CredentialRevocation>,
        change: InterleavedOperation<'a>,
    ) -> Result<InterleavedOutcome<()>, StoreError> {
        let (c, _) = revocation.into_parts();
        let splits = matches!(
            self.fault,
            Fault::DeleteSplitsCheckAndWrite | Fault::DeleteSplitsAgainstSession
        );
        let held = splits.then(|| self.delete_session_holds(&mut self.lock(), &c));
        change.await?;
        let outcome = match self.fault {
            Fault::RetryableAfterChange | Fault::StableIdRetryableAfterChange => {
                Err(StoreError::Retryable)
            }
            Fault::StaysRetryable => {
                self.lock().conflicted = true;
                Err(StoreError::Retryable)
            }
            Fault::RetryableAfterWrite => {
                self.remove_credential(&c, Some(true))?;
                Err(StoreError::Retryable)
            }
            _ => self.remove_credential(&c, held),
        };
        Ok(InterleavedOutcome {
            change_committed_first: true,
            outcome,
        })
    }
}

impl CredentialStore for Fake {
    fn register_credential(
        &self,
        c: &NewCredential,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut g = self.lock();
        let id = c.credential_id().as_bytes().to_vec();
        let r = if g.rows.iter().any(|r| r.id == id) {
            Err(rejected(Rejection::AlreadyRegistered))
        } else {
            let principal = c.principal().as_bytes().to_vec();
            g.add_row(principal, id);
            Ok(())
        };
        ready(r)
    }
    fn register_additional_credential(
        &self,
        a: &CredentialAddition,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.add_additional(a, None))
    }
    fn list_credentials(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<StoredCredential>, StoreError>> + Send {
        let mut g = self.lock();
        if self.fault == Fault::ListConsumesState {
            for (consumed, _) in g.states.values_mut() {
                *consumed = true;
            }
        }
        if self.fault == Fault::ListWrites && g.watching {
            g.outside += 1;
        }
        let mix = self.fault == Fault::ListMixesPrincipals;
        let keep = self.fault == Fault::ListKeepsRevoked;
        let out = g
            .rows
            .iter()
            .filter(|r| mix || r.principal == principal.as_bytes())
            .filter(|r| keep || !g.revoked.contains(&r.id))
            .filter_map(|r| {
                Some(StoredCredential::new(
                    CredentialId::new(r.id.clone())?,
                    r.name.clone(),
                    r.count,
                ))
            })
            .collect();
        ready(Ok(out))
    }
    fn update_sign_count(
        &self,
        principal: &PrincipalId,
        credential_id: &CredentialId,
        sign_count: u32,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut g = self.lock();
        let any_owner = self.fault == Fault::CounterIgnoresPrincipal;
        let r = match g.rows.iter_mut().find(|r| {
            r.id == credential_id.as_bytes() && (any_owner || r.principal == principal.as_bytes())
        }) {
            Some(row) if row.count < sign_count => {
                row.count = sign_count;
                Ok(())
            }
            _ => Err(rejected(Rejection::Reused)),
        };
        ready(r)
    }
    fn find_principal_by_handle(
        &self,
        handle: &PrincipalHandle,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        let found = self
            .lock()
            .handles
            .get(handle.as_str())
            .and_then(|p| PrincipalId::new(p.clone()));
        ready(Ok(found))
    }
    fn rename_credential(
        &self,
        principal: &PrincipalId,
        credential_id: &CredentialId,
        name: &CredentialName,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut g = self.lock();
        let writes_outside = self.fault == Fault::RenameWritesOutside;
        let r = match g
            .rows
            .iter_mut()
            .find(|r| r.id == credential_id.as_bytes() && r.principal == principal.as_bytes())
        {
            Some(row) => {
                row.name = Some(name.clone());
                Ok(())
            }
            None => Err(rejected(Rejection::AlreadyConsumed)),
        };
        if r.is_ok() && writes_outside && g.watching {
            g.outside += 1;
        }
        ready(r)
    }
}

impl WebauthnStateStore for Fake {
    fn issue_webauthn_state(
        &self,
        state: &WebauthnState,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let key = state.id().as_bytes().to_vec();
        let copy = WebauthnState::new(
            WebauthnStateId::new(key.clone()).expect("id"),
            state.expires_at_ms(),
            fandhe_auth_core::db_contract::WebauthnStatePayload::new(state.payload().expose())
                .expect("payload"),
        );
        let r = match self.lock().states.insert(key, (false, copy)) {
            None => Ok(()),
            Some(_) => Err(rejected(Rejection::AlreadyRegistered)),
        };
        ready(r)
    }
    fn consume_webauthn_state(
        &self,
        id: &WebauthnStateId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<WebauthnState>, StoreError>> + Send {
        let mut g = self.lock();
        let r = match g.states.get_mut(id.as_bytes()) {
            None => Ok(None),
            Some((true, _)) => Err(rejected(Rejection::AlreadyConsumed)),
            Some((_, s)) if now_ms >= s.expires_at_ms() => Err(rejected(Rejection::Expired)),
            Some((consumed, s)) => {
                *consumed = true;
                Ok(Some(WebauthnState::new(
                    WebauthnStateId::new(s.id().as_bytes().to_vec()).expect("id"),
                    s.expires_at_ms(),
                    fandhe_auth_core::db_contract::WebauthnStatePayload::new(s.payload().expose())
                        .expect("payload"),
                )))
            }
        };
        ready(r)
    }
}

impl RevocationStore for Fake {
    fn revoke_principal_sessions_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::PrincipalSessionsRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
    fn complete_outbox_notice(
        &self,
        _: &OutboxEntryId,
        _: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
    fn revoke_session_with_notice(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
    fn revoke_principal_with_notice(
        &self,
        _: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
    fn revoke_credential_with_notice(
        &self,
        r: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (c, _) = r.into_parts();
        async move {
            let held = (self.fault == Fault::DeleteSplitsCheckAndWrite)
                .then(|| self.delete_session_holds(&mut self.lock(), &c));
            if held.is_some() {
                YieldOnce(false).await;
            }
            self.remove_credential(&c, held)
        }
    }
    fn revoke_agent_registration_with_notice(
        &self,
        _: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

impl CredentialLifecycleSeed for Fake {
    fn seed_principal_handle(
        &self,
        handle: &PrincipalHandle,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.lock()
            .handles
            .insert(handle.as_str().to_owned(), principal.as_bytes().to_vec());
        ready(Ok(()))
    }
}

impl CredentialLifecycleWriteWatch for Fake {
    fn begin_write_watch(
        &self,
        _window: WatchWindow,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut g = self.lock();
        g.watching = true;
        g.outside = 0;
        ready(Ok(()))
    }
    fn writes_outside_contract(&self) -> impl Future<Output = Result<u64, StoreError>> + Send {
        ready(Ok(self.lock().outside))
    }
}

fn run(fault: Fault) -> (usize, usize) {
    let report = block_on(run_cases(
        "fake",
        || Fake::new(fault),
        &lifecycle_cases::<Fake>(),
    ));
    (report.executed(), report.failed())
}

fn run_deleted_login(fault: Fault) -> (usize, usize) {
    let report = block_on(run_cases(
        "fake",
        || Fake::new(fault),
        &deleted_login_cases::<Fake>(),
    ));
    (report.executed(), report.failed())
}

#[test]
fn deleted_credential_is_not_listed() {
    assert_eq!(run_deleted_login(Fault::None), (1, 0));
}

#[test]
fn listing_a_revoked_credential_is_caught() {
    assert_eq!(run_deleted_login(Fault::ListKeepsRevoked), (1, 1));
}

#[test]
fn revocation_without_a_mark_is_caught() {
    assert_eq!(run_deleted_login(Fault::RevokeDoesNothing), (1, 1));
}

#[test]
fn hiding_the_remaining_credential_is_caught() {
    assert_eq!(run_deleted_login(Fault::RevokeHidesAll), (1, 1));
}

#[test]
fn correct_implementation_passes() {
    assert_eq!(run(Fault::None), (1, 0));
}

#[test]
fn write_outside_contract_is_caught() {
    assert_eq!(run(Fault::RenameWritesOutside), (1, 1));
}

#[test]
fn list_consuming_a_state_is_caught() {
    assert_eq!(run(Fault::ListConsumesState), (1, 1));
}

#[test]
fn list_mixing_principals_is_caught() {
    assert_eq!(run(Fault::ListMixesPrincipals), (1, 1));
}

#[test]
fn counter_ignoring_principal_is_caught() {
    assert_eq!(run(Fault::CounterIgnoresPrincipal), (1, 1));
}

#[test]
fn write_in_a_read_only_window_is_caught() {
    assert_eq!(run(Fault::ListWrites), (1, 1));
}

/// 追加の表を 1 件ずつ流し、不合格になったケースの ID を返す。
fn failed_additions(fault: Fault) -> Vec<&'static str> {
    let cases = additional_cases::<Fake>();
    assert_eq!(cases.len(), 8);
    let mut failed = Vec::new();
    for case in cases {
        let id = case.id;
        let report = block_on(run_cases("fake", || Fake::new(fault), &[case]));
        assert_eq!(report.executed(), 1);
        if report.failed() == 1 {
            failed.push(id);
        }
    }
    failed
}

const INVALID: &str = "SESS-38/invalid-session-is-refused";
const HIDES: &str = "SESS-38/refusal-does-not-depend-on-the-id";
const UNIQUE: &str = "AUDB-8/id-of-other-principal-is-refused";
const NOT_ENROLLED: &str = "IDLK-17/not-enrolled-is-refused";
const CUT_REVOKE: &str = "SESS-38/addition-interleaved-revocation";
const CUT_RENEW: &str = "SESS-38/addition-interleaved-renewal";
const IDLE: &str = "SESS-19/addition-acting-idle";

#[test]
fn a_conditional_addition_passes() {
    assert_eq!(failed_additions(Fault::None), Vec::<&str>::new());
}

// 値の入れ替えで `SessionId` が変わらない実装は、不合格にしない。
#[test]
fn an_addition_with_a_stable_session_id_passes() {
    assert_eq!(
        failed_additions(Fault::StableIdAcrossRenewal),
        Vec::<&str>::new()
    );
}

// 挟んだ追加の `Retryable` は、何も反映しなければ、呼び直した普通の追加の結果で判定する。
#[test]
fn a_retryable_interleaved_addition_that_writes_nothing_passes() {
    for fault in [
        Fault::RetryableAfterChange,
        Fault::StableIdRetryableAfterChange,
    ] {
        assert_eq!(failed_additions(fault), Vec::<&str>::new());
    }
}

#[test]
fn a_retryable_that_writes_or_a_success_without_a_write_is_caught() {
    for (fault, want) in [
        (Fault::RetryableAfterWrite, vec![CUT_REVOKE, CUT_RENEW]),
        (Fault::StaysRetryable, vec![CUT_REVOKE, CUT_RENEW]),
        (Fault::DropsWriteAfterRenewal, vec![CUT_RENEW]),
    ] {
        assert_eq!(failed_additions(fault), want);
    }
}

// SESS-38・AUDB-2: 条件を外した実装・拒否で書く実装を、期待したケースだけで落とす。
#[test]
fn an_addition_without_the_condition_is_caught() {
    for (fault, want) in [
        (
            Fault::AddIgnoresSession,
            vec![INVALID, HIDES, CUT_REVOKE, CUT_RENEW, IDLE],
        ),
        (Fault::AddIgnoresRevoked, vec![INVALID, CUT_REVOKE]),
        (Fault::AddIgnoresExpiry, vec![INVALID]),
        (Fault::AddIgnoresScope, vec![INVALID]),
        (Fault::AddIgnoresOwner, vec![INVALID]),
        (
            Fault::AddWritesThenRefuses,
            vec![INVALID, HIDES, NOT_ENROLLED, CUT_REVOKE, CUT_RENEW, IDLE],
        ),
        // 登録状態を進める誤りは、未登録の本人（名乗る側・セッションの持ち主）で見える。
        (Fault::AddEnrollsThenRefuses, vec![INVALID, NOT_ENROLLED]),
        (
            Fault::AddEnrollsSessionOwnerThenRefuses,
            vec![INVALID, NOT_ENROLLED],
        ),
        (Fault::AddIgnoresEnrollment, vec![NOT_ENROLLED]),
        (
            Fault::AddChecksDuplicateFirst,
            vec![HIDES, NOT_ENROLLED, IDLE],
        ),
        // THRT-25: 切れたセッションの重複は、条件の不成立より先に見ない。
        (Fault::AddChecksDuplicateBeforeIdle, vec![IDLE]),
        (Fault::AddUniquePerPrincipal, vec![UNIQUE]),
        // AUDB-2: 分けた実装は、挟むケースだけで落ちる。
        (Fault::AddSplitsCheckAndWrite, vec![CUT_REVOKE, CUT_RENEW]),
    ] {
        assert_eq!(failed_additions(fault), want);
    }
}

// SESS-19: 無操作の期限の条件だけを壊した実装は、そのケースだけで落ちる。
#[test]
fn an_addition_that_breaks_the_idle_condition_is_caught() {
    for idle in IDLE_FAULTS {
        let got = failed_additions(Fault::Idle(idle));
        assert_eq!(got, vec![IDLE], "{idle:?}");
    }
}

fn failed_deletes(fault: Fault) -> Vec<&'static str> {
    let cases = delete_condition_cases::<Fake>();
    assert_eq!(cases.len(), 6);
    let mut failed = Vec::new();
    for case in cases {
        let id = case.id;
        let report = block_on(run_cases("fake", || Fake::new(fault), &[case]));
        assert_eq!(report.executed(), 1);
        if report.failed() == 1 {
            failed.push(id);
        }
    }
    failed
}

// SESS-38・AUDB-2: 削除の条件を見ない・一部だけ見る・拒否して一部を書く・分けた実装が落ちる。
// 挟んだ削除の正しい別の形（SessionId が変わらない・何も書かない `Retryable`）は通る。
#[test]
fn a_delete_that_breaks_the_acting_session_condition_is_caught() {
    const INVALID: &str = "SESS-38/delete-invalid-session-is-refused";
    const IDLE: &str = "SESS-19/delete-acting-idle";
    const AFTER: &str = "SESS-38/delete-after-revoked-by-a-delete";
    const CONCURRENT: &str = "SESS-38/delete-concurrent-sessions";
    const CUT_REVOKE: &str = "SESS-38/delete-interleaved-revocation";
    const CUT_RENEW: &str = "SESS-38/delete-interleaved-renewal";
    for fault in [
        Fault::None,
        Fault::StableIdAcrossRenewal,
        Fault::RetryableAfterChange,
        Fault::StableIdRetryableAfterChange,
    ] {
        assert_eq!(failed_deletes(fault), Vec::<&str>::new());
    }
    for (fault, want) in [
        (
            Fault::DeleteIgnoresSession,
            vec![INVALID, IDLE, AFTER, CONCURRENT, CUT_REVOKE, CUT_RENEW],
        ),
        (
            Fault::DeleteIgnoresRevoked,
            vec![INVALID, AFTER, CONCURRENT, CUT_REVOKE],
        ),
        (Fault::DeleteIgnoresExpiry, vec![INVALID]),
        (Fault::DeleteIgnoresScope, vec![INVALID]),
        (Fault::DeleteIgnoresOwner, vec![INVALID]),
        (
            Fault::DeleteWritesThenRefuses,
            vec![INVALID, IDLE, AFTER, CONCURRENT, CUT_REVOKE, CUT_RENEW],
        ),
        (
            Fault::DeleteSplitsCheckAndWrite,
            vec![CONCURRENT, CUT_REVOKE, CUT_RENEW],
        ),
        // 同時の削除では見えない分割は、挟むケースだけが落とす。
        (
            Fault::DeleteSplitsAgainstSession,
            vec![CUT_REVOKE, CUT_RENEW],
        ),
        (Fault::RetryableAfterWrite, vec![CUT_REVOKE, CUT_RENEW]),
        (Fault::StaysRetryable, vec![CUT_REVOKE, CUT_RENEW]),
        (Fault::DropsWriteAfterRenewal, vec![CUT_RENEW]),
    ] {
        assert_eq!(failed_deletes(fault), want);
    }
    for idle in IDLE_FAULTS {
        assert_eq!(
            failed_deletes(Fault::DeleteIdle(idle)),
            vec![IDLE],
            "{idle:?}"
        );
    }
}

/// credential の全ての表を入口で流す（TASK-718 2/10）。
#[test]
fn the_suite_entry_passes() {
    block_on(fandhe_auth_db_tests::suite::credential("fake", || {
        Fake::new(Fault::None)
    }));
}
