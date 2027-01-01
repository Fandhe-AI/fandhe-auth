//! 復旧の開始の入口の試験（`LIFE-20`・`LIFE-23`・`LIFE-62`・`THRT-25`）。
//!
//! 保存先・前段の制限・時計は〔モック〕で、充足や確定の根拠にしない（`ACPT-7`）。失敗の表示に値を出さない（`SECR-23`）。
//! コードの使用済み化と発行が 1 操作であることはここでは示さず、保存先の契約テストが持つ。

use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

use super::super::{
    CONFIRMATION_MAX_REMAINING_MS, RecoveryEntryError, RecoveryStartPorts, start_recovery_by_handle,
};
use super::*;
use crate::attempt_gate::AttemptGate;
use crate::db_contract::{
    CredentialAddition, CredentialId, CredentialName, CredentialStore, NewCredential,
    PrincipalHandle, SessionScope, SessionStore, StoredCredential,
};
use crate::ports::fixed::{FixedClock, ScriptedRng};
use crate::ports::{Clock, RngError};
use crate::session_value::completion_tests::{Model, RingSha, foreign_value, person, presented};
use crate::session_value::{SessionAuthError, authenticate_presented_session};

const TTL: i64 = RECOVERY_SESSION_MAX_TTL_MS;

/// ハンドル `user-n` を本人 `n` に引く保存先。ハンドルの照会のほかは使わない。
#[derive(Default)]
struct Directory {
    lookups: AtomicUsize,
    fails: Option<StoreError>,
}

#[cfg(test)]
impl CredentialStore for Directory {
    async fn find_principal_by_handle(
        &self,
        handle: &PrincipalHandle,
    ) -> Result<Option<PrincipalId>, StoreError> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        if let Some(e) = self.fails {
            return Err(e);
        }
        Ok((1..=2)
            .find(|n| handle.as_str() == format!("user-{n}"))
            .map(who))
    }

    async fn register_credential(&self, _: &NewCredential) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn register_additional_credential(
        &self,
        _: &CredentialAddition,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn list_credentials(&self, _: &PrincipalId) -> Result<Vec<StoredCredential>, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn update_sign_count(
        &self,
        _: &PrincipalId,
        _: &CredentialId,
        _: u32,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn rename_credential(
        &self,
        _: &PrincipalId,
        _: &CredentialId,
        _: &CredentialName,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
}

/// コードの保存先とセッションの保存先を 1 つの開始の操作にまとめる。
#[derive(Default)]
struct EntryStore {
    redeem: RedeemModelStore,
    sessions: Model,
    /// 陰性対照: 消費の結果を待たずにセッションの行を書く。
    split: bool,
}

#[cfg(test)]
impl RecoveryFlowStore for EntryStore {
    async fn start_recovery(&self, start: Recorded<RecoveryStart>) -> Result<(), StoreError> {
        let (start, _) = start.into_parts();
        // セッションの行に使う分だけを写す。コードは行に使わない。
        let unused = PresentedRecoveryCode::new(
            start.code().principal().clone(),
            RecoveryCodeId::new(vec![1]).expect("id"),
            foreign_value(9_999),
        )
        .expect("code");
        let row = RecoveryStart::new(
            unused,
            start.session().clone(),
            start.expires_at_ms(),
            start.at_ms(),
        )
        .expect("row");
        let row = Recorded::new(row, ChangeKind::Issuance);
        if self.split {
            self.sessions.start_recovery(row).await?;
            return self
                .redeem
                .start_recovery(Recorded::new(start, ChangeKind::Revocation))
                .await;
        }
        self.redeem
            .start_recovery(Recorded::new(start, ChangeKind::Revocation))
            .await?;
        self.sessions.start_recovery(row).await
    }

    async fn complete_recovery(&self, _: Recorded<RecoveryCompletion>) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
}

/// 試験が進める時計。
struct StepClock(AtomicI64);

impl Clock for StepClock {
    fn now(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// 許可を返すときに時計を `to` まで進める口（段 1 の間に時間が経つ形）。
struct SlowGate<'a> {
    clock: &'a StepClock,
    to: i64,
}

impl AttemptGate for SlowGate<'_> {
    fn admit(
        &self,
        _: AttemptKind,
        _: Option<&PrincipalId>,
    ) -> impl Future<Output = AttemptDecision> + Send {
        self.clock.0.store(self.to, Ordering::SeqCst);
        std::future::ready(AttemptDecision::Allow)
    }
}

struct World {
    gate: FakeAttemptGate,
    directory: Directory,
    store: EntryStore,
    clock: FixedClock,
    rng: FixedRng,
    codes: Vec<SecretString>,
}

type Ports<'a, G> = RecoveryStartPorts<'a, G, Directory, RedeemModelStore, EntryStore>;

/// 本人 1 の 8 本を置いた状態。
fn world() -> World {
    world_with(EntryStore::default())
}

fn world_with(store: EntryStore) -> World {
    let codes = issue(&store.redeem, 1);
    World {
        gate: allow(),
        directory: Directory::default(),
        store,
        clock: FixedClock::new(NOW),
        rng: FixedRng::new(9_000),
        codes,
    }
}

impl World {
    fn ports(&self) -> Ports<'_, FakeAttemptGate> {
        self.ports_with(&self.gate)
    }

    fn ports_with<'a, G: AttemptGate>(&'a self, gate: &'a G) -> Ports<'a, G> {
        RecoveryStartPorts {
            gate,
            principals: &self.directory,
            codes: &self.store.redeem,
            flow: &self.store,
            clock: &self.clock,
            rng: &self.rng,
            sha: &RingSha,
        }
    }

    /// （使用済みのコード, 復旧セッション, 開始の呼び出し）の数。
    fn tally(&self) -> (usize, usize, usize) {
        (
            self.store.redeem.used(),
            self.store.sessions.lineages().len(),
            self.store.redeem.counts().1,
        )
    }
}

fn start<G: AttemptGate>(
    ports: Ports<'_, G>,
    handle: Option<&str>,
    code: &SecretString,
    confirmation: RecoveryConfirmationAccepted,
) -> Result<SecretString, RecoveryEntryError> {
    let handle = handle.and_then(PrincipalHandle::new);
    block_on(start_recovery_by_handle(
        ports,
        handle.as_ref(),
        code,
        request(1),
        confirmation,
    ))
}

/// 本人 1 のハンドル・1 本目のコード・本人 1 の印で始める。
fn start_own(world: &World) -> Result<SecretString, RecoveryEntryError> {
    start(
        world.ports(),
        Some("user-1"),
        &world.codes[0],
        confirmation(1, 1),
    )
}

fn refused_entry() -> Option<RecoveryEntryError> {
    Some(RecoveryEntryError::Refused(UniformFailure::new()))
}

fn authenticate(
    world: &World,
    value: &SecretString,
    now_ms: i64,
) -> Result<(PrincipalId, Option<SessionScope>), SessionAuthError> {
    let model = &world.store.sessions;
    let found = block_on(authenticate_presented_session(
        model,
        Some(&presented(value)),
        now_ms,
    ))?;
    let scope = block_on(model.session_authentication(found.session(), now_ms))
        .expect("store")
        .and_then(|a| a.scope());
    Ok((found.principal().clone(), scope))
}

// LIFE-23・LIFE-62: 返した値で本人の復旧セッションとして認証でき、コードは 1 本だけ使用済み。
#[test]
fn a_handle_and_a_code_start_a_recovery_session() {
    let world = world();
    let value = start_own(&world).expect("started");
    let got = authenticate(&world, &value, NOW);
    assert!(got == Ok((person(1), Some(SessionScope::RecoveryPasskeyRegistration))));
    assert!(world.tally() == (1, 1, 1));
    assert!(world.store.redeem.counts() == (1, 1, 0));
}

// LIFE-17・D-2026-12-31-3: 有効時間は 15 分で、1 ms 前は有効、ちょうどは無効。
#[test]
fn the_session_lives_for_fifteen_minutes() {
    let world = world();
    let value = start_own(&world).expect("started");
    assert!(authenticate(&world, &value, NOW + TTL - 1).is_ok());
    assert!(authenticate(&world, &value, NOW + TTL) == Err(SessionAuthError::Invalid));
}

// LIFE-62: 使えないコードでは開始せず、この要求で減るコードは無い。
#[test]
fn a_wrong_code_starts_nothing() {
    let world = world();
    let other = issue(&world.store.redeem, 2);
    let (_, unissued) = generate_recovery_codes(&FixedRng::new(500))
        .expect("generated")
        .into_parts();
    let unissued = unissued.into_plaintexts();
    {
        let mut s = world.store.redeem.state.lock().unwrap();
        s.rows[1].used = true;
        s.rows[2].revoked = true;
    }
    let malformed = SecretString::new("not-a-code");
    for code in [
        &malformed,
        &unissued[0],
        &world.codes[1],
        &world.codes[2],
        &other[0],
    ] {
        let got = start(world.ports(), Some("user-1"), code, confirmation(1, 1));
        assert!(got.err() == refused_entry());
    }
    assert!(world.tally() == (1, 0, 0));
}

// LIFE-62・LIFE-63: 確認の印が合わなければ開始せず、同じコードは正しい印で後から使える。
#[test]
fn a_wrong_confirmation_starts_nothing() {
    let world = world();
    let marks = [
        confirmation(2, 1),
        confirmation(1, 2),
        RecoveryConfirmationAccepted {
            expires_at_ms: NOW,
            ..confirmation(1, 1)
        },
        RecoveryConfirmationAccepted {
            expires_at_ms: NOW + CONFIRMATION_MAX_REMAINING_MS + 1,
            ..confirmation(1, 1)
        },
    ];
    for mark in marks {
        let got = start(world.ports(), Some("user-1"), &world.codes[0], mark);
        assert!(got.err() == refused_entry());
    }
    assert!(world.tally() == (0, 0, 0));
    assert!(start_own(&world).is_ok());
    assert!(world.tally() == (1, 1, 1));
}

// THRT-25: 登録済み・未登録・空のハンドルの拒否は同じ値で、照会と前段への問いの回数も変わらない。
#[test]
fn refusals_do_not_depend_on_the_handle() {
    // （ハンドル, 正しいコードを出すか, ハンドルの照会の回数）
    for (handle, right_code, handle_lookups) in [
        (Some("user-1"), false, 1),
        (Some("nobody"), true, 1),
        (Some(""), true, 0),
        (None, true, 0),
    ] {
        let world = world();
        let (_, unissued) = generate_recovery_codes(&FixedRng::new(500))
            .expect("generated")
            .into_parts();
        let unissued = unissued.into_plaintexts();
        let code = if right_code {
            &world.codes[0]
        } else {
            &unissued[0]
        };
        let got = start(world.ports(), handle, code, confirmation(1, 1));
        assert!(got.err() == refused_entry());
        assert!(world.directory.lookups.load(Ordering::SeqCst) == handle_lookups);
        assert!(world.store.redeem.counts() == (1, 0, 0));
        assert!(world.gate.calls() == 1);
    }
}

// HOST-26: 前段への問いは 1 回の要求で 1 回で、拒否ならコードを照会せず開始しない。
#[test]
fn a_denied_attempt_looks_up_no_code() {
    let mut world = world();
    world.gate = FakeAttemptGate::always(Injected::Respond(AttemptDecision::Deny));
    assert!(start_own(&world).err() == Some(RecoveryEntryError::NotAdmitted));
    assert!(world.gate.calls() == 1);
    assert!(world.store.redeem.counts() == (0, 0, 0));
    assert!(world.tally() == (0, 0, 0));

    world.gate = allow();
    assert!(start_own(&world).is_ok());
    assert!(world.gate.requests() == [(AttemptKind::RecoveryCode, Some(who(1)))]);
}

// HOST-2: 乱数の失敗は入力の正誤によらず同じで、保存先も前段の口も呼ばない。
#[test]
fn a_random_failure_touches_nothing() {
    let world = world();
    let down = ScriptedRng::new(&[]);
    let malformed = SecretString::new("not-a-code");
    for (handle, code) in [("user-1", &world.codes[0]), ("nobody", &malformed)] {
        let mut ports = world.ports();
        ports.rng = &down;
        let got = start(ports, Some(handle), code, confirmation(1, 1));
        assert!(got.err() == Some(RecoveryEntryError::Random(RngError::Unavailable)));
    }
    assert!(world.directory.lookups.load(Ordering::SeqCst) == 0);
    assert!(world.gate.calls() == 0);
    assert!(world.store.redeem.counts() == (0, 0, 0));
}

// AUDB-28: 照会の失敗は拒否に畳まず、開始しない。
#[test]
fn a_failed_lookup_starts_nothing() {
    for error in [StoreError::Retryable, StoreError::Unknown] {
        let mut by_handle = world();
        by_handle.directory.fails = Some(error);
        let by_code = world_with(EntryStore {
            redeem: RedeemModelStore {
                lookup_fails: Some(error),
                ..RedeemModelStore::default()
            },
            ..EntryStore::default()
        });
        for world in [by_handle, by_code] {
            assert!(start_own(&world).err() == Some(RecoveryEntryError::Lookup(error)));
            assert!(world.tally() == (0, 0, 0));
        }
    }
}

// AUDB-28・AUDB-30: 開始の失敗と成否不明では値を返さず、開始は 1 回だけ。
#[test]
fn a_failed_start_returns_no_value() {
    for error in [StoreError::Retryable, StoreError::Unknown] {
        let world = world_with(EntryStore {
            redeem: RedeemModelStore {
                start_fails: Some(error),
                ..RedeemModelStore::default()
            },
            ..EntryStore::default()
        });
        assert!(start_own(&world).err() == Some(RecoveryEntryError::Start(error)));
        assert!(world.tally() == (0, 0, 1));
    }
}

// AUDB-16: 段 1 の間に確認の印が切れたら開始しない。切れる前なら、読み直した時刻から 15 分になる。
#[test]
fn the_time_is_read_again_before_the_start() {
    for (later, accepted) in [(CONFIRM_EXPIRY - 1, true), (CONFIRM_EXPIRY, false)] {
        let world = world();
        let clock = StepClock(AtomicI64::new(NOW));
        let gate = SlowGate {
            clock: &clock,
            to: later,
        };
        let mut ports = world.ports_with(&gate);
        ports.clock = &clock;
        let got = start(ports, Some("user-1"), &world.codes[0], confirmation(1, 1));
        match got {
            Ok(value) => {
                assert!(accepted);
                assert!(authenticate(&world, &value, later + TTL - 1).is_ok());
                assert!(authenticate(&world, &value, later + TTL).is_err());
            }
            Err(e) => {
                assert!(!accepted && Some(e) == refused_entry());
                assert!(world.tally() == (0, 0, 0));
            }
        }
    }
}

// AUDB-16: 期限を表せない時刻では開始しない。
#[test]
fn an_overflowing_time_starts_nothing() {
    let world = world();
    let clock = FixedClock::new(i64::MAX - 1);
    let mut ports = world.ports();
    ports.clock = &clock;
    let mark = RecoveryConfirmationAccepted {
        expires_at_ms: i64::MAX,
        ..confirmation(1, 1)
    };
    let got = start(ports, Some("user-1"), &world.codes[0], mark);
    assert!(got.err() == Some(RecoveryEntryError::InvalidExpiry));
    assert!(world.tally() == (0, 0, 0));
}

// LIFE-24: 同じコードで始められるのは 1 回だけ。
#[test]
fn a_code_starts_only_once() {
    let world = world();
    assert!(start_own(&world).is_ok());
    assert!(start_own(&world).err() == refused_entry());
    assert!(world.tally() == (1, 1, 1));
}

// SECR-23: `Debug` は値・理由・列挙子名を出さない固定の文字列。
#[test]
fn the_entry_error_debug_is_fixed() {
    for error in [
        RecoveryEntryError::NotAdmitted,
        RecoveryEntryError::Refused(UniformFailure::new()),
        RecoveryEntryError::Lookup(StoreError::Unknown),
        RecoveryEntryError::Random(RngError::Unavailable),
        RecoveryEntryError::InvalidExpiry,
        RecoveryEntryError::Start(StoreError::Unknown),
    ] {
        assert!(format!("{error:?}") == "RecoveryEntryError(..)");
    }
}

// AUDB-6: 消費と発行を分けた保存先では、上の集計が使用済みとセッションの数の食い違いを報告する。
#[test]
fn the_tally_reports_a_split_store() {
    let world = world_with(EntryStore {
        redeem: RedeemModelStore {
            start_fails: Some(StoreError::Unknown),
            ..RedeemModelStore::default()
        },
        split: true,
        ..EntryStore::default()
    });
    assert!(start_own(&world).is_err());
    let (used, sessions, _) = world.tally();
    assert!(used == 0 && sessions == 1);
}

// AUDB-6: 持ち主を見ない保存先では、上の集計が別の本人のコードの受理を報告する。
#[test]
fn the_tally_reports_a_store_that_ignores_the_owner() {
    let world = world_with(EntryStore {
        redeem: RedeemModelStore {
            owner_ignored_for: Some(who(2)),
            ..RedeemModelStore::default()
        },
        ..EntryStore::default()
    });
    let got = start(
        world.ports(),
        Some("user-2"),
        &world.codes[0],
        confirmation(2, 1),
    );
    assert!(got.is_ok());
    assert!(used_and_sessions_of(&world.store.redeem, 1) == (1, 0));
}
