//! 停止・再開の入口を、別プロセスの保存先につなぐ試験の子（`LIFE-49`・`AUDB-68`・`HOST-14`）。
//!
//! 役割: 本物の `suspend_principal_with_session`・`resume_principal_with_session` を呼び、契約の操作を
//! stdin / stdout の行で親へ転送する。親は `crates/adapter-pg/tests/principal_state_entry_pg.rs`。認可と監査は〔モック〕。
//! 入口を crate の外へ出さず、core から adapter-pg への依存も足さないためにプロセスで分ける（`LIB-2`・`LIB-4`）。
//! セッションの値はプロセスの間で渡さない。子は実行時の代わりの値を使い、親が本物に置き換える（`SECR-23`）。

use std::collections::hash_map::RandomState;
use std::future::{Future, ready};
use std::hash::{BuildHasher, Hasher};
use std::io::{BufRead, Write};
use std::num::NonZeroU32;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use fandhe_auth_secret::SecretString;

use super::{ALLOW, FixedClock};
use crate::auth_event_sink::fake::{FakeAuthEventSink, Injected as SinkInjected};
use crate::db_contract::{
    AuthenticatedSession, ChangeKind, ChangeRecord, LedgerApplicationStore, LedgerApplyError,
    LedgerEntryKind, LedgerGapSettlement, LedgerHead, LedgerId, LedgerIdRegistration, LedgerPage,
    LedgerReapplyBatch, LedgerReapplyReport, LedgerReceipt, LedgerRecord, LedgerSeq,
    LedgerSeqMatch, LedgerTarget, LedgerTip, LedgerWriterId, NewLedgerEntry, PresentedSession,
    PrincipalId, PrincipalResumption, PrincipalSessionSummary, PrincipalState,
    PrincipalStateSnapshot, PrincipalStateStore, PrincipalSuspension, Recorded, Rejection,
    SessionAuthentication, SessionId, SessionOriginRevocation, SessionReauthentication,
    SessionRevocation, SessionScope, SessionScopeAssignment, SessionStore, SessionTouchInterval,
    SessionTouchOutcome, StoreError, TombstoneLedger,
};
use crate::host_authorizer::audit::AdminAuditDeps;
use crate::host_authorizer::fake::FakeHostAuthorizer;
use crate::principal_state_change::{
    PrincipalStateChangeError, PrincipalStateChangeRequest, PrincipalStateDeps,
    resume_principal_with_session, suspend_principal_with_session,
};
use crate::reauth_gate::ReauthGateRefusal;
use crate::session_value::completion_tests::block_on;

/// 行の印。libtest の出力と同じ行に混ざっても、親はここから後ろを読む。
const MARK: &str = "@principal-state-bridge ";
/// 操作の時刻（試験の値。親はここから送られた値を使う）。
const NOW: i64 = 1_000;
const WINDOW_MS: u64 = 1_000;
/// 親の行を待つ上限（試験の値で要件の値ではない）。
const LINE_WAIT: Duration = Duration::from_secs(300);

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 欄の復号。空でない偶数桁の 16 進だけを読む。
fn unhex(text: &str) -> Option<Vec<u8>> {
    let valid = !text.is_empty()
        && text.len().is_multiple_of(2)
        && text.bytes().all(|b| b.is_ascii_hexdigit());
    if !valid {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

fn ledger_id(text: &str) -> Option<LedgerId> {
    unhex(text)?.try_into().ok().map(LedgerId::new)
}

fn seq(text: &str) -> Option<LedgerSeq> {
    LedgerSeq::new(text.parse().ok()?)
}

fn principal_id(text: &str) -> Option<PrincipalId> {
    PrincipalId::new(unhex(text)?)
}

/// `-` を値なしとして読む。知らない形は外側の `None`。
fn optional<T>(text: &str, read: impl Fn(&str) -> Option<T>) -> Option<Option<T>> {
    match text {
        "-" => Some(None),
        other => read(other).map(Some),
    }
}

/// 親の応答。`Ok(None)` は `none`。知らない形は `None`（成功や「行なし」に丸めない。`AUDB-28`）。
fn parse_reply(line: &str) -> Option<Result<Option<Vec<&str>>, StoreError>> {
    let mut words = line.split(' ');
    let error = match words.next()? {
        "ok" => return Some(Ok(Some(words.collect()))),
        "none" => return words.next().is_none().then_some(Ok(None)),
        "rej" => StoreError::Rejected(match words.next()? {
            "mismatch" => Rejection::StateMismatch,
            "consumed" => Rejection::AlreadyConsumed,
            _ => return None,
        }),
        "retryable" => StoreError::Retryable,
        "unknown" => StoreError::Unknown,
        _ => return None,
    };
    words.next().is_none().then_some(Err(error))
}

fn kind_word(kind: ChangeKind) -> Option<&'static str> {
    match kind {
        ChangeKind::Suspension => Some("suspension"),
        ChangeKind::Resumption => Some("resumption"),
        ChangeKind::Revocation => Some("revocation"),
        _ => None,
    }
}

fn entry_word(kind: LedgerEntryKind) -> Option<&'static str> {
    match kind {
        LedgerEntryKind::PrincipalSuspension => Some("suspension"),
        LedgerEntryKind::PrincipalReactivation => Some("reactivation"),
        _ => None,
    }
}

/// 親へ転送する store。呼び出しは逐次で、応答は次の 1 行。
struct Bridge {
    /// 提示と保存の入力のセッションにする代わりの値。
    stand_in: SecretString,
    /// 通信の失敗か想定外の呼び出しがあった。
    broken: AtomicBool,
    /// stdin の行。読み取りは別のスレッドで、待ちに上限を付ける。
    lines: Mutex<Receiver<String>>,
}

impl Bridge {
    fn new() -> Self {
        let value = RandomState::new().build_hasher().finish();
        let (tx, lines) = channel();
        std::thread::spawn(move || {
            for line in std::io::stdin().lock().lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            stand_in: SecretString::new(format!("stand-in-{value:016x}")),
            broken: AtomicBool::new(false),
            lines: Mutex::new(lines),
        }
    }

    fn fail(&self) -> StoreError {
        self.broken.store(true, Ordering::SeqCst);
        StoreError::Unknown
    }

    fn send(&self, line: &str) {
        let mut out = std::io::stdout().lock();
        if writeln!(out, "\n{MARK}{line}")
            .and_then(|()| out.flush())
            .is_err()
        {
            self.fail();
        }
    }

    fn receive(&self) -> Option<String> {
        // EOF は切断ですぐ `None`。行が来なければ上限で `None`。
        self.lines.lock().ok()?.recv_timeout(LINE_WAIT).ok()
    }

    /// 1 回の転送。`read` が読めない応答は失敗にする。
    fn call<T>(
        &self,
        request: &str,
        read: impl FnOnce(Option<Vec<&str>>) -> Option<T>,
    ) -> Result<T, StoreError> {
        self.send(request);
        let Some(line) = self.receive() else {
            return Err(self.fail());
        };
        match parse_reply(&line) {
            Some(Ok(fields)) => read(fields).ok_or_else(|| self.fail()),
            Some(Err(e)) => Err(e),
            None => Err(self.fail()),
        }
    }

    fn session_id(&self) -> Option<SessionId> {
        SessionId::new(self.stand_in.expose())
    }

    /// 停止・再開の入力を 1 行にして送る。
    fn change(
        &self,
        op: &str,
        principal: &PrincipalId,
        version: Option<LedgerSeq>,
        acting: &crate::db_contract::ActingSessionCondition,
        record: Option<&LedgerRecord>,
        records: &[ChangeRecord],
    ) -> Result<(), StoreError> {
        if acting.session().expose() != self.stand_in.expose() {
            return Err(self.fail());
        }
        let Some(record) = record else {
            return Err(self.fail());
        };
        let kinds: Option<Vec<_>> = records.iter().map(|r| kind_word(r.kind())).collect();
        let (Some(kinds), Some(entry), LedgerTarget::Principal(target)) =
            (kinds, entry_word(record.kind()), record.target())
        else {
            return Err(self.fail());
        };
        let version = version.map_or_else(|| "-".to_owned(), |v| v.get().to_string());
        let request = format!(
            "{op} {} {version} {} {} {} {} {entry} {} {}",
            hex(principal.as_bytes()),
            hex(acting.principal().as_bytes()),
            acting.at_ms(),
            hex(&record.ledger().to_bytes()),
            record.seq().get(),
            hex(target.as_bytes()),
            kinds.join(","),
        );
        self.call(&request, |f| f?.is_empty().then_some(()))
    }
}

#[cfg(test)]
impl SessionStore for Bridge {
    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        if presented.secret().expose() != self.stand_in.expose() {
            return ready(Err(self.fail()));
        }
        ready(self.call(&format!("authenticate {now_ms}"), |f| {
            let Some(fields) = f else {
                return Some(None);
            };
            let [principal] = fields.as_slice() else {
                return None;
            };
            let session = AuthenticatedSession::new(self.session_id()?, principal_id(principal)?);
            Some(Some(session))
        }))
    }

    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        if id.expose() != self.stand_in.expose() {
            return ready(Err(self.fail()));
        }
        ready(self.call(&format!("authentication {now_ms}"), |f| {
            let Some(fields) = f else {
                return Some(None);
            };
            let [auth_time, scope] = fields.as_slice() else {
                return None;
            };
            let auth_time = optional(auth_time, |t| t.parse().ok())?;
            let scope = match *scope {
                "-" => None,
                "standard" => Some(SessionScope::Standard),
                "recovery" => Some(SessionScope::RecoveryPasskeyRegistration),
                _ => return None,
            };
            Some(Some(SessionAuthentication::new(auth_time, scope)))
        }))
    }

    fn insert_session(
        &self,
        _: Recorded<crate::db_contract::SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(self.fail()))
    }

    fn touch_session(
        &self,
        _: &SessionId,
        _: i64,
        _: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        ready(Err(self.fail()))
    }

    fn revoke_session(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(self.fail()))
    }

    fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(self.fail()))
    }

    fn record_session_reauthentication(
        &self,
        _: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(self.fail()))
    }

    fn assign_session_scope(
        &self,
        _: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(self.fail()))
    }

    fn list_principal_sessions(
        &self,
        _: &PrincipalId,
        _: Option<&SessionId>,
        _: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        ready(Err(self.fail()))
    }
}

#[cfg(test)]
impl TombstoneLedger for Bridge {
    fn append_ledger_entry(
        &self,
        entry: &NewLedgerEntry,
    ) -> impl Future<Output = Result<LedgerReceipt, StoreError>> + Send {
        let word = entry_word(entry.kind());
        let (
            Some(word),
            LedgerTarget::Principal(target),
            crate::db_contract::LedgerActor::Principal(actor),
        ) = (word, entry.target(), entry.actor())
        else {
            return ready(Err(self.fail()));
        };
        let request = format!(
            "append {word} {} {} {} {}",
            hex(target.as_bytes()),
            hex(actor.as_bytes()),
            entry.at_ms(),
            hex(&entry.writer().to_bytes()),
        );
        ready(self.call(&request, |f| {
            let fields = f?;
            let [ledger, number] = fields.as_slice() else {
                return None;
            };
            Some(LedgerReceipt::new(ledger_id(ledger)?, seq(number)?))
        }))
    }

    fn ledger_head(&self) -> impl Future<Output = Result<LedgerHead, StoreError>> + Send {
        ready(self.call("head", |f| {
            let fields = f?;
            let [ledger, last] = fields.as_slice() else {
                return None;
            };
            Some(LedgerHead::new(ledger_id(ledger)?, optional(last, seq)?))
        }))
    }

    fn read_ledger_records_after(
        &self,
        _: Option<LedgerSeq>,
        _: NonZeroU32,
    ) -> impl Future<Output = Result<LedgerPage, StoreError>> + Send {
        ready(Err(self.fail()))
    }
}

#[cfg(test)]
impl LedgerApplicationStore for Bridge {
    fn registered_ledger_id(
        &self,
    ) -> impl Future<Output = Result<Option<LedgerId>, StoreError>> + Send {
        ready(self.call("registered", |f| {
            let fields = f?;
            let [ledger] = fields.as_slice() else {
                return None;
            };
            optional(ledger, ledger_id)
        }))
    }

    fn register_ledger_id(
        &self,
        _: LedgerId,
    ) -> impl Future<Output = Result<LedgerIdRegistration, StoreError>> + Send {
        ready(Err(self.fail()))
    }

    fn applied_ledger_seq(
        &self,
    ) -> impl Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send {
        ready(Err(self.fail()))
    }

    fn reapply_ledger_records(
        &self,
        _: &LedgerReapplyBatch,
    ) -> impl Future<Output = Result<LedgerReapplyReport, LedgerApplyError>> + Send {
        ready(Err(LedgerApplyError::Store(self.fail())))
    }

    fn apply_ledger_mark(
        &self,
        _: &LedgerRecord,
    ) -> impl Future<Output = Result<(), LedgerApplyError>> + Send {
        ready(Err(LedgerApplyError::Store(self.fail())))
    }

    fn settle_ledger_gaps(
        &self,
        _: &LedgerGapSettlement,
    ) -> impl Future<Output = Result<(), LedgerApplyError>> + Send {
        ready(Err(LedgerApplyError::Store(self.fail())))
    }

    fn confirmed_ledger_seq(
        &self,
    ) -> impl Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send {
        ready(Err(self.fail()))
    }

    fn advance_confirmed_ledger_seq(
        &self,
        _: LedgerTip,
    ) -> impl Future<Output = Result<LedgerSeqMatch, StoreError>> + Send {
        ready(Err(self.fail()))
    }
}

#[cfg(test)]
impl PrincipalStateStore for Bridge {
    fn principal_state(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Option<PrincipalStateSnapshot>, StoreError>> + Send {
        let request = format!("state {}", hex(principal.as_bytes()));
        ready(self.call(&request, |f| {
            let Some(fields) = f else {
                return Some(None);
            };
            let [state, version] = fields.as_slice() else {
                return None;
            };
            let state = match *state {
                "active" => PrincipalState::Active,
                "suspended" => PrincipalState::Suspended,
                "deleted" => PrincipalState::Deleted,
                _ => return None,
            };
            Some(Some(PrincipalStateSnapshot::new(
                state,
                optional(version, seq)?,
            )))
        }))
    }

    fn suspend_principal(
        &self,
        suspension: Recorded<PrincipalSuspension>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, records) = suspension.into_parts();
        ready(self.change(
            "suspend",
            change.principal(),
            change.expected_version(),
            change.acting(),
            change.ledger_entry(),
            &records,
        ))
    }

    fn resume_principal(
        &self,
        resumption: Recorded<PrincipalResumption>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, records) = resumption.into_parts();
        ready(self.change(
            "resume",
            change.principal(),
            change.expected_version(),
            change.acting(),
            change.ledger_entry(),
            &records,
        ))
    }

    // この入口の試験は停止と再開だけを見る。削除の入口からの通しは #8417。
    fn delete_principal(
        &self,
        _: Recorded<crate::db_contract::PrincipalDeletion>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(self.fail()))
    }
}

/// 入口を 1 回呼び、結果を 1 語にする。
fn run(bridge: &Bridge, op: &str, target: PrincipalId, human_confirmed: bool) -> &'static str {
    let host = FakeHostAuthorizer::always(ALLOW);
    let sink = FakeAuthEventSink::always(SinkInjected::Accept);
    let audit = AdminAuditDeps {
        host: &host,
        sink: &sink,
        clock: &FixedClock,
    };
    let deps = PrincipalStateDeps {
        ledger: bridge,
        application: bridge,
        states: bridge,
        writer: LedgerWriterId::new([9; 16]),
    };
    let presented = PresentedSession::new(SecretString::new(bridge.stand_in.expose()))
        .expect("presented session");
    let request = PrincipalStateChangeRequest {
        presented: &presented,
        target,
        human_confirmed,
        now_ms: NOW,
        window: Some(std::time::Duration::from_millis(WINDOW_MS)),
    };
    let result = match op {
        "suspend" => block_on(suspend_principal_with_session(
            bridge, &audit, deps, request,
        )),
        "resume" => block_on(resume_principal_with_session(bridge, &audit, deps, request)),
        _ => panic!("unknown command"),
    };
    use PrincipalStateChangeError as E;
    match result {
        Ok(()) => "ok",
        Err(E::Gate(ReauthGateRefusal::SessionInvalid)) => "gate-session",
        Err(E::Gate(_)) => "gate",
        Err(E::Refused { reauth: None, .. }) => "refused",
        Err(E::Refused { .. }) => "refused-reauth",
        Err(E::OwnDeletionRefused { .. }) => "refused-own",
        Err(E::Denied) => "denied",
        Err(E::NotApplied(_)) => "not-applied",
        Err(E::Unconfirmed(_)) => "unconfirmed",
    }
}

/// 親の指示で入口を呼ぶ子。親なしで起こすと指示の待ちが切れて失敗する。
#[test]
#[ignore = "child entry: spawned by adapter-pg tests/principal_state_entry_pg.rs"]
fn principal_state_bridge_child() {
    let bridge = Bridge::new();
    bridge.send("ready");
    loop {
        let line = bridge.receive().expect("parent command");
        let words: Vec<&str> = line.split(' ').collect();
        let (op, target, confirmed) = match words.as_slice() {
            ["cmd", "quit"] => break,
            ["cmd", op, target, confirmed @ ("0" | "1")] => (op, target, *confirmed == "1"),
            _ => panic!("unknown command"),
        };
        let target = principal_id(target).expect("target");
        let result = run(&bridge, op, target, confirmed);
        assert!(!bridge.broken.load(Ordering::SeqCst), "bridge failed");
        bridge.send(&format!("result {result}"));
    }
}

// AUDB-28: 親の知らない応答を成功や「行なし」に丸めない。
#[test]
fn unknown_replies_are_not_read_as_success() {
    assert_eq!(parse_reply("ok"), Some(Ok(Some(vec![]))));
    assert_eq!(parse_reply("ok a b"), Some(Ok(Some(vec!["a", "b"]))));
    assert_eq!(parse_reply("none"), Some(Ok(None)));
    assert_eq!(parse_reply("retryable"), Some(Err(StoreError::Retryable)));
    assert_eq!(parse_reply("unknown"), Some(Err(StoreError::Unknown)));
    for bad in ["", "OK", "none x", "rej", "rej other", "unknown x", "retry"] {
        assert_eq!(parse_reply(bad), None, "{bad}");
    }
    for bad in ["", "-1", "zz", "6"] {
        assert!(unhex(bad).is_none(), "{bad}");
    }
    assert_eq!(unhex("0aff"), Some(vec![0x0a, 0xff]));
}
