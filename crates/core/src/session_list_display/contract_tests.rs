//! 一覧の判定の入口 `session_list_display` の契約テスト（TASK-774 7/8・#5828）。
//! 根拠: UISF-9・SESS-37・LIFE-29・AUDB-16・AUDB-28・DPOL-1。結果に加え、照会の回数・引数・時刻を検査する。
//! 検査は本番の実装・別に書いた参照実装・規則を 1 つ緩めた変異に掛ける。
//! 「代替実装」は試験の中の参照実装と読む（Claude の読み。決定ではない）。
//! 部品ごとの変異は `tests.rs`、失効の前後とセッション値が出ないことは `revoke_others_tests.rs`。
//!
//! 限界: 模擬の store は〔モック〕で、契約の充足の根拠にも確定にもならない（ACPT-7）。人のレビュー（TASK-83）の代わりにならない。

use std::cell::Cell;

use super::tests::{Fake, Listed, NOW, Scope, block_on, principal, session, summary, viewer};
use super::{SessionListDisplay, SessionListRow, SessionListView, session_list_display};
use crate::db_contract::{
    AuthenticatedSession, PrincipalId, Rejection, SessionAuthentication, SessionScope,
    SessionStore, StoreError,
};

struct Case {
    name: &'static str,
    /// 操作中のセッション ID と本人。
    viewer: (&'static str, u8),
    scope: Option<Scope>,
    listed: Option<Listed>,
    expected: SessionListDisplay,
    /// 一覧の照会の回数。
    list_calls: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reason {
    Result,
    ScopeCalls,
    ListCalls,
    Arguments,
    Unstable,
}

/// `summary` が作る行に対応する表示の行。
fn shown_row(created: i64, is_current: bool) -> SessionListRow {
    SessionListRow {
        created_at_ms: created,
        last_active_at_ms: created + 2,
        is_current,
        handle: None,
    }
}

fn shown_as(rows: Vec<SessionListRow>) -> SessionListDisplay {
    SessionListDisplay::Shown(SessionListView { rows })
}

fn cases() -> Vec<Case> {
    use SessionListDisplay::{Invalid, RecoverySession, Unavailable};
    let live = |c, current| summary(c, NOW + 1, current);
    let at_now = |c, current| summary(c, NOW, current);
    let scoped = |scope| Some(Ok(Some(SessionAuthentication::new(Some(0), scope))));
    // 一覧を読む通常のスコープのケース。
    let standard = |name, listed: Listed, expected| Case {
        name,
        viewer: ("current", 1),
        scope: None,
        listed: Some(listed),
        expected,
        list_calls: 1,
    };
    // 一覧を読まないケース。読めば表示できる一覧を置く。
    let refused = |name, scope, expected| Case {
        name,
        viewer: ("current", 1),
        scope,
        listed: Some(Ok(vec![live(1, true)])),
        expected,
        list_calls: 0,
    };
    vec![
        standard(
            "two valid rows",
            Ok(vec![live(10, true), live(20, false)]),
            shown_as(vec![shown_row(10, true), shown_row(20, false)]),
        ),
        standard(
            "expired rows are dropped",
            Ok(vec![
                live(1, true),
                at_now(2, false),
                summary(3, NOW - 1, false),
            ]),
            shown_as(vec![shown_row(1, true)]),
        ),
        standard(
            "expired current beside current",
            Ok(vec![live(1, true), at_now(2, true)]),
            shown_as(vec![shown_row(1, true)]),
        ),
        standard(
            "current row expired",
            Ok(vec![at_now(1, true), live(2, false)]),
            Invalid,
        ),
        standard("no current", Ok(vec![live(1, false)]), Invalid),
        standard(
            "two current",
            Ok(vec![live(1, true), live(2, true)]),
            Unavailable,
        ),
        standard("empty", Ok(vec![]), Invalid),
        standard("list retryable", Err(StoreError::Retryable), Unavailable),
        standard("list unknown", Err(StoreError::Unknown), Unavailable),
        standard(
            "list rejected",
            Err(StoreError::Rejected(Rejection::Expired)),
            Unavailable,
        ),
        refused(
            "scope retryable",
            Some(Err(StoreError::Retryable)),
            Unavailable,
        ),
        refused("scope unknown", Some(Err(StoreError::Unknown)), Unavailable),
        refused(
            "scope rejected",
            Some(Err(StoreError::Rejected(Rejection::Expired))),
            Unavailable,
        ),
        refused(
            "recovery",
            scoped(Some(SessionScope::RecoveryPasskeyRegistration)),
            RecoverySession,
        ),
        refused("unsaved scope", scoped(None), Invalid),
        refused("no session", Some(Ok(None)), Invalid),
        Case {
            name: "pair of another principal",
            viewer: ("p2-a", 1),
            scope: None,
            listed: None,
            expected: Invalid,
            list_calls: 1,
        },
    ]
}

/// 並び順は保証しないので、比べる前に揃える。
fn sorted(mut result: SessionListDisplay) -> SessionListDisplay {
    if let SessionListDisplay::Shown(view) = &mut result {
        view.rows.sort_by_key(|r| r.created_at_ms);
    }
    result
}

/// 違反した（ケース名, 理由）。
fn violations(
    f: impl Fn(&Fake, &AuthenticatedSession, i64) -> SessionListDisplay,
) -> Vec<(&'static str, Reason)> {
    let mut out = Vec::new();
    for case in cases() {
        let (id, who) = case.viewer;
        let run = || {
            let store = Fake {
                expected_current: id,
                scope: case.scope,
                listed: case.listed.clone(),
                ..Fake::default()
            };
            let result = sorted(f(&store, &viewer(id, who), NOW));
            (result, store)
        };
        let (first, store) = run();
        // DPOL-1: 同じ入力は同じ結果。
        let (second, _) = run();
        if first != case.expected {
            out.push((case.name, Reason::Result));
        }
        if second != first {
            out.push((case.name, Reason::Unstable));
        }
        let scope_calls = store.scope_calls.lock().unwrap();
        let calls = store.calls.lock().unwrap();
        if scope_calls.len() != 1 {
            out.push((case.name, Reason::ScopeCalls));
        }
        if calls.len() != case.list_calls {
            out.push((case.name, Reason::ListCalls));
        }
        let scope_as_given = scope_calls.iter().all(|c| *c == (true, NOW));
        let list_as_given = calls
            .iter()
            .all(|c| c.principal == principal(who) && c.current_is_expected && c.now_ms == NOW);
        if !(scope_as_given && list_as_given) {
            out.push((case.name, Reason::Arguments));
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScopeRule {
    Check,
    Skip,
    UnsavedAsStandard,
    FailurePasses,
    RecoveryAsInvalid,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExpiryRule {
    Exclusive,
    Ignored,
    Inclusive,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CurrentRule {
    ExactlyOne,
    Ignored,
    FirstOfMany,
}

/// 参照実装の規則。`REFERENCE` が参照実装で、1 つ変えると変異になる。
#[derive(Clone, Copy)]
struct Rules {
    scope: ScopeRule,
    list_first: bool,
    expiry: ExpiryRule,
    current: CurrentRule,
    failure_as_empty: bool,
    retry: bool,
    fixed_principal: bool,
    drop_current: bool,
    time_shift_ms: i64,
    scope_retry: bool,
    scope_other_session: bool,
    scope_time_shift_ms: i64,
}

const REFERENCE: Rules = Rules {
    scope: ScopeRule::Check,
    list_first: false,
    expiry: ExpiryRule::Exclusive,
    current: CurrentRule::ExactlyOne,
    failure_as_empty: false,
    retry: false,
    fixed_principal: false,
    drop_current: false,
    time_shift_ms: 0,
    scope_retry: false,
    scope_other_session: false,
    scope_time_shift_ms: 0,
};

impl Rules {
    fn list(self, store: &Fake, viewer: &AuthenticatedSession, now_ms: i64) -> Listed {
        let other: PrincipalId = principal(2);
        let who = if self.fixed_principal {
            &other
        } else {
            viewer.principal()
        };
        let current = (!self.drop_current).then(|| viewer.session());
        let query =
            || block_on(store.list_principal_sessions(who, current, now_ms + self.time_shift_ms));
        let listed = query();
        if self.retry && listed.is_err() {
            return query();
        }
        listed
    }

    // 本番の判定関数を呼ばない。
    fn scope_gate(
        self,
        store: &Fake,
        viewer: &AuthenticatedSession,
        now_ms: i64,
    ) -> Option<SessionListDisplay> {
        if self.scope == ScopeRule::Skip {
            return None;
        }
        let other = session("other");
        let id = if self.scope_other_session {
            &other
        } else {
            viewer.session()
        };
        let query =
            || block_on(store.session_authentication(id, now_ms + self.scope_time_shift_ms));
        let mut authentication = query();
        if self.scope_retry && authentication.is_err() {
            authentication = query();
        }
        match authentication {
            Err(_) if self.scope == ScopeRule::FailurePasses => None,
            Err(_) => Some(SessionListDisplay::Unavailable),
            Ok(authentication) => match authentication.map(|a| a.scope()) {
                Some(Some(SessionScope::Standard)) => None,
                Some(None) if self.scope == ScopeRule::UnsavedAsStandard => None,
                Some(Some(SessionScope::RecoveryPasskeyRegistration))
                    if self.scope != ScopeRule::RecoveryAsInvalid =>
                {
                    Some(SessionListDisplay::RecoverySession)
                }
                Some(Some(SessionScope::RecoveryPasskeyRegistration) | None) | None => {
                    Some(SessionListDisplay::Invalid)
                }
            },
        }
    }

    fn run(self, store: &Fake, viewer: &AuthenticatedSession, now_ms: i64) -> SessionListDisplay {
        let early = self.list_first.then(|| self.list(store, viewer, now_ms));
        if let Some(refused) = self.scope_gate(store, viewer, now_ms) {
            return refused;
        }
        let listed = match early.unwrap_or_else(|| self.list(store, viewer, now_ms)) {
            Ok(listed) => listed,
            Err(_) if self.failure_as_empty => return shown_as(Vec::new()),
            Err(_) => return SessionListDisplay::Unavailable,
        };
        let mut rows = Vec::new();
        let mut current = 0_usize;
        for session in listed {
            let live = match self.expiry {
                ExpiryRule::Exclusive => session.expires_at_ms() > now_ms,
                ExpiryRule::Ignored => true,
                ExpiryRule::Inclusive => session.expires_at_ms() >= now_ms,
            };
            if !live {
                continue;
            }
            current += usize::from(session.is_current());
            if self.current == CurrentRule::FirstOfMany && session.is_current() && current > 1 {
                continue;
            }
            rows.push(SessionListRow {
                created_at_ms: session.created_at_ms(),
                last_active_at_ms: session.last_active_at_ms(),
                is_current: session.is_current(),
                handle: session.handle().cloned(),
            });
        }
        match (self.current, current) {
            (CurrentRule::Ignored, _) | (CurrentRule::FirstOfMany, 1..) => shown_as(rows),
            (_, 1) => shown_as(rows),
            (_, 0) => SessionListDisplay::Invalid,
            _ => SessionListDisplay::Unavailable,
        }
    }
}

fn core_impl(store: &Fake, viewer: &AuthenticatedSession, now_ms: i64) -> SessionListDisplay {
    block_on(session_list_display(store, viewer, now_ms))
}

/// 変異の名前・規則・検知すべき（ケース名, 理由）。
type Mutant = (&'static str, Rules, &'static [(&'static str, Reason)]);

#[test]
fn contract_holds_for_core_impl() {
    assert!(cases().len() >= 17);
    assert_eq!(violations(core_impl), []);
}

#[test]
fn contract_holds_for_reference_impl() {
    assert_eq!(violations(|s, v, n| REFERENCE.run(s, v, n)), []);
}

#[test]
fn loosened_implementations_are_detected() {
    use Reason::{Arguments, ListCalls, Result, ScopeCalls};
    let mutants: [Mutant; 17] = [
        (
            "no scope check",
            Rules {
                scope: ScopeRule::Skip,
                ..REFERENCE
            },
            &[
                ("recovery", Result),
                ("unsaved scope", Result),
                ("no session", Result),
                ("recovery", ScopeCalls),
            ],
        ),
        (
            "unsaved scope as standard",
            Rules {
                scope: ScopeRule::UnsavedAsStandard,
                ..REFERENCE
            },
            &[("unsaved scope", Result)],
        ),
        (
            "recovery read as invalid",
            Rules {
                scope: ScopeRule::RecoveryAsInvalid,
                ..REFERENCE
            },
            &[("recovery", Result)],
        ),
        (
            "scope failure passes",
            Rules {
                scope: ScopeRule::FailurePasses,
                ..REFERENCE
            },
            &[
                ("scope retryable", Result),
                ("scope unknown", Result),
                ("scope rejected", Result),
            ],
        ),
        (
            "list before scope",
            Rules {
                list_first: true,
                ..REFERENCE
            },
            &[("recovery", ListCalls)],
        ),
        (
            "expired rows are kept",
            Rules {
                expiry: ExpiryRule::Ignored,
                ..REFERENCE
            },
            &[("expired rows are dropped", Result)],
        ),
        (
            "inclusive expiry",
            Rules {
                expiry: ExpiryRule::Inclusive,
                ..REFERENCE
            },
            &[("expired rows are dropped", Result)],
        ),
        (
            "no current count",
            Rules {
                current: CurrentRule::Ignored,
                ..REFERENCE
            },
            &[("no current", Result), ("two current", Result)],
        ),
        (
            "first current of many",
            Rules {
                current: CurrentRule::FirstOfMany,
                ..REFERENCE
            },
            &[("two current", Result)],
        ),
        (
            "failure as empty",
            Rules {
                failure_as_empty: true,
                ..REFERENCE
            },
            &[
                ("list retryable", Result),
                ("list unknown", Result),
                ("list rejected", Result),
            ],
        ),
        (
            "retries a failure",
            Rules {
                retry: true,
                ..REFERENCE
            },
            &[("list retryable", ListCalls), ("list unknown", ListCalls)],
        ),
        (
            "fixed principal",
            Rules {
                fixed_principal: true,
                ..REFERENCE
            },
            &[("two valid rows", Arguments)],
        ),
        (
            "current session is not passed",
            Rules {
                drop_current: true,
                ..REFERENCE
            },
            &[("two valid rows", Arguments)],
        ),
        (
            "shifted time",
            Rules {
                time_shift_ms: 1,
                ..REFERENCE
            },
            &[("two valid rows", Arguments)],
        ),
        (
            "retries a scope failure",
            Rules {
                scope_retry: true,
                ..REFERENCE
            },
            &[
                ("scope retryable", ScopeCalls),
                ("scope unknown", ScopeCalls),
                ("scope rejected", ScopeCalls),
            ],
        ),
        // 一覧を読まないケースで見て、スコープ照会の引数だけの検知にする。
        (
            "another session for the scope",
            Rules {
                scope_other_session: true,
                ..REFERENCE
            },
            &[("recovery", Arguments)],
        ),
        (
            "shifted scope time",
            Rules {
                scope_time_shift_ms: 1,
                ..REFERENCE
            },
            &[("recovery", Arguments)],
        ),
    ];
    for (label, rules, expected) in mutants {
        let found = violations(|s, v, n| rules.run(s, v, n));
        for case in expected {
            assert!(found.contains(case), "{label}: {case:?}");
        }
    }
}

#[test]
fn unstable_implementation_is_detected() {
    let flip = Cell::new(false);
    let found = violations(|s, v, n| {
        flip.set(!flip.get());
        let result = REFERENCE.run(s, v, n);
        if flip.get() {
            result
        } else {
            SessionListDisplay::Unavailable
        }
    });
    assert!(found.contains(&("two valid rows", Reason::Unstable)));
}
