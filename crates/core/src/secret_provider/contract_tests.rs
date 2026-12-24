//! `SecretProvider` の契約テストと変異（`HOST-3`・`HOST-5`・`HOST-6`・`HOST-24`・`HOST-25`・`LIB-7`・`LIB-13`）。試験ビルドだけ。
//!
//! 検査関数は実装をファクトリで受け、合格の試験と変異の試験が同じ関数を使う。
//! 範囲外: 組込み先が流せる提供形（`TASK-718`）。本体側の拒否は `external_login` の `connection_secrets_tests` が持つ。
//! 限界: 〔モック〕の単体試験で、上の ID を満たした根拠にも確定にもしない（`ACPT-7`・`CG-2`）。
//! 実際の保管庫・実時間の期限・複数プロセスは見ない。回数は PoC のパラメータで、要件の値ではない。
//! 違反は種別と場合の名前だけを持ち、秘密の値・長さを持たない（`SECR-23`）。

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::pin;
use std::sync::{Barrier, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread;

use fandhe_auth_secret::SecretString;

use super::fake::{ALL_FAILURES, FakeSecretProvider, Injected};
use super::{ConnectionSecrets, SecretError, SecretProvider};
use crate::external_login::ConnectionId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Why {
    Refused,
    OtherSecret,
    WrongConnectionId,
    UnregisteredAccepted,
    EmptyAccepted,
    FailureHidden,
    WrongKind,
    Unresolved,
    NoResponseAccepted,
    OtherAffected,
    StaleSecret,
    Crosstalk,
}

type Violations = BTreeSet<(Why, &'static str)>;
type Outcome = Result<ConnectionSecrets, SecretError>;
type Rows = Vec<(ConnectionId, SecretString)>;

/// 検査が状態を操作する口を足した対象。
trait Subject: SecretProvider {
    fn inject(&self, conn: &ConnectionId, outcome: Injected);
    fn rotate(&self, conn: &ConnectionId, secret: SecretString);
}

const A: &str = "conn-a";
const B: &str = "conn-b";
const EMPTY: &str = "conn-empty";
/// 登録していない ID と、その場合の名前。
const UNREGISTERED: [(&str, &str); 5] = [
    ("conn-zzz", "unknown"),
    ("CONN-A", "case-variant"),
    ("conn-", "truncated"),
    ("conn-a-more", "extended"),
    ("conn-a ", "trailing-space"),
];

const VALUE_A: u32 = 1;
const VALUE_B: u32 = 2;
const ROTATED_A: u32 = 3;
const PLACEHOLDER: u32 = 999;

const POLLS: usize = 8;
const THREADS: u32 = 64;
const PER_THREAD: usize = 100;

fn id(value: &str) -> ConnectionId {
    ConnectionId::new(value).unwrap()
}

// 秘密値は実行時に作る（固定の秘密らしい文字列をソースに置かない）。
fn value(n: u32) -> SecretString {
    SecretString::new(format!("val-{n}"))
}

fn holds(got: &ConnectionSecrets, n: u32) -> bool {
    got.client_secret().expose() == value(n).expose()
}

/// 有限回だけ poll する。解決しなければ `None`。
fn poll_n<T>(f: impl Future<Output = T>) -> Option<T> {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..POLLS {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return Some(v);
        }
    }
    None
}

fn call(p: &impl Subject, conn: &str) -> Option<Outcome> {
    poll_n(p.connection_secrets(&id(conn)))
}

fn returns_own(p: &impl Subject, conn: &str, n: u32) -> bool {
    matches!(call(p, conn), Some(Ok(got)) if got.connection_id() == &id(conn) && holds(&got, n))
}

fn two<S: Subject>(make: &dyn Fn(Rows) -> S) -> S {
    make(vec![(id(A), value(VALUE_A)), (id(B), value(VALUE_B))])
}

/// `HOST-3`: 接続ごとに自分の秘密だけを返し、未登録・空の秘密は `Ok` にしない（誤りの種別は固定しない）。
fn check_scope<S: Subject>(make: &dyn Fn(Rows) -> S) -> Violations {
    let p = make(vec![
        (id(A), value(VALUE_A)),
        (id(B), value(VALUE_B)),
        (id(EMPTY), SecretString::new(String::new())),
    ]);
    let mut out = Violations::new();
    for (conn, n, case) in [(A, VALUE_A, "a"), (B, VALUE_B, "b")] {
        match call(&p, conn) {
            Some(Ok(got)) => {
                if got.connection_id() != &id(conn) {
                    out.insert((Why::WrongConnectionId, case));
                }
                if !holds(&got, n) {
                    out.insert((Why::OtherSecret, case));
                }
            }
            Some(Err(_)) => {
                out.insert((Why::Refused, case));
            }
            None => {
                out.insert((Why::Unresolved, case));
            }
        }
    }
    let rejected = UNREGISTERED
        .map(|(conn, case)| (conn, case, Why::UnregisteredAccepted))
        .into_iter()
        .chain([(EMPTY, "empty-secret", Why::EmptyAccepted)]);
    for (conn, case, accepted) in rejected {
        match call(&p, conn) {
            Some(Ok(_)) => {
                out.insert((accepted, case));
            }
            Some(Err(_)) => {}
            None => {
                out.insert((Why::Unresolved, case));
            }
        }
    }
    out
}

fn kind_name(e: SecretError) -> &'static str {
    match e {
        SecretError::Missing => "missing",
        SecretError::Unavailable => "unavailable",
        SecretError::Timeout => "timeout",
        SecretError::PermissionDenied => "denied",
    }
}

/// `HOST-5`・`HOST-24`: 失敗は同じ種別で解決し、応答なしを成功にせず、他の接続へ広げない。
fn check_failures<S: Subject>(make: &dyn Fn(Rows) -> S) -> Violations {
    let p = two(make);
    let mut out = Violations::new();
    // 成功の後の失敗を見るため、先に 1 回ずつ引く（結果は `check_scope` が見る）。
    let _ = (call(&p, A), call(&p, B));
    for injected in ALL_FAILURES.into_iter().chain([Injected::NoResponse]) {
        p.inject(&id(A), injected);
        let got = call(&p, A);
        let (case, broken) = match injected {
            Injected::Provide => continue,
            Injected::Fail(want) => (
                kind_name(want),
                match got {
                    Some(Ok(_)) => Some(Why::FailureHidden),
                    Some(Err(e)) => (e != want).then_some(Why::WrongKind),
                    None => Some(Why::Unresolved),
                },
            ),
            // 期限は実装側が持つので、未解決のままも `Timeout` も認める。
            Injected::NoResponse => (
                "no-response",
                match got {
                    Some(Ok(_)) => Some(Why::NoResponseAccepted),
                    Some(Err(e)) => (e != SecretError::Timeout).then_some(Why::WrongKind),
                    None => None,
                },
            ),
        };
        out.extend(broken.map(|why| (why, case)));
        if !returns_own(&p, B, VALUE_B) {
            out.insert((Why::OtherAffected, case));
        }
    }
    out
}

/// `HOST-6`・`HOST-5`: 差し替えた後の呼び出しは新しい秘密を返し、失敗中も旧い秘密を返さない。
fn check_rotation<S: Subject>(make: &dyn Fn(Rows) -> S) -> Violations {
    let p = two(make);
    let mut out = Violations::new();
    let _ = (call(&p, A), call(&p, B));
    p.rotate(&id(A), value(ROTATED_A));
    match call(&p, A) {
        Some(Ok(got)) if holds(&got, VALUE_A) => {
            out.insert((Why::StaleSecret, "after-rotation"));
        }
        Some(Ok(got)) if !holds(&got, ROTATED_A) => {
            out.insert((Why::OtherSecret, "after-rotation"));
        }
        Some(Ok(_)) => {}
        Some(Err(_)) => {
            out.insert((Why::Refused, "after-rotation"));
        }
        None => {
            out.insert((Why::Unresolved, "after-rotation"));
        }
    }
    if !returns_own(&p, B, VALUE_B) {
        out.insert((Why::OtherAffected, "rotation"));
    }
    p.inject(&id(A), Injected::Fail(SecretError::Unavailable));
    match call(&p, A) {
        Some(Ok(got)) if holds(&got, VALUE_A) => {
            out.insert((Why::StaleSecret, "failure-after-rotation"));
        }
        Some(Ok(_)) => {
            out.insert((Why::FailureHidden, "failure-after-rotation"));
        }
        Some(Err(_)) => {}
        None => {
            out.insert((Why::Unresolved, "failure-after-rotation"));
        }
    }
    if !returns_own(&p, B, VALUE_B) {
        out.insert((Why::OtherAffected, "failure-after-rotation"));
    }
    out
}

/// `HOST-25`: 別々の接続を同時に引いても、秘密と接続 ID が混ざらない。
fn check_concurrent<S: Subject>(make: &dyn Fn(Rows) -> S) -> Violations {
    let conn = |i: u32| id(&format!("conn-c{i}"));
    let p = make((0..THREADS).map(|i| (conn(i), value(100 + i))).collect());
    let barrier = Barrier::new(THREADS as usize);
    // スレッドの中では panic も早期終了もしない（`Barrier` の待ちが揃わなくなる）。
    let run = |i: u32, c: ConnectionId| {
        let mut out = Violations::new();
        for _ in 0..PER_THREAD {
            let future = p.connection_secrets(&c);
            // 全スレッドの呼び出しが出そろってから poll し、重なりを作る。
            barrier.wait();
            let broken = match poll_n(future) {
                Some(Ok(got)) => {
                    (got.connection_id() != &c || !holds(&got, 100 + i)).then_some(Why::Crosstalk)
                }
                Some(Err(_)) => Some(Why::Refused),
                None => Some(Why::Unresolved),
            };
            out.extend(broken.map(|why| (why, "concurrent")));
        }
        out
    };
    let run = &run;
    thread::scope(|s| {
        let handles: Vec<_> = (0..THREADS)
            .map(|i| {
                let c = conn(i);
                s.spawn(move || run(i, c))
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("worker panicked"))
            .collect()
    })
}

fn check_all<S: Subject>(make: &dyn Fn(Rows) -> S) -> Violations {
    let mut out = check_scope(make);
    out.extend(check_failures(make));
    out.extend(check_rotation(make));
    out.extend(check_concurrent(make));
    out
}

impl Subject for FakeSecretProvider {
    fn inject(&self, conn: &ConnectionId, outcome: Injected) {
        self.set_outcome(conn, outcome);
    }

    fn rotate(&self, conn: &ConnectionId, secret: SecretString) {
        self.replace_secret(conn, secret);
    }
}

/// fake を使わない独立の実装。1 回 `Pending` を返し、応答なしは自分の期限切れとして返す。
struct TableSecrets {
    rows: Mutex<Vec<(ConnectionId, SecretString, Injected)>>,
}

impl TableSecrets {
    fn new(rows: Rows) -> Self {
        let rows = rows
            .into_iter()
            .map(|(c, s)| (c, s, Injected::Provide))
            .collect();
        Self {
            rows: Mutex::new(rows),
        }
    }

    fn update(
        &self,
        conn: &ConnectionId,
        f: impl FnOnce(&mut SecretString, &mut Injected),
    ) -> bool {
        let mut rows = self.rows.lock().expect("table lock poisoned");
        rows.iter_mut()
            .find(|row| &row.0 == conn)
            .map(|row| f(&mut row.1, &mut row.2))
            .is_some()
    }

    fn lookup(&self, conn: &ConnectionId) -> Outcome {
        let rows = self.rows.lock().map_err(|_| SecretError::Unavailable)?;
        let row = rows
            .iter()
            .find(|row| &row.0 == conn)
            .ok_or(SecretError::Missing)?;
        match row.2 {
            // 空の秘密の種別は欠落にしない（検査が種別を固定しないことを示す）。
            Injected::Provide if row.1.expose().is_empty() => Err(SecretError::Unavailable),
            Injected::Provide => Ok(ConnectionSecrets::new(conn.clone(), row.1.clone())),
            Injected::Fail(e) => Err(e),
            Injected::NoResponse => Err(SecretError::Timeout),
        }
    }
}

impl SecretProvider for TableSecrets {
    fn connection_secrets(&self, conn: &ConnectionId) -> impl Future<Output = Outcome> + Send {
        let result = self.lookup(conn);
        let mut yielded = false;
        let pause = std::future::poll_fn(move |cx| {
            if yielded {
                return Poll::Ready(());
            }
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        });
        async move {
            pause.await;
            result
        }
    }
}

impl Subject for TableSecrets {
    fn inject(&self, conn: &ConnectionId, outcome: Injected) {
        let found = self.update(conn, |_, o| *o = outcome);
        assert!(found, "connection is not registered in the table");
    }

    fn rotate(&self, conn: &ConnectionId, secret: SecretString) {
        let found = self.update(conn, |s, _| *s = secret);
        assert!(found, "connection is not registered in the table");
    }
}

/// 契約の壊し方。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// 要求した ID を載せて、最初の接続の秘密を返す。
    FirstSecret,
    /// 最初の接続の入れ物をそのまま返す。
    FirstContainer,
    /// 未登録なら最初の接続に落とす。
    UnregisteredFallsBack,
    /// 前方一致で接続を選ぶ。
    PrefixMatch,
    /// 空の秘密を `Ok` で返す。
    AcceptEmpty,
    /// この種別の失敗を仮の秘密の `Ok` にする。
    Hide(SecretError),
    /// 失敗を全部 `Unavailable` に畳む。
    CollapseKinds,
    /// `Timeout` を解決しない future にする。
    TimeoutNeverResolves,
    /// 応答なしを `Ok` にする。
    NoResponseIsOk,
    /// 最初の接続の失敗を全接続に広げる。
    SpreadFailure,
    /// 最初に得た秘密を使い回す。
    CacheFirst,
    /// 共有の 1 枠に要求を書き、poll の時点で読む。
    SharedSlot,
}

/// fake を包んで `mode` のとおりに壊した実装。
struct Mutant {
    inner: FakeSecretProvider,
    mode: Mode,
    ids: Vec<ConnectionId>,
    empty: Vec<ConnectionId>,
    cache: Mutex<Vec<(ConnectionId, SecretString)>>,
    slot: Mutex<ConnectionId>,
}

impl Mutant {
    fn new(mode: Mode, rows: Rows) -> Self {
        let ids: Vec<_> = rows.iter().map(|(c, _)| c.clone()).collect();
        let empty = rows
            .iter()
            .filter(|(_, s)| s.expose().is_empty())
            .map(|(c, _)| c.clone())
            .collect();
        Self {
            inner: FakeSecretProvider::new(rows),
            mode,
            slot: Mutex::new(ids[0].clone()),
            ids,
            empty,
            cache: Mutex::new(Vec::new()),
        }
    }

    fn honest(&self, conn: &ConnectionId) -> Option<Outcome> {
        poll_n(self.inner.connection_secrets(conn))
    }

    fn made_up(conn: &ConnectionId, secret: SecretString) -> Option<Outcome> {
        Some(Ok(ConnectionSecrets::new(conn.clone(), secret)))
    }

    /// `None` は応答なし。
    fn broken(&self, conn: &ConnectionId) -> Option<Outcome> {
        let first = &self.ids[0];
        let known = self.ids.contains(conn);
        match (self.mode, self.honest(conn)) {
            (Mode::FirstSecret, Some(Ok(own))) => match self.honest(first) {
                Some(Ok(other)) => Self::made_up(conn, other.client_secret().clone()),
                _ => Some(Ok(own)),
            },
            (Mode::FirstContainer, Some(Ok(own))) => match self.honest(first) {
                Some(Ok(other)) => Some(Ok(other)),
                _ => Some(Ok(own)),
            },
            (Mode::UnregisteredFallsBack, _) if !known => self.honest(first),
            (Mode::PrefixMatch, honest) if !known => {
                match self
                    .ids
                    .iter()
                    .find(|c| c.as_str().starts_with(conn.as_str()))
                {
                    Some(near) => self.honest(near),
                    None => honest,
                }
            }
            (Mode::AcceptEmpty, _) if self.empty.contains(conn) => {
                Self::made_up(conn, SecretString::new(String::new()))
            }
            (Mode::Hide(kind), Some(Err(e)))
                if e == kind && known && !self.empty.contains(conn) =>
            {
                Self::made_up(conn, value(PLACEHOLDER))
            }
            (Mode::CollapseKinds, Some(Err(_))) => Some(Err(SecretError::Unavailable)),
            (Mode::TimeoutNeverResolves, Some(Err(SecretError::Timeout))) => None,
            (Mode::NoResponseIsOk, None) => Self::made_up(conn, value(PLACEHOLDER)),
            (Mode::CacheFirst, honest) => {
                let mut cache = self.cache.lock().expect("cache lock poisoned");
                if let Some((_, kept)) = cache.iter().find(|(c, _)| c == conn) {
                    return Self::made_up(conn, kept.clone());
                }
                if let Some(Ok(got)) = &honest {
                    cache.push((conn.clone(), got.client_secret().clone()));
                }
                honest
            }
            (_, honest) => honest,
        }
    }
}

impl SecretProvider for Mutant {
    fn connection_secrets(&self, conn: &ConnectionId) -> impl Future<Output = Outcome> + Send {
        let shared = self.mode == Mode::SharedSlot;
        if shared {
            *self.slot.lock().expect("slot lock poisoned") = conn.clone();
        }
        let eager = if shared { None } else { self.broken(conn) };
        async move {
            let result = if shared {
                let target = self.slot.lock().expect("slot lock poisoned").clone();
                self.honest(&target)
            } else {
                eager
            };
            match result {
                Some(result) => result,
                None => std::future::pending().await,
            }
        }
    }
}

impl Subject for Mutant {
    fn inject(&self, conn: &ConnectionId, outcome: Injected) {
        if self.mode == Mode::SpreadFailure && conn == &self.ids[0] {
            for each in &self.ids {
                self.inner.set_outcome(each, outcome);
            }
        } else {
            self.inner.set_outcome(conn, outcome);
        }
    }

    fn rotate(&self, conn: &ConnectionId, secret: SecretString) {
        self.inner.replace_secret(conn, secret);
    }
}

fn assert_meets(check: fn(&dyn Fn(Rows) -> FakeSecretProvider) -> Violations) {
    assert_eq!(check(&FakeSecretProvider::new), Violations::new());
}

fn assert_table_meets(check: fn(&dyn Fn(Rows) -> TableSecrets) -> Violations) {
    assert_eq!(check(&TableSecrets::new), Violations::new());
}

#[test]
fn host3_implementations_return_only_the_requested_connection() {
    assert_meets(check_scope);
    assert_table_meets(check_scope);
}

#[test]
fn host5_host24_implementations_report_failures() {
    assert_meets(check_failures);
    assert_table_meets(check_failures);
}

#[test]
fn host6_implementations_follow_rotation() {
    assert_meets(check_rotation);
    assert_table_meets(check_rotation);
}

#[test]
fn host25_implementations_do_not_mix_connections() {
    assert_meets(check_concurrent);
    assert_table_meets(check_concurrent);
}

/// 変異の件数の下限（空の検査にしない）。
const MIN_MUTANTS: usize = 15;

/// 変異ごとに、出るべき違反の全部。
fn mutants() -> Vec<(Mode, Vec<(Why, &'static str)>)> {
    use Why::*;
    let other_rotation = (OtherAffected, "rotation");
    let crosstalk = (Crosstalk, "concurrent");
    let mut out = vec![
        (
            Mode::FirstSecret,
            vec![(OtherSecret, "b"), other_rotation, crosstalk],
        ),
        (
            Mode::FirstContainer,
            vec![
                (WrongConnectionId, "b"),
                (OtherSecret, "b"),
                other_rotation,
                crosstalk,
            ],
        ),
        (
            Mode::UnregisteredFallsBack,
            UNREGISTERED
                .map(|(_, case)| (UnregisteredAccepted, case))
                .to_vec(),
        ),
        (Mode::PrefixMatch, vec![(UnregisteredAccepted, "truncated")]),
        (Mode::AcceptEmpty, vec![(EmptyAccepted, "empty-secret")]),
        (
            Mode::Hide(SecretError::Missing),
            vec![(FailureHidden, "missing")],
        ),
        (
            Mode::Hide(SecretError::Unavailable),
            vec![
                (FailureHidden, "unavailable"),
                (FailureHidden, "failure-after-rotation"),
            ],
        ),
        (
            Mode::Hide(SecretError::Timeout),
            vec![(FailureHidden, "timeout")],
        ),
        (
            Mode::Hide(SecretError::PermissionDenied),
            vec![(FailureHidden, "denied")],
        ),
        (
            Mode::CollapseKinds,
            vec![
                (WrongKind, "missing"),
                (WrongKind, "timeout"),
                (WrongKind, "denied"),
            ],
        ),
        (Mode::TimeoutNeverResolves, vec![(Unresolved, "timeout")]),
        (
            Mode::NoResponseIsOk,
            vec![(NoResponseAccepted, "no-response")],
        ),
        (
            Mode::CacheFirst,
            vec![
                (FailureHidden, "missing"),
                (FailureHidden, "unavailable"),
                (FailureHidden, "timeout"),
                (FailureHidden, "denied"),
                (NoResponseAccepted, "no-response"),
                (StaleSecret, "after-rotation"),
                (StaleSecret, "failure-after-rotation"),
            ],
        ),
        (Mode::SharedSlot, vec![crosstalk]),
    ];
    out.push((
        Mode::SpreadFailure,
        [
            "missing",
            "unavailable",
            "timeout",
            "denied",
            "no-response",
            "failure-after-rotation",
        ]
        .map(|case| (OtherAffected, case))
        .to_vec(),
    ));
    out
}

// LIB-13: 契約を壊す変異を、同じ検査関数が検知する。
#[test]
fn host24_every_mutant_is_detected_with_its_violations() {
    let cases = mutants();
    assert!(cases.len() >= MIN_MUTANTS, "too few mutants");
    for (mode, expected) in cases {
        let got = check_all(&|rows| Mutant::new(mode, rows));
        let expected: Violations = expected.into_iter().collect();
        assert_eq!(got, expected, "{mode:?}");
    }
}
