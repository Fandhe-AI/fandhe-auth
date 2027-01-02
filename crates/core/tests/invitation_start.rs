//! 招待の検証 `verify_invitation` の公開 API の試験（#411・#7982・`TASK-246`。`LIFE-4`・`THRT-25`・`AUDB-16`）。
//! 値は実行時に生成し、秘密値らしい固定の値をコミットしない。

mod invitation_fixed_store;

use core::future::Future;
use core::pin::pin;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use std::collections::BTreeSet;

use fandhe_auth_core::attempt_gate::{AttemptDecision, AttemptGate, AttemptKind};
use fandhe_auth_core::db_contract::{PresentedInvitation, PrincipalId};
use fandhe_auth_core::invitation::{
    InvitationVerifyError, InviteRecord, InviteRecordView, InviteUseState, VerifiedInvitation,
    verify_invitation,
};
use fandhe_auth_secret::SecretString;
use invitation_fixed_store::Fixed;

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// 試験用の決定的な生成（乱数 crate を足さない）。
fn valid_value(i: usize) -> SecretString {
    SecretString::new(valid_text(i))
}

fn valid_text(i: usize) -> String {
    format!("{i:08}")
        + &(0..35)
            .map(|k| ALPHABET[(i * 31 + k * 7 + k * k) % ALPHABET.len()] as char)
            .collect::<String>()
}

fn found(state: InviteUseState, exp: i64) -> InviteRecord {
    InviteRecord::Found(InviteRecordView::new(exp, state))
}

/// 前段の固定の答えを返す試験用の口（`HOST-26`）。
struct FixedGate(AttemptDecision);

impl AttemptGate for FixedGate {
    async fn admit(&self, _: AttemptKind, _: Option<&PrincipalId>) -> AttemptDecision {
        self.0
    }
}

fn run<T>(f: impl Future<Output = T>) -> T {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("not ready"),
    }
}

const ALLOW: FixedGate = FixedGate(AttemptDecision::Allow);

fn verify(
    gate: &impl AttemptGate,
    value: Option<&SecretString>,
    record: &InviteRecord,
    now: i64,
) -> Result<VerifiedInvitation, InvitationVerifyError> {
    let presented = value.and_then(|v| PresentedInvitation::new(v.clone()));
    let store = Fixed(*record);
    run(verify_invitation(gate, &store, presented, now))
}

fn start(
    value: Option<&SecretString>,
    record: &InviteRecord,
    now: i64,
) -> Result<(), InvitationVerifyError> {
    verify(&ALLOW, value, record, now).map(|_| ())
}

const INVALID: InvitationVerifyError = InvitationVerifyError::Invalid;

// LIFE-4: 招待なしでは成立 0 件。
#[test]
fn missing_never_starts() {
    for i in 0..100 {
        let r = found(InviteUseState::Unused, i64::MAX);
        assert_eq!(start(None, &r, i as i64), Err(INVALID));
    }
}

// LIFE-4: 不明な値（形は正しい）では成立 0 件。
#[test]
fn unknown_never_starts() {
    for i in 0..100 {
        let v = valid_value(i);
        assert_eq!(start(Some(&v), &InviteRecord::NotFound, 0), Err(INVALID));
    }
}

// LIFE-4: 不正な形は、有効な行があっても成立 0 件（照会 0 回は crate 内の verify_tests）。
#[test]
fn malformed_never_starts() {
    let mut bad: Vec<String> = vec![String::new(), "a".repeat(15), "a".repeat(65)];
    for i in 0..100usize {
        let mut s = valid_value(i).expose().to_string();
        let pos = i % s.len();
        let bad_ch = ["+", "/", "=", " ", "\u{3042}", "\u{0}", "\n", "\u{7f}"][i % 8];
        s.replace_range(pos..=pos, bad_ch);
        bad.push(s);
    }
    assert!(bad.len() >= 100);
    for b in bad {
        let v = SecretString::new(b);
        let r = found(InviteUseState::Unused, i64::MAX);
        assert_eq!(start(Some(&v), &r, 0), Err(INVALID));
    }
}

// LIFE-4: 使用済み、fail-closed の補いとして失効・期限切れも成立 0 件。
#[test]
fn consumed_revoked_expired_never_start() {
    for i in 0..100 {
        let v = valid_value(i);
        assert!(start(Some(&v), &found(InviteUseState::Consumed, i64::MAX), 0).is_err());
        assert!(start(Some(&v), &found(InviteUseState::Revoked, i64::MAX), 0).is_err());
        assert!(
            start(
                Some(&v),
                &found(InviteUseState::Unused, 1_000),
                1_000 + i as i64
            )
            .is_err()
        );
    }
}

// AUDB-16: exp - 1ms は成立（陽性対照）、exp と exp + 1ms は拒否。時刻は渡した値だけで決まる。
#[test]
fn expiry_boundary() {
    let v = valid_value(1);
    for exp in [1_000_i64, 0, 4_102_444_800_000] {
        let r = found(InviteUseState::Unused, exp);
        assert!(start(Some(&v), &r, exp - 1).is_ok());
        assert!(start(Some(&v), &r, exp).is_err());
        assert!(start(Some(&v), &r, exp + 1).is_err());
    }
}

// 陽性対照: 正しい入力は 100/100 成立する（常に拒否では通らない）。
#[test]
fn valid_always_starts() {
    for i in 0..100 {
        let v = valid_value(i);
        assert!(start(Some(&v), &found(InviteUseState::Unused, 10_000), 9_999).is_ok());
    }
}

// THRT-25: 拒否は 1 種類で、Debug は固定。値・理由を含まない。
#[test]
fn rejection_is_single_and_fixed() {
    let v = valid_value(3);
    let a = start(None, &InviteRecord::NotFound, 0).unwrap_err();
    let b = start(Some(&v), &InviteRecord::NotFound, 0).unwrap_err();
    let c = start(Some(&v), &found(InviteUseState::Consumed, 9), 0).unwrap_err();
    assert!(a == b && b == c);
    for e in [a, b, c] {
        for s in [format!("{e:?}"), format!("{e:#?}")] {
            assert_eq!(s, "InvitationVerifyError");
            assert!(!s.contains(v.expose()));
        }
    }
}

// HOST-26: 前段が拒否なら、有効な招待でも Invalid。
#[test]
fn denied_attempt_is_rejected_as_invalid() {
    let gate = FixedGate(AttemptDecision::Deny);
    let r = found(InviteUseState::Unused, i64::MAX);
    for i in 0..100 {
        let v = valid_value(i);
        assert_eq!(verify(&gate, Some(&v), &r, 0).err(), Some(INVALID));
    }
}

/// 最初の 1 回だけ（`once` が偽なら毎回）許可し、呼び出しを数える口。
struct CountingGate {
    once: bool,
    calls: AtomicUsize,
}

impl AttemptGate for CountingGate {
    async fn admit(&self, _: AttemptKind, _: Option<&PrincipalId>) -> AttemptDecision {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 || !self.once {
            AttemptDecision::Allow
        } else {
            AttemptDecision::Deny
        }
    }
}

// HOST-26・#7982: 1 回の検証につき 1 回問い、1 回の許可で成立するのは 1 つの値だけ。
// 結果は検証した値を持つので、別の値の判定には使えない。
#[test]
fn one_admission_verifies_only_one_value() {
    for (once, accepted) in [(true, 1), (false, 100)] {
        let gate = CountingGate {
            once,
            calls: AtomicUsize::new(0),
        };
        let r = found(InviteUseState::Unused, i64::MAX);
        let mut ok = 0;
        for i in 0..100 {
            let v = valid_value(i);
            if let Ok(verified) = verify(&gate, Some(&v), &r, 0) {
                // SECR-23: 値を panic 出力に載せないよう、比較式だけを assert! に渡す。
                assert!(verified.invitation().secret().expose() == v.expose());
                ok += 1;
            }
        }
        assert_eq!(ok, accepted);
        assert_eq!(gate.calls.load(Ordering::SeqCst), 100);
    }
}

/// 要求ごとに作る前段の口の模型（`attempt_gate` の doc の `PerRequest` と同じ形）。
struct PerRequestGate {
    upstream: AttemptDecision,
    asked: AtomicBool,
    /// 429 を見分けるためだけに持つ。許可の判定には読まない。
    limited: AtomicBool,
}

impl AttemptGate for PerRequestGate {
    async fn admit(&self, kind: AttemptKind, _: Option<&PrincipalId>) -> AttemptDecision {
        if kind != AttemptKind::Invitation || self.asked.swap(true, Ordering::SeqCst) {
            return AttemptDecision::Deny;
        }
        if self.upstream == AttemptDecision::Deny {
            self.limited.store(true, Ordering::SeqCst);
        }
        self.upstream
    }
}

/// 組込み先が出す応答の模型。出力の実行は組込み先で、本体は状態コード・本文を持たない（`LIB-1`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Response {
    status: u16,
    body: &'static str,
}

const STARTED: Response = Response {
    status: 200,
    body: "",
};
const HANDLE_TAKEN: Response = Response {
    status: 409,
    body: r#"{"error":"handle_taken"}"#,
};
const INVITE_INVALID: Response = Response {
    status: 401,
    body: r#"{"error":"invite_invalid"}"#,
};
const RATE_LIMITED: Response = Response {
    status: 429,
    body: r#"{"error":"rate_limited"}"#,
};
const UNAVAILABLE: Response = Response {
    status: 503,
    body: "",
};

struct Case {
    value: Option<SecretString>,
    record: InviteRecord,
    now: i64,
}

fn respond(upstream: AttemptDecision, case: &Case, handle_taken: bool) -> Response {
    let gate = PerRequestGate {
        upstream,
        asked: AtomicBool::new(false),
        limited: AtomicBool::new(false),
    };
    match verify(&gate, case.value.as_ref(), &case.record, case.now) {
        // LIFE-13: ハンドルの状態は、招待の検証を通した後にだけ読む。
        Ok(_) if handle_taken => HANDLE_TAKEN,
        Ok(_) => STARTED,
        Err(InvitationVerifyError::Invalid) if gate.limited.load(Ordering::SeqCst) => RATE_LIMITED,
        Err(InvitationVerifyError::Invalid) => INVITE_INVALID,
        Err(_) => UNAVAILABLE,
    }
}

/// 成立してはならない状態を 100 件ずつ: 値なし・不正な形・不明・使用済み・失効・期限ちょうど・期限 + 1ms。
fn rejected_cases() -> Vec<Case> {
    let case = |value, record, now| Case { value, record, now };
    let unused = found(InviteUseState::Unused, i64::MAX);
    (0..100)
        .flat_map(|i| {
            let mut bad = valid_text(i);
            if i % 2 == 0 {
                bad.truncate(42);
            } else {
                bad.replace_range(i % 43..=i % 43, "+");
            }
            let v = || Some(valid_value(i));
            [
                case(None, unused, 0),
                case(Some(SecretString::new(bad)), unused, 0),
                case(v(), InviteRecord::NotFound, 0),
                case(v(), found(InviteUseState::Consumed, i64::MAX), 0),
                case(v(), found(InviteUseState::Revoked, i64::MAX), 0),
                case(v(), found(InviteUseState::Unused, 1_000), 1_000),
                case(v(), found(InviteUseState::Unused, 1_000), 1_001),
            ]
        })
        .collect()
}

fn usable_cases() -> Vec<Case> {
    (0..100)
        .map(|i| Case {
            value: Some(valid_value(i)),
            record: found(InviteUseState::Unused, 10_000),
            now: 9_999,
        })
        .collect()
}

/// 状態とハンドルの使用済み・未使用を掛け合わせて、現れた応答の種類を集める。
fn response_kinds(cases: &[Case], respond: impl Fn(&Case, bool) -> Response) -> BTreeSet<Response> {
    let respond = &respond;
    cases
        .iter()
        .flat_map(|c| [false, true].map(|taken| respond(c, taken)))
        .collect()
}

// THRT-25・LIFE-4: 招待の状態によらず、失敗の応答は 401 `invite_invalid` の 1 種類。
// ハンドルの有無で変わらないのは、模型が成功の後にだけ読む作りによる（組込み先の順序は見ない）。
#[test]
fn invalid_invitations_share_one_response() {
    let cases = rejected_cases();
    let count = |r: InviteRecord| cases.iter().filter(|c| c.record == r).count();
    assert_eq!(cases.len(), 700);
    assert_eq!(cases.iter().filter(|c| c.value.is_none()).count(), 100);
    assert_eq!(count(InviteRecord::NotFound), 100);
    assert_eq!(count(found(InviteUseState::Consumed, i64::MAX)), 100);
    assert_eq!(count(found(InviteUseState::Revoked, i64::MAX)), 100);
    assert_eq!(count(found(InviteUseState::Unused, 1_000)), 200);
    let kinds = response_kinds(&cases, |c, taken| respond(AttemptDecision::Allow, c, taken));
    assert_eq!(kinds, BTreeSet::from([INVITE_INVALID]));
}

// THRT-25・HOST-26: 上限の後は、有効な招待を含むどの状態でも 429 `rate_limited` の 1 種類。
#[test]
fn limited_attempts_share_one_response() {
    let mut cases = rejected_cases();
    cases.extend(usable_cases());
    let kinds = response_kinds(&cases, |c, taken| respond(AttemptDecision::Deny, c, taken));
    assert_eq!(kinds, BTreeSet::from([RATE_LIMITED]));
}

// 陽性対照: 有効な招待では、模型がハンドルの状態を応答に反映する（`LIFE-13`）。
#[test]
fn usable_invitation_reflects_handle_state() {
    let cases = usable_cases();
    for (taken, expected) in [(false, STARTED), (true, HANDLE_TAKEN)] {
        for c in &cases {
            assert_eq!(respond(AttemptDecision::Allow, c, taken), expected);
        }
    }
}

// 陰性対照: 招待の状態で本文が変わる写し方は、同じ集計で 2 種類以上になる。
#[test]
fn state_dependent_mapping_is_detected() {
    let kinds = response_kinds(&rejected_cases(), |c, taken| {
        if c.record == InviteRecord::NotFound {
            Response {
                body: r#"{"error":"unknown"}"#,
                ..INVITE_INVALID
            }
        } else {
            respond(AttemptDecision::Allow, c, taken)
        }
    });
    assert_eq!(kinds.len(), 2);
}
