//! 登録の完了の入口を、別プロセスの保存先につなぐ試験の子（`TASK-247` の残り・#7970。`LIFE-10`・`LIFE-11`・`AUDB-6`）。
//!
//! 役割: 本物の `verify_registration_finish`・`complete_registration` を呼び、契約の操作を stdin / stdout の行で親へ転送する。
//! 親は `crates/adapter-pg/tests/registration_finish_pg.rs`（PostgreSQL の参照実装）。照会と応答の検証は〔モック〕。
//! 入口を crate の外へ出さず、core から adapter-pg への依存も足さないためにプロセスで分ける（`LIB-2`・`LIB-4`。Claude の案で人の確認待ち）。
//! 行と欄は秘密値を含むので `SecretString` で持ち、パイプだけで渡す（`SECR-6`・`SECR-23`）。
//! 標準入出力の内部のバッファと、契約の型が返す `Vec` は消去の対象外（`SECR-22` は最善努力）。

use std::collections::HashMap;
use std::future::{Future, ready};
use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;

use fandhe_auth_secret::SecretString;

use super::finish_tests::{OpenedStart, STATE_EXP, block_on, runtime_value};
use crate::db_contract::{
    ChangeKind, CredentialId, InvitationRedemption, InvitationStore, PrincipalId, Recorded,
    RegistrationAttempt, RegistrationReplay, ReinvitationRedemption, Rejection, StoreError,
    WebauthnState, WebauthnStateId, WebauthnStatePayload, WebauthnStateStore,
};
use crate::invitation::binding::RegistrationStateUse;
use crate::invitation::finish::{
    RegisterFinishError, RegisterFinishProgress, RegisterFinishRejection, RegisterFinishRequest,
    RegistrationResponseRejection, RegistrationVerifyPort, complete_registration,
    verify_registration_finish,
};
use crate::passkey_state::{StateBinding, StateId, issue_state, store_id_from_text};
use crate::ports::fixed::FixedRng;

/// 行の印。libtest の出力と同じ行に混ざっても、親はここから後ろを読む。
const MARK: &str = "@registration-bridge ";
/// 待ちの上限（試験の値で要件の値ではない）。
const REPLY_WAIT: Duration = Duration::from_secs(60);
const COMMAND_WAIT: Duration = Duration::from_secs(300);
const NOW: i64 = 1_000;
/// 1 つの招待への同時の完了の数。
const PARALLEL: usize = 16;

/// 欄の形（空でない偶数桁の 16 進）。
fn is_hex(text: &str) -> bool {
    !text.is_empty() && text.len().is_multiple_of(2) && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// 欄の符号化。容量を先に取り、伸長で写しを残さない（SECR-10）。
fn hex(bytes: &[u8]) -> SecretString {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        text.push(char::from(DIGITS[usize::from(b >> 4)]));
        text.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    SecretString::new(text)
}

/// 使う直前の復号。戻りは写さず、そのまま型へ移す。
fn unhex(text: &str) -> Option<Vec<u8>> {
    if !is_hex(text) {
        return None;
    }
    let mut bytes = Vec::with_capacity(text.len() / 2);
    for i in (0..text.len()).step_by(2) {
        bytes.push(u8::from_str_radix(&text[i..i + 2], 16).ok()?);
    }
    Some(bytes)
}

/// 親の応答。知らない形は `None`（別の値に丸めない）。
fn parse_reply(line: &str) -> Option<Result<Vec<SecretString>, StoreError>> {
    let mut words = line.split(' ');
    let reply = match words.next()? {
        "ok" => {
            return words
                .map(|w| is_hex(w).then(|| SecretString::new(w)))
                .collect::<Option<Vec<_>>>()
                .map(Ok);
        }
        "rej" => StoreError::Rejected(match words.next()? {
            "consumed" => Rejection::AlreadyConsumed,
            "expired" => Rejection::Expired,
            "registered" => Rejection::AlreadyRegistered,
            _ => return None,
        }),
        "retryable" => StoreError::Retryable,
        "unknown" => StoreError::Unknown,
        _ => return None,
    };
    words.next().is_none().then_some(Err(reply))
}

type Pending = Arc<Mutex<HashMap<u64, Sender<SecretString>>>>;

/// 親へ転送する store。要求から応答までロックを持たない（持つと同時の要求が親に届かない）。
struct Bridge {
    next: AtomicU64,
    pending: Pending,
    /// 通信の失敗や想定外の操作があった。
    broken: AtomicBool,
}

impl Bridge {
    /// stdin の読み取りのスレッドを起こし、`cmd ` の行の受け口を返す。
    fn start() -> (Self, Receiver<String>) {
        let pending = Pending::default();
        let (commands, command_rx) = channel();
        let replies = Arc::clone(&pending);
        std::thread::spawn(move || {
            for line in std::io::stdin().lock().lines() {
                let Ok(line) = line else { break };
                let line = SecretString::new(line);
                let line = line.expose();
                if let Some(command) = line.strip_prefix("cmd ") {
                    if commands.send(command.to_owned()).is_err() {
                        break;
                    }
                } else if let Some((id, rest)) = line.split_once(' ')
                    && let Ok(id) = id.parse::<u64>()
                    && let Some(tx) = replies.lock().unwrap().remove(&id)
                {
                    let _ = tx.send(SecretString::new(rest));
                }
            }
            // EOF の後は応答が来ないので、待っている側を切断で起こす。
            replies.lock().unwrap().clear();
        });
        let bridge = Self {
            next: AtomicU64::new(1),
            pending,
            broken: AtomicBool::new(false),
        };
        (bridge, command_rx)
    }

    fn send(&self, id: u64, op: &str, fields: &[SecretString]) {
        // 行を組み立てず欄ごとに書く。ロックの間は他の出力が割り込まない。
        let mut out = std::io::stdout().lock();
        let written = write!(out, "\n{MARK}{id} {op}")
            .and_then(|()| {
                fields
                    .iter()
                    .try_for_each(|field| write!(out, " {}", field.expose()))
            })
            .and_then(|()| writeln!(out))
            .and_then(|()| out.flush());
        if written.is_err() {
            self.fail();
        }
    }

    fn fail(&self) -> StoreError {
        self.broken.store(true, Ordering::SeqCst);
        StoreError::Unknown
    }

    fn call(&self, op: &str, fields: &[SecretString]) -> Result<Vec<SecretString>, StoreError> {
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = channel();
        self.pending.lock().unwrap().insert(id, tx);
        self.send(id, op, fields);
        let Ok(reply) = rx.recv_timeout(REPLY_WAIT) else {
            return Err(self.fail());
        };
        parse_reply(reply.expose()).unwrap_or_else(|| Err(self.fail()))
    }

    fn done(&self, call: Result<Vec<SecretString>, StoreError>) -> Result<(), StoreError> {
        match call {
            Ok(fields) if fields.is_empty() => Ok(()),
            Ok(_) => Err(self.fail()),
            Err(e) => Err(e),
        }
    }

    fn consume(
        &self,
        id: &WebauthnStateId,
        now_ms: i64,
    ) -> Result<Option<WebauthnState>, StoreError> {
        let fields = [hex(id.as_bytes()), hex(now_ms.to_string().as_bytes())];
        let reply = self.call("consume", &fields)?;
        match reply.as_slice() {
            [] => Ok(None),
            [expires, payload] => {
                let expires = unhex(expires.expose())
                    .and_then(|b| std::str::from_utf8(&b).ok()?.parse().ok())
                    .ok_or_else(|| self.fail())?;
                let payload = unhex(payload.expose())
                    .and_then(WebauthnStatePayload::new)
                    .ok_or_else(|| self.fail())?;
                Ok(Some(WebauthnState::new(id.clone(), expires, payload)))
            }
            _ => Err(self.fail()),
        }
    }

    fn matched(&self, replay: &RegistrationReplay) -> Result<Option<PrincipalId>, StoreError> {
        let fields = [
            hex(replay.state().as_bytes()),
            hex(replay.invitation().secret().expose().as_bytes()),
            hex(replay.credential().as_bytes()),
            hex(replay.binding().secret().expose().as_bytes()),
        ];
        let reply = self.call("match", &fields)?;
        match reply.as_slice() {
            [] => Ok(None),
            [principal] => unhex(principal.expose())
                .and_then(PrincipalId::new)
                .map(Some)
                .ok_or_else(|| self.fail()),
            _ => Err(self.fail()),
        }
    }

    fn redeem(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let (input, records) = redemption.into_parts();
        let kinds: Vec<ChangeKind> = records.iter().map(|r| r.kind()).collect();
        if kinds != [ChangeKind::PrincipalCreation] {
            return Err(self.fail());
        }
        let first = input.first_credential();
        let fields = [
            hex(input.state().as_bytes()),
            hex(input.invitation().secret().expose().as_bytes()),
            hex(input.principal().as_bytes()),
            hex(first.credential_id().as_bytes()),
            hex(input.binding().secret().expose().as_bytes()),
            hex(now_ms.to_string().as_bytes()),
        ];
        self.done(self.call("redeem", &fields))
    }
}

#[cfg(test)]
impl WebauthnStateStore for Bridge {
    fn issue_webauthn_state(
        &self,
        state: &WebauthnState,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let fields = [
            hex(state.id().as_bytes()),
            hex(state.expires_at_ms().to_string().as_bytes()),
            hex(&state.payload().expose()),
        ];
        ready(self.done(self.call("issue", &fields)))
    }

    fn consume_webauthn_state(
        &self,
        id: &WebauthnStateId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<WebauthnState>, StoreError>> + Send {
        ready(self.consume(id, now_ms))
    }
}

#[cfg(test)]
impl InvitationStore for Bridge {
    fn find_invitation(
        &self,
        _: &crate::db_contract::PresentedInvitation,
    ) -> impl std::future::Future<
        Output = Result<crate::invitation::InviteRecord, crate::db_contract::StoreError>,
    > + Send {
        std::future::ready(Err(crate::db_contract::StoreError::Unknown))
    }
    fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.redeem(redemption, now_ms))
    }

    fn redeem_reinvitation(
        &self,
        _: Recorded<ReinvitationRedemption>,
        _: i64,
    ) -> impl Future<Output = Result<PrincipalId, StoreError>> + Send {
        ready(Err(self.fail()))
    }

    fn record_registration_attempt(
        &self,
        _: Recorded<RegistrationAttempt>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(self.fail()))
    }

    fn match_registration_attempt(
        &self,
        replay: &RegistrationReplay,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        ready(self.matched(replay))
    }
}

/// 保存した本体が渡ったときだけ通す検証の口〔モック〕。
struct Verifier<'a> {
    body: &'a SecretString,
    credential: &'a CredentialId,
}

impl RegistrationVerifyPort for Verifier<'_> {
    fn verify_registration(
        &self,
        state_body: &SecretString,
    ) -> Result<CredentialId, RegistrationResponseRejection> {
        if state_body.expose() == self.body.expose() {
            Ok(self.credential.clone())
        } else {
            Err(RegistrationResponseRejection)
        }
    }
}

/// 開いた 1 回の開始と、その要求の値。
struct Attempt {
    start: OpenedStart,
    state_id: StateId,
    body: SecretString,
    principal: PrincipalId,
    credential: CredentialId,
}

impl Attempt {
    fn finish(&self, bridge: &Bridge) -> Result<RegisterFinishProgress, RegisterFinishError> {
        let request = RegisterFinishRequest {
            state_id: Some(self.state_id.clone()),
            binding: self.start.presented_binding(),
            invitation: self.start.presented_invitation(),
            claimed_credential: self.credential.clone(),
        };
        let verifier = Verifier {
            body: &self.body,
            credential: &self.credential,
        };
        block_on(verify_registration_finish(
            bridge,
            bridge,
            &self.start,
            &verifier,
            request,
            NOW,
        ))
    }

    /// 初回の完了。再送と扱われたら `Internal`。
    fn complete(&self, bridge: &Bridge) -> Result<PrincipalId, RegisterFinishError> {
        match self.finish(bridge)? {
            RegisterFinishProgress::AlreadyCompleted(_) => Err(RegisterFinishError::Internal),
            RegisterFinishProgress::ReadyToComplete(bound, verified) => block_on(
                complete_registration(bridge, bound, verified, self.principal.clone(), NOW),
            ),
        }
    }
}

struct Opener<'a> {
    bridge: &'a Bridge,
    // state の ID が重ならないように、1 回の実行で 1 つの乱数を使い続ける。
    rng: FixedRng,
    count: u64,
}

impl Opener<'_> {
    fn open(&mut self, mut start: OpenedStart) -> Attempt {
        self.count += 1;
        let body = runtime_value("c");
        let state_id = block_on(issue_state(
            self.bridge,
            &self.rng,
            &StateBinding::Register,
            &body,
            NOW,
            STATE_EXP - NOW,
        ))
        .expect("issue state");
        start.state = store_id_from_text(state_id.expose()).expect("state id");
        Attempt {
            start,
            state_id,
            body,
            principal: PrincipalId::new(format!("principal-{}", self.count).into_bytes())
                .expect("principal"),
            credential: CredentialId::new(format!("credential-{}", self.count).into_bytes())
                .expect("credential"),
        }
    }

    /// 招待を親に置かせる（試験の準備で、契約の操作ではない）。
    fn seed(&self, start: &OpenedStart) {
        let invitation = start.presented_invitation();
        let fields = [hex(invitation.secret().expose().as_bytes())];
        self.bridge
            .done(self.bridge.call("seed", &fields))
            .expect("seed");
    }

    /// 同じ招待への別々の開始を [`PARALLEL`] 個開き、一斉に完了する。
    /// 返す欄は成功・招待の使用済み・その他の件数と、成功ごとの本人と credential。
    fn race(&mut self) -> Vec<SecretString> {
        let first = OpenedStart::new();
        self.seed(&first);
        let others: Vec<OpenedStart> = (1..PARALLEL)
            .map(|_| first.another_with_same_invitation())
            .collect();
        let attempts: Vec<Attempt> = std::iter::once(first)
            .chain(others)
            .map(|start| self.open(start))
            .collect();
        let gate = Barrier::new(PARALLEL);
        let bridge = self.bridge;
        let results: Vec<_> = std::thread::scope(|scope| {
            let handles: Vec<_> = attempts
                .iter()
                .map(|attempt| {
                    let gate = &gate;
                    scope.spawn(move || {
                        gate.wait();
                        attempt.complete(bridge)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("finish thread"))
                .collect()
        });
        let consumed = results
            .iter()
            .filter(|r| {
                **r == Err(RegisterFinishError::Rejected(
                    RegisterFinishRejection::InvitationConsumed,
                ))
            })
            .count();
        let mut winners = Vec::new();
        for (attempt, result) in attempts.iter().zip(&results) {
            if let Ok(principal) = result {
                winners.push(hex(principal.as_bytes()));
                winners.push(hex(attempt.credential.as_bytes()));
            }
        }
        let success = winners.len() / 2;
        let mut fields = counts(&[success, consumed, PARALLEL - success - consumed]);
        fields.extend(winners);
        fields
    }
}

/// 件数の欄。
fn counts(values: &[usize]) -> Vec<SecretString> {
    values
        .iter()
        .map(|n| SecretString::new(n.to_string()))
        .collect()
}

/// 親の指示で場面を流す子。親なしで起こすと指示の待ちが切れて失敗する。
#[test]
#[ignore = "child entry: spawned by adapter-pg tests/registration_finish_pg.rs"]
fn registration_finish_bridge_child() {
    let (bridge, commands) = Bridge::start();
    bridge.send(0, "ready", &[]);
    let mut opener = Opener {
        bridge: &bridge,
        rng: FixedRng::new(1),
        count: 0,
    };
    let mut completed: Vec<Attempt> = Vec::new();
    loop {
        let command = commands.recv_timeout(COMMAND_WAIT).expect("parent command");
        let report = match command.split_once(' ').unwrap_or((command.as_str(), "")) {
            ("race", "") => opener.race(),
            // 招待を n 件完了し、照会を使用済みに変えて再送に備える。
            ("prepare", n) => {
                let n: usize = n.parse().expect("count");
                completed.clear();
                for _ in 0..n {
                    let start = OpenedStart::new();
                    opener.seed(&start);
                    let mut attempt = opener.open(start);
                    if attempt.complete(&bridge) == Ok(attempt.principal.clone()) {
                        attempt.start.use_state = RegistrationStateUse::Consumed;
                        completed.push(attempt);
                    }
                }
                counts(&[completed.len()])
            }
            // 同じ要求を送り直す。欄は最初と同じ本人・別の本人・それ以外の件数。
            ("replay", times) => {
                let times: usize = times.parse().expect("count");
                let (mut same, mut different, mut other) = (0usize, 0usize, 0usize);
                for attempt in &completed {
                    for _ in 0..times {
                        match attempt.finish(&bridge) {
                            Ok(RegisterFinishProgress::AlreadyCompleted(p))
                                if p == attempt.principal =>
                            {
                                same += 1;
                            }
                            Ok(RegisterFinishProgress::AlreadyCompleted(_)) => different += 1,
                            _ => other += 1,
                        }
                    }
                }
                counts(&[same, different, other])
            }
            ("quit", "") => break,
            _ => panic!("unknown command"),
        };
        assert!(!bridge.broken.load(Ordering::SeqCst), "bridge failed");
        bridge.send(0, "result", &report);
    }
}

// AUDB-28: 親の知らない応答を成功や「記録なし」に丸めない。
#[test]
fn unknown_replies_are_not_read_as_success() {
    let parsed = |line| {
        parse_reply(line).map(|reply| {
            reply.map(|fields| {
                fields
                    .iter()
                    .map(|f| f.expose().to_owned())
                    .collect::<Vec<_>>()
            })
        })
    };
    assert_eq!(parsed("ok"), Some(Ok(vec![])));
    assert_eq!(parsed("ok 6162"), Some(Ok(vec!["6162".to_owned()])));
    assert_eq!(parsed("unknown"), Some(Err(StoreError::Unknown)));
    for bad in ["", "OK", "ok 6", "ok zz", "rej", "rej other", "unknown x"] {
        assert_eq!(parsed(bad), None, "{bad}");
    }
}
