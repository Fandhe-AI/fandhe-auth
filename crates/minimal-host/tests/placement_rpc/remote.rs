//! 分離の側（親）。子プロセスを 1 つ起動し、操作ごとに 1 行を送って 1 行を受ける。
//!
//! 転送の失敗（終了・途切れ・読めない行・時間切れ）は比較不能に数え、呼び出しには `Unknown` を返す。
//! 秘密値は stdin・stdout のパイプだけで渡し、argv・環境変数に置かない（`SECR-6`）。

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fandhe_auth_core::db_contract::*;
use fandhe_auth_core::signing_alg::SigningAlg;
use fandhe_auth_db_tests::contract::session::SessionValueHashSource;
use fandhe_auth_minimal_host::MemoryStore;
use fandhe_auth_secret::SecretString;
use ring::rand::{SecureRandom, SystemRandom};

use super::codec::{self, R, W};
use super::local::{Counts, Prep, Traced};
use super::{CHILD_TEST, CaseLog, MARK, block_on};

/// 応答を待つ上限。
const WAIT_LIMIT: Duration = Duration::from_secs(60);

/// 陽性対照のために親の側で作る誤り。
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    None,
    /// 復号で `AlreadyRegistered` を別の拒否に取り違える。
    SwapRejection,
    /// 子を起動の直後に止める。
    ChildGone,
}

struct Pipe {
    stdin: ChildStdin,
    lines: Receiver<SecretString>,
    dead: bool,
}

// SECR-11・SECR-13: 中の値を出さない固定の文字列にする。
impl std::fmt::Debug for Pipe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pipe").finish_non_exhaustive()
    }
}

pub struct Remote {
    child: Mutex<Child>,
    pipe: Mutex<Pipe>,
    fault: Fault,
    log: Arc<CaseLog>,
}

// SECR-11・SECR-13: 中の値を出さない固定の文字列にする。
impl std::fmt::Debug for Remote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Remote").finish_non_exhaustive()
    }
}

impl Remote {
    pub fn spawn(fault: Fault, log: Arc<CaseLog>) -> Self {
        let exe = std::env::current_exe().expect("current exe");
        let mut child = Command::new(exe)
            .args([
                CHILD_TEST,
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn child");
        let stdin = child.stdin.take().expect("child stdin");
        let stdout = child.stdout.take().expect("child stdout");
        let (send, lines) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { return };
                let line = SecretString::new(line);
                // 試験の枠の出力が同じ行の前に付くので、印の位置で切る。
                if let Some((_, body)) = line.expose().split_once(MARK)
                    && send.send(SecretString::new(body)).is_err()
                {
                    return;
                }
            }
        });
        if fault == Fault::ChildGone {
            child.kill().expect("kill child");
            child.wait().expect("wait child");
        }
        Self {
            child: Mutex::new(child),
            pipe: Mutex::new(Pipe {
                stdin,
                lines,
                dead: false,
            }),
            fault,
            log,
        }
    }

    fn exchange(&self, request: W) -> Option<SecretString> {
        let mut pipe = self.pipe.lock().expect("pipe");
        if pipe.dead {
            return None;
        }
        let line = request.finish();
        let sent =
            writeln!(pipe.stdin, "{MARK}{}", line.expose()).and_then(|()| pipe.stdin.flush());
        let answer = sent
            .ok()
            .and_then(|()| pipe.lines.recv_timeout(WAIT_LIMIT).ok());
        pipe.dead = answer.is_none();
        answer
    }

    fn call<T>(
        &self,
        request: W,
        decode: impl FnOnce(&mut R) -> Option<T>,
    ) -> Result<T, StoreError> {
        let answer = self.exchange(request);
        let decoded = answer.as_ref().and_then(|line| {
            let mut r = R::new(line.expose());
            match r.word()? {
                "ok" => decode(&mut r).map(Ok),
                "err" => codec::error_from(r.word()?).map(|e| Err(self.distort(e))),
                _ => None,
            }
        });
        decoded.unwrap_or_else(|| {
            self.log.mark_incomparable();
            Err(StoreError::Unknown)
        })
    }

    fn distort(&self, e: StoreError) -> StoreError {
        if self.fault == Fault::SwapRejection
            && e == StoreError::Rejected(Rejection::AlreadyRegistered)
        {
            StoreError::Rejected(Rejection::AlreadyConsumed)
        } else {
            e
        }
    }

    fn unit(&self, request: W) -> Result<(), StoreError> {
        self.call(request, |_| Some(()))
    }

    /// 判定の流れのケースを子で流す。
    pub fn flow_case(&self, name: &str) -> Result<String, StoreError> {
        self.call(W::new("flow").text(name), |r| r.text())
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        if let Ok(child) = self.child.get_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn counts(r: &mut R) -> Option<Counts> {
    Some([r.num()?, r.num()?, r.num()?])
}

impl SessionValueHashSource for Remote {
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash {
        crate::support::value_hash(presented)
    }
}

impl SessionStore for Remote {
    async fn insert_session(&self, record: Recorded<SessionRecord>) -> Result<(), StoreError> {
        let w = codec::put_recorded(W::new("session.insert"), record, |w, s| {
            codec::put_session_record(w, &s)
        });
        self.unit(w)
    }

    async fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> Result<Option<AuthenticatedSession>, StoreError> {
        let w = W::new("session.authenticate")
            .text(presented.secret().expose())
            .num(now_ms);
        self.call(w, |r| {
            r.opt(|r| {
                let session = codec::get_session_id(r)?;
                Some(AuthenticatedSession::new(session, codec::get_principal(r)?))
            })
        })
    }

    async fn touch_session(
        &self,
        _: &SessionId,
        _: i64,
        _: SessionTouchInterval,
    ) -> Result<SessionTouchOutcome, StoreError> {
        self.log.mark_incomparable();
        Err(StoreError::Unknown)
    }

    async fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> Result<(), StoreError> {
        let w = codec::put_recorded(W::new("session.revoke"), revocation, |w, c| {
            w.text(c.id().expose()).num(c.at_ms())
        });
        self.unit(w)
    }

    async fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> Result<(), StoreError> {
        self.log.mark_incomparable();
        Err(StoreError::Unknown)
    }

    async fn record_session_reauthentication(
        &self,
        _: Recorded<SessionReauthentication>,
    ) -> Result<(), StoreError> {
        self.log.mark_incomparable();
        Err(StoreError::Unknown)
    }

    async fn session_authentication(
        &self,
        _: &SessionId,
        _: i64,
    ) -> Result<Option<SessionAuthentication>, StoreError> {
        self.log.mark_incomparable();
        Err(StoreError::Unknown)
    }

    async fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> Result<(), StoreError> {
        let w = codec::put_recorded(W::new("session.scope"), assignment, |w, c| {
            codec::put_session_scope(w.text(c.id().expose()), c.scope()).num(c.at_ms())
        });
        self.unit(w)
    }

    async fn list_principal_sessions(
        &self,
        principal: &PrincipalId,
        current: Option<&SessionId>,
        now_ms: i64,
    ) -> Result<Vec<PrincipalSessionSummary>, StoreError> {
        let w = codec::put_principal(W::new("session.list"), principal)
            .opt(current, |w, id| w.text(id.expose()))
            .num(now_ms);
        self.call(w, |r| r.list(codec::get_summary))
    }
}

impl AuthCodeStore for Remote {
    async fn issue_auth_code(&self, code: &NewAuthCode) -> Result<(), StoreError> {
        self.unit(codec::put_new_code(W::new("auth.issue"), code))
    }

    async fn exchange_auth_code(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
    ) -> Result<AuthCodeGrant, StoreError> {
        let w = W::new("auth.exchange").text(code.secret().expose());
        let w = codec::put_binding(w, presented).num(now_ms);
        let w = codec::put_recorded(w, issued, codec::put_token_set);
        self.call(w, codec::get_grant)
    }
}

impl TokenStore for Remote {
    async fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> Result<RefreshRotationOutcome, StoreError> {
        let w = codec::put_recorded(W::new("token.rotate"), rotation, |w, c| {
            codec::put_rotation(w, &c)
        });
        self.call(w, |r| match r.word()? {
            "rotated" => Some(RefreshRotationOutcome::Rotated),
            "reuse" => Some(RefreshRotationOutcome::ReuseDetected),
            _ => None,
        })
    }

    async fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> Result<(), StoreError> {
        let w = codec::put_recorded(W::new("token.revoke"), revocation, |w, c| {
            w.text(c.presented().secret().expose())
                .bytes(c.client().as_bytes())
                .num(c.at_ms())
        });
        self.unit(w)
    }
}

impl PendingAuthzStore for Remote {
    async fn hold_pending_authz(
        &self,
        pending: &NewPendingAuthz,
        capacity: PendingAuthzCapacity,
    ) -> Result<(), StoreError> {
        self.unit(codec::put_new_pending(
            W::new("pending.hold"),
            pending,
            capacity,
        ))
    }

    async fn find_pending_authz(
        &self,
        key: &PendingAuthzKey,
        now_ms: i64,
    ) -> Result<Option<HeldPendingAuthz>, StoreError> {
        let w = W::new("pending.find")
            .text(key.secret().expose())
            .num(now_ms);
        self.call(w, |r| r.opt(codec::get_held))
    }

    async fn resume_pending_authz(
        &self,
        key: &PendingAuthzKey,
        now_ms: i64,
    ) -> Result<Option<HeldPendingAuthz>, StoreError> {
        let w = W::new("pending.resume")
            .text(key.secret().expose())
            .num(now_ms);
        self.call(w, |r| r.opt(codec::get_held))
    }

    async fn purge_expired_pending_authz(&self, now_ms: i64) -> Result<u64, StoreError> {
        self.call(W::new("pending.purge").num(now_ms), |r| r.num())
    }
}

impl WebauthnStateStore for Remote {
    async fn issue_webauthn_state(&self, state: &WebauthnState) -> Result<(), StoreError> {
        self.unit(codec::put_webauthn(W::new("webauthn.issue"), state))
    }

    async fn consume_webauthn_state(
        &self,
        id: &WebauthnStateId,
        now_ms: i64,
    ) -> Result<Option<WebauthnState>, StoreError> {
        let w = W::new("webauthn.consume").bytes(id.as_bytes()).num(now_ms);
        self.call(w, |r| r.opt(codec::get_webauthn))
    }
}

impl DeviceRequestStore for Remote {
    async fn start_device_request(&self, request: &NewDeviceRequest) -> Result<(), StoreError> {
        self.unit(codec::put_device(W::new("device.start"), request))
    }

    async fn insert_unique_user_code(
        &self,
        request: &NewDeviceRequest,
        user_code: &UserCodeHmac,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let w = codec::put_device(W::new("device.code"), request)
            .bytes(&user_code.expose())
            .num(now_ms);
        self.unit(w)
    }

    async fn approve_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        self.unit(W::new("device.approve").bytes(id.as_bytes()).num(now_ms))
    }

    async fn deny_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        self.unit(W::new("device.deny").bytes(id.as_bytes()).num(now_ms))
    }

    async fn exchange_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        self.unit(W::new("device.exchange").bytes(id.as_bytes()).num(now_ms))
    }

    async fn device_request_state(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> Result<Option<DeviceRequestState>, StoreError> {
        let w = W::new("device.state").bytes(id.as_bytes()).num(now_ms);
        self.call(w, |r| r.opt(codec::get_device_state))
    }
}

impl SigningKeyStore for Remote {
    async fn register_signing_key(&self, key: &NewSigningKey) -> Result<(), StoreError> {
        self.unit(codec::put_signing_key(W::new("signing.register"), key))
    }

    async fn switch_active_signing_key(
        &self,
        key: &NewSigningKey,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        self.unit(codec::put_signing_key(W::new("signing.switch"), key).num(now_ms))
    }

    async fn active_signing_keys(&self, alg: SigningAlg) -> Result<Vec<SigningKeyId>, StoreError> {
        let w = codec::put_signing_alg(W::new("signing.active"), alg);
        self.call(w, |r| r.list(|r| SigningKeyId::new(r.text()?)))
    }
}

impl IssuanceStore for Remote {
    async fn issue_with_request_id(
        &self,
        issuance: &NewIssuance,
    ) -> Result<IssuanceOutcome, StoreError> {
        let w = codec::put_issuance(W::new("issuance.issue"), issuance);
        self.call(w, |r| match r.word()? {
            "issued" => Some(IssuanceOutcome::Issued),
            "already" => Some(IssuanceOutcome::AlreadyIssued),
            _ => None,
        })
    }

    async fn issuance_exists(&self, id: &IssuanceRequestId) -> Result<bool, StoreError> {
        self.call(W::new("issuance.exists").bytes(id.as_bytes()), |r| r.num())
    }

    async fn issued_clients_of_principal(
        &self,
        principal: &PrincipalId,
    ) -> Result<Vec<IssuedClientId>, StoreError> {
        let w = codec::put_principal(W::new("issuance.clients"), principal);
        self.call(w, |r| r.list(|r| IssuedClientId::new(r.bytes()?)))
    }
}

impl ExternalStore for Remote {
    async fn put_connection_registration(
        &self,
        registration: &ExternalRegistration,
    ) -> Result<(), StoreError> {
        self.unit(codec::put_registration(
            W::new("external.put"),
            registration,
        ))
    }

    async fn list_connection_registrations(&self) -> Result<Vec<ExternalRegistration>, StoreError> {
        self.call(W::new("external.list"), |r| r.list(codec::get_registration))
    }
}

impl RecoveryCodeStore for Remote {
    async fn consume_recovery_code(&self, code: &PresentedRecoveryCode) -> Result<(), StoreError> {
        self.unit(codec::put_presented_recovery(
            W::new("recovery.consume"),
            code,
        ))
    }

    async fn find_recovery_code_owner(
        &self,
        id: &RecoveryCodeId,
        secret: &SecretString,
    ) -> Result<Option<PrincipalId>, StoreError> {
        let w = W::new("recovery.owner")
            .bytes(id.as_bytes())
            .text(secret.expose());
        self.call(w, |r| r.opt(codec::get_principal))
    }

    async fn revoke_unused_recovery_codes(
        &self,
        revocation: Recorded<RecoveryCodeRevocation>,
    ) -> Result<(), StoreError> {
        let w = codec::put_recorded(W::new("recovery.revoke"), revocation, |w, c| {
            w.bytes(c.principal().as_bytes()).num(c.at_ms())
        });
        self.unit(w)
    }

    async fn reissue_recovery_codes(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
    ) -> Result<(), StoreError> {
        let w = codec::put_recorded(W::new("recovery.reissue"), reissue, |w, c| {
            codec::put_reissue(w, &c)
        });
        self.unit(w)
    }
}

impl Prep for Remote {
    async fn seed_session(
        &self,
        id: &SessionId,
        created_at_ms: i64,
        auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        let w = W::new("prep.seed_session")
            .text(id.expose())
            .num(created_at_ms)
            .num(auth_time_ms)
            .num(expires_at_ms);
        self.unit(w)
    }

    async fn issued_counts(&self, code: &AuthCodeValue) -> Result<Counts, StoreError> {
        let w = W::new("prep.count_issued").text(code.secret().expose());
        self.call(w, counts)
    }

    async fn seed_first_refresh(
        &self,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> Result<(), StoreError> {
        let w = codec::put_refresh(W::new("prep.seed_refresh"), first);
        self.unit(w.bytes(client.as_bytes()))
    }

    async fn refresh_counts(&self, jtis: &[RefreshJti], now_ms: i64) -> Result<Counts, StoreError> {
        let w = codec::put_list(W::new("prep.count_refresh"), jtis, |w, j| {
            w.bytes(j.as_bytes())
        });
        self.call(w.num(now_ms), counts)
    }
}

// SECR-13・SECR-21・SECR-32: 秘密値を持たせた入れ物の `Debug` は固定の文字列だけを出す。
// 出力全体を固定するので、値・長さ・ハッシュのどれが混ざっても失敗する。
#[test]
fn secr13_secr32_secret_holders_debug_is_fixed() {
    let mut bytes = [0u8; 32];
    SystemRandom::new().fill(&mut bytes).expect("random");
    let secret: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let check = |value: &dyn std::fmt::Debug, expected: &str| {
        assert_eq!(format!("{value:?}"), expected);
        assert_eq!(format!("{value:#?}"), expected);
    };

    let w = W::new("put").word(&secret);
    check(&w, "W { .. }");
    let line = w.finish();
    check(&R::new(line.expose()), "R { .. }");

    let store = MemoryStore::new();
    let code = NewRecoveryCode::new(
        RecoveryCodeId::new(vec![1]).expect("id"),
        SecretString::new(secret.as_str()),
    )
    .expect("code");
    let acting = crate::support::acting(&store, 1);
    let reissue = RecoveryCodeReissue::new(acting, vec![code]).expect("reissue");
    let reissue = Recorded::new(reissue, ChangeKind::Revocation).with_kind(ChangeKind::Issuance);
    block_on(store.reissue_recovery_codes(reissue)).expect("reissue");
    check(&Traced::new(store, Arc::default()), "Traced { .. }");

    // 受けた行に秘密値が残っている状態の `Pipe` と `Remote`。
    let remote = Remote::spawn(Fault::None, Arc::default());
    let (send, lines) = channel();
    send.send(SecretString::new(secret.as_str())).expect("send");
    {
        let mut pipe = remote.pipe.lock().expect("pipe");
        pipe.lines = lines;
        check(&*pipe, "Pipe { .. }");
    }
    check(&remote, "Remote { .. }");
    check(&Traced::new(remote, Arc::default()), "Traced { .. }");
}
