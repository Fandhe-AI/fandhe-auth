//! 認証セッションの認証を、core の型を外に出さずに同期で呼ぶ試験専用の口（TASK-716・#7891）。
//!
//! 役割: core への辺を持たない試験の crate（`load-harness`）が、保存先の操作を並行に呼べるようにする。
//! 認可や認証の判定は持たず、保存先の契約の操作の答えを 3 値に写すだけ。名前は仮称（`ACPT-7`）。

use std::fmt;
use std::future::Future;
use std::ops::Deref;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedSession, PrincipalId, Recorded, SessionLineageId, SessionRecord,
    SessionStore, SessionValueHash,
};
use fandhe_auth_core::ports::Rng;
use fandhe_auth_secret::SecretString;

use crate::host::{AcceptedFlow, MinimalHost};

/// 試験用のセッションの寿命（要件の値ではない）。
const LIFETIME_MS: i64 = 86_400_000;

/// 保存済みのセッションを指す値。中身は取り出せない。
pub struct SessionCall(PresentedSession);

impl fmt::Debug for SessionCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionCall(<redacted>)")
    }
}

/// [`MinimalHost::prepare_session_call`] の誤り。種別だけを持ち、値を載せない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionCallError {
    /// 受け付け中でない。
    NotAccepting,
    /// 乱数を取れなかった。
    Rng,
    /// 保存できなかった（結果が分からない場合を含む）。
    Store,
}

impl fmt::Display for SessionCallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotAccepting => "host is not accepting",
            Self::Rng => "random source failed",
            Self::Store => "session was not stored",
        })
    }
}

impl std::error::Error for SessionCallError {}

/// [`MinimalHost::authenticate_session_call`] の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionCallOutcome {
    /// 保存先が有効なセッションを返した。
    Authenticated,
    /// 保存先が該当なしと答えた。
    NotAuthenticated,
    /// 受け付け中でない・保存先の失敗・未完了。成功にも拒否にも数えない（`AUDB-5`）。
    Unavailable,
}

/// メモリ実装の future は待たないので 1 回だけ poll する。未完了は `None`。
fn poll_once<T>(f: impl Future<Output = T>) -> Option<T> {
    match pin!(f).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

impl MinimalHost {
    /// 受け付けてから、セッションを 1 件保存し、それを指す値を返す。値はポートの乱数から作る。
    ///
    /// # Errors
    /// 起動前・停止の開始後は `NotAccepting`、乱数の失敗は `Rng`、保存できなければ `Store`。
    pub fn prepare_session_call(&self) -> Result<SessionCall, SessionCallError> {
        let flow = self.accept().map_err(|_| SessionCallError::NotAccepting)?;
        flow.prepare_session_call()
    }

    /// 受け付けてから、`call` のセッションを保存先に問い合わせる。時刻は渡された時計の値。
    pub fn authenticate_session_call(&self, call: &SessionCall) -> SessionCallOutcome {
        match self.accept() {
            Ok(flow) => flow.authenticate_session_call(call),
            Err(_) => SessionCallOutcome::Unavailable,
        }
    }
}

/// 受け直さない口。停止の開始後も、受け付け済みの流れは続けられる。
impl<H: Deref<Target = MinimalHost>> AcceptedFlow<H> {
    /// [`MinimalHost::prepare_session_call`] の、受付済みの版。
    ///
    /// # Errors
    /// 乱数の失敗は `Rng`、保存できなければ `Store`。
    pub fn prepare_session_call(&self) -> Result<SessionCall, SessionCallError> {
        prepare(&self.host)
    }

    /// [`MinimalHost::authenticate_session_call`] の、受付済みの版。
    pub fn authenticate_session_call(&self, call: &SessionCall) -> SessionCallOutcome {
        authenticate(&self.host, call)
    }
}

/// 呼び出し元が受付の値を持っていること。
fn prepare(host: &MinimalHost) -> Result<SessionCall, SessionCallError> {
    let ports = host.ports();
    let mut bytes = [0; 32];
    let mut lineage = [0; 16];
    ports
        .rng()
        .fill(&mut bytes)
        .and_then(|()| ports.rng().fill(&mut lineage))
        .map_err(|_| SessionCallError::Rng)?;
    let value: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let mut hash = [0; 32];
    hash.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, value.as_bytes()).as_ref());
    let presented =
        PresentedSession::new(SecretString::new(value)).ok_or(SessionCallError::Store)?;

    let now_ms = ports.clock().now();
    let record = SessionRecord::at_login(
        SessionLineageId::new(lineage.to_vec()).ok_or(SessionCallError::Store)?,
        PrincipalId::new(vec![1]).ok_or(SessionCallError::Store)?,
        SessionValueHash::new(hash),
        now_ms,
        now_ms
            .checked_add(LIFETIME_MS)
            .ok_or(SessionCallError::Store)?,
        // 検査を通ったその時点の設定の値を行へ書く（`SESS-19`・`SESS-24`）。
        host.config().config().session_idle_timeout(),
        // 行を作る直前に時計の口から取り直す（作成時刻を使い回さない）。
        ports.clock().now(),
    )
    .map_err(|_| SessionCallError::Store)?;
    poll_once(
        host.store()
            .insert_session(Recorded::new(record, ChangeKind::Issuance)),
    )
    .and_then(Result::ok)
    .ok_or(SessionCallError::Store)?;
    Ok(SessionCall(presented))
}

/// 呼び出し元が受付の値を持っていること。
fn authenticate(host: &MinimalHost, call: &SessionCall) -> SessionCallOutcome {
    let now_ms = host.ports().clock().now();
    match poll_once(host.store().authenticate_session(&call.0, now_ms)) {
        Some(Ok(Some(_))) => SessionCallOutcome::Authenticated,
        Some(Ok(None)) => SessionCallOutcome::NotAuthenticated,
        Some(Err(_)) | None => SessionCallOutcome::Unavailable,
    }
}
