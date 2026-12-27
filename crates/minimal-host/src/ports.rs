//! 組込み先が渡す依存ポートの代替実装（固定値と失敗の注入。`LIB-5`・`LIB-7`・`DPOL-3`）。
//!
//! 役割: 試験が本体へ渡すポートを持つ。実際の通信・保存・OS の時刻と乱数は使わない。
//! どの型にも `Default` を置かず、結果は呼ぶ側が明示して渡す（許可に倒れる既定を作らない）。
//! 試験専用で、本番では使わない。名前は仮称で人が確定する（`ACPT-7`）。
//! [`HostPorts`] は core に無い `HostDeps`（`HOST-21`）の代わりではない。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use fandhe_auth_core::auth_event_sink::{AuthEvent, AuthEventSink, SinkError};
use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_core::host_authorizer::{
    ActorId, AdminAction, AuthorizeError, Decision, HostAuthorizer, ResourceId,
};
use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundRequest, OutboundResponse,
};
use fandhe_auth_core::ports::{Clock, Rng, RngError};
use fandhe_auth_core::secret_provider::{ConnectionSecrets, SecretError, SecretProvider};
use fandhe_auth_secret::SecretString;

/// 固定の時刻（Unix エポックからの UTC ミリ秒）。
#[derive(Debug, Clone, Copy)]
pub struct FixedClock {
    now_ms: i64,
}

impl FixedClock {
    /// `now_ms` を返し続ける時計を作る。
    #[must_use]
    pub fn new(now_ms: i64) -> Self {
        Self { now_ms }
    }

    /// 固定の現在時刻。
    #[must_use]
    pub fn now_ms(&self) -> i64 {
        self.now_ms
    }
}

impl Clock for FixedClock {
    fn now(&self) -> i64 {
        self.now_ms
    }
}

/// 再現できる乱数の代替。予測できる値なので本番に使わない。
///
/// **`Rng` の契約の表に合格する本番の実装ではない。** 同じ `seed` の別インスタンスは同じ列を返し、列は 256 バイトで繰り返す。
#[derive(Debug)]
pub struct FixedRng {
    next: AtomicU64,
    failure: Option<RngError>,
}

impl FixedRng {
    /// 同じ `seed` からは同じ列になり、呼ぶたびに次の値を返す。
    #[must_use]
    pub fn seeded(seed: u64) -> Self {
        Self {
            next: AtomicU64::new(seed),
            failure: None,
        }
    }

    /// 長さ 1 以上の要求に常に `failure` を返す。
    #[must_use]
    pub fn failing(failure: RngError) -> Self {
        Self {
            next: AtomicU64::new(0),
            failure: Some(failure),
        }
    }
}

impl Rng for FixedRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        if buf.is_empty() {
            return Ok(());
        }
        if let Some(e) = self.failure {
            return Err(e);
        }
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        // 奇数を掛けるので n が違えば 8 バイトの並びも違う。位置ごとのずらしで 1 回の中の反復も避ける。
        let block = n.wrapping_mul(0x0101_0101_0101_0101).to_le_bytes();
        for ((out, byte), i) in buf
            .iter_mut()
            .zip(block.iter().cycle())
            .zip((0..=u8::MAX).cycle())
        {
            *out = byte.wrapping_add(i.wrapping_mul(0x9D));
        }
        Ok(())
    }
}

/// 通信しない外向き通信の代替。要求は保存せずに捨てる。
#[derive(Debug, Clone, Copy)]
pub struct FixedHttp {
    result: Result<u16, OutboundError>,
}

impl FixedHttp {
    /// `Ok` はその状態と空の本文の応答、`Err` はその失敗を返し続ける。
    #[must_use]
    pub fn new(result: Result<u16, OutboundError>) -> Self {
        Self { result }
    }
}

impl OutboundHttp for FixedHttp {
    async fn send(&self, _req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        self.result
            .map(|status| OutboundResponse::new(status, Vec::new(), SecretString::new("")))
    }
}

/// 登録した接続にだけ試験用の値を返す秘密の提供の代替。
///
/// 値は、差し替えていなければ接続 ID からその場で作る。ロックが毒されたときは `Unavailable`。
/// 空の秘密は持たず、引くと `Missing` にする（`HOST-3`）。空かどうかを秘密値の型から取り出さずに
/// 判定するため、秘密は型に包む前の文字列で受ける（試験の値だけを渡す）。
#[derive(Debug)]
pub struct StubSecrets {
    connections: Mutex<Vec<StubConnection>>,
    failure: Option<SecretError>,
}

#[derive(Debug)]
struct StubConnection {
    id: ConnectionId,
    secret: StubSecret,
    failure: Option<SecretError>,
}

#[derive(Debug)]
enum StubSecret {
    /// 差し替えていない。引くときに接続 ID から作る。
    Generated,
    Given(SecretString),
    /// 登録済みだが秘密が無い（空を渡された）。
    Absent,
}

impl StubSecret {
    fn of(plain: String) -> Self {
        if plain.is_empty() {
            Self::Absent
        } else {
            Self::Given(SecretString::new(plain))
        }
    }
}

impl StubConnection {
    fn new(id: ConnectionId) -> Self {
        Self {
            id,
            secret: StubSecret::Generated,
            failure: None,
        }
    }
}

impl StubSecrets {
    /// `connections` を登録済みとして作る。
    #[must_use]
    pub fn new(connections: Vec<ConnectionId>) -> Self {
        let connections = connections.into_iter().map(StubConnection::new).collect();
        Self {
            connections: Mutex::new(connections),
            failure: None,
        }
    }

    /// 接続の登録の有無によらず、常に `failure` を返す（`HOST-5`）。
    #[must_use]
    pub fn failing(failure: SecretError) -> Self {
        Self {
            connections: Mutex::new(Vec::new()),
            failure: Some(failure),
        }
    }

    /// 登録を、渡した接続と秘密だけに置き換える。
    pub fn replace_connections(&self, rows: Vec<(ConnectionId, String)>) {
        let rows = rows.into_iter().map(|(id, secret)| StubConnection {
            secret: StubSecret::of(secret),
            ..StubConnection::new(id)
        });
        *self
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = rows.collect();
    }

    /// 登録済みの接続の秘密を差し替える。未登録なら `false`。
    #[must_use]
    pub fn set_secret(&self, conn: &ConnectionId, secret: String) -> bool {
        self.update(conn, |row| row.secret = StubSecret::of(secret))
    }

    /// 登録済みの接続に失敗を注入する。未登録なら `false`。
    #[must_use]
    pub fn set_failure(&self, conn: &ConnectionId, failure: SecretError) -> bool {
        self.update(conn, |row| row.failure = Some(failure))
    }

    fn update(&self, conn: &ConnectionId, f: impl FnOnce(&mut StubConnection)) -> bool {
        self.connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter_mut()
            .find(|row| &row.id == conn)
            .map(f)
            .is_some()
    }

    fn lookup(&self, conn: &ConnectionId) -> Result<ConnectionSecrets, SecretError> {
        if let Some(e) = self.failure {
            return Err(e);
        }
        let rows = self
            .connections
            .lock()
            .map_err(|_| SecretError::Unavailable)?;
        let row = rows
            .iter()
            .find(|row| &row.id == conn)
            .ok_or(SecretError::Missing)?;
        if let Some(e) = row.failure {
            return Err(e);
        }
        let value = match &row.secret {
            StubSecret::Generated => SecretString::new(format!("stub-{}", conn.as_str())),
            StubSecret::Given(secret) => secret.clone(),
            StubSecret::Absent => return Err(SecretError::Missing),
        };
        Ok(ConnectionSecrets::new(conn.clone(), value))
    }
}

impl SecretProvider for StubSecrets {
    async fn connection_secrets(
        &self,
        conn: &ConnectionId,
    ) -> Result<ConnectionSecrets, SecretError> {
        self.lookup(conn)
    }
}

/// イベントをメモリに積む sink の代替。
#[derive(Debug)]
pub struct MemorySink {
    events: Mutex<Vec<AuthEvent>>,
    result: Result<(), SinkError>,
}

impl MemorySink {
    /// `result` が `Ok` のときだけ積み、`Err` のときは積まずにその失敗を返す。
    #[must_use]
    pub fn new(result: Result<(), SinkError>) -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            result,
        }
    }

    /// 積んだ件数。
    #[must_use]
    pub fn len(&self) -> usize {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// 1 件も積んでいないとき `true`。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl AuthEventSink for MemorySink {
    async fn record(&self, ev: AuthEvent) -> Result<(), SinkError> {
        self.result?;
        // 毒された lock は記録できたと扱わない。
        self.events.lock().map_err(|_| SinkError::Unknown)?.push(ev);
        Ok(())
    }
}

/// 常に同じ結果を返す認可の代替。
#[derive(Debug, Clone, Copy)]
pub struct FixedAuthorizer {
    result: Result<Decision, AuthorizeError>,
}

impl FixedAuthorizer {
    /// `result` を返し続ける。
    #[must_use]
    pub fn new(result: Result<Decision, AuthorizeError>) -> Self {
        Self { result }
    }
}

impl HostAuthorizer for FixedAuthorizer {
    async fn authorize(
        &self,
        _actor: &ActorId,
        _action: AdminAction,
        _resource: &ResourceId,
    ) -> Result<Decision, AuthorizeError> {
        self.result
    }
}

/// [`crate::MinimalHost`] の構築に要るポートの組。全て必須で、欠けた組は作れない。
///
/// ```
/// use fandhe_auth_core::host_authorizer::Decision;
/// use fandhe_auth_minimal_host::*;
/// let _ = HostPorts::new(
///     FixedClock::new(0),
///     FixedRng::seeded(1),
///     FixedHttp::new(Ok(200)),
///     StubSecrets::new(Vec::new()),
///     MemorySink::new(Ok(())),
///     FixedAuthorizer::new(Ok(Decision::Deny)),
/// );
/// ```
/// 認可のポートを欠くとコンパイルできない。
/// ```compile_fail
/// use fandhe_auth_minimal_host::*;
/// let _ = HostPorts::new(
///     FixedClock::new(0),
///     FixedRng::seeded(1),
///     FixedHttp::new(Ok(200)),
///     StubSecrets::new(Vec::new()),
///     MemorySink::new(Ok(())),
/// );
/// ```
#[derive(Debug)]
pub struct HostPorts {
    clock: FixedClock,
    rng: FixedRng,
    http: FixedHttp,
    secrets: StubSecrets,
    sink: MemorySink,
    authorizer: FixedAuthorizer,
}

impl HostPorts {
    /// 全てのポートを受けて組を作る。
    #[must_use]
    pub fn new(
        clock: FixedClock,
        rng: FixedRng,
        http: FixedHttp,
        secrets: StubSecrets,
        sink: MemorySink,
        authorizer: FixedAuthorizer,
    ) -> Self {
        Self {
            clock,
            rng,
            http,
            secrets,
            sink,
            authorizer,
        }
    }

    /// 時刻。
    #[must_use]
    pub fn clock(&self) -> &FixedClock {
        &self.clock
    }

    /// 乱数。
    #[must_use]
    pub fn rng(&self) -> &FixedRng {
        &self.rng
    }

    /// 外向き通信。
    #[must_use]
    pub fn http(&self) -> &FixedHttp {
        &self.http
    }

    /// 接続ごとの秘密。
    #[must_use]
    pub fn secrets(&self) -> &StubSecrets {
        &self.secrets
    }

    /// イベントの送出先。
    #[must_use]
    pub fn sink(&self) -> &MemorySink {
        &self.sink
    }

    /// 認可。
    #[must_use]
    pub fn authorizer(&self) -> &FixedAuthorizer {
        &self.authorizer
    }
}
