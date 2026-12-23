//! 結合試験が共有するポートの組。認可の結果は呼ぶ側が必ず渡す。

use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_core::host_authorizer::{AuthorizeError, Decision};
use fandhe_auth_minimal_host::{
    FixedAuthorizer, FixedClock, FixedHttp, FixedRng, HostPorts, MemorySink, StubSecrets,
};

/// 登録済みの接続は `registered` の 1 件。
pub fn ports(now_ms: i64, seed: u64, authz: Result<Decision, AuthorizeError>) -> HostPorts {
    HostPorts::new(
        FixedClock::new(now_ms),
        FixedRng::seeded(seed),
        FixedHttp::new(Ok(200)),
        StubSecrets::new(vec![ConnectionId::new("registered").unwrap()]),
        MemorySink::new(Ok(())),
        FixedAuthorizer::new(authz),
    )
}
