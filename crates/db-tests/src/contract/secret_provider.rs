//! `SecretProvider` の契約テスト（`HOST-3`・`HOST-5`・`HOST-6`・`HOST-24`・`HOST-25`）。名前は全て仮称。
//!
//! 実装側は [`SecretProviderProbe`] で状態の用意と注入を足す。実際の保管庫・実時間の打ち切り・複数プロセスは
//! 見ない（打ち切りの扱いは [`crate::contract::port`]）。回数は試験の値で、要件の値ではない。
//! 理由に接続 ID・秘密値を入れない（`SECR-23`）。秘密値は実行のたびに作る。

use std::future::Future;
use std::pin::Pin;

use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_core::secret_provider::{ConnectionSecrets, SecretError, SecretProvider};
use fandhe_auth_secret::SecretString;

use crate::contract::join_all;
use crate::contract::plugin::inspect::same;
use crate::contract::port::{Broken, ProbeFailed, bounded, guard, nonce, setup};
use crate::runner::Case;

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
const KINDS: [(SecretError, &str); 4] = [
    (SecretError::Missing, "missing"),
    (SecretError::Unavailable, "unavailable"),
    (SecretError::Timeout, "timeout"),
    (SecretError::PermissionDenied, "denied"),
];
const VALUE_A: u32 = 1;
const VALUE_B: u32 = 2;
const ROTATED_A: u32 = 3;
const CONNECTIONS: u32 = 64;
const ROUNDS: usize = 8;

/// 接続に注入する失敗。
///
/// non_exhaustive を付けない理由: 試験側の口が全ての値を扱う（足し忘れをコンパイルで落とす）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretFault {
    /// この種別の失敗を返す状態。
    Fail(SecretError),
    /// 保管先が応答しない状態。実装は自分の期限で [`SecretError::Timeout`] を返す。
    NoResponse,
}

/// `SecretProvider` の実装に、契約テストが状態を操作する口を足したもの。
///
/// 起動時に読んだ秘密を持つ実装など、自分では失敗を作れない実装は、保管先を差し替えられる形にして流す。
pub trait SecretProviderProbe: SecretProvider {
    /// 渡した接続と秘密だけを登録した状態にする。渡していない接続は、無効化・登録解除と同じ経路で外す。
    /// 秘密が空の行は、実装自身がその登録を拒む場合だけ省いてよい（試験の包みで省かない）。
    fn prepare(
        &self,
        rows: Vec<(ConnectionId, SecretString)>,
    ) -> impl Future<Output = Result<(), ProbeFailed>> + Send;

    /// 登録済みの 1 接続だけに失敗を注入する。後の注入は前の注入を置き換える。
    fn inject(
        &self,
        conn: &ConnectionId,
        fault: SecretFault,
    ) -> impl Future<Output = Result<(), ProbeFailed>> + Send;

    /// 登録済みの 1 接続の秘密を入れ替える。実装自身が空への入れ替えを拒む場合は [`ProbeFailed`] を返す。
    fn rotate(
        &self,
        conn: &ConnectionId,
        secret: SecretString,
    ) -> impl Future<Output = Result<(), ProbeFailed>> + Send;

    /// 1 回の呼び出しを待つ上限。解決したら、その呼び出しは未解決の不合格になる。
    fn wait_limit(&self) -> impl Future<Output = ()> + Send;
}

/// `SecretProvider` のケース表。
pub fn cases<S: SecretProviderProbe>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "HOST-3/own-secret",
            run: |p| Box::pin(own_secret(p)),
        },
        Case {
            id: "HOST-3/unregistered-and-empty",
            run: |p| Box::pin(rejects_unknown(p)),
        },
        Case {
            id: "HOST-3/rotated-to-empty",
            run: |p| Box::pin(rotated_to_empty(p)),
        },
        Case {
            id: "HOST-3/removed-connection",
            run: |p| Box::pin(removed_connection(p)),
        },
        Case {
            id: "HOST-5/failure-kinds",
            run: |p| Box::pin(failure_kinds(p)),
        },
        Case {
            id: "HOST-24/no-response",
            run: |p| Box::pin(no_response(p)),
        },
        Case {
            id: "HOST-6/rotation",
            run: |p| Box::pin(rotation(p)),
        },
        Case {
            id: "HOST-25/concurrent",
            run: |p| Box::pin(concurrent(p)),
        },
    ]
}

type Outcome = Result<ConnectionSecrets, SecretError>;

fn id(value: &str) -> Result<ConnectionId, String> {
    ConnectionId::new(value).map_err(|_| "invalid test connection id".to_string())
}

/// 1 ケースの秘密値の組。尾は実行のたびに違う。
#[derive(Clone, Copy)]
struct Values(u64);

impl Values {
    fn new() -> Self {
        Self(nonce())
    }

    fn get(self, n: u32) -> SecretString {
        SecretString::new(format!("val-{:016x}-{n}", self.0))
    }
}

async fn prepare<S: SecretProviderProbe>(
    p: &S,
    rows: &[(&str, SecretString)],
) -> Result<(), String> {
    let mut list = Vec::with_capacity(rows.len());
    for (conn, secret) in rows {
        list.push((id(conn)?, secret.clone()));
    }
    setup(p.prepare(list).await)
}

async fn two<S: SecretProviderProbe>(p: &S, v: Values) -> Result<(), String> {
    prepare(p, &[(A, v.get(VALUE_A)), (B, v.get(VALUE_B))]).await
}

async fn call<S: SecretProviderProbe>(p: &S, conn: &ConnectionId) -> Result<Outcome, Broken> {
    bounded(guard(|| p.connection_secrets(conn)), p.wait_limit()).await
}

/// `got` が要求した接続の、値 `n` の秘密か。
fn expect_own(
    got: Result<Outcome, Broken>,
    conn: &ConnectionId,
    want: &SecretString,
    case: &str,
) -> Result<(), String> {
    match got.map_err(|b| b.reason(case))? {
        Ok(got) if got.connection_id() != conn => Err(format!("{case}: other connection id")),
        Ok(got) if !same(got.client_secret(), want) => {
            Err(format!("{case}: not the expected secret"))
        }
        Ok(_) => Ok(()),
        Err(_) => Err(format!("{case}: refused")),
    }
}

async fn returns_own<S: SecretProviderProbe>(
    p: &S,
    conn: &str,
    want: &SecretString,
    case: &str,
) -> Result<(), String> {
    let conn = id(conn)?;
    expect_own(call(p, &conn).await, &conn, want, case)
}

async fn own_secret<S: SecretProviderProbe>(p: &S) -> Result<(), String> {
    let v = Values::new();
    two(p, v).await?;
    for (conn, n, case) in [
        (A, VALUE_A, "a"),
        (B, VALUE_B, "b"),
        (A, VALUE_A, "a-again"),
    ] {
        returns_own(p, conn, &v.get(n), case).await?;
    }
    Ok(())
}

async fn rejects_unknown<S: SecretProviderProbe>(p: &S) -> Result<(), String> {
    let empty = SecretString::new(String::new());
    let v = Values::new();
    prepare(
        p,
        &[(A, v.get(VALUE_A)), (B, v.get(VALUE_B)), (EMPTY, empty)],
    )
    .await?;
    for (conn, case) in UNREGISTERED {
        match call(p, &id(conn)?).await.map_err(|b| b.reason(case))? {
            Err(SecretError::Missing) => {}
            Ok(_) => return Err(format!("{case}: accepted")),
            Err(_) => return Err(format!("{case}: another error kind")),
        }
    }
    // 空の秘密は、誤りなら種別を問わない（`HOST-3`）。
    let case = "empty-secret";
    let got = call(p, &id(EMPTY)?).await;
    if got.map_err(|b| b.reason(case))?.is_ok() {
        return Err(format!("{case}: accepted"));
    }
    Ok(())
}

/// 空への入れ替えの後に、空の秘密を成功として返さない。実装が入れ替えを拒んだ場合は、前の秘密でもよい（Claude の案）。
async fn rotated_to_empty<S: SecretProviderProbe>(p: &S) -> Result<(), String> {
    let v = Values::new();
    two(p, v).await?;
    let a = id(A)?;
    returns_own(p, A, &v.get(VALUE_A), "before").await?;
    let empty = SecretString::new(String::new());
    let refused = p.rotate(&a, empty).await.is_err();
    let case = "rotated-to-empty";
    match call(p, &a).await.map_err(|b| b.reason(case))? {
        Err(_) => {}
        Ok(got) if refused && same(got.client_secret(), &v.get(VALUE_A)) => {}
        Ok(_) => return Err(format!("{case}: accepted")),
    }
    returns_own(p, B, &v.get(VALUE_B), case).await
}

/// 秘密を引いた後に接続を外すと `Missing` になる（覚えた値を返し続けない。`HOST-3`・`D-2026-12-24-7`）。
async fn removed_connection<S: SecretProviderProbe>(p: &S) -> Result<(), String> {
    let v = Values::new();
    two(p, v).await?;
    let a = id(A)?;
    returns_own(p, A, &v.get(VALUE_A), "before").await?;
    prepare(p, &[(B, v.get(VALUE_B))]).await?;
    let case = "removed";
    match call(p, &a).await.map_err(|b| b.reason(case))? {
        Err(SecretError::Missing) => {}
        Ok(_) => return Err(format!("{case}: accepted")),
        Err(_) => return Err(format!("{case}: another error kind")),
    }
    returns_own(p, B, &v.get(VALUE_B), case).await
}

/// 注入した接続が `want` の失敗を返し、他の接続は自分の秘密を返す。
async fn expect_failure<S: SecretProviderProbe>(
    p: &S,
    v: Values,
    fault: SecretFault,
    want: SecretError,
    case: &str,
) -> Result<(), String> {
    let a = id(A)?;
    setup(p.inject(&a, fault).await)?;
    match call(p, &a).await.map_err(|b| b.reason(case))? {
        Ok(_) => return Err(format!("{case}: reported success")),
        Err(e) if e != want => return Err(format!("{case}: another error kind")),
        Err(_) => {}
    }
    returns_own(p, B, &v.get(VALUE_B), case).await
}

async fn failure_kinds<S: SecretProviderProbe>(p: &S) -> Result<(), String> {
    let v = Values::new();
    two(p, v).await?;
    // 成功の後の失敗を見るため、先に 1 回ずつ引く。
    returns_own(p, A, &v.get(VALUE_A), "before").await?;
    returns_own(p, B, &v.get(VALUE_B), "before").await?;
    for (kind, case) in KINDS {
        expect_failure(p, v, SecretFault::Fail(kind), kind, case).await?;
    }
    Ok(())
}

async fn no_response<S: SecretProviderProbe>(p: &S) -> Result<(), String> {
    let v = Values::new();
    two(p, v).await?;
    returns_own(p, A, &v.get(VALUE_A), "before").await?;
    expect_failure(
        p,
        v,
        SecretFault::NoResponse,
        SecretError::Timeout,
        "no-response",
    )
    .await
}

async fn rotation<S: SecretProviderProbe>(p: &S) -> Result<(), String> {
    let v = Values::new();
    two(p, v).await?;
    let a = id(A)?;
    returns_own(p, A, &v.get(VALUE_A), "before").await?;
    setup(p.rotate(&a, v.get(ROTATED_A)).await)?;
    returns_own(p, A, &v.get(ROTATED_A), "after-rotation").await?;
    returns_own(p, B, &v.get(VALUE_B), "after-rotation").await?;
    let failed = SecretFault::Fail(SecretError::Unavailable);
    expect_failure(
        p,
        v,
        failed,
        SecretError::Unavailable,
        "failure-after-rotation",
    )
    .await
}

/// 呼び出しの future を全部作ってから交互に poll し、重なりを作る。
async fn concurrent<S: SecretProviderProbe>(p: &S) -> Result<(), String> {
    let v = Values::new();
    let mut rows = Vec::new();
    for i in 0..CONNECTIONS {
        rows.push((id(&format!("conn-c{i}"))?, v.get(100 + i)));
    }
    let ids: Vec<ConnectionId> = rows.iter().map(|(c, _)| c.clone()).collect();
    setup(p.prepare(rows).await)?;
    for _ in 0..ROUNDS {
        let calls: Vec<_> = ids
            .iter()
            .map(|c| guard(|| p.connection_secrets(c)))
            .collect();
        let futures: Vec<Pin<Box<dyn Future<Output = _> + Send + '_>>> = calls
            .into_iter()
            .map(|f| Box::pin(bounded(f, p.wait_limit())) as _)
            .collect();
        for ((i, conn), got) in (0..CONNECTIONS).zip(&ids).zip(join_all(futures).await) {
            expect_own(got, conn, &v.get(100 + i), "concurrent")?;
        }
    }
    Ok(())
}
