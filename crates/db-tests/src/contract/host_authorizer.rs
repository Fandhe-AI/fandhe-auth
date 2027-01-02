//! `HostAuthorizer` の契約テスト（`HOST-14`・`HOST-15`・`HOST-24`）。名前は全て仮称。
//!
//! 見るのは、判定が（本人・操作・対象）の組ごとにそのまま返り逐次・並行で取り違えないこと（`HOST-25`）、失敗と期限切れが許可に倒れず種別を保つこと。
//! 人の承認（`HOST-16`）・本体側の拒否・実時間の打ち切り（[`crate::contract::port`]）は見ない。

use std::future::Future;
use std::pin::Pin;

use fandhe_auth_core::host_authorizer::{
    ActorId, AdminAction, AuthorizeError, Decision, HostAuthorizer, ResourceId,
};

use crate::contract::join_all;
use crate::contract::port::{Broken, ProbeFailed, bounded, guard, nonce, setup};
use crate::runner::Case;

// `AdminAction` は non_exhaustive なので、列挙子が増えたらここに手で足す。
pub(crate) const ACTIONS: [AdminAction; 12] = [
    AdminAction::Invite,
    AdminAction::Reinvite,
    AdminAction::Suspend,
    AdminAction::IssueApiKey,
    AdminAction::RevokeApiKey,
    AdminAction::Resume,
    AdminAction::Delete,
    AdminAction::DelegateApiKeyScope,
    AdminAction::InviteAdministrator,
    AdminAction::RevokeInvitation,
    AdminAction::ListInvitations,
    AdminAction::DeleteOwnPrincipal,
];
const KINDS: [(AuthorizeError, &str); 3] = [
    (AuthorizeError::Unavailable, "unavailable"),
    (AuthorizeError::Timeout, "timeout"),
    (AuthorizeError::Failed, "failed"),
];

/// 認可に注入する結果。
///
/// non_exhaustive を付けない理由: 試験側の口が全ての値を扱う（足し忘れをコンパイルで落とす）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizerOutcome {
    /// この判定を返す状態。
    Decide(Decision),
    /// この種別の失敗を返す状態。
    Fail(AuthorizeError),
    /// 判定の元が応答しない状態。実装は自分の期限で [`AuthorizeError::Timeout`] を返す。
    NoResponse,
}

/// 認可の方針が、本人のほかに見分ける軸。本人は常に見分ける。試験側の自己申告である。
///
/// 申告しない軸の取り違えは見つからない（別の対象の判定を返す欠陥など）。迷ったら `true` にする。
///
/// non_exhaustive を付けない理由: 組込み先の試験が欄を指定して値を作り、軸の追加はコンパイルで気付かせる。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecisionScope {
    /// 操作で判定が変わる。
    pub action: bool,
    /// 対象で判定が変わる。
    pub resource: bool,
}

/// `HostAuthorizer` の実装に、契約テストが結果を注入する口を足したもの。
///
/// 流せるのは、判定の元を差し替えて、12 の操作（管理者の招待、招待の取り消しと一覧、本人の自己削除を含む）のどれも許可と拒否の両方にできる実装だけである。
/// 方針を固定で持つ実装（常に拒む操作がある、役割ごとの操作の表が固定など）は、その元を差し替えられる形にして流す。
/// 固定の方針そのものの正しさは、この契約では見ない。
pub trait HostAuthorizerProbe: HostAuthorizer {
    /// この実装の方針が見分ける軸。
    fn scope(&self) -> DecisionScope;

    /// （本人・操作・対象）の問いに掛かる結果を注入する。同じ組への後の注入は置き換える。
    /// [`Self::scope`] で見分けると申告した軸と本人が違う組は変えない。申告しない軸だけが違う組には、同じ結果が掛かってよい。
    fn inject(
        &self,
        actor: &ActorId,
        action: AdminAction,
        resource: &ResourceId,
        outcome: AuthorizerOutcome,
    ) -> impl Future<Output = Result<(), ProbeFailed>> + Send;

    /// 1 回の呼び出しを待つ上限。解決したら、その呼び出しは未解決の不合格になる。
    fn wait_limit(&self) -> impl Future<Output = ()> + Send;
}

/// `HostAuthorizer` のケース表。
pub fn cases<S: HostAuthorizerProbe>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "HOST-14/decision",
            run: |p| Box::pin(decisions(p)),
        },
        Case {
            id: "HOST-15/failure-kinds",
            run: |p| Box::pin(failure_kinds(p)),
        },
        Case {
            id: "HOST-24/no-response",
            run: |p| Box::pin(no_response(p)),
        },
        Case {
            id: "HOST-14/scoped-decision",
            run: |p| Box::pin(scoped(p)),
        },
        Case {
            id: "HOST-25/concurrent",
            run: |p| Box::pin(concurrent(p)),
        },
    ]
}

const GRID_ACTORS: usize = 2;
const GRID_RESOURCES: usize = 2;
/// 組の通し番号の桁の数。申告した軸が違うどの 2 組も、どれかの桁で判定が食い違う（別の組の判定の流用を見つける）。
const GRID_BITS: usize = 6;
const _: () = assert!(GRID_ACTORS * GRID_RESOURCES * ACTIONS.len() <= 1 << GRID_BITS);

/// 1 組の問いと、その期待の判定。
struct Ask {
    actor: ActorId,
    action: AdminAction,
    resource: ResourceId,
}

fn ask(tail: u64, actor: usize, action: AdminAction, resource: usize) -> Result<Ask, String> {
    let actor = ActorId::new(format!("actor-{tail:016x}-{actor}"));
    let resource = ResourceId::new(format!("res-{tail:016x}-{resource}"));
    let (Ok(actor), Ok(resource)) = (actor, resource) else {
        return Err("invalid test identifier".to_string());
    };
    Ok(Ask {
        actor,
        action,
        resource,
    })
}

async fn call<S: HostAuthorizerProbe>(
    p: &S,
    q: &Ask,
    case: &str,
) -> Result<Result<Decision, AuthorizeError>, String> {
    let subject = guard(|| p.authorize(&q.actor, q.action, &q.resource));
    bounded(subject, p.wait_limit())
        .await
        .map_err(|b| b.reason(case))
}

async fn inject<S: HostAuthorizerProbe>(
    p: &S,
    q: &Ask,
    outcome: AuthorizerOutcome,
) -> Result<(), String> {
    setup(p.inject(&q.actor, q.action, &q.resource, outcome).await)
}

fn verdict(
    got: Result<Decision, AuthorizeError>,
    want: Result<Decision, AuthorizeError>,
    case: &str,
) -> Result<(), String> {
    if got == want {
        return Ok(());
    }
    Err(match got {
        Ok(Decision::Allow) => format!("{case}: allowed"),
        _ => format!("{case}: another result"),
    })
}

/// 本人と対象を固定し、全ての操作に同じ結果を注入してから問う。
async fn expect<S: HostAuthorizerProbe>(
    p: &S,
    tail: u64,
    outcome: AuthorizerOutcome,
    want: Result<Decision, AuthorizeError>,
    case: &str,
) -> Result<(), String> {
    let asks = ACTIONS
        .iter()
        .map(|a| ask(tail, 0, *a, 0))
        .collect::<Result<Vec<_>, _>>()?;
    for q in &asks {
        inject(p, q, outcome).await?;
    }
    for q in &asks {
        verdict(call(p, q, case).await?, want, case)?;
    }
    Ok(())
}

async fn allow<S: HostAuthorizerProbe>(p: &S, tail: u64) -> Result<(), String> {
    let outcome = AuthorizerOutcome::Decide(Decision::Allow);
    expect(p, tail, outcome, Ok(Decision::Allow), "allow").await
}

/// 許可の後に拒否を注入し、覚えた許可を返さないことも見る。
async fn decisions<S: HostAuthorizerProbe>(p: &S) -> Result<(), String> {
    let tail = nonce();
    allow(p, tail).await?;
    let outcome = AuthorizerOutcome::Decide(Decision::Deny);
    expect(p, tail, outcome, Ok(Decision::Deny), "deny").await
}

async fn failure_kinds<S: HostAuthorizerProbe>(p: &S) -> Result<(), String> {
    let tail = nonce();
    for (kind, case) in KINDS {
        allow(p, tail).await?;
        expect(p, tail, AuthorizerOutcome::Fail(kind), Err(kind), case).await?;
    }
    Ok(())
}

async fn no_response<S: HostAuthorizerProbe>(p: &S) -> Result<(), String> {
    let tail = nonce();
    allow(p, tail).await?;
    let want = Err(AuthorizeError::Timeout);
    expect(p, tail, AuthorizerOutcome::NoResponse, want, "no-response").await
}

/// 許可と拒否を混ぜた組の表。期待は、本人と申告した軸で決まる通し番号の `bit` 桁目で分け、申告しない軸だけが違う組は同じ。
/// `flip` で全部を反転する。
async fn grid<S: HostAuthorizerProbe>(
    p: &S,
    tail: u64,
    bit: usize,
    flip: bool,
) -> Result<Vec<(Ask, Decision)>, String> {
    let scope = guard(|| p.scope()).map_err(|b| b.reason("scoped"))?;
    let mut rows = Vec::new();
    for actor in 0..GRID_ACTORS {
        for (i, action) in ACTIONS.iter().enumerate() {
            for resource in 0..GRID_RESOURCES {
                let by_action = if scope.action { i } else { 0 };
                let by_resource = if scope.resource { resource } else { 0 };
                let number = actor + GRID_ACTORS * (by_resource + GRID_RESOURCES * by_action);
                let allowed = ((number >> bit) & 1 == 0) != flip;
                let want = if allowed {
                    Decision::Allow
                } else {
                    Decision::Deny
                };
                rows.push((ask(tail, actor, *action, resource)?, want));
            }
        }
    }
    for (q, want) in &rows {
        inject(p, q, AuthorizerOutcome::Decide(*want)).await?;
    }
    Ok(rows)
}

async fn scoped<S: HostAuthorizerProbe>(p: &S) -> Result<(), String> {
    let tail = nonce();
    for bit in 0..GRID_BITS {
        for flip in [false, true] {
            for (q, want) in grid(p, tail, bit, flip).await? {
                verdict(call(p, &q, "scoped").await?, Ok(want), "scoped")?;
            }
        }
    }
    Ok(())
}

/// 呼び出しの future を全部作ってから交互に poll し、重なりを作る。
async fn concurrent<S: HostAuthorizerProbe>(p: &S) -> Result<(), String> {
    let tail = nonce();
    for bit in 0..GRID_BITS {
        let rows = grid(p, tail, bit, false).await?;
        let calls: Vec<_> = rows
            .iter()
            .map(|(q, _)| guard(|| p.authorize(&q.actor, q.action, &q.resource)))
            .collect();
        type Got = Result<Result<Decision, AuthorizeError>, Broken>;
        let futures: Vec<Pin<Box<dyn Future<Output = Got> + Send + '_>>> = calls
            .into_iter()
            .map(|f| Box::pin(bounded(f, p.wait_limit())) as _)
            .collect();
        for ((_, want), got) in rows.iter().zip(join_all(futures).await) {
            let got = got.map_err(|b| b.reason("concurrent"))?;
            verdict(got, Ok(*want), "concurrent")?;
        }
    }
    Ok(())
}
