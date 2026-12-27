//! `HostAuthorizer` の契約テスト（`HOST-14`・`HOST-15`・`HOST-24`）。名前は全て仮称。
//!
//! 見るのは、判定がそのまま返ること、失敗と期限切れが許可に倒れず種別を保つこと。
//! 人の承認（`HOST-16`）・本体側の拒否・実時間の打ち切り（[`crate::contract::port`]）は見ない。

use std::future::Future;

use fandhe_auth_core::host_authorizer::{
    ActorId, AdminAction, AuthorizeError, Decision, HostAuthorizer, ResourceId,
};

use crate::contract::port::{ProbeFailed, bounded, guard, setup};
use crate::runner::Case;

const ACTIONS: [AdminAction; 8] = [
    AdminAction::Invite,
    AdminAction::Reinvite,
    AdminAction::Suspend,
    AdminAction::IssueApiKey,
    AdminAction::RevokeApiKey,
    AdminAction::Resume,
    AdminAction::Delete,
    AdminAction::DelegateApiKeyScope,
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

/// `HostAuthorizer` の実装に、契約テストが結果を注入する口を足したもの。
pub trait HostAuthorizerProbe: HostAuthorizer {
    /// 以後の全ての問いに掛かる結果を注入する。後の注入は前の注入を置き換える。
    fn inject(
        &self,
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
    ]
}

async fn call<S: HostAuthorizerProbe>(
    p: &S,
    action: AdminAction,
    case: &str,
) -> Result<Result<Decision, AuthorizeError>, String> {
    let (Ok(actor), Ok(resource)) = (ActorId::new("actor-1"), ResourceId::new("res-1")) else {
        return Err("invalid test identifier".to_string());
    };
    let subject = guard(|| p.authorize(&actor, action, &resource));
    bounded(subject, p.wait_limit())
        .await
        .map_err(|b| b.reason(case))
}

async fn expect<S: HostAuthorizerProbe>(
    p: &S,
    outcome: AuthorizerOutcome,
    want: Result<Decision, AuthorizeError>,
    case: &str,
) -> Result<(), String> {
    setup(p.inject(outcome).await)?;
    for action in ACTIONS {
        let got = call(p, action, case).await?;
        if got != want {
            return Err(match got {
                Ok(Decision::Allow) => format!("{case}: allowed"),
                _ => format!("{case}: another result"),
            });
        }
    }
    Ok(())
}

async fn allow<S: HostAuthorizerProbe>(p: &S) -> Result<(), String> {
    let outcome = AuthorizerOutcome::Decide(Decision::Allow);
    expect(p, outcome, Ok(Decision::Allow), "allow").await
}

/// 許可の後に拒否を注入し、覚えた許可を返さないことも見る。
async fn decisions<S: HostAuthorizerProbe>(p: &S) -> Result<(), String> {
    allow(p).await?;
    let outcome = AuthorizerOutcome::Decide(Decision::Deny);
    expect(p, outcome, Ok(Decision::Deny), "deny").await
}

async fn failure_kinds<S: HostAuthorizerProbe>(p: &S) -> Result<(), String> {
    for (kind, case) in KINDS {
        allow(p).await?;
        expect(p, AuthorizerOutcome::Fail(kind), Err(kind), case).await?;
    }
    Ok(())
}

async fn no_response<S: HostAuthorizerProbe>(p: &S) -> Result<(), String> {
    allow(p).await?;
    let want = Err(AuthorizeError::Timeout);
    expect(p, AuthorizerOutcome::NoResponse, want, "no-response").await
}
