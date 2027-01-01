//! `AuthEventSink` の契約テスト（`HOST-10`〔秘匿は対象外〕・`HOST-12`・`HOST-24`・`HOST-25`）。名前は全て仮称。
//!
//! - 事象は公開の [`authorize_admin_action_recorded`] の拒否で作る。**見るのは `AuthEvent::AdminActionRejected` の 1 種だけ**で、
//!   ほかの種別は見ない（core の外から作る口が無い）。対象が扱えない種別を捨てて `Ok` を返しても合格する。
//!   この種別でも、見る理由は認可の 4 つ（拒否・到達不能・時間切れ・失敗）だけ。ほかの理由の語を捨てても合格する。
//! - 見る: 欠け・重複・書き換えなしの記録、失敗の種別、応答なしの `Timeout`、重ねた呼び出し。
//! - 見ない: 秘匿の違反（操作者・対象の識別子は `record` に届かない。`HOST-13`）、記録の順、永続化、実時間の打ち切り、
//!   失敗を返した呼び出しの記録が残らないこと（`Timeout`・`Unknown` は成否を断定しない。`Retryable` を返して記録も残す実装は、
//!   再送で二重になりうるが、ここでは見つけない）。並行の一部だけが失敗したとき・応答なしの後に、受け付け済みの記録を失う実装も見つけない。
//!   内容も時刻も同じ拒否が 2 回来たときに 2 件残ることは見ない。
//! - **この合格だけで本番に使わない。**
//!
//! 理由に操作・理由の語・時刻の値を入れない（`SECR-23`）。

use std::future::Future;
use std::pin::Pin;
use std::sync::{Mutex, PoisonError};

use fandhe_auth_core::auth_event_sink::{AuthEvent, AuthEventSink, SinkError};
use fandhe_auth_core::host_authorizer::{
    ActorId, AdminAction, AuthorizeError, Decision, HostAuthorizer, ResourceId,
    authorize_admin_action_recorded,
};
use fandhe_auth_core::ports::Clock;

use crate::contract::host_authorizer::ACTIONS;
use crate::contract::join_all;
use crate::contract::port::{Broken, ProbeFailed, bounded, guard, nonce, setup};
use crate::runner::Case;

/// 重ねて呼ぶ件数。試験の値で、要件の値ではない。
const CONCURRENT: usize = 16;

/// 拒否の 4 つの理由を作る認可の結果。
const REFUSALS: [Result<Decision, AuthorizeError>; 4] = [
    Ok(Decision::Deny),
    Err(AuthorizeError::Unavailable),
    Err(AuthorizeError::Timeout),
    Err(AuthorizeError::Failed),
];

const FAILURES: [(SinkError, &str); 3] = [
    (SinkError::Retryable, "retryable"),
    (SinkError::Unknown, "unknown"),
    (SinkError::Timeout, "timeout"),
];

/// 以後の `record` に注入する結果。
///
/// non_exhaustive を付けない理由: 試験側の口が全ての値を扱う（足し忘れをコンパイルで落とす）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkOutcome {
    /// 受け付けて記録する。
    Accept,
    /// 記録に失敗する。`record` は同じ種別の誤りを返す。
    Fail(SinkError),
    /// 保存先が応答しない状態。実装は自分の期限で [`SinkError::Timeout`] を返す。
    NoResponse,
}

/// 記録した拒否の 1 件を、組込み先の保存の形から読み戻した値。
///
/// non_exhaustive を付けない理由: 試験側の口が値を作る。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RecordedRejection {
    /// 操作の語（`AdminActionEventDetail::operation`）。
    pub operation: String,
    /// 理由の語（`AdminActionEventDetail::reason_code`）。
    pub reason_code: String,
    /// 拒否が決まった時刻（ミリ秒）。
    pub at_ms: i64,
}

/// `AuthEventSink` の実装に、契約テストが結果の注入と読み戻しの口を足したもの。
pub trait AuthEventSinkProbe: AuthEventSink {
    /// 以後の `record` の結果を置き換える。
    fn inject(&self, outcome: SinkOutcome) -> impl Future<Output = Result<(), ProbeFailed>> + Send;

    /// 記録に残っている拒否の全件（順は問わない）。
    fn recorded(&self) -> impl Future<Output = Result<Vec<RecordedRejection>, ProbeFailed>> + Send;

    /// 1 回の呼び出しを待つ上限。解決したら、その呼び出しは未解決の不合格になる。
    fn wait_limit(&self) -> impl Future<Output = ()> + Send;
}

/// `AuthEventSink` のケース表。
pub fn cases<S: AuthEventSinkProbe>() -> Vec<Case<S>> {
    vec![
        Case {
            // 記録の欠け・重複・書き換えを見る。`HOST-10` の秘匿は対象外。
            id: "HOST-24/recorded",
            run: |p| Box::pin(all_recorded(p)),
        },
        Case {
            id: "HOST-12/failure-kinds",
            run: |p| Box::pin(failure_kinds(p)),
        },
        Case {
            id: "HOST-24/no-response",
            run: |p| Box::pin(no_response(p)),
        },
        Case {
            id: "HOST-25/concurrent",
            run: |p| Box::pin(concurrent(p)),
        },
    ]
}

/// 本体が作った事象を受け取るだけの送り先。
#[derive(Default)]
struct Capture(Mutex<Option<AuthEvent>>);

impl AuthEventSink for Capture {
    async fn record(&self, ev: AuthEvent) -> Result<(), SinkError> {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(ev);
        Ok(())
    }
}

struct Refuse(Result<Decision, AuthorizeError>);

impl HostAuthorizer for Refuse {
    async fn authorize(
        &self,
        _: &ActorId,
        _: AdminAction,
        _: &ResourceId,
    ) -> Result<Decision, AuthorizeError> {
        self.0
    }
}

struct At(i64);

impl Clock for At {
    fn now(&self) -> i64 {
        self.0
    }
}

/// 送る事象と、記録に残るはずの値。
struct Sample {
    event: AuthEvent,
    want: RecordedRejection,
}

async fn sample(
    action: AdminAction,
    refusal: Result<Decision, AuthorizeError>,
    at_ms: i64,
) -> Result<Sample, String> {
    let invalid = || "invalid test identifier".to_string();
    let actor = ActorId::new("contract-actor").map_err(|_| invalid())?;
    let resource = ResourceId::new("contract-resource").map_err(|_| invalid())?;
    let capture = Capture::default();
    let (host, clock) = (Refuse(refusal), At(at_ms));
    let refused =
        authorize_admin_action_recorded(&host, &capture, &clock, &actor, action, &resource).await;
    let event = capture
        .0
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    let (Err(_), Some(event)) = (refused, event) else {
        return Err("no rejection event to send".to_string());
    };
    let AuthEvent::AdminActionRejected { detail, .. } = &event else {
        return Err("unexpected event kind".to_string());
    };
    let want = RecordedRejection {
        operation: detail.operation().to_owned(),
        reason_code: detail.reason_code().to_owned(),
        at_ms: detail.at_ms(),
    };
    Ok(Sample { event, want })
}

/// 時刻を 2 件ずつ変えた `count` 件（操作と理由は順に巡る）。重複・上書きを見分ける。
async fn samples(count: usize) -> Result<Vec<Sample>, String> {
    // 時刻の始点は実行のたびに変える。暦の型で保存する実装が扱える範囲に収める。
    let base = 1_700_000_000_000 + i64::try_from(nonce() >> 32).unwrap_or_default();
    // iterator の closure を await をまたいで持たないよう、組を先に並べる。
    let mut pairs = Vec::new();
    for action in ACTIONS {
        pairs.extend(REFUSALS.map(|refusal| (action, refusal)));
    }
    let mut all = Vec::new();
    for n in 0..count {
        // 2 件ずつ同じ時刻にする。時刻だけを鍵にして上書きする・捨てる実装を見分ける。
        let at_ms = base + i64::try_from(n / 2).unwrap_or_default();
        let (action, refusal) = pairs[n % pairs.len()];
        all.push(sample(action, refusal, at_ms).await?);
    }
    Ok(all)
}

type Sent = Result<(), SinkError>;

async fn send<S: AuthEventSinkProbe>(p: &S, event: AuthEvent) -> Result<Sent, Broken> {
    bounded(guard(|| p.record(event)), p.wait_limit()).await
}

async fn recorded<S: AuthEventSinkProbe>(p: &S) -> Result<Vec<RecordedRejection>, String> {
    let mut all = p
        .recorded()
        .await
        .map_err(|ProbeFailed| "test setup failed".to_string())?;
    all.sort();
    Ok(all)
}

/// `before` の後に、`added` が 1 件ずつだけ増えている。
async fn expect_added<S: AuthEventSinkProbe>(
    p: &S,
    mut before: Vec<RecordedRejection>,
    added: Vec<RecordedRejection>,
    case: &str,
) -> Result<(), String> {
    before.extend(added);
    before.sort();
    if recorded(p).await? != before {
        return Err(format!("{case}: lost, duplicated or altered records"));
    }
    Ok(())
}

async fn accepted<S: AuthEventSinkProbe>(
    p: &S,
    event: AuthEvent,
    case: &str,
) -> Result<(), String> {
    send(p, event)
        .await
        .map_err(|b| b.reason(case))?
        .map_err(|_| format!("{case}: returned an error"))
}

async fn all_recorded<S: AuthEventSinkProbe>(p: &S) -> Result<(), String> {
    let before = recorded(p).await?;
    let mut want = Vec::new();
    for s in samples(ACTIONS.len() * REFUSALS.len()).await? {
        accepted(p, s.event, "recorded").await?;
        want.push(s.want);
    }
    expect_added(p, before, want, "recorded").await
}

async fn failure_kinds<S: AuthEventSinkProbe>(p: &S) -> Result<(), String> {
    // 1 種別につき、注入の前・中・後の 3 件。
    let mut all = samples(FAILURES.len() * 3).await?.into_iter();
    for (kind, case) in FAILURES {
        let (Some(first), Some(failed), Some(after)) = (all.next(), all.next(), all.next()) else {
            return Err(format!("{case}: too few samples"));
        };
        setup(p.inject(SinkOutcome::Accept).await)?;
        accepted(p, first.event, case).await?;
        setup(p.inject(SinkOutcome::Fail(kind)).await)?;
        match send(p, failed.event).await.map_err(|b| b.reason(case))? {
            Ok(()) => return Err(format!("{case}: reported success")),
            Err(e) if e != kind => return Err(format!("{case}: another error kind")),
            Err(_) => {}
        }
        if !recorded(p).await?.contains(&first.want) {
            return Err(format!("{case}: accepted record lost"));
        }
        setup(p.inject(SinkOutcome::Accept).await)?;
        accepted(p, after.event, case).await?;
        let now = recorded(p).await?;
        for want in [&first.want, &after.want] {
            if now.iter().filter(|r| *r == want).count() != 1 {
                return Err(format!("{case}: not recorded exactly once"));
            }
        }
    }
    Ok(())
}

async fn no_response<S: AuthEventSinkProbe>(p: &S) -> Result<(), String> {
    let case = "no-response";
    let Some(s) = samples(1).await?.pop() else {
        return Err(format!("{case}: too few samples"));
    };
    setup(p.inject(SinkOutcome::NoResponse).await)?;
    match send(p, s.event).await.map_err(|b| b.reason(case))? {
        Err(SinkError::Timeout) => Ok(()),
        Ok(()) => Err(format!("{case}: reported success")),
        Err(_) => Err(format!("{case}: another error kind")),
    }
}

/// 呼び出しの future を全部作ってから交互に poll し、重なりを作る。
async fn concurrent<S: AuthEventSinkProbe>(p: &S) -> Result<(), String> {
    let case = "concurrent";
    let before = recorded(p).await?;
    let (events, want): (Vec<_>, Vec<_>) = samples(CONCURRENT)
        .await?
        .into_iter()
        .map(|s| (s.event, s.want))
        .unzip();
    let calls: Vec<_> = events
        .into_iter()
        .map(|ev| guard(|| p.record(ev)))
        .collect();
    type Got = Result<Sent, Broken>;
    let futures: Vec<Pin<Box<dyn Future<Output = Got> + Send + '_>>> = calls
        .into_iter()
        .map(|f| Box::pin(bounded(f, p.wait_limit())) as _)
        .collect();
    for got in join_all(futures).await {
        got.map_err(|b| b.reason(case))?
            .map_err(|_| format!("{case}: returned an error"))?;
    }
    expect_added(p, before, want, case).await
}
