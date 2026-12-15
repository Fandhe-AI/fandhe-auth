//! 署名カウンタの更新を、state の消費・一覧・命名と競合させるケース（TASK-606 5/6。AUDB-45・AUDB-9）。
//!
//! 範囲と限界（合格を「ログインの競合が安全」の証拠にしない。ACPT-7）:
//! - 応答の署名の検証は契約の外。「ログインの流れ」は、state を消費できたときだけカウンタを更新する形で近似する
//!   （`update_sign_count` の呼び出し順の想定）。
//! - 見るのは戻り値と、競合の後の一覧・再提示だけ。0 と 0・後退の意味づけ（`PKEY-31`）と境界の記録は docs/records/task-606-passkey-manage.md。
//! - 拒否の種別は仮置きなので問わず、`Ok(())` か `Rejected(_)` だけを許す（`Unknown`・`Retryable` は不合格。AUDB-6・AUDB-28・AUDB-30）。
//!
//! 数（試行・本数・初期値）は試験の値で、要件の値ではない。失敗の文は試行の番号と段の名前だけで、
//! ID・名前・state の本体を出さない（SECR-23〜27）。

use super::super::join_all;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    CredentialId, CredentialName, CredentialStore, NewCredential, PrincipalId, Rejection,
    StoreError, StoredCredential, WebauthnState, WebauthnStateId, WebauthnStatePayload,
    WebauthnStateStore,
};
use std::future::Future;
use std::pin::Pin;

/// 繰り返す試行の回数。
const ATTEMPTS: u64 = 100;
/// 試行ごとに競合させる state の数。
const LOGINS: usize = 4;
/// 同じ state を同時に出す流れの本数。
const REPLAYS: usize = 4;
/// 試行の初めに進めておくカウンタ。
const BASE: u32 = 10;
/// 固定の時刻（UTC ミリ秒）。時計を読まない（AUDB-16）。
const NOW_MS: i64 = 1_700_000_000_000;
const EXPIRES_AT_MS: i64 = NOW_MS + 300_000;
/// カウンタの最大値（成功した更新の値の最大）。
const MAX: u32 = BASE + LOGINS as u32;

/// ケース表（1 件）。
pub fn counter_race_cases<S: CredentialStore + WebauthnStateStore>() -> Vec<Case<S>> {
    vec![Case {
        id: "AUDB-45/counter-race",
        run: counter_race::<S>,
    }]
}

/// 消費の結果の分類。
enum Consumed {
    Won,
    Replayed,
    Other,
}

enum Kind {
    Stale,
    Max,
    OtherPrincipal,
}

enum Step {
    Login {
        state: usize,
        consumed: Consumed,
        counter: Option<(u32, Result<(), StoreError>)>,
    },
    Counter(Kind, Result<(), StoreError>),
    List(Result<Vec<StoredCredential>, StoreError>),
    Rename(Result<(), StoreError>),
}

type StepFuture<'a> = Pin<Box<dyn Future<Output = Step> + Send + 'a>>;

fn tagged(tag: u8, attempt: u64) -> Vec<u8> {
    let mut v = vec![tag; 8];
    v.extend_from_slice(&attempt.to_be_bytes());
    v
}

fn state(attempt: u64, n: u8) -> Result<WebauthnState, String> {
    let mut id = vec![0xD3; 24];
    id.extend_from_slice(&attempt.to_be_bytes());
    id.push(n);
    let id = WebauthnStateId::new(id).ok_or("state id")?;
    let payload = WebauthnStatePayload::new(vec![0xD4, n]).ok_or("payload")?;
    Ok(WebauthnState::new(id, EXPIRES_AT_MS, payload))
}

fn fail(attempt: u64, name: &str) -> String {
    format!("attempt {attempt}: stage {name}")
}

fn stage(ok: bool, attempt: u64, name: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(fail(attempt, name)) }
}

fn ok_or_rejected(r: &Result<(), StoreError>) -> bool {
    matches!(r, Ok(()) | Err(StoreError::Rejected(_)))
}

fn rejected(r: &Result<(), StoreError>) -> bool {
    matches!(r, Err(StoreError::Rejected(_)))
}

async fn consume<S: WebauthnStateStore>(store: &S, st: &WebauthnState) -> Consumed {
    match store.consume_webauthn_state(st.id(), NOW_MS).await {
        Ok(Some(_)) => Consumed::Won,
        Err(StoreError::Rejected(Rejection::AlreadyConsumed)) => Consumed::Replayed,
        _ => Consumed::Other,
    }
}

/// 一覧から credential を 1 件引く。
fn find<'a>(list: &'a [StoredCredential], id: &CredentialId) -> Option<&'a StoredCredential> {
    list.iter().find(|c| c.credential_id() == id)
}

/// カウンタ更新と state の消費・一覧・命名を同じ `join_all` に入れて流す。
///
/// 各試行で、同じ state の成功がちょうど 1 件、カウンタの最終値が成功した更新の最大で減らない、
/// 同じ値の更新の成功が多くて 1 件、古い値・他の本人の更新が全て拒否、競合に関わらない state が後からちょうど 1 回消費できる、
/// 消費済みの state の再提示の成功が 0 件であることを確かめる。
fn counter_race<S: CredentialStore + WebauthnStateStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            one_attempt(store, attempt).await?;
        }
        Ok(())
    })
}

async fn one_attempt<S: CredentialStore + WebauthnStateStore>(
    store: &S,
    a: u64,
) -> Result<(), String> {
    let p = PrincipalId::new(tagged(0xD1, a)).ok_or("principal id")?;
    let q = PrincipalId::new(tagged(0xD2, a)).ok_or("principal id")?;
    let c = CredentialId::new(tagged(0xD5, a)).ok_or("credential id")?;
    let d = CredentialId::new(tagged(0xD6, a)).ok_or("credential id")?;
    let name = CredentialName::new("counter-race-name").ok_or("name")?;
    let states = (0..LOGINS)
        .map(|i| state(a, i as u8))
        .collect::<Result<Vec<_>, _>>()?;
    let pend = state(a, LOGINS as u8)?;

    // 準備（契約の操作）。成否不明は成功に数えない（AUDB-28）。
    stage(
        store
            .register_credential(&NewCredential::new(p.clone(), c.clone()))
            .await
            .is_ok(),
        a,
        "register-c",
    )?;
    stage(
        store
            .register_credential(&NewCredential::new(q.clone(), d.clone()))
            .await
            .is_ok(),
        a,
        "register-d",
    )?;
    stage(
        store.update_sign_count(&p, &c, BASE).await.is_ok(),
        a,
        "counter-base",
    )?;
    for st in states.iter().chain([&pend]) {
        stage(store.issue_webauthn_state(st).await.is_ok(), a, "issue")?;
    }

    // 競合。
    let mut futs: Vec<StepFuture<'_>> = Vec::new();
    for (i, st) in states.iter().enumerate() {
        for _ in 0..REPLAYS {
            let (p, c) = (&p, &c);
            futs.push(Box::pin(async move {
                let consumed = consume(store, st).await;
                let value = BASE + 1 + i as u32;
                let counter = if matches!(consumed, Consumed::Won) {
                    Some((value, store.update_sign_count(p, c, value).await))
                } else {
                    None
                };
                Step::Login {
                    state: i,
                    consumed,
                    counter,
                }
            }));
        }
    }
    for v in [BASE, BASE - 1] {
        let (p, c) = (&p, &c);
        futs.push(Box::pin(async move {
            Step::Counter(Kind::Stale, store.update_sign_count(p, c, v).await)
        }));
    }
    let (pr, cr, qr, nr) = (&p, &c, &q, &name);
    futs.push(Box::pin(async move {
        Step::Counter(Kind::Max, store.update_sign_count(pr, cr, MAX).await)
    }));
    futs.push(Box::pin(async move {
        Step::Counter(
            Kind::OtherPrincipal,
            store.update_sign_count(qr, cr, MAX + 5).await,
        )
    }));
    for _ in 0..2 {
        futs.push(Box::pin(async move {
            Step::List(store.list_credentials(pr).await)
        }));
        futs.push(Box::pin(async move {
            Step::Rename(store.rename_credential(pr, cr, nr).await)
        }));
    }
    let steps = join_all(futs).await;

    // 判定（戻り値だけ）。
    let mut won = [0usize; LOGINS];
    let mut already = [0usize; LOGINS];
    let mut max_ok = 0usize;
    for step in &steps {
        match step {
            Step::Login {
                state,
                consumed,
                counter,
            } => {
                match consumed {
                    Consumed::Won => won[*state] += 1,
                    Consumed::Replayed => already[*state] += 1,
                    Consumed::Other => return Err(fail(a, "consume-result")),
                }
                if let Some((value, r)) = counter {
                    stage(ok_or_rejected(r), a, "login-counter-result")?;
                    if *value == MAX && r.is_ok() {
                        max_ok += 1;
                    }
                }
            }
            Step::Counter(Kind::Stale, r) => stage(rejected(r), a, "stale-counter")?,
            Step::Counter(Kind::OtherPrincipal, r) => stage(rejected(r), a, "other-principal")?,
            Step::Counter(Kind::Max, r) => {
                stage(ok_or_rejected(r), a, "same-value-result")?;
                if r.is_ok() {
                    max_ok += 1;
                }
            }
            Step::Rename(r) => stage(r.is_ok(), a, "rename")?,
            Step::List(r) => {
                let list = r.as_ref().map_err(|_| fail(a, "list"))?;
                stage(list.len() == 1 && find(list, &c).is_some(), a, "list-ids")?;
                stage(
                    list.iter().all(|x| (BASE..=MAX).contains(&x.sign_count())),
                    a,
                    "list-counter-range",
                )?;
            }
        }
    }
    for i in 0..LOGINS {
        stage(won[i] == 1 && already[i] == REPLAYS - 1, a, "one-winner")?;
    }
    stage(max_ok == 1, a, "same-value-once")?;

    // 競合の後。
    let list = store
        .list_credentials(&p)
        .await
        .map_err(|_| fail(a, "list-after"))?;
    stage(
        find(&list, &c).is_some_and(|x| {
            x.sign_count() == MAX && x.name().is_some_and(|n| n.as_str() == name.as_str())
        }),
        a,
        "counter-final",
    )?;
    let list_q = store
        .list_credentials(&q)
        .await
        .map_err(|_| fail(a, "list-q"))?;
    stage(
        find(&list_q, &d).is_some_and(|x| x.sign_count() == 0),
        a,
        "other-untouched",
    )?;
    for st in &states {
        let r = store.consume_webauthn_state(st.id(), NOW_MS).await;
        stage(
            matches!(r, Err(StoreError::Rejected(Rejection::AlreadyConsumed))),
            a,
            "replay-rejected",
        )?;
    }
    stage(
        matches!(consume(store, &pend).await, Consumed::Won),
        a,
        "pending-consumable",
    )?;
    stage(
        matches!(consume(store, &pend).await, Consumed::Replayed),
        a,
        "pending-once",
    )?;
    stage(
        rejected(&store.update_sign_count(&p, &c, MAX).await),
        a,
        "counter-no-regress",
    )?;
    let list = store
        .list_credentials(&p)
        .await
        .map_err(|_| fail(a, "list-end"))?;
    stage(
        find(&list, &c).is_some_and(|x| x.sign_count() == MAX),
        a,
        "counter-kept",
    )?;
    Ok(())
}
