//! 止める口を使わず、開始の束とコードの失効・復旧の完了を同時に流すケース（`LIFE-28`・`AUDB-2`・`AUDB-54`）。
//!
//! 止める口の申告や順の返し方が誤っていても、直列化の欠けを落とすために持つ。
//! 成功した操作の後は、開始したどの復旧セッションも読めず、完了もできない。
//! 同時に流すだけなので、欠けた実装が必ず落ちる保証は無い。

use super::super::start_race::{Prepared, ROUNDS, STARTS, rejected, retried_in};
use super::super::{
    OLD_CODES, OLD_CREDENTIALS, RecoveryFlowReadBack, RecoveryFlowSeed, unknown_code_rejection,
};
use super::{AFTER, begin, leftovers, revoked_codes, scope_of};
use crate::contract::{join_all, save_retrying};
use crate::runner::CaseFuture;
use fandhe_auth_core::db_contract::{
    RecoveryCodeStore, RecoveryFlowStore, SessionStore, StoreError,
};
use std::future::Future;
use std::pin::Pin;

const CASE_VS_REVOKE: u8 = 0x4D;
const CASE_VS_COMPLETE: u8 = 0x4E;

/// 同時に流す操作の結果。
enum Raced {
    Start(usize, Result<(), StoreError>),
    Operation(Result<(), StoreError>),
}

/// `REVOKE` が真ならコードの失効と開始、偽なら復旧の完了と、完了に使うセッションと別のコードの開始。
pub(super) fn concurrent_starts<S, const REVOKE: bool>(store: &S) -> CaseFuture<'_>
where
    S: RecoveryFlowStore
        + RecoveryFlowSeed
        + RecoveryFlowReadBack
        + RecoveryCodeStore
        + SessionStore,
{
    Box::pin(async move {
        for attempt in 0..ROUNDS {
            let name = if REVOKE { "revoke" } else { "complete" };
            let label = format!("{name} vs starts attempt {attempt}");
            let case = if REVOKE {
                CASE_VS_REVOKE
            } else {
                CASE_VS_COMPLETE
            };
            let p = Prepared::seed(store, case, 0, attempt, &label).await?;
            let reference = unknown_code_rejection(store, &p.fx, &label).await?;
            let completing = if REVOKE {
                None
            } else {
                Some(begin(store, &p, 0, 0x60, super::EXPIRES, &label).await?)
            };
            // 完了の側は、完了に使うセッションのコードを除く。
            let first_code = usize::from(!REVOKE);
            let sessions = (0..STARTS)
                .map(|k| p.fx.recovery_session_n(k as u8))
                .collect::<Option<Vec<_>>>()
                .ok_or("session")?;

            type Run<'a> = Pin<Box<dyn Future<Output = Raced> + Send + 'a>>;
            let mut futs: Vec<Run<'_>> = Vec::new();
            for (k, session) in sessions.iter().enumerate() {
                let p = &p;
                let code = first_code + k % (OLD_CODES - first_code);
                futs.push(Box::pin(async move {
                    Raced::Start(k, retried_in(store, p, code, session).await)
                }));
            }
            let (prepared, held) = (&p, completing.as_ref());
            // 表の順に poll するので、同期の保存先でも両方の順を通すよう、先頭と中央へ交互に置く。
            let at = if attempt % 2 == 0 { 0 } else { STARTS / 2 };
            futs.insert(
                at,
                Box::pin(async move {
                    Raced::Operation(match held {
                        None => revoked_codes(store, prepared).await,
                        Some(session) => {
                            save_retrying(|| {
                                let completion = prepared.fx.completion_n(session, AFTER, 1);
                                async move {
                                    match completion {
                                        Some(c) => store.complete_recovery(c).await,
                                        None => Err(StoreError::Unknown),
                                    }
                                }
                            })
                            .await
                        }
                    })
                }),
            );

            let mut bad = Vec::new();
            let mut returned = Vec::new();
            for r in join_all(futs).await {
                match r {
                    Raced::Start(k, Ok(())) => returned.extend(sessions.get(k)),
                    Raced::Start(_, e) if e == reference => {}
                    Raced::Start(_, e) if rejected(&e) => {
                        bad.push("rejection_differs_from_unknown_code");
                    }
                    Raced::Start(..) => bad.push("non_rejection_loser"),
                    Raced::Operation(Ok(())) => {}
                    Raced::Operation(Err(_)) => bad.push("operation_failed"),
                }
            }
            // 復旧の完了で置き換わった後は passkey が 1 件で、再発行した組が残る。
            let (credentials, unused) = if REVOKE {
                (OLD_CREDENTIALS, 0)
            } else {
                (1, super::NEW_CODES)
            };
            let settled = p.observe(store, &label).await?;
            bad.extend(leftovers(&settled, credentials, unused));
            // 成立を返した開始だけを 1 件ずつ見る。ほかに残った分は上の有効な件数で落ちる。
            for session in returned {
                if scope_of(store, session, &label).await?.is_some() {
                    bad.push("recovery_session_readable");
                }
                let completion = p.fx.completion_at(session, AFTER).ok_or("complete input")?;
                if store.complete_recovery(completion).await.is_ok() {
                    bad.push("recovery_session_survived");
                    break;
                }
            }
            if p.observe(store, &label).await? != settled {
                bad.push("state_changed");
            }
            if !bad.is_empty() {
                bad.sort_unstable();
                bad.dedup();
                return Err(format!("{label}: unexpected state: {}", bad.join(",")));
            }
        }
        Ok(())
    })
}
