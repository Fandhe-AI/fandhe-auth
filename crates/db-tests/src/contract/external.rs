//! 領域「外部ログインの接続の登録」の契約テストの本体（TASK-800 2/6。AUDB-83 の操作 (2)(3)）。
//!
//! 戻り値だけで判定する。行の数・保存の全体は参照実装（組込み先）の試験が持ち、ここは `list` の件数と内容で言い換える。
//! 3 方式の往復の全項目（E1）・秘密値の走査・失敗の注入・変異の検知は後続の段（4/6・5/6）で足す。
//! 同じ ID で内容が異なる `put` は未決（`Q-2026-11-02-13`）で、ここでは試験しない。0 件の表や偽の実装の合格を充足の根拠にしない（AUDB-6）。

use super::{StoreFuture, join_all};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{ExternalRegistration, ExternalStore, Rejection, StoreError};
use fandhe_auth_core::external_login::{ConnectionId, PluginId};
use fandhe_auth_core::plugin_registry::ExternalAuthMethod;
use std::collections::BTreeMap;

/// 同じ ID に同時に出す `put` の本数（AUDB-83 の操作 (3) の条件）。
const PARALLEL: usize = 64;
/// 繰り返す試行の回数。
const ATTEMPTS: usize = 100;

/// 外部ログインの接続の登録の契約のケース表。
pub fn cases<S: ExternalStore>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-83/reput-idempotent",
            run: reput_idempotent::<S>,
        },
        Case {
            id: "AUDB-83/concurrent-put",
            run: concurrent_put::<S>,
        },
    ]
}

/// 目印の文字列だけで登録を作る（本物の秘密値の形は置かない）。
fn registration(
    id: String,
    method: ExternalAuthMethod,
) -> Result<ExternalRegistration, &'static str> {
    let mut map = BTreeMap::new();
    if method == ExternalAuthMethod::Saml {
        map.insert("audb83-ctx-a".to_owned(), "audb83-level-a".to_owned());
        map.insert("audb83-ctx-b".to_owned(), "audb83-level-b".to_owned());
    }
    Ok(ExternalRegistration::new(
        ConnectionId::new(id).map_err(|_| "connection id")?,
        PluginId::new("audb83-plugin").map_err(|_| "plugin id")?,
        method,
        map,
    ))
}

/// `list` に、`expected` と等しい項目がちょうど 1 件あり、全体の件数が `total` であることを確かめる。
async fn expect_single<S: ExternalStore>(
    store: &S,
    expected: &ExternalRegistration,
    total: usize,
    ctx: &str,
) -> Result<(), String> {
    let listed = store
        .list_connection_registrations()
        .await
        .map_err(|_| format!("{ctx}: list failed"))?;
    let same_id = listed
        .iter()
        .filter(|r| r.connection_id() == expected.connection_id())
        .count();
    if same_id != 1 {
        return Err(format!("{ctx}: entries with the id = {same_id}"));
    }
    if !listed.iter().any(|r| r == expected) {
        return Err(format!("{ctx}: stored content differs from the put value"));
    }
    if listed.len() != total {
        return Err(format!(
            "{ctx}: total entries = {} (want {total})",
            listed.len()
        ));
    }
    Ok(())
}

/// AUDB-83 (2): 同じ ID・同じ内容の再 `put` で、状態の変化 0・重複 0。方式 3 種それぞれで行う。
/// 2 回目の戻り値は `Ok` か「登録済み」だけを許す（行に形の定めが無いため狭めない）。
/// `Retryable`・`Unknown`・ほかの拒否は不合格にする（AUDB-6・AUDB-28・AUDB-30）。
fn reput_idempotent<S: ExternalStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let methods = [
            ExternalAuthMethod::Oidc,
            ExternalAuthMethod::OAuth,
            ExternalAuthMethod::Saml,
        ];
        for (i, method) in methods.into_iter().enumerate() {
            let reg = registration(format!("audb83-reput-{i}"), method)?;
            store
                .put_connection_registration(&reg)
                .await
                .map_err(|_| format!("method {i}: first put failed"))?;
            match store.put_connection_registration(&reg).await {
                Ok(()) | Err(StoreError::Rejected(Rejection::AlreadyRegistered)) => {}
                Err(_) => return Err(format!("method {i}: second put returned another error")),
            }
            expect_single(store, &reg, i + 1, &format!("method {i}")).await?;
        }
        Ok(())
    })
}

/// AUDB-83 (3): 同じ ID・同じ内容の `put` を 64 本同時に出し、100 回繰り返す。保存はちょうど 1 件。
/// 各結果は `Ok` か「登録済み」だけで、`Ok` は 1 件以上。
fn concurrent_put<S: ExternalStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let reg = registration(format!("audb83-conc-{attempt}"), ExternalAuthMethod::Saml)?;
            let futs: Vec<StoreFuture<'_>> = (0..PARALLEL)
                .map(|_| -> StoreFuture<'_> { Box::pin(store.put_connection_registration(&reg)) })
                .collect();
            let results = join_all(futs).await;
            let ok = results.iter().filter(|r| r.is_ok()).count();
            let dup = results
                .iter()
                .filter(|r| matches!(r, Err(StoreError::Rejected(Rejection::AlreadyRegistered))))
                .count();
            if ok == 0 || ok + dup != PARALLEL {
                return Err(format!(
                    "attempt {attempt}: success={ok} already_registered={dup} of {PARALLEL}"
                ));
            }
            expect_single(store, &reg, attempt + 1, &format!("attempt {attempt}")).await?;
        }
        Ok(())
    })
}
