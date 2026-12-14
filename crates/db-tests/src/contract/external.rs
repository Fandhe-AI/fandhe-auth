//! 領域「外部ログインの接続の登録」の契約テストの本体（TASK-800 2/6。AUDB-83 の操作 (2)(3)）。
//!
//! 戻り値だけで判定する。行の数・保存の全体は参照実装（組込み先）の試験が持ち、ここは `list` の件数と内容で言い換える。
//! 3/6 で `list` だけのケース（空・全件）を足した。空の場合は「全件を返す」から導く書き手の読みで、期待を狭めない追加の確かめ。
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
        Case {
            id: "AUDB-83/list-empty",
            run: list_empty::<S>,
        },
        Case {
            id: "AUDB-83/list-all",
            run: list_all::<S>,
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

/// AUDB-83 の前提（`list` は保存した全件を返す）から導く書き手の読み: 何も保存していなければ `Ok` で空。
/// 期待を狭めない追加の確かめで、どの誤り（`Retryable`・`Unknown` を含む）も不合格にする（AUDB-6）。
fn list_empty<S: ExternalStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let listed = store
            .list_connection_registrations()
            .await
            .map_err(|_| "empty store: list failed".to_owned())?;
        if !listed.is_empty() {
            return Err(format!("empty store: entries = {} (want 0)", listed.len()));
        }
        Ok(())
    })
}

/// 登録する件数（`list_all`）。
const LIST_COUNT: usize = 5;

/// AUDB-83 (1) の `list` 側: 異なる ID を `put` した分が、件数と ID の集合で全件返る。順序は比べない。
/// 各 `put` の直後にも件数が 1 ずつ増えることを見る。全項目の一致（E1）は 4/6 の担当で、ここは ID と件数に留める。
fn list_all<S: ExternalStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let methods = [
            ExternalAuthMethod::Oidc,
            ExternalAuthMethod::OAuth,
            ExternalAuthMethod::Saml,
        ];
        let mut regs = Vec::with_capacity(LIST_COUNT);
        for i in 0..LIST_COUNT {
            let reg = registration(format!("audb83-list-{i}"), methods[i % methods.len()])?;
            store
                .put_connection_registration(&reg)
                .await
                .map_err(|_| format!("entry {i}: put failed"))?;
            let n = store
                .list_connection_registrations()
                .await
                .map_err(|_| format!("entry {i}: list failed"))?
                .len();
            if n != i + 1 {
                return Err(format!("entry {i}: total entries = {n} (want {})", i + 1));
            }
            regs.push(reg);
        }
        let listed = store
            .list_connection_registrations()
            .await
            .map_err(|_| "final: list failed".to_owned())?;
        if listed.len() != regs.len() {
            return Err(format!(
                "final: total entries = {} (want {})",
                listed.len(),
                regs.len()
            ));
        }
        for (i, reg) in regs.iter().enumerate() {
            let n = listed
                .iter()
                .filter(|r| r.connection_id() == reg.connection_id())
                .count();
            if n != 1 {
                return Err(format!("final: entries with id {i} = {n} (want 1)"));
            }
        }
        if listed
            .iter()
            .any(|r| !regs.iter().any(|g| g.connection_id() == r.connection_id()))
        {
            return Err("final: an entry that was not put".to_owned());
        }
        Ok(())
    })
}
