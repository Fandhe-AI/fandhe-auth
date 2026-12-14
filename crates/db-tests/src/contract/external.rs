//! 領域「外部ログインの接続の登録」の契約テストの本体（TASK-800 2/6。AUDB-83 の操作 (2)(3)）。
//!
//! 戻り値だけで判定する。行の数・保存の全体は参照実装（組込み先）の試験が持ち、ここは `list` の件数と内容で言い換える。
//! 3/6 で `list` だけのケース（空・全件）を足した。空の場合は「全件を返す」から導く書き手の読みで、期待を狭めない追加の確かめ。
//! 4/6 で 3 方式の往復の全項目（E1）と、`list` の出力の秘密値の形の走査（E5 の言い換え）を足した。
//! 変異の検知（E6）は `tests/mutation/external_m83.rs`（5/6）。失敗の注入（E4）は戻り値だけでは足せず未充足で、保存の全体の走査と注入は組込み先の試験の担当。
//! 組込み先が本体の版を固定してこの表を流す手順は `docs/records/` の TASK-800 の記録の 6/6 の節。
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
        Case {
            id: "AUDB-83/roundtrip",
            run: roundtrip::<S>,
        },
        Case {
            id: "AUDB-83/no-secret-form",
            run: no_secret_form::<S>,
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

/// 目印の文字列だけで、ID・Plugin ID・方式・対応表を指定して登録を作る。
fn registration_with(
    id: &str,
    plugin: &str,
    method: ExternalAuthMethod,
    pairs: &[(&str, &str)],
) -> Result<ExternalRegistration, &'static str> {
    let map = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    Ok(ExternalRegistration::new(
        ConnectionId::new(id.to_owned()).map_err(|_| "connection id")?,
        PluginId::new(plugin.to_owned()).map_err(|_| "plugin id")?,
        method,
        map,
    ))
}

/// 方式 3 種・SAML 2 件（対応表を変える）の 4 件。`prefix` で ID・Plugin ID を分ける。
fn four_registrations(prefix: &str) -> Result<Vec<ExternalRegistration>, &'static str> {
    Ok(vec![
        registration_with(
            &format!("{prefix}-oidc"),
            &format!("{prefix}-plugin-oidc"),
            ExternalAuthMethod::Oidc,
            &[],
        )?,
        registration_with(
            &format!("{prefix}-saml-a"),
            &format!("{prefix}-plugin-saml-a"),
            ExternalAuthMethod::Saml,
            &[
                ("audb83-a1", "audb83-lv-a1"),
                ("audb83-a2", "audb83-lv-a2"),
                ("audb83-a3", "audb83-lv-a3"),
            ],
        )?,
        registration_with(
            &format!("{prefix}-oauth"),
            &format!("{prefix}-plugin-oauth"),
            ExternalAuthMethod::OAuth,
            &[],
        )?,
        registration_with(
            &format!("{prefix}-saml-b"),
            &format!("{prefix}-plugin-saml-b"),
            ExternalAuthMethod::Saml,
            &[("audb83-b1", "audb83-lv-b1"), ("audb83-b2", "audb83-lv-b2")],
        )?,
    ])
}

/// `list` の結果が `want` と集合として一致することを確かめる（順序は比べない）。値は出さず、欄の名前と番号だけを報告する。
fn check_same_set(
    listed: &[ExternalRegistration],
    want: &[ExternalRegistration],
    ctx: &str,
) -> Result<(), String> {
    if listed.len() != want.len() {
        return Err(format!(
            "{ctx}: total entries = {} (want {})",
            listed.len(),
            want.len()
        ));
    }
    for (i, w) in want.iter().enumerate() {
        let same: Vec<_> = listed
            .iter()
            .filter(|r| r.connection_id() == w.connection_id())
            .collect();
        let [got] = same.as_slice() else {
            return Err(format!(
                "{ctx}: entries with id {i} = {} (want 1)",
                same.len()
            ));
        };
        if got.plugin_id() != w.plugin_id() {
            return Err(format!("{ctx}: entry {i}: plugin_id differs"));
        }
        if got.method() != w.method() {
            return Err(format!("{ctx}: entry {i}: method differs"));
        }
        if got.authn_context_map() != w.authn_context_map() {
            return Err(format!("{ctx}: entry {i}: authn_context_map differs"));
        }
    }
    if listed
        .iter()
        .any(|r| !want.iter().any(|w| w.connection_id() == r.connection_id()))
    {
        return Err(format!("{ctx}: an entry that was not put"));
    }
    Ok(())
}

/// AUDB-83 (1): 方式 3 種（SAML は対応表の異なる 2 件）を `put` し、`list` で全項目が一致する。順序は比べない。
/// 読み出しが状態を変えないことも、`list` をもう 1 回呼んで確かめる。
fn roundtrip<S: ExternalStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let want = four_registrations("audb83-rt")?;
        for (i, reg) in want.iter().enumerate() {
            store
                .put_connection_registration(reg)
                .await
                .map_err(|_| format!("entry {i}: put failed"))?;
        }
        for pass in ["first list", "second list"] {
            let listed = store
                .list_connection_registrations()
                .await
                .map_err(|_| format!("{pass}: list failed"))?;
            check_same_set(&listed, &want, pass)?;
        }
        Ok(())
    })
}

/// 全ての `eyJ` の出現位置から JWT の 3 区切りの形を探す（先頭の短い `eyJ` で打ち切らない）。
fn has_jwt_shape(text: &str) -> bool {
    let seg = |s: &str| {
        s.chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .count()
    };
    text.match_indices("eyJ").any(|(a, _)| {
        let rest = &text[a + 3..];
        let n1 = seg(rest);
        if n1 < 8 {
            return false;
        }
        match rest[n1..].strip_prefix(".eyJ") {
            Some(b) => seg(b) >= 8 && b[seg(b)..].starts_with('.'),
            None => false,
        }
    })
}

/// 秘密値の形の走査（AUDB-83 (5) の `list` の出力での言い換え）。形は書き手の読み。値・長さは報告しない。
fn secret_form(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("client_secret") {
        return Some("client_secret word");
    }
    if text.contains("PRIVATE KEY") {
        return Some("private key header");
    }
    if text.contains("\"d\"") && text.contains(':') {
        return Some("jwk private member");
    }
    if has_jwt_shape(text) {
        return Some("jwt shape");
    }
    None
}

fn entry_texts(r: &ExternalRegistration) -> Vec<&str> {
    let mut v = vec![r.connection_id().as_str(), r.plugin_id().as_str()];
    for (k, val) in r.authn_context_map() {
        v.push(k);
        v.push(val);
    }
    v
}

/// AUDB-83 (5) の言い換え: 保存した登録の `list` の出力を秘密値の形で走査し、一致 0。
/// 保存の全体（行・ログ・ダンプ）の走査は組込み先の試験の担当で、ここはその充足を主張しない。
fn no_secret_form<S: ExternalStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let regs = four_registrations("audb83-ns")?;
        for (i, reg) in regs.iter().enumerate() {
            store
                .put_connection_registration(reg)
                .await
                .map_err(|_| format!("entry {i}: put failed"))?;
        }
        let listed = store
            .list_connection_registrations()
            .await
            .map_err(|_| "list failed".to_owned())?;
        for (i, r) in listed.iter().enumerate() {
            for t in entry_texts(r) {
                if let Some(form) = secret_form(t) {
                    return Err(format!("secret form: {form} in entry {i}"));
                }
            }
        }
        // AUDB-6: 欠けた一覧は走査が空振りするので、件数の不一致を失敗にする。
        if listed.len() != regs.len() {
            return Err(format!(
                "list count mismatch: expected {}, got {}",
                regs.len(),
                listed.len()
            ));
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::secret_form;

    #[test]
    fn marker_strings_pass() {
        assert_eq!(secret_form("audb83-ctx-a"), None);
        assert_eq!(secret_form("audb83-lv-b2"), None);
    }

    #[test]
    fn each_form_is_detected() {
        let seg = "A".repeat(10);
        let jwt = format!("eyJ{seg}.eyJ{seg}.{seg}");
        assert_eq!(secret_form(&jwt), Some("jwt shape"));
        let jwk = format!("{{\"{}\":\"{}\"}}", "d", "x".repeat(20));
        assert_eq!(secret_form(&jwk), Some("jwk private member"));
        let pem = format!("-----{} RSA {}-----", "X", "PRIVATE KEY");
        assert_eq!(secret_form(&pem), Some("private key header"));
        assert_eq!(secret_form("My_Client_Secret"), Some("client_secret word"));
    }

    #[test]
    fn jwt_after_a_short_eyj_prefix_is_detected() {
        let seg = "A".repeat(10);
        let text = format!("eyJabc x eyJ{seg}.eyJ{seg}.{seg}");
        assert_eq!(secret_form(&text), Some("jwt shape"));
    }

    #[test]
    fn short_jwt_prefix_is_not_a_match() {
        assert_eq!(secret_form("eyJabc.eyJabc.x"), None);
    }
}
