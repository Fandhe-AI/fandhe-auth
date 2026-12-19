//! 連結済みの外部 Identity の一覧（要約）の契約テストの本体（TASK-757 5/6。`IDLK-18`）。
//!
//! 期待値は各ケースが連結した入力から作り、接続 ID を並べ替えた多重集合の完全一致で比べる（順序は約束がない）。
//! 時刻の値は見ない（契約に時刻を書く操作が無い）。セッションから本人を引く入口と、他人の連結の ID を指定した
//! 取得・解除は契約に口が無く未充足（後者は `TASK-794`）。
//! ケース id・名前は仮称で人の確認待ち。〔モック〕の合格を `IDLK-18` の充足・確定の根拠にしない（ACPT-7・AUDB-6）。
//! 不合格の理由に鍵・本人・接続 ID の値を入れない（SECR-23〜27）。

use super::{Kind, key, kind, link, list, who};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{ExternalIdentityKey, IdentityLinkStore, PrincipalId};

const PRINCIPALS: usize = 8;

/// 要約のケース表。`identity_link::cases` には足さない。
pub fn summary_cases<S: IdentityLinkStore>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "IDLK-18/summaries-only-own",
            run: summaries_only_own::<S>,
        },
        Case {
            id: "IDLK-18/summaries-match-key-list",
            run: summaries_match_key_list::<S>,
        },
        Case {
            id: "IDLK-18/unlinked-principal-empty",
            run: unlinked_principal_empty::<S>,
        },
    ]
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

/// 要約の接続 ID を並べ替えて返す。誤りは不合格（成否不明を空と読まない。AUDB-28）。
async fn summary_ids<S: IdentityLinkStore>(
    store: &S,
    principal: &PrincipalId,
    ctx: &str,
) -> Result<Vec<String>, String> {
    let ids = store
        .list_linked_identity_summaries(principal)
        .await
        .map_err(|_| format!("{ctx}: summaries failed"))?
        .iter()
        .map(|s| s.connection_id().as_str().to_owned())
        .collect();
    Ok(sorted(ids))
}

/// 準備の連結が `Linked` でなければ不合格にする。
async fn link_ok<S: IdentityLinkStore>(
    store: &S,
    p: &PrincipalId,
    k: &ExternalIdentityKey,
    ctx: &str,
) -> Result<(), String> {
    if kind(&link(store, p, k).await) != Kind::Linked {
        return Err(format!("{ctx}: setup link is not Linked"));
    }
    Ok(())
}

/// IDLK-18: 本人 8 人の行を混在させて連結し、各人の要約は自分の連結だけ（共有の接続を含む）。
fn summaries_only_own<S: IdentityLinkStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ps = (0..PRINCIPALS)
            .map(|n| who(&format!("s1-{n}")))
            .collect::<Result<Vec<_>, _>>()?;
        let mut want: Vec<Vec<String>> = vec![Vec::new(); PRINCIPALS];
        // 接続 2 つは全員が共有し、2 つは本人ごとに別。本人を交互に回して行を混在させる。
        for c in 0..4 {
            for (n, p) in ps.iter().enumerate() {
                let conn = if c < 2 {
                    format!("idlk-s1-shared-{c}")
                } else {
                    format!("idlk-s1-own-{n}-{c}")
                };
                let k = key(&conn, "idlk-iss", &format!("idlk-sub-{n}"))?;
                link_ok(store, p, &k, "only-own").await?;
                want[n].push(conn);
            }
        }
        for (n, p) in ps.iter().enumerate() {
            if summary_ids(store, p, "only-own").await? != sorted(want[n].clone()) {
                return Err(format!("only-own: principal {n} summaries differ"));
            }
        }
        Ok(())
    })
}

/// IDLK-18: 要約は鍵の一覧と 1 対 1 で、重複・拒否された連結を含まず、読み取りだけで状態を変えない。
fn summaries_match_key_list<S: IdentityLinkStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let p = who("s2")?;
        let k1 = key("idlk-s2-a", "idlk-iss", "idlk-sub-1")?;
        let k2 = key("idlk-s2-b", "idlk-iss", "idlk-sub-2")?;
        link_ok(store, &p, &k1, "match").await?;
        link_ok(store, &p, &k2, "match").await?;
        if kind(&link(store, &p, &k1).await) != Kind::Unchanged {
            return Err("match: relink is not Unchanged".to_owned());
        }
        let other = key("idlk-s2-a", "idlk-iss", "idlk-sub-3")?;
        if kind(&link(store, &p, &other).await) != Kind::Rejected {
            return Err("match: second key on the connection not rejected".to_owned());
        }
        let want = vec!["idlk-s2-a".to_owned(), "idlk-s2-b".to_owned()];
        let got = summary_ids(store, &p, "match").await?;
        if got != want {
            return Err("match: summaries are not the linked connections".to_owned());
        }
        let keys = list(store, &p, "match")
            .await?
            .iter()
            .map(|k| k.connection_id().as_str().to_owned())
            .collect();
        if got != sorted(keys) {
            return Err("match: summaries differ from the key list".to_owned());
        }
        if summary_ids(store, &p, "match").await? != got {
            return Err("match: second read differs".to_owned());
        }
        let owner = store.find_linked_principal(&k1).await;
        let rejected = store.find_linked_principal(&other).await;
        if list(store, &p, "match").await?.len() != 2
            || owner.as_ref().ok() != Some(&Some(p.clone()))
            || rejected.as_ref().ok() != Some(&None)
        {
            return Err("match: reading changed the state".to_owned());
        }
        Ok(())
    })
}

/// IDLK-18・THRT-25: 連結の無い本人と、拒否されただけの本人は、他人の連結があっても `Ok` の空。
fn unlinked_principal_empty<S: IdentityLinkStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let owner = who("s3-owner")?;
        for c in 0..3 {
            let k = key(&format!("idlk-s3-{c}"), "idlk-iss", "idlk-sub")?;
            link_ok(store, &owner, &k, "empty").await?;
        }
        let fresh = who("s3-fresh")?;
        if !summary_ids(store, &fresh, "empty").await?.is_empty() {
            return Err("empty: unused principal has summaries".to_owned());
        }
        let rejected = who("s3-rejected")?;
        let taken = key("idlk-s3-0", "idlk-iss", "idlk-sub")?;
        if kind(&link(store, &rejected, &taken).await) != Kind::Rejected {
            return Err("empty: other principal key not rejected".to_owned());
        }
        if !summary_ids(store, &rejected, "empty").await?.is_empty() {
            return Err("empty: rejected principal has summaries".to_owned());
        }
        Ok(())
    })
}
