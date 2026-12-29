//! 領域「外部 Identity の連結」の契約テストの本体（TASK-751 7/8。`AUDB-74` の操作 (1)(2)(5)・`IDLK-1`〜`IDLK-3`・`IDLK-6`）。
//!
//! 戻り値だけで判定する。連結の記録の件数・失敗の注入は契約の口が無く未充足（受け先は `TASK-794`・`TASK-752`）（→ 2026-12-20: 連結の分の口と表を `TASK-794` 3/6 で [`boundary::boundary_cases`] に足した。解除の分は 5/6）。解除の表は [`unlink::unlink_cases`]（同 5/6）。
//! 並行は `join_all`（ランタイムなし）で出す。実スレッドや複数接続の同時は実装側の試験が持つ。
//! 本数・回数は PoC のパラメータで要件の値ではない。ケース id・名前は仮称で人の確認待ち。
//! 0 件の表や〔モック〕の合格を `IDLK-2`・`AUDB-74` の充足の根拠にしない（AUDB-6・ACPT-7）。
//! 不合格の理由に鍵・本人の値を入れない（SECR-23〜27）。
//! 一覧（要約。`IDLK-18`）の表は [`summary::summary_cases`]。

pub mod boundary;
pub mod summary;
pub mod unlink;

use super::join_all;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, ExternalIdentityKey, ExternalIdentityLink, IdentityLinkOutcome, IdentityLinkStore,
    PrincipalId, Recorded, Rejection, StoreError,
};
use fandhe_auth_core::external_assertion::{AssertionIssuer, ConnectionId, ExternalSubject};
use std::future::Future;
use std::pin::Pin;

/// 同時に出す連結の本数。
const PARALLEL: usize = 64;
/// 繰り返す試行の回数。
const ATTEMPTS: usize = 100;

type LinkResult = Result<IdentityLinkOutcome, StoreError>;
type LinkFuture<'a> = Pin<Box<dyn Future<Output = LinkResult> + Send + 'a>>;

/// 外部 Identity の連結の契約のケース表。
pub fn cases<S: IdentityLinkStore>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-74/concurrent-other-principals",
            run: concurrent_other_principals::<S>,
        },
        Case {
            id: "AUDB-74/other-principal-no-reassign",
            run: other_principal_no_reassign::<S>,
        },
        Case {
            id: "AUDB-74/relink-idempotent",
            run: relink_idempotent::<S>,
        },
        Case {
            id: "AUDB-74/same-connection-second-key",
            run: same_connection_second_key::<S>,
        },
        Case {
            id: "AUDB-74/distinct-connections",
            run: distinct_connections::<S>,
        },
        Case {
            id: "AUDB-74/exact-match",
            run: exact_match::<S>,
        },
        Case {
            id: "AUDB-74/lookup-consistency",
            run: lookup_consistency::<S>,
        },
    ]
}

/// 目印の文字列だけで鍵を作る（実在の値は置かない）。
fn key(conn: &str, iss: &str, sub: &str) -> Result<ExternalIdentityKey, &'static str> {
    Ok(ExternalIdentityKey::new(
        ConnectionId::new(conn).map_err(|_| "connection id")?,
        AssertionIssuer::new(iss).map_err(|_| "issuer")?,
        ExternalSubject::new(sub).map_err(|_| "subject")?,
    ))
}

fn who(name: &str) -> Result<PrincipalId, &'static str> {
    PrincipalId::new(format!("idlk-{name}").into_bytes()).ok_or("principal id")
}

fn link<'a, S: IdentityLinkStore>(
    store: &'a S,
    principal: &PrincipalId,
    key: &ExternalIdentityKey,
) -> LinkFuture<'a> {
    let l = ExternalIdentityLink::new(principal.clone(), key.clone());
    Box::pin(store.link_external_identity(Recorded::new(l, ChangeKind::Link)))
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Kind {
    Linked,
    Unchanged,
    Rejected,
    Other,
}

fn kind(r: &LinkResult) -> Kind {
    match r {
        Ok(IdentityLinkOutcome::Linked) => Kind::Linked,
        Ok(IdentityLinkOutcome::Unchanged) => Kind::Unchanged,
        Err(StoreError::Rejected(Rejection::AlreadyLinked)) => Kind::Rejected,
        // 未知の結果・`Retryable`・`Unknown`・ほかの拒否は不合格（AUDB-6・AUDB-28・AUDB-30）。
        _ => Kind::Other,
    }
}

fn count(rs: &[LinkResult], k: Kind) -> usize {
    rs.iter().filter(|r| kind(r) == k).count()
}

/// `Linked` がちょうど 1 件で、残りが全て `rest`。勝者の添字を返す。
fn single_winner(rs: &[LinkResult], rest: Kind, ctx: &str) -> Result<usize, String> {
    let linked = count(rs, Kind::Linked);
    let others = count(rs, rest);
    if linked != 1 || linked + others != rs.len() {
        return Err(format!(
            "{ctx}: linked={linked} expected_rest={others} of {}",
            rs.len()
        ));
    }
    rs.iter()
        .position(|r| kind(r) == Kind::Linked)
        .ok_or_else(|| format!("{ctx}: no winner"))
}

async fn find<S: IdentityLinkStore>(
    store: &S,
    key: &ExternalIdentityKey,
    ctx: &str,
) -> Result<Option<PrincipalId>, String> {
    store
        .find_linked_principal(key)
        .await
        .map_err(|_| format!("{ctx}: find failed"))
}

async fn list<S: IdentityLinkStore>(
    store: &S,
    principal: &PrincipalId,
    ctx: &str,
) -> Result<Vec<ExternalIdentityKey>, String> {
    store
        .list_external_identities(principal)
        .await
        .map_err(|_| format!("{ctx}: list failed"))
}

/// `principal` の一覧に `key` がちょうど `want` 件あることを確かめる。
async fn expect_listed<S: IdentityLinkStore>(
    store: &S,
    principal: &PrincipalId,
    key: &ExternalIdentityKey,
    want: usize,
    ctx: &str,
) -> Result<(), String> {
    let got = list(store, principal, ctx)
        .await?
        .iter()
        .filter(|k| *k == key)
        .count();
    if got != want {
        return Err(format!("{ctx}: key entries in list = {got} (want {want})"));
    }
    Ok(())
}

/// AUDB-74 (1): 同じ鍵を別々の 64 人の本人から同時に連結する。成功はちょうど 1 件で、残りは連結済み。
fn concurrent_other_principals<S: IdentityLinkStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let ctx = format!("attempt {attempt}");
            let k = key(&format!("idlk-c1-{attempt}"), "idlk-iss", "idlk-sub")?;
            let ps = (0..PARALLEL)
                .map(|n| who(&format!("a{attempt}-{n}")))
                .collect::<Result<Vec<_>, _>>()?;
            let futs: Vec<LinkFuture<'_>> = ps.iter().map(|p| link(store, p, &k)).collect();
            let rs = join_all(futs).await;
            let w = single_winner(&rs, Kind::Rejected, &ctx)?;
            if find(store, &k, &ctx).await?.as_ref() != Some(&ps[w]) {
                return Err(format!("{ctx}: winner is not the linked principal"));
            }
            for (n, p) in ps.iter().enumerate() {
                expect_listed(store, p, &k, usize::from(n == w), &ctx).await?;
            }
        }
        Ok(())
    })
}

/// AUDB-74 (1)・IDLK-2: 連結済みの鍵を別の本人が連結しても付け替えない。
fn other_principal_no_reassign<S: IdentityLinkStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let ctx = format!("attempt {attempt}");
            let k = key(&format!("idlk-c2-{attempt}"), "idlk-iss", "idlk-sub")?;
            let (a, b) = (who(&format!("a{attempt}"))?, who(&format!("b{attempt}"))?);
            if kind(&link(store, &a, &k).await) != Kind::Linked {
                return Err(format!("{ctx}: first link is not Linked"));
            }
            if kind(&link(store, &b, &k).await) != Kind::Rejected {
                return Err(format!("{ctx}: other principal is not rejected"));
            }
            if find(store, &k, &ctx).await?.as_ref() != Some(&a) {
                return Err(format!("{ctx}: key was reassigned"));
            }
            expect_listed(store, &a, &k, 1, &ctx).await?;
            if !list(store, &b, &ctx).await?.is_empty() {
                return Err(format!("{ctx}: rejected principal has an entry"));
            }
        }
        Ok(())
    })
}

/// AUDB-74 (2)・IDLK-6: 同じ本人・同じ鍵の再連結は冪等で、重複行は 0 件。
fn relink_idempotent<S: IdentityLinkStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let ctx = format!("attempt {attempt}");
            let p = who(&format!("a{attempt}"))?;
            let k = key(&format!("idlk-c3-{attempt}"), "idlk-iss", "idlk-sub")?;
            if kind(&link(store, &p, &k).await) != Kind::Linked {
                return Err(format!("{ctx}: first link is not Linked"));
            }
            if kind(&link(store, &p, &k).await) != Kind::Unchanged {
                return Err(format!("{ctx}: relink is not Unchanged"));
            }
            expect_listed(store, &p, &k, 1, &ctx).await?;

            let k2 = key(&format!("idlk-c3b-{attempt}"), "idlk-iss", "idlk-sub")?;
            let futs: Vec<LinkFuture<'_>> = (0..PARALLEL).map(|_| link(store, &p, &k2)).collect();
            let rs = join_all(futs).await;
            single_winner(&rs, Kind::Unchanged, &ctx)?;
            expect_listed(store, &p, &k2, 1, &ctx).await?;
        }
        Ok(())
    })
}

/// IDLK-3・D-2026-12-18-5: 同じ本人が同じ接続 ID の別の鍵（issuer か subject が違う）を持たない。
fn same_connection_second_key<S: IdentityLinkStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let ctx = format!("attempt {attempt}");
            let conn = format!("idlk-c4-{attempt}");
            let p = who(&format!("a{attempt}"))?;
            let k1 = key(&conn, "idlk-iss", "idlk-sub-1")?;
            let k2 = key(&conn, "idlk-iss", "idlk-sub-2")?;
            let k3 = key(&conn, "idlk-iss-2", "idlk-sub-1")?;
            if kind(&link(store, &p, &k1).await) != Kind::Linked {
                return Err(format!("{ctx}: first link is not Linked"));
            }
            for other in [&k2, &k3] {
                if kind(&link(store, &p, other).await) != Kind::Rejected {
                    return Err(format!("{ctx}: second key on the connection not rejected"));
                }
                if find(store, other, &ctx).await?.is_some() {
                    return Err(format!("{ctx}: rejected key is linked"));
                }
            }
            if list(store, &p, &ctx).await? != vec![k1] {
                return Err(format!("{ctx}: list is not the first key only"));
            }

            let conn2 = format!("idlk-c4b-{attempt}");
            let q = who(&format!("q{attempt}"))?;
            let keys = (0..PARALLEL)
                .map(|n| {
                    if n % 2 == 0 {
                        key(&conn2, "idlk-iss", &format!("idlk-sub-{n}"))
                    } else {
                        key(&conn2, &format!("idlk-iss-{n}"), "idlk-sub")
                    }
                })
                .collect::<Result<Vec<_>, _>>()?;
            let futs: Vec<LinkFuture<'_>> = keys.iter().map(|k| link(store, &q, k)).collect();
            let rs = join_all(futs).await;
            let w = single_winner(&rs, Kind::Rejected, &ctx)?;
            if list(store, &q, &ctx).await? != vec![keys[w].clone()] {
                return Err(format!("{ctx}: list is not the winner key only"));
            }
        }
        Ok(())
    })
}

/// IDLK-3: 接続 ID が別なら、同じ本人に複数連結できる。
fn distinct_connections<S: IdentityLinkStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let p = who("p")?;
        let keys = (0..PARALLEL)
            .map(|n| key(&format!("idlk-c5-{n}"), "idlk-iss", "idlk-sub"))
            .collect::<Result<Vec<_>, _>>()?;
        let futs: Vec<LinkFuture<'_>> = keys.iter().map(|k| link(store, &p, k)).collect();
        let rs = join_all(futs).await;
        if count(&rs, Kind::Linked) != PARALLEL {
            return Err(format!("linked={} of {PARALLEL}", count(&rs, Kind::Linked)));
        }
        let listed = list(store, &p, "distinct").await?;
        if listed.len() != PARALLEL {
            return Err(format!("list entries = {} (want {PARALLEL})", listed.len()));
        }
        for k in &keys {
            expect_listed(store, &p, k, 1, "distinct").await?;
            if find(store, k, "distinct").await?.as_ref() != Some(&p) {
                return Err("distinct: find does not return the principal".to_owned());
            }
        }
        Ok(())
    })
}

/// 鍵の 3 要素（接続 ID・issuer・subject）の基準の値。
const EXACT_BASE: [&str; 3] = ["idlk-c6", "idlk-iss", "idlk-sub"];
const EXACT_ELEMENTS: [&str; 3] = ["connection id", "issuer", "subject"];

/// 基準の 1 要素を、末尾・先頭の空白、合成と分解のアクセント、アクセント無し、全角の 1 文字に変えるか、
/// ゼロ幅の文字・制御文字を挟む。NUL は正しい保存先も拒否しうるので使わない。
fn exact_forms(base: &str) -> [(&'static str, String); 8] {
    let within = |c: char| {
        let mut value = base.to_owned();
        value.insert(1, c);
        value
    };
    [
        ("trailing space", format!("{base} ")),
        ("leading space", format!(" {base}")),
        ("composed accent", format!("{base}\u{e9}")),
        ("decomposed accent", format!("{base}e\u{301}")),
        ("no accent", format!("{base}e")),
        ("fullwidth", base.replacen('i', "\u{ff49}", 1)),
        ("zero width space", within('\u{200b}')),
        ("control character", within('\u{1}')),
    ]
}

/// 大文字小文字の違いと [`exact_forms`]。`base` の要素は ASCII で、小文字の `i` を含むこと。
fn exact_variants(base: &str) -> Vec<(&'static str, String)> {
    let mut variants = vec![("case", base.to_uppercase())];
    variants.extend(exact_forms(base));
    variants
}

/// OpenID Connect Core 1.0 の 2 章が定める `sub` の長さの上限。issuer と接続 ID には定めが無いので足さない。
const SUBJECT_MAX: usize = 255;

/// 完全一致を見る鍵（名前と鍵）。先頭が基準で、残りは基準と表記・長い subject の末尾・要素の境界だけが違う。
/// 鍵はどれも互いに違う。
fn exact_keys(base: [&str; 3]) -> Result<Vec<(String, ExternalIdentityKey)>, &'static str> {
    let [conn, iss, sub] = base;
    let mut keys = vec![("base".to_owned(), key(conn, iss, sub)?)];
    for (i, element) in EXACT_ELEMENTS.iter().enumerate() {
        for (form, value) in exact_variants(base[i]) {
            let mut parts = base;
            parts[i] = &value;
            let [c, n, s] = parts;
            keys.push((format!("{element} {form}"), key(c, n, s)?));
        }
    }
    // 上限の長さで、最後の 1 文字だけが違う subject。
    for last in ["1", "2"] {
        let long = format!("{}{last}", "s".repeat(SUBJECT_MAX - 1));
        keys.push((format!("subject long {last}"), key(conn, iss, &long)?));
    }
    // 境界を 1 文字ずらした組。区切り無しか、値に含む区切りを挟んでつなげると同じになる。
    for (name, sep) in [("none", ""), ("bar", "|"), ("colon", ":")] {
        let pairs = [
            (
                "connection id and issuer",
                key(&format!("{conn}{sep}x"), iss, sub)?,
                key(conn, &format!("x{sep}{iss}"), sub)?,
            ),
            (
                "issuer and subject",
                key(conn, &format!("{iss}{sep}x"), sub)?,
                key(conn, iss, &format!("x{sep}{sub}"))?,
            ),
        ];
        for (between, left, right) in pairs {
            keys.push((format!("{between} {name} left"), left));
            keys.push((format!("{between} {name} right"), right));
        }
    }
    for (n, (_, k)) in keys.iter().enumerate() {
        if keys[..n].iter().any(|(_, earlier)| earlier == k) {
            return Err("exact: the keys are not distinct");
        }
    }
    Ok(keys)
}

/// IDLK-1: 比較は完全一致。[`exact_keys`] の鍵はどれも別の鍵（正規化・切り詰め・要素の連結をしない）。
///
/// 連結の前の引き当てが `None` であることも見る（緩い一致へ落ちる引き当ては、ここでだけ分かる）。
fn exact_match<S: IdentityLinkStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let keys = exact_keys(EXACT_BASE)?;
        // 同じ接続の 2 件目の拒否に当てないように、鍵ごとに別の本人を使う。
        let ps = (0..keys.len())
            .map(|n| who(&format!("e{n}")))
            .collect::<Result<Vec<_>, _>>()?;
        for (p, (name, k)) in ps.iter().zip(&keys) {
            if find(store, k, "exact").await?.is_some() {
                return Err(format!("exact: {name}: resolves before it is linked"));
            }
            if kind(&link(store, p, k).await) != Kind::Linked {
                return Err(format!("exact: {name}: was not linked as a distinct key"));
            }
        }
        for (p, (name, k)) in ps.iter().zip(&keys) {
            if find(store, k, "exact").await?.as_ref() != Some(p) {
                return Err(format!(
                    "exact: {name}: find does not return its own principal"
                ));
            }
        }
        Ok(())
    })
}

/// AUDB-74 (5): 本人からの一覧と鍵からの引き当てが一致し、未知の本人・鍵は空と `None`。
fn lookup_consistency<S: IdentityLinkStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        const PRINCIPALS: usize = 8;
        const CONNECTIONS: usize = 4;
        let ps = (0..PRINCIPALS)
            .map(|n| who(&format!("l{n}")))
            .collect::<Result<Vec<_>, _>>()?;
        for (n, p) in ps.iter().enumerate() {
            for c in 0..CONNECTIONS {
                let k = key(
                    &format!("idlk-c7-{c}"),
                    "idlk-iss",
                    &format!("idlk-sub-{n}"),
                )?;
                if kind(&link(store, p, &k).await) != Kind::Linked {
                    return Err("lookup: link is not Linked".to_owned());
                }
            }
        }
        let mut total = 0;
        for (n, p) in ps.iter().enumerate() {
            for c in 0..CONNECTIONS {
                let k = key(
                    &format!("idlk-c7-{c}"),
                    "idlk-iss",
                    &format!("idlk-sub-{n}"),
                )?;
                expect_listed(store, p, &k, 1, "lookup").await?;
            }
            let listed = list(store, p, "lookup").await?;
            if listed.len() != CONNECTIONS {
                return Err(format!("lookup: list entries = {}", listed.len()));
            }
            for k in &listed {
                if find(store, k, "lookup").await?.as_ref() != Some(p) {
                    return Err("lookup: listed key does not resolve to the principal".to_owned());
                }
            }
            total += listed.len();
        }
        if total != PRINCIPALS * CONNECTIONS {
            return Err(format!("lookup: total entries = {total}"));
        }
        if !list(store, &who("unknown")?, "lookup").await?.is_empty() {
            return Err("lookup: unknown principal has entries".to_owned());
        }
        if find(
            store,
            &key("idlk-unknown", "idlk-iss", "idlk-sub")?,
            "lookup",
        )
        .await?
        .is_some()
        {
            return Err("lookup: unknown key resolves".to_owned());
        }
        Ok(())
    })
}
