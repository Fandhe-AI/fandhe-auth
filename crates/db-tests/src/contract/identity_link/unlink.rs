//! 連結の解除の契約テストの本体（TASK-794 5/6。`AUDB-74`・`IDLK-8`・`IDLK-10`・`IDLK-20`）。
//! 無効な本人の引き当ては本人の無効の準備を使うので、この表に置く（TASK-735 4/6。`IDLK-11`）。
//!
//! 戻り値と読み返し（`find_linked_principal`・`list_external_identities`・`link_record_counts`）で判定する。
//! 判定材料（passkey・接続の有効・本人の無効）は試験専用の [`IdentityLinkConditionSeed`] で準備する。
//! 本数・回数は PoC のパラメータで要件の値ではない。ケース id・名前は仮称で人の確認待ち。
//! 〔モック〕の合格を `AUDB-74`・`IDLK-8` の充足の根拠にしない（ACPT-7）。不合格の理由に鍵・本人の値を入れない（SECR-23〜27）。
//! 未充足: 復元の後の再適用（`TASK-752`・`TASK-560`）、passkey の削除との同時（`TASK-752`。削除の契約の拒否は `TASK-614`）。

use super::boundary::{IdentityLinkReadBack, IdentityLinkRecordCounts};
use super::{
    Kind, PARALLEL, exact_keys, exact_variants, expect_listed, find, join_all, key, kind, link,
    list, who,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, ExternalIdentityKey, ExternalIdentityUnlink, IdentityLinkStore,
    IdentityUnlinkOutcome, PrincipalId, Recorded, Rejection, StoreError,
};
use fandhe_auth_core::external_assertion::ConnectionId;
use std::future::Future;
use std::pin::Pin;

/// 直列のケースの試行の回数（試験の値で要件の値ではない）。
const SERIAL: usize = 20;
/// 同時のケースの試行の回数。
const CONCURRENT: usize = 10;
/// 同時に解除する本人の数。
const IDENTITIES: usize = 32;

/// 試験専用の判定材料の準備（仮称）。契約の操作ではない。既定の実装は置かない（HOST-23）。
///
/// 解除が数える認証手段（失効していない passkey・有効な接続）と本人の無効を、実装が同じ単位で読む材料として入れる。
/// 判定材料の正式な入力の形は未決で、契約にしない。接続は「有効と確認済み」にするまで数えない（`IDLK-8`）。
pub trait IdentityLinkConditionSeed: Send + Sync {
    /// 失効していない passkey を 1 本入れる。
    fn seed_passkey(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
    /// 接続を有効と確認済みにする。
    fn mark_connection_active(
        &self,
        connection: &ConnectionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
    /// 接続を無効化する。連結の行は消さない（`IDLK-10`）。
    fn mark_connection_inactive(
        &self,
        connection: &ConnectionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
    /// 本人を無効化する。
    fn mark_principal_inactive(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 試験専用の失効の準備（仮称）。契約の操作ではない。既定の実装は置かない（HOST-23）。
///
/// 契約の削除の操作を使わず状態を直接作る。削除の側の「最後の 1 本」の拒否（`AUDB-66`）に準備が左右されないため。
pub trait IdentityLinkPasskeyRevocationSeed: Send + Sync {
    /// その本人の passkey を全て失効済みにする。ほかの本人の passkey は変えない。
    fn revoke_seeded_passkeys(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

type UnlinkResult = Result<IdentityUnlinkOutcome, StoreError>;
type UnlinkFuture<'a> = Pin<Box<dyn Future<Output = UnlinkResult> + Send + 'a>>;

#[derive(PartialEq, Eq, Clone, Copy)]
enum UKind {
    Unlinked,
    NotLinked,
    Last,
    Other,
}

fn ukind(r: &UnlinkResult) -> UKind {
    match r {
        Ok(IdentityUnlinkOutcome::Unlinked) => UKind::Unlinked,
        Ok(IdentityUnlinkOutcome::NotLinked) => UKind::NotLinked,
        Err(StoreError::Rejected(Rejection::LastLoginMethod)) => UKind::Last,
        // `Unsupported`・`Retryable`・`Unknown`・ほかの拒否は不合格（AUDB-6・AUDB-28・AUDB-30）。
        _ => UKind::Other,
    }
}

/// 解除と連結の結果をまとめて待つための和。
enum Mixed {
    Unlink(UnlinkResult),
    Link(super::LinkResult),
}

fn ucount(rs: &[UnlinkResult], k: UKind) -> usize {
    rs.iter().filter(|r| ukind(r) == k).count()
}

/// 解除を 1 回出す。
pub(super) fn unlink<'a, S: IdentityLinkStore>(
    store: &'a S,
    principal: &PrincipalId,
    key: &ExternalIdentityKey,
) -> UnlinkFuture<'a> {
    let u = ExternalIdentityUnlink::new(principal.clone(), key.clone());
    Box::pin(store.unlink_external_identity(Recorded::new(u, ChangeKind::Unlink)))
}

pub(super) async fn counts<S: IdentityLinkReadBack>(
    store: &S,
    ctx: &str,
) -> Result<IdentityLinkRecordCounts, String> {
    store
        .link_record_counts()
        .await
        .map_err(|_| format!("{ctx}: read back failed"))
}

fn seeded(r: Result<(), StoreError>, ctx: &str) -> Result<(), String> {
    r.map_err(|_| format!("{ctx}: seed failed"))
}

/// 連結して `Linked` を確かめる。
async fn linked<S: IdentityLinkStore>(
    store: &S,
    p: &PrincipalId,
    k: &ExternalIdentityKey,
    ctx: &str,
) -> Result<(), String> {
    if kind(&link(store, p, k).await) != Kind::Linked {
        return Err(format!("{ctx}: link is not Linked"));
    }
    Ok(())
}

async fn expect_unlink<S: IdentityLinkStore>(
    store: &S,
    p: &PrincipalId,
    k: &ExternalIdentityKey,
    want: UKind,
    ctx: &str,
) -> Result<(), String> {
    if ukind(&unlink(store, p, k).await) != want {
        return Err(format!("{ctx}: unexpected unlink result"));
    }
    Ok(())
}

/// 連結の行 `want` が残り、記録が `before` のままであること。
async fn expect_untouched<S: IdentityLinkStore + IdentityLinkReadBack>(
    store: &S,
    p: &PrincipalId,
    k: &ExternalIdentityKey,
    before: IdentityLinkRecordCounts,
    ctx: &str,
) -> Result<(), String> {
    if find(store, k, ctx).await?.as_ref() != Some(p) {
        return Err(format!("{ctx}: link was changed"));
    }
    expect_listed(store, p, k, 1, ctx).await?;
    if counts(store, ctx).await? != before {
        return Err(format!("{ctx}: record count changed"));
    }
    Ok(())
}

/// 連結の解除の契約のケース表（`AUDB-74`・`IDLK-8`・`IDLK-10`・`IDLK-20`）。
pub fn unlink_cases<S: IdentityLinkStore + IdentityLinkConditionSeed + IdentityLinkReadBack>()
-> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-74/unlink-last-method-rejected",
            run: last_method_rejected::<S>,
        },
        Case {
            id: "AUDB-74/unlink-with-passkey",
            run: with_passkey::<S>,
        },
        Case {
            id: "AUDB-74/unlink-other-active-link",
            run: other_active_link::<S>,
        },
        Case {
            id: "AUDB-74/unlink-inactive-connection-not-counted",
            run: inactive_connection_not_counted::<S>,
        },
        Case {
            id: "AUDB-74/unlink-unconfirmed-connection-not-counted",
            run: unconfirmed_connection_not_counted::<S>,
        },
        Case {
            id: "AUDB-74/unlink-other-principal-methods-not-counted",
            run: other_principal_methods_not_counted::<S>,
        },
        Case {
            id: "AUDB-74/unlink-other-principal-not-linked",
            run: other_principal_not_linked::<S>,
        },
        Case {
            id: "AUDB-74/unlink-exact-match",
            run: exact_match::<S>,
        },
        Case {
            id: "AUDB-74/unlink-concurrent-two-identities",
            run: concurrent_two_identities::<S>,
        },
        Case {
            id: "AUDB-74/unlink-concurrent-same",
            run: concurrent_same::<S>,
        },
        Case {
            id: "AUDB-74/unlink-concurrent-inactive-remains",
            run: concurrent_inactive_remains::<S>,
        },
        Case {
            id: "AUDB-74/unlink-concurrent-with-passkey",
            run: concurrent_with_passkey::<S>,
        },
        Case {
            id: "AUDB-74/unlink-and-link-serial",
            run: unlink_and_link_serial::<S>,
        },
        Case {
            id: "AUDB-74/relink-after-unlink",
            run: relink_after_unlink::<S>,
        },
        Case {
            id: "AUDB-74/link-inactive-principal-rejected",
            run: link_inactive_principal_rejected::<S>,
        },
        Case {
            id: "IDLK-11/find-inactive-principal-linked",
            run: find_inactive_principal_linked::<S>,
        },
    ]
}

/// IDLK-8: 有効な連結 1 件だけの本人の解除は最後の認証手段として拒否し、行も記録も変えない。
fn last_method_rejected<S: IdentityLinkStore + IdentityLinkConditionSeed + IdentityLinkReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..SERIAL {
            let ctx = format!("attempt {n}");
            let p = who(&format!("ul1-{n}"))?;
            let k = key(&format!("ul1c-{n}"), "ul-iss", "ul-sub")?;
            linked(store, &p, &k, &ctx).await?;
            seeded(store.mark_connection_active(k.connection_id()).await, &ctx)?;
            let before = counts(store, &ctx).await?;
            expect_unlink(store, &p, &k, UKind::Last, &ctx).await?;
            expect_untouched(store, &p, &k, before, &ctx).await?;
        }
        Ok(())
    })
}

/// IDLK-8・HOST-11: passkey が残るなら解除でき、行は消え、解除の記録だけが 1 件増える。
fn with_passkey<S: IdentityLinkStore + IdentityLinkConditionSeed + IdentityLinkReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..SERIAL {
            let ctx = format!("attempt {n}");
            let p = who(&format!("ul2-{n}"))?;
            let k = key(&format!("ul2c-{n}"), "ul-iss", "ul-sub")?;
            seeded(store.seed_passkey(&p).await, &ctx)?;
            linked(store, &p, &k, &ctx).await?;
            let before = counts(store, &ctx).await?;
            expect_unlink(store, &p, &k, UKind::Unlinked, &ctx).await?;
            if find(store, &k, &ctx).await?.is_some() || !list(store, &p, &ctx).await?.is_empty() {
                return Err(format!("{ctx}: link left after unlink"));
            }
            let after = counts(store, &ctx).await?;
            if after.unlink != before.unlink + 1 || after.link != before.link {
                return Err(format!("{ctx}: record count"));
            }
        }
        Ok(())
    })
}

/// IDLK-8: ほかに有効な連結が残る間は解除でき、最後の 1 件は拒否する。
fn other_active_link<S: IdentityLinkStore + IdentityLinkConditionSeed + IdentityLinkReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..SERIAL {
            let ctx = format!("attempt {n}");
            let p = who(&format!("ul3-{n}"))?;
            let k1 = key(&format!("ul3a-{n}"), "ul-iss", "ul-sub")?;
            let k2 = key(&format!("ul3b-{n}"), "ul-iss", "ul-sub")?;
            for k in [&k1, &k2] {
                linked(store, &p, k, &ctx).await?;
                seeded(store.mark_connection_active(k.connection_id()).await, &ctx)?;
            }
            expect_unlink(store, &p, &k1, UKind::Unlinked, &ctx).await?;
            let before = counts(store, &ctx).await?;
            expect_unlink(store, &p, &k2, UKind::Last, &ctx).await?;
            expect_untouched(store, &p, &k2, before, &ctx).await?;
        }
        Ok(())
    })
}

/// IDLK-8・IDLK-10: 無効化した接続の連結は認証手段に数えず、無効化しても行は消えない。
fn inactive_connection_not_counted<
    S: IdentityLinkStore + IdentityLinkConditionSeed + IdentityLinkReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..SERIAL {
            let ctx = format!("attempt {n}");
            let p = who(&format!("ul4-{n}"))?;
            let ka = key(&format!("ul4a-{n}"), "ul-iss", "ul-sub")?;
            let kb = key(&format!("ul4b-{n}"), "ul-iss", "ul-sub")?;
            for k in [&ka, &kb] {
                linked(store, &p, k, &ctx).await?;
                seeded(store.mark_connection_active(k.connection_id()).await, &ctx)?;
            }
            seeded(
                store.mark_connection_inactive(ka.connection_id()).await,
                &ctx,
            )?;
            expect_listed(store, &p, &ka, 1, &ctx).await?;
            expect_unlink(store, &p, &kb, UKind::Last, &ctx).await?;
            seeded(store.seed_passkey(&p).await, &ctx)?;
            expect_unlink(store, &p, &kb, UKind::Unlinked, &ctx).await?;
            expect_listed(store, &p, &ka, 1, &ctx).await?;
        }
        Ok(())
    })
}

/// IDLK-8: 有効と確認済みにしていない接続の連結は認証手段に数えず、最後の有効な連結の解除は拒否する。
fn unconfirmed_connection_not_counted<
    S: IdentityLinkStore + IdentityLinkConditionSeed + IdentityLinkReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..SERIAL {
            let ctx = format!("attempt {n}");
            let p = who(&format!("ul12-{n}"))?;
            let ka = key(&format!("ul12a-{n}"), "ul-iss", "ul-sub")?;
            let kb = key(&format!("ul12b-{n}"), "ul-iss", "ul-sub")?;
            linked(store, &p, &ka, &ctx).await?;
            linked(store, &p, &kb, &ctx).await?;
            seeded(store.mark_connection_active(kb.connection_id()).await, &ctx)?;
            let before = counts(store, &ctx).await?;
            expect_unlink(store, &p, &kb, UKind::Last, &ctx).await?;
            expect_untouched(store, &p, &kb, before, &ctx).await?;
            expect_listed(store, &p, &ka, 1, &ctx).await?;
        }
        Ok(())
    })
}

/// IDLK-8: 別の本人の passkey と有効な連結は認証手段に数えず、どちらの本人の行も記録も変えない。
fn other_principal_methods_not_counted<
    S: IdentityLinkStore + IdentityLinkConditionSeed + IdentityLinkReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..SERIAL {
            let ctx = format!("attempt {n}");
            let (a, b) = (who(&format!("ul13a-{n}"))?, who(&format!("ul13b-{n}"))?);
            let ka = key(&format!("ul13c-{n}"), "ul-iss", "ul-sub")?;
            let kb = key(&format!("ul13d-{n}"), "ul-iss", "ul-sub")?;
            linked(store, &a, &ka, &ctx).await?;
            linked(store, &b, &kb, &ctx).await?;
            for k in [&ka, &kb] {
                seeded(store.mark_connection_active(k.connection_id()).await, &ctx)?;
            }
            seeded(store.seed_passkey(&b).await, &ctx)?;
            let before = counts(store, &ctx).await?;
            expect_unlink(store, &a, &ka, UKind::Last, &ctx).await?;
            expect_untouched(store, &a, &ka, before, &ctx).await?;
            expect_untouched(store, &b, &kb, before, &ctx).await?;
        }
        Ok(())
    })
}

/// IDLK-8: 失効した passkey は認証手段に数えない表（`AUDB-74`）。失効の準備が要るので解除の表と分ける。
pub fn unlink_revoked_passkey_cases<
    S: IdentityLinkStore
        + IdentityLinkConditionSeed
        + IdentityLinkPasskeyRevocationSeed
        + IdentityLinkReadBack,
>() -> Vec<Case<S>> {
    vec![Case {
        id: "AUDB-74/unlink-revoked-passkey-not-counted",
        run: revoked_passkey_not_counted::<S>,
    }]
}

/// IDLK-8: passkey が失効した本人の解除は拒否し、失効していない別の本人の解除は成立する。
fn revoked_passkey_not_counted<
    S: IdentityLinkStore
        + IdentityLinkConditionSeed
        + IdentityLinkPasskeyRevocationSeed
        + IdentityLinkReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..SERIAL {
            let ctx = format!("attempt {n}");
            let (a, b) = (who(&format!("ul14a-{n}"))?, who(&format!("ul14b-{n}"))?);
            let ka = key(&format!("ul14c-{n}"), "ul-iss", "ul-sub")?;
            let kb = key(&format!("ul14d-{n}"), "ul-iss", "ul-sub")?;
            for (p, k) in [(&a, &ka), (&b, &kb)] {
                seeded(store.seed_passkey(p).await, &ctx)?;
                linked(store, p, k, &ctx).await?;
                seeded(store.mark_connection_active(k.connection_id()).await, &ctx)?;
            }
            seeded(store.revoke_seeded_passkeys(&a).await, &ctx)?;
            // 陽性対照: 失効させていない本人の解除は、別の本人の失効の後も成立する。
            expect_unlink(store, &b, &kb, UKind::Unlinked, &ctx).await?;
            let before = counts(store, &ctx).await?;
            expect_unlink(store, &a, &ka, UKind::Last, &ctx).await?;
            expect_untouched(store, &a, &ka, before, &ctx).await?;
        }
        Ok(())
    })
}

/// THRT-25: 別の本人の鍵の解除は連結が無い扱いで、行も記録も変えない。
fn other_principal_not_linked<
    S: IdentityLinkStore + IdentityLinkConditionSeed + IdentityLinkReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..SERIAL {
            let ctx = format!("attempt {n}");
            let (a, b) = (who(&format!("ul5a-{n}"))?, who(&format!("ul5b-{n}"))?);
            let k = key(&format!("ul5c-{n}"), "ul-iss", "ul-sub")?;
            seeded(store.seed_passkey(&a).await, &ctx)?;
            seeded(store.seed_passkey(&b).await, &ctx)?;
            linked(store, &a, &k, &ctx).await?;
            let before = counts(store, &ctx).await?;
            expect_unlink(store, &b, &k, UKind::NotLinked, &ctx).await?;
            expect_untouched(store, &a, &k, before, &ctx).await?;
        }
        Ok(())
    })
}

/// 解除の完全一致を見る基準の値。[`exact_keys`] の条件を満たす。
const UNLINK_EXACT_BASE: [&str; 3] = ["ul6i-c", "ul-iss", "ul-sub-i"];

/// IDLK-1: 解除は完全一致の行だけに効く。表記・長さの末尾・要素の境界だけが違う鍵では、何も変わらない。
///
/// 解除の鍵に行が無い場合と、別の本人の行だけがある場合の両方を見る。
fn exact_match<S: IdentityLinkStore + IdentityLinkConditionSeed + IdentityLinkReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let keys = exact_keys(UNLINK_EXACT_BASE)?;
        let ps = (0..keys.len())
            .map(|n| who(&format!("ul6-{n}")))
            .collect::<Result<Vec<_>, _>>()?;
        let ((_, base), first) = (&keys[0], &ps[0]);
        seeded(store.seed_passkey(first).await, "exact")?;
        linked(store, first, base, "exact").await?;
        let before = counts(store, "exact").await?;
        for (name, other) in &keys[1..] {
            let ctx = format!("exact: {name}: not linked");
            expect_unlink(store, first, other, UKind::NotLinked, &ctx).await?;
            expect_untouched(store, first, base, before, &ctx).await?;
        }

        for (p, (name, k)) in ps.iter().zip(&keys).skip(1) {
            let ctx = format!("exact: {name}");
            seeded(store.seed_passkey(p).await, &ctx)?;
            linked(store, p, k, &ctx).await?;
        }
        let before = counts(store, "exact").await?;
        for (n, (p, (name, own))) in ps.iter().zip(&keys).enumerate() {
            let ctx = format!("exact: {name}: linked by another");
            for (m, (_, other)) in keys.iter().enumerate() {
                if m != n {
                    expect_unlink(store, p, other, UKind::NotLinked, &ctx).await?;
                }
            }
            expect_untouched(store, p, own, before, &ctx).await?;
        }
        unlink_one_of_similar_keys(store).await
    })
}

/// 接続 ID の表記だけが違う鍵を同じ本人が持つとき、解除は指した 1 件だけを消す。
async fn unlink_one_of_similar_keys<
    S: IdentityLinkStore + IdentityLinkConditionSeed + IdentityLinkReadBack,
>(
    store: &S,
) -> Result<(), String> {
    let [conn, iss, _] = UNLINK_EXACT_BASE;
    let p = who("ul6-similar")?;
    seeded(store.seed_passkey(&p).await, "similar")?;
    let mut keys = vec![key(conn, iss, "ul-sub-similar")?];
    for (_, form) in exact_variants(conn) {
        keys.push(key(&form, iss, "ul-sub-similar")?);
    }
    for k in &keys {
        linked(store, &p, k, "similar").await?;
    }
    let before = counts(store, "similar").await?;
    for (n, k) in keys.iter().enumerate() {
        let ctx = format!("similar {n}");
        expect_unlink(store, &p, k, UKind::Unlinked, &ctx).await?;
        if find(store, k, &ctx).await?.is_some() {
            return Err(format!("{ctx}: link left after unlink"));
        }
        for left in &keys[n + 1..] {
            if find(store, left, &ctx).await?.as_ref() != Some(&p) {
                return Err(format!("{ctx}: another link was removed"));
            }
            expect_listed(store, &p, left, 1, &ctx).await?;
        }
    }
    let after = counts(store, "similar").await?;
    if after.unlink != before.unlink + keys.len() || after.link != before.link {
        return Err("similar: record count".to_owned());
    }
    Ok(())
}

/// IDLK-20 (1)・AUDB-74 (3): 有効な連結を 2 件ずつ持つ本人たちの解除を同時に出す。
/// 本人ごとに成立はちょうど 1 件で、残りは最後の認証手段として拒否される。
fn concurrent_two_identities<
    S: IdentityLinkStore + IdentityLinkConditionSeed + IdentityLinkReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..CONCURRENT {
            let ctx = format!("attempt {n}");
            let mut ps = Vec::new();
            let mut ks = Vec::new();
            for i in 0..IDENTITIES {
                let p = who(&format!("ul7-{n}-{i}"))?;
                for c in 0..2 {
                    let k = key(&format!("ul7c-{n}-{i}-{c}"), "ul-iss", "ul-sub")?;
                    linked(store, &p, &k, &ctx).await?;
                    seeded(store.mark_connection_active(k.connection_id()).await, &ctx)?;
                    ks.push(k);
                }
                ps.push(p);
            }
            let before = counts(store, &ctx).await?;
            let futs: Vec<UnlinkFuture<'_>> = ks
                .iter()
                .enumerate()
                .map(|(j, k)| unlink(store, &ps[j / 2], k))
                .collect();
            let rs = join_all(futs).await;
            for (i, p) in ps.iter().enumerate() {
                let pair = &rs[2 * i..2 * i + 2];
                if ucount(pair, UKind::Unlinked) != 1 || ucount(pair, UKind::Last) != 1 {
                    return Err(format!("{ctx}: identity {i} outcome pair"));
                }
                if list(store, p, &ctx).await?.len() != 1 {
                    return Err(format!("{ctx}: identity {i} remaining links"));
                }
            }
            let after = counts(store, &ctx).await?;
            if after.unlink != before.unlink + IDENTITIES || after.link != before.link {
                return Err(format!("{ctx}: record count"));
            }
        }
        Ok(())
    })
}

/// IDLK-20・AUDB-15: 同じ解除を同時に出しても成立は 1 件で、残りは連結が無い扱い。記録は 1 件だけ。
fn concurrent_same<S: IdentityLinkStore + IdentityLinkConditionSeed + IdentityLinkReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..CONCURRENT {
            let ctx = format!("attempt {n}");
            let p = who(&format!("ul8-{n}"))?;
            let k = key(&format!("ul8c-{n}"), "ul-iss", "ul-sub")?;
            seeded(store.seed_passkey(&p).await, &ctx)?;
            linked(store, &p, &k, &ctx).await?;
            let before = counts(store, &ctx).await?;
            let futs: Vec<UnlinkFuture<'_>> =
                (0..PARALLEL).map(|_| unlink(store, &p, &k)).collect();
            let rs = join_all(futs).await;
            if ucount(&rs, UKind::Unlinked) != 1 || ucount(&rs, UKind::NotLinked) != PARALLEL - 1 {
                return Err(format!("{ctx}: outcomes"));
            }
            let after = counts(store, &ctx).await?;
            if after.unlink != before.unlink + 1 || after.link != before.link {
                return Err(format!("{ctx}: record count"));
            }
        }
        Ok(())
    })
}

/// IDLK-8・AUDB-74 (3): 有効な連結 2 件と無効化した接続の連結 1 件を持つ本人の、有効な 2 件の解除を同時に出す。
/// 成立は 1 件だけで、拒否された側の有効な連結が残る。
fn concurrent_inactive_remains<
    S: IdentityLinkStore + IdentityLinkConditionSeed + IdentityLinkReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..CONCURRENT {
            let ctx = format!("attempt {n}");
            let p = who(&format!("ul15-{n}"))?;
            let ks = [
                key(&format!("ul15a-{n}"), "ul-iss", "ul-sub")?,
                key(&format!("ul15b-{n}"), "ul-iss", "ul-sub")?,
                key(&format!("ul15c-{n}"), "ul-iss", "ul-sub")?,
            ];
            for k in &ks {
                linked(store, &p, k, &ctx).await?;
                seeded(store.mark_connection_active(k.connection_id()).await, &ctx)?;
            }
            seeded(
                store.mark_connection_inactive(ks[2].connection_id()).await,
                &ctx,
            )?;
            let before = counts(store, &ctx).await?;
            let futs = vec![unlink(store, &p, &ks[0]), unlink(store, &p, &ks[1])];
            let rs = join_all(futs).await;
            if ucount(&rs, UKind::Unlinked) != 1 || ucount(&rs, UKind::Last) != 1 {
                return Err(format!("{ctx}: outcomes"));
            }
            for (k, r) in ks.iter().zip(&rs) {
                if ukind(r) == UKind::Last {
                    if find(store, k, &ctx).await?.as_ref() != Some(&p) {
                        return Err(format!("{ctx}: rejected link is not found"));
                    }
                    expect_listed(store, &p, k, 1, &ctx).await?;
                }
            }
            expect_listed(store, &p, &ks[2], 1, &ctx).await?;
            if list(store, &p, &ctx).await?.len() != 2 {
                return Err(format!("{ctx}: remaining links"));
            }
            let after = counts(store, &ctx).await?;
            if after.unlink != before.unlink + 1 || after.link != before.link {
                return Err(format!("{ctx}: record count"));
            }
        }
        Ok(())
    })
}

/// IDLK-8・AUDB-74 (3): passkey を持つ本人の有効な連結 2 件の解除を同時に出すと、両方が成立する（直列の順と同じ結果）。
fn concurrent_with_passkey<
    S: IdentityLinkStore + IdentityLinkConditionSeed + IdentityLinkReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..CONCURRENT {
            let ctx = format!("attempt {n}");
            let p = who(&format!("ul16-{n}"))?;
            let ks = [
                key(&format!("ul16a-{n}"), "ul-iss", "ul-sub")?,
                key(&format!("ul16b-{n}"), "ul-iss", "ul-sub")?,
            ];
            seeded(store.seed_passkey(&p).await, &ctx)?;
            for k in &ks {
                linked(store, &p, k, &ctx).await?;
                seeded(store.mark_connection_active(k.connection_id()).await, &ctx)?;
            }
            let before = counts(store, &ctx).await?;
            let futs = vec![unlink(store, &p, &ks[0]), unlink(store, &p, &ks[1])];
            let rs = join_all(futs).await;
            if ucount(&rs, UKind::Unlinked) != 2 {
                return Err(format!("{ctx}: outcomes"));
            }
            if !list(store, &p, &ctx).await?.is_empty() {
                return Err(format!("{ctx}: link left after unlink"));
            }
            let after = counts(store, &ctx).await?;
            if after.unlink != before.unlink + 2 || after.link != before.link {
                return Err(format!("{ctx}: record count"));
            }
            // passkey が手段として残るので、有効と確認していない接続の連結は解除できる。
            let k = key(&format!("ul16c-{n}"), "ul-iss", "ul-sub")?;
            linked(store, &p, &k, &ctx).await?;
            expect_unlink(store, &p, &k, UKind::Unlinked, &ctx).await?;
        }
        Ok(())
    })
}

/// IDLK-20 (1): 解除と別の接続の新しい連結を同時に出す。結果と最後の状態が、どちらかの直列の順と一致する。
fn unlink_and_link_serial<
    S: IdentityLinkStore + IdentityLinkConditionSeed + IdentityLinkReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..CONCURRENT {
            let ctx = format!("attempt {n}");
            let p = who(&format!("ul9-{n}"))?;
            let k1 = key(&format!("ul9a-{n}"), "ul-iss", "ul-sub")?;
            let k2 = key(&format!("ul9b-{n}"), "ul-iss", "ul-sub")?;
            linked(store, &p, &k1, &ctx).await?;
            for k in [&k1, &k2] {
                seeded(store.mark_connection_active(k.connection_id()).await, &ctx)?;
            }
            let before = counts(store, &ctx).await?;
            let u = unlink(store, &p, &k1);
            let l = link(store, &p, &k2);
            let futs: Vec<Pin<Box<dyn Future<Output = Mixed> + Send + '_>>> = vec![
                Box::pin(async move { Mixed::Unlink(u.await) }),
                Box::pin(async move { Mixed::Link(l.await) }),
            ];
            let mut rs = join_all(futs).await.into_iter();
            let (Some(Mixed::Unlink(ru)), Some(Mixed::Link(rl))) = (rs.next(), rs.next()) else {
                return Err(format!("{ctx}: results"));
            };
            if kind(&rl) != Kind::Linked {
                return Err(format!("{ctx}: concurrent link is not Linked"));
            }
            let listed = list(store, &p, &ctx).await?;
            let after = counts(store, &ctx).await?;
            let ok = match ukind(&ru) {
                // 解除が先: 残る手段が無く拒否され、連結が後で入る。
                UKind::Last => listed.len() == 2 && after.unlink == before.unlink,
                // 連結が先: 解除は成立する。
                UKind::Unlinked => listed == vec![k2.clone()] && after.unlink == before.unlink + 1,
                _ => false,
            };
            if !ok || after.link != before.link + 1 {
                return Err(format!("{ctx}: result is not a serial order"));
            }
        }
        Ok(())
    })
}

/// AUDB-74・IDLK-2: 解除の後に同じ鍵で連結し直せて、別の本人の連結は拒否され、重複は 0 件。
fn relink_after_unlink<S: IdentityLinkStore + IdentityLinkConditionSeed + IdentityLinkReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..SERIAL {
            let ctx = format!("attempt {n}");
            let (a, b) = (who(&format!("ul10a-{n}"))?, who(&format!("ul10b-{n}"))?);
            let k = key(&format!("ul10c-{n}"), "ul-iss", "ul-sub")?;
            seeded(store.seed_passkey(&a).await, &ctx)?;
            let before = counts(store, &ctx).await?;
            linked(store, &a, &k, &ctx).await?;
            expect_unlink(store, &a, &k, UKind::Unlinked, &ctx).await?;
            linked(store, &a, &k, &ctx).await?;
            if kind(&link(store, &b, &k).await) != Kind::Rejected {
                return Err(format!("{ctx}: other principal is not rejected"));
            }
            expect_listed(store, &a, &k, 1, &ctx).await?;
            let after = counts(store, &ctx).await?;
            if after.link != before.link + 2 || after.unlink != before.unlink + 1 {
                return Err(format!("{ctx}: record count"));
            }
        }
        Ok(())
    })
}

/// AUDB-74・THRT-25: 無効な本人への連結は拒否し、行も記録も増やさない（拒否の種類は `AlreadyLinked` に寄せる。Claude の案）。
fn link_inactive_principal_rejected<
    S: IdentityLinkStore + IdentityLinkConditionSeed + IdentityLinkReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..SERIAL {
            let ctx = format!("attempt {n}");
            let p = who(&format!("ul11-{n}"))?;
            let k = key(&format!("ul11c-{n}"), "ul-iss", "ul-sub")?;
            seeded(store.mark_principal_inactive(&p).await, &ctx)?;
            let before = counts(store, &ctx).await?;
            if kind(&link(store, &p, &k).await) != Kind::Rejected {
                return Err(format!("{ctx}: inactive principal is not rejected"));
            }
            if find(store, &k, &ctx).await?.is_some() || !list(store, &p, &ctx).await?.is_empty() {
                return Err(format!("{ctx}: link left for inactive principal"));
            }
            if counts(store, &ctx).await? != before {
                return Err(format!("{ctx}: record count changed"));
            }
        }
        Ok(())
    })
}

/// IDLK-11: 無効な本人でも、連結があれば引き当てはその本人を返し、`Ok(None)` にしない（Claude の案で人の確認待ち）。
/// 引き当ては何も変えない（`IDLK-2`）。返ることはログインの許可ではない。
/// 無効な本人の解除の成否はこの表で定めず、結果と引き当てが食い違わないことだけを見る。
fn find_inactive_principal_linked<
    S: IdentityLinkStore + IdentityLinkConditionSeed + IdentityLinkReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..SERIAL {
            let ctx = format!("attempt {n}");
            let p = who(&format!("ul17-{n}"))?;
            let k = key(&format!("ul17c-{n}"), "ul-iss", "ul-sub")?;
            let other = key(&format!("ul17d-{n}"), "ul-iss", "ul-sub")?;
            // 無効な本人への連結は拒否されるので、連結が先。
            linked(store, &p, &k, &ctx).await?;
            linked(store, &p, &other, &ctx).await?;
            seeded(store.seed_passkey(&p).await, &ctx)?;
            for key in [&k, &other] {
                if find(store, key, &ctx).await?.as_ref() != Some(&p) {
                    return Err(format!("{ctx}: active principal is not found"));
                }
            }
            seeded(store.mark_principal_inactive(&p).await, &ctx)?;
            // 無効の準備が効いていること。
            let third = key(&format!("ul17e-{n}"), "ul-iss", "ul-sub")?;
            if kind(&link(store, &p, &third).await) != Kind::Rejected {
                return Err(format!("{ctx}: inactive principal is not rejected"));
            }
            let before = counts(store, &ctx).await?;
            // 無効な本人の一覧の中身は定めない。引く前後で同じことだけを見る。
            let listed = list(store, &p, &ctx).await?;
            for _ in 0..2 {
                for key in [&k, &other] {
                    if find(store, key, &ctx).await?.as_ref() != Some(&p) {
                        return Err(format!("{ctx}: inactive principal link is not returned"));
                    }
                }
            }
            let after = list(store, &p, &ctx).await?;
            if after.len() != listed.len() || !listed.iter().all(|s| after.contains(s)) {
                return Err(format!("{ctx}: list changed by lookup"));
            }
            if counts(store, &ctx).await? != before {
                return Err(format!("{ctx}: record count changed by lookup"));
            }
            let unlinked = match unlink(store, &p, &k).await {
                Ok(IdentityUnlinkOutcome::Unlinked) => true,
                Err(StoreError::Rejected(_)) => false,
                _ => return Err(format!("{ctx}: unexpected unlink result")),
            };
            let want = (!unlinked).then_some(&p);
            if find(store, &k, &ctx).await?.as_ref() != want {
                return Err(format!("{ctx}: lookup disagrees with unlink result"));
            }
            if find(store, &other, &ctx).await?.as_ref() != Some(&p) {
                return Err(format!("{ctx}: remaining link is not returned"));
            }
        }
        Ok(())
    })
}
