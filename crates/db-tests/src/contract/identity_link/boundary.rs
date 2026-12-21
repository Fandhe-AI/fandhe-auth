//! 連結のトランザクション境界の契約テスト（TASK-794 3/6。`AUDB-74`・`IDLK-7`）。
//!
//! 途中で失敗させたとき「連結だけ」「記録だけ」が残らないこと、記録の数が操作の数と一致することを、
//! 戻り値と記録の件数の読み返しで見る。解除の分は [`unlink_boundary_cases`]（5/6）。名前・型・ケース id は仮称で人の確認待ち。
//! 試行の回数は試験の値で要件の値ではない。〔モック〕の合格を `AUDB-74` の充足の根拠にしない（ACPT-7）。
//! 不合格の理由は点・試行の番号・欄の名前だけで、鍵・本人の値を出さない（SECR-23〜27）。

use super::unlink::{IdentityLinkConditionSeed, counts as read_counts, unlink};
use super::{key, link, who};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, ExternalIdentityLink, ExternalIdentityUnlink, IdentityLinkOutcome,
    IdentityLinkStore, IdentityUnlinkOutcome, Recorded, Rejection, StoreError,
};
use std::future::Future;

/// 点ごとの試行の回数（試験の値で要件の値ではない）。
const ATTEMPTS: usize = 20;

/// 失敗を注入する位置（仮称）。位置は文の番号でなく契約の意味で決める。
///
/// 点を足したとき、実装する側が網羅の誤りで気付けるよう `non_exhaustive` にしない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityLinkInjection {
    /// 行の変更の後。
    AfterLinkChange,
    /// 記録の後。
    AfterRecord,
    /// 全部を書いた後、commit の直前。
    BeforeCommit,
}

/// 連結の操作で通る点。
pub const LINK_POINTS: [IdentityLinkInjection; 3] = [
    IdentityLinkInjection::AfterLinkChange,
    IdentityLinkInjection::AfterRecord,
    IdentityLinkInjection::BeforeCommit,
];

/// 解除の操作で通る点（値は連結と同じ）。
pub const UNLINK_POINTS: [IdentityLinkInjection; 3] = LINK_POINTS;

/// 試験専用の注入つきの連結・解除（仮称）。
///
/// 契約の操作と同じ並びを同じ単位で流し、`at` の位置で失敗させて commit しない。成功も拒否も返さない。
/// 判定を写した別の経路で代えない。既定の実装は置かない（HOST-23）。
pub trait IdentityLinkInterrupted: Send + Sync {
    /// 連結。
    fn link_interrupted(
        &self,
        link: Recorded<ExternalIdentityLink>,
        at: IdentityLinkInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
    /// 解除（ケースは [`unlink_boundary_cases`]）。
    fn unlink_interrupted(
        &self,
        unlink: Recorded<ExternalIdentityUnlink>,
        at: IdentityLinkInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 変更記録の件数（観測用。種別ごと）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IdentityLinkRecordCounts {
    /// `ChangeKind::Link` の記録。
    pub link: usize,
    /// `ChangeKind::Unlink` の記録。
    pub unlink: usize,
}

/// 試験専用の記録の読み返し（仮称）。契約の操作ではない。既定の実装は置かない（HOST-23）。
pub trait IdentityLinkReadBack: Send + Sync {
    /// 変更記録の件数を種別ごとに返す。
    fn link_record_counts(
        &self,
    ) -> impl Future<Output = Result<IdentityLinkRecordCounts, StoreError>> + Send;
}

/// 連結の境界のケース表（`AUDB-74`・`IDLK-7`）。
pub fn boundary_cases<S: IdentityLinkStore + IdentityLinkInterrupted + IdentityLinkReadBack>()
-> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-74/link-injection-no-partial",
            run: injection_no_partial::<S>,
        },
        Case {
            id: "AUDB-74/link-record-same-unit",
            run: record_same_unit::<S>,
        },
    ]
}

async fn counts<S: IdentityLinkReadBack>(
    store: &S,
    ctx: &str,
) -> Result<IdentityLinkRecordCounts, String> {
    store
        .link_record_counts()
        .await
        .map_err(|_| format!("{ctx}: read back failed"))
}

fn injection_no_partial<S: IdentityLinkStore + IdentityLinkInterrupted + IdentityLinkReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for (p, at) in LINK_POINTS.iter().enumerate() {
            for n in 0..ATTEMPTS {
                let ctx = format!("point={p} attempt={n}");
                let principal = who(&format!("b{p}-{n}"))?;
                let k = key(&format!("bc{p}-{n}"), "bi", &format!("bs{p}-{n}"))?;
                let before = counts(store, &ctx).await?;
                let l = ExternalIdentityLink::new(principal.clone(), k.clone());
                match store
                    .link_interrupted(Recorded::new(l, ChangeKind::Link), *at)
                    .await
                {
                    Ok(()) | Err(StoreError::Rejected(_)) => {
                        return Err(format!("{ctx}: injection not effective"));
                    }
                    Err(_) => {}
                }
                let found = store
                    .find_linked_principal(&k)
                    .await
                    .map_err(|_| format!("{ctx}: find failed"))?;
                if found.is_some() {
                    return Err(format!("{ctx}: link left after failure"));
                }
                let listed = store
                    .list_external_identities(&principal)
                    .await
                    .map_err(|_| format!("{ctx}: list failed"))?;
                if listed.contains(&k) {
                    return Err(format!("{ctx}: key left in list"));
                }
                if counts(store, &ctx).await? != before {
                    return Err(format!("{ctx}: record left after failure"));
                }
                // 呼び直すと 1 回だけ連結され、記録も 1 件だけ増える。
                match link(store, &principal, &k).await {
                    Ok(IdentityLinkOutcome::Linked) => {}
                    _ => return Err(format!("{ctx}: redo not linked")),
                }
                let found = store
                    .find_linked_principal(&k)
                    .await
                    .map_err(|_| format!("{ctx}: find after redo failed"))?;
                if found.as_ref() != Some(&principal) {
                    return Err(format!("{ctx}: lookup mismatch after redo"));
                }
                let after = counts(store, &ctx).await?;
                if after.link != before.link + 1 || after.unlink != before.unlink {
                    return Err(format!("{ctx}: record count after redo"));
                }
            }
        }
        Ok(())
    })
}

fn record_same_unit<S: IdentityLinkStore + IdentityLinkInterrupted + IdentityLinkReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = counts(store, "start").await?;
        let (a, b) = (who("ru-a")?, who("ru-b")?);
        let k = key("ruc", "rui", "rus")?;
        let mut linked = 0usize;
        // 連結: 記録が +1。
        if !matches!(link(store, &a, &k).await, Ok(IdentityLinkOutcome::Linked)) {
            return Err("linked: unexpected result".into());
        }
        linked += 1;
        let expect = |c: IdentityLinkRecordCounts, n: usize, ctx: &str| {
            if c.link != base.link + n || c.unlink != base.unlink {
                Err(format!("{ctx}: record count"))
            } else {
                Ok(())
            }
        };
        expect(counts(store, "linked").await?, linked, "linked")?;
        // 同じ本人の再連結: +0。
        if !matches!(
            link(store, &a, &k).await,
            Ok(IdentityLinkOutcome::Unchanged)
        ) {
            return Err("unchanged: unexpected result".into());
        }
        expect(counts(store, "unchanged").await?, linked, "unchanged")?;
        // 別の本人への連結: +0。
        if !matches!(
            link(store, &b, &k).await,
            Err(StoreError::Rejected(Rejection::AlreadyLinked))
        ) {
            return Err("other principal: unexpected result".into());
        }
        expect(counts(store, "other").await?, linked, "other principal")?;
        // 同じ本人・同じ接続 ID の別の鍵: +0。
        let k2 = key("ruc", "rui", "rus2")?;
        if !matches!(
            link(store, &a, &k2).await,
            Err(StoreError::Rejected(Rejection::AlreadyLinked))
        ) {
            return Err("same connection: unexpected result".into());
        }
        expect(counts(store, "same-conn").await?, linked, "same connection")?;
        Ok(())
    })
}

/// 解除の境界のケース表（`AUDB-74`・`IDLK-7`・`HOST-11`・`HOST-12`）。
pub fn unlink_boundary_cases<
    S: IdentityLinkStore + IdentityLinkInterrupted + IdentityLinkReadBack + IdentityLinkConditionSeed,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-74/unlink-injection-no-partial",
            run: unlink_injection_no_partial::<S>,
        },
        Case {
            id: "AUDB-74/unlink-record-same-unit",
            run: unlink_record_same_unit::<S>,
        },
    ]
}

fn unlink_injection_no_partial<
    S: IdentityLinkStore + IdentityLinkInterrupted + IdentityLinkReadBack + IdentityLinkConditionSeed,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for (p, at) in UNLINK_POINTS.iter().enumerate() {
            for n in 0..ATTEMPTS {
                let ctx = format!("point={p} attempt={n}");
                let principal = who(&format!("ub{p}-{n}"))?;
                let k = key(&format!("ubc{p}-{n}"), "ubi", &format!("ubs{p}-{n}"))?;
                store
                    .seed_passkey(&principal)
                    .await
                    .map_err(|_| format!("{ctx}: seed failed"))?;
                if !matches!(
                    link(store, &principal, &k).await,
                    Ok(IdentityLinkOutcome::Linked)
                ) {
                    return Err(format!("{ctx}: link is not Linked"));
                }
                let before = read_counts(store, &ctx).await?;
                let u = ExternalIdentityUnlink::new(principal.clone(), k.clone());
                match store
                    .unlink_interrupted(Recorded::new(u, ChangeKind::Unlink), *at)
                    .await
                {
                    Ok(()) | Err(StoreError::Rejected(_)) => {
                        return Err(format!("{ctx}: injection not effective"));
                    }
                    Err(_) => {}
                }
                let found = store
                    .find_linked_principal(&k)
                    .await
                    .map_err(|_| format!("{ctx}: find failed"))?;
                if found.as_ref() != Some(&principal) {
                    return Err(format!("{ctx}: link removed after failure"));
                }
                let listed = store
                    .list_external_identities(&principal)
                    .await
                    .map_err(|_| format!("{ctx}: list failed"))?;
                if !listed.contains(&k) {
                    return Err(format!("{ctx}: key missing from list"));
                }
                if read_counts(store, &ctx).await? != before {
                    return Err(format!("{ctx}: record left after failure"));
                }
                // 呼び直すと 1 回だけ解除され、解除の記録も 1 件だけ増える。
                if !matches!(
                    unlink(store, &principal, &k).await,
                    Ok(IdentityUnlinkOutcome::Unlinked)
                ) {
                    return Err(format!("{ctx}: redo not unlinked"));
                }
                let after = read_counts(store, &ctx).await?;
                if after.unlink != before.unlink + 1 || after.link != before.link {
                    return Err(format!("{ctx}: record count after redo"));
                }
            }
        }
        Ok(())
    })
}

fn unlink_record_same_unit<
    S: IdentityLinkStore + IdentityLinkInterrupted + IdentityLinkReadBack + IdentityLinkConditionSeed,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let (a, b, c) = (who("ur-a")?, who("ur-b")?, who("ur-c")?);
        let k = key("urc", "uri", "urs")?;
        let k_last = key("urc-last", "uri", "urs")?;
        store
            .seed_passkey(&a)
            .await
            .map_err(|_| "seed failed".to_owned())?;
        for (p, key) in [(&a, &k), (&c, &k_last)] {
            if !matches!(link(store, p, key).await, Ok(IdentityLinkOutcome::Linked)) {
                return Err("setup: link is not Linked".into());
            }
        }
        store
            .mark_connection_active(k_last.connection_id())
            .await
            .map_err(|_| "seed failed".to_owned())?;
        let base = read_counts(store, "start").await?;
        let want = |c: IdentityLinkRecordCounts, unlinks: usize, ctx: &str| {
            if c.link != base.link || c.unlink != base.unlink + unlinks {
                Err(format!("{ctx}: record count"))
            } else {
                Ok(())
            }
        };
        // 別の本人・未連結の鍵: +0。
        if !matches!(
            unlink(store, &b, &k).await,
            Ok(IdentityUnlinkOutcome::NotLinked)
        ) {
            return Err("other principal: unexpected result".into());
        }
        let unknown = key("urc-unknown", "uri", "urs")?;
        if !matches!(
            unlink(store, &a, &unknown).await,
            Ok(IdentityUnlinkOutcome::NotLinked)
        ) {
            return Err("not linked: unexpected result".into());
        }
        want(read_counts(store, "not-linked").await?, 0, "not linked")?;
        // 最後の認証手段の拒否: +0。
        if !matches!(
            unlink(store, &c, &k_last).await,
            Err(StoreError::Rejected(Rejection::LastLoginMethod))
        ) {
            return Err("last method: unexpected result".into());
        }
        want(read_counts(store, "last").await?, 0, "last method")?;
        // 成立: 解除の記録が +1。
        if !matches!(
            unlink(store, &a, &k).await,
            Ok(IdentityUnlinkOutcome::Unlinked)
        ) {
            return Err("unlinked: unexpected result".into());
        }
        want(read_counts(store, "unlinked").await?, 1, "unlinked")?;
        Ok(())
    })
}
