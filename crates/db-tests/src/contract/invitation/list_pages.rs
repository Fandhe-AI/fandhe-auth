//! 招待の一覧を 1 ページずつ読む契約ケース（`HOST-14`）。
//!
//! 共有の保存先を前提に、自分の行と応答の形だけで判定する。失敗の理由は段の名前と件数だけにする（`SECR-23`）。
//! ただし `pages` の末尾の 2 検査は、`PAGES_NOW` で対象の行が同時に増減しないことを前提にする。
//! 合格は組込み先の合格にも行の確定にも数えない（`ACPT-7`）。

use super::issue::IssuerSession;
use super::issue::{
    EXPIRES, NOW, contact, handle, issuance, prepare_admin, random_hex, redeem, secret,
};
use super::issuer::InvitationIssuerChange;
use super::revoke::recorded;
use crate::contract::session::SessionValueHashSource;
use crate::runner::CaseFuture;
use fandhe_auth_core::db_contract::{
    ChangeKind, InvitationHandle, InvitationListLimit, InvitationListPosition, InvitationStore,
    OpenInvitation, OpenInvitationList, PrincipalId, Recorded, SecretString, SessionStore,
};

/// 本人 ID の先頭の印。
const TAG: u8 = 0x8E;
/// 消費で作る本人のケース番号（`issue::redeem`）。`revoke` の表の番号と重ねない（60〜79 は `concurrent` が回数から作る）。
const REDEEM_CASE: u8 = 80;

/// 増減のケースの期限と読む時刻。ほかの表の行（`issue::EXPIRES`）より後にして対象から外す。
const CHANGES_EXPIRES: i64 = 2_000_000;
const CHANGES_NOW: i64 = 1_500_000;
/// 件数のケースの期限と読む時刻。増減のケースの行を対象から外し、流す順によらないようにする。
const PAGES_EXPIRES: i64 = 3_000_000;
const PAGES_NOW: i64 = 2_500_000;

async fn page<S: InvitationStore>(
    store: &S,
    limit: InvitationListLimit,
    position: &InvitationListPosition,
    now_ms: i64,
) -> Result<OpenInvitationList, String> {
    store
        .list_open_invitations(limit, position, now_ms)
        .await
        .map_err(|_| "list failed".to_owned())
}

/// `from` から続きが無くなるまで読む。位置が前へ進まない応答は失敗にする（終わらなくなるのを防ぐ）。
pub(super) async fn walk<S: InvitationStore>(
    store: &S,
    limit: InvitationListLimit,
    from: InvitationListPosition,
    now_ms: i64,
) -> Result<Vec<OpenInvitation>, String> {
    let mut position = from;
    let mut all = Vec::new();
    loop {
        let got = page(store, limit, &position, now_ms).await?;
        let len = got.rows().len();
        if len > limit.get() {
            return Err(format!("page: {len} rows over limit {}", limit.get()));
        }
        let first = got.rows().first();
        if let (Some(after), Some(first)) = (position.handle(), first)
            && first.handle().as_str() <= after.as_str()
        {
            return Err("page: not after the position".to_owned());
        }
        let next = got.next().cloned();
        all.extend(got.into_rows());
        let Some(next) = next else {
            return Ok(all);
        };
        if len != limit.get() {
            return Err("page: short page with more".to_owned());
        }
        position = InvitationListPosition::after(next);
    }
}

/// 識別子と期限を決めて発行し、招待の値を返す。
async fn issue_at<S: InvitationStore>(
    store: &S,
    admin: &IssuerSession,
    identifier: InvitationHandle,
    expires_at_ms: i64,
) -> Result<SecretString, String> {
    let value = secret();
    let one = issuance(
        &admin.id,
        &admin.who,
        NOW,
        &value,
        &contact()?,
        expires_at_ms,
    )?
    .with_handle(identifier);
    store
        .issue_invitation(Recorded::new(one, ChangeKind::Issuance))
        .await
        .map_err(|_| "setup: issue".to_owned())?;
    Ok(value)
}

fn admin_id(case: u8) -> Result<PrincipalId, String> {
    PrincipalId::new(vec![TAG, case, 1]).ok_or_else(|| "principal".to_owned())
}

fn times(rows: &[OpenInvitation], identifier: &InvitationHandle) -> usize {
    rows.iter().filter(|r| r.handle() == identifier).count()
}

fn same_rows(rows: &[OpenInvitation], want: &[OpenInvitation]) -> bool {
    rows.len() == want.len() && rows.iter().zip(want).all(|(a, b)| a.handle() == b.handle())
}

/// 上限を超える行は 1 ページに収まらず、続きで重複も欠けもなく読める。続きの有無は残りの件数で決まる。
pub(super) fn pages<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore + InvitationIssuerChange + SessionStore + SessionValueHashSource,
{
    Box::pin(async move {
        let admin = prepare_admin(store, admin_id(1)?).await?;
        let max = InvitationListLimit::MAX;
        let mut own = Vec::new();
        for _ in 0..=max.get() {
            let identifier = handle()?;
            issue_at(store, &admin, identifier.clone(), PAGES_EXPIRES).await?;
            own.push(identifier);
        }

        let first = InvitationListPosition::first();
        let head = page(store, max, &first, PAGES_NOW).await?;
        let last = head.rows().last().map(OpenInvitation::handle);
        if head.rows().len() != max.get() || head.next().is_none() || head.next() != last {
            return Err(format!("max: {} rows", head.rows().len()));
        }
        let all = walk(store, max, first, PAGES_NOW).await?;
        let ascending = all
            .windows(2)
            .all(|w| w[0].handle().as_str() < w[1].handle().as_str());
        if !ascending {
            return Err("walk: not ascending".to_owned());
        }
        let once = own.iter().filter(|h| times(&all, h) == 1).count();
        if once != own.len() {
            return Err(format!("walk: {once} of {} exactly once", own.len()));
        }

        // 位置の後ろにちょうど 3 件残る状態を作る。
        let n = all.len();
        let position = InvitationListPosition::after(all[n - 4].handle().clone());
        let exact = InvitationListLimit::new(3).ok_or("limit")?;
        let got = page(store, exact, &position, PAGES_NOW).await?;
        if !same_rows(got.rows(), &all[n - 3..]) || got.next().is_some() {
            return Err("exact remainder: rows or continuation".to_owned());
        }
        let short = InvitationListLimit::new(2).ok_or("limit")?;
        let got = page(store, short, &position, PAGES_NOW).await?;
        if !same_rows(got.rows(), &all[n - 3..n - 1]) || got.next() != Some(all[n - 2].handle()) {
            return Err("one more remains: rows or continuation".to_owned());
        }
        Ok(())
    })
}

/// 読んでいる途中の取り消しと発行で、始めから対象で変わっていない行は抜けず、返した行は再び出ない。
/// 行が存在しない位置からも続きを読める。対象外の行が 1 ページの件数より多く続いても、その後ろの行が返る。
pub(super) fn changes<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore + InvitationIssuerChange + SessionStore + SessionValueHashSource,
{
    Box::pin(async move {
        let admin = prepare_admin(store, admin_id(2)?).await?;
        // 先頭が `-` の識別子はバイト順で先に並ぶ。続く乱数で、自分の行を 1 か所に固める。
        let run = random_hex()[..12].to_owned();
        let own = |n: u32| {
            InvitationHandle::new(format!("-{run}{n:08}A")).ok_or_else(|| "handle".to_owned())
        };
        for n in [0, 10, 20, 30, 40, 50, 60] {
            issue_at(store, &admin, own(n)?, CHANGES_EXPIRES).await?;
        }
        let three = InvitationListLimit::new(3).ok_or("limit")?;
        let from = InvitationListPosition::after(own(0)?);
        let got = page(store, three, &from, CHANGES_NOW).await?;
        let want = [own(10)?, own(20)?, own(30)?];
        if !got.rows().iter().map(OpenInvitation::handle).eq(&want) || got.next() != Some(&want[2])
        {
            return Err("first page: rows or continuation".to_owned());
        }
        // 返した行・位置の行・未読の行を取り消し、位置の前と後に発行する。
        for n in [10, 20, 30, 50] {
            store
                .revoke_invitation(recorded(&admin, &own(n)?))
                .await
                .map_err(|_| "setup: revoke".to_owned())?;
        }
        for n in [5, 35, 70] {
            issue_at(store, &admin, own(n)?, CHANGES_EXPIRES).await?;
        }
        // 期限切れと消費済みを、取り消し済みの 50 の前に続けて置く。件数で切ってから除く形は、ここで続きを失う。
        for n in [46, 48] {
            issue_at(store, &admin, own(n)?, EXPIRES).await?;
        }
        let value = issue_at(store, &admin, own(47)?, CHANGES_EXPIRES).await?;
        if redeem(store, REDEEM_CASE, 1, &value, NOW).await? != Ok(()) {
            return Err("setup: redeem".to_owned());
        }
        let two = InvitationListLimit::new(2).ok_or("limit")?;
        let from = InvitationListPosition::after(want[2].clone());
        let rest = walk(store, two, from, CHANGES_NOW).await?;
        for (stage, n, expected) in [
            ("unchanged", 40, 1),
            ("unchanged", 60, 1),
            ("returned", 10, 0),
            ("returned", 20, 0),
            ("returned", 30, 0),
            ("expired", 46, 0),
            ("consumed", 47, 0),
            ("expired", 48, 0),
            ("revoked unread", 50, 0),
        ] {
            let seen = times(&rest, &own(n)?);
            if seen != expected {
                return Err(format!("{stage}: seen {seen} times"));
            }
        }
        // 発行していない識別子を位置にしても、値の比較でその後ろの行が返る。
        let absent = InvitationListPosition::after(own(45)?);
        let got = page(store, two, &absent, CHANGES_NOW).await?;
        let want = [own(60)?, own(70)?];
        if !got.rows().iter().map(OpenInvitation::handle).eq(&want) {
            return Err("absent position: rows".to_owned());
        }
        Ok(())
    })
}
