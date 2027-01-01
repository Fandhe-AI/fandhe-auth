//! passkey の登録から削除までの一連を、契約の操作だけで流すケース（TASK-606 4/6。AUDB-45・AUDB-9・AUDB-47）。
//!
//! 範囲と限界（合格を「ログインが成立する」ことの証拠にしない。ACPT-7）:
//! - 「登録」は credential の登録まで。ハンドルを書く契約の操作は未決で、準備（[`CredentialLifecycleSeed`]）が代わる。
//!   TODO(TASK-620): 契約の操作が決まったら準備を外す。
//! - 「ログイン」は、ハンドルの引き当て・一覧・state の発行と消費・カウンタの更新まで。公開鍵の保存・取得の契約の操作は無く、応答の署名の検証は契約の外。
//! - 「削除」は失効の操作。失効後の一覧からの除外は [`super::deleted_login`] が見る。失効後の更新の拒否は期待にしない。
//!   TODO(TASK-614): 最後の 1 つを守る削除。TODO(TASK-201): 削除済みでのログイン拒否（finish の判定）。
//! - カウンタの更新と応答の検証の競合は [`super::counter_race`]（5/6）、境界と結果の記録は docs/records/task-606-passkey-manage.md。
//!
//! 失敗の文は段の名前だけで、ID・ハンドル・名前・state の本体を出さない（SECR-23〜27）。

use crate::contract::session::ActingSessionSeed;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AuthenticatedSession, ChangeKind, CredentialId,
    CredentialName, CredentialRevocation, CredentialStore, NewCredential, PrincipalHandle,
    PrincipalId, Recorded, Rejection, RevocationStore, StoreError, StoredCredential, WebauthnState,
    WebauthnStateId, WebauthnStatePayload, WebauthnStateStore,
};
use std::future::Future;

/// 固定の時刻（UTC ミリ秒）。時計を読まない（AUDB-16）。
const NOW_MS: i64 = 1_700_000_000_000;
const EXPIRES_AT_MS: i64 = NOW_MS + 300_000;

/// 準備専用: ハンドルを入れる。契約の操作ではない。成否不明も `Err` で、成功に数えない（AUDB-28）。
pub trait CredentialLifecycleSeed: Send + Sync {
    /// ハンドルと本人の対応を 1 件入れる。
    fn seed_principal_handle(
        &self,
        handle: &PrincipalHandle,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 1 回の契約の操作を包む監視窓の種類。窓ごとに書いてよい保存先が違う（区切りは実装が持つ）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchWindow {
    /// 読み取りだけの操作（一覧・ハンドルの引き当て）。書き込みは 0 件でなければならない。
    ReadOnly,
    /// credential の登録・カウンタの更新・命名。
    CredentialWrite,
    /// WebAuthn の state の発行・消費。
    StateWrite,
    /// credential の失効と、その通知の記録。
    Revocation,
}

/// 書き込みの監視。保存先の区切りは実装が持つ（数え方は実装側の試験にある）。
pub trait CredentialLifecycleWriteWatch: Send + Sync {
    /// 以後の書き込みを、`window` の持ち物として数え始める。前の窓の記録は捨てる。
    fn begin_write_watch(
        &self,
        window: WatchWindow,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 監視を始めてから、現在の窓の持ち物でない保存先への書き込みの件数。
    fn writes_outside_contract(&self) -> impl Future<Output = Result<u64, StoreError>> + Send;
}

/// 一連のケース表（1 件）。
pub fn lifecycle_cases<
    S: CredentialStore
        + WebauthnStateStore
        + RevocationStore
        + CredentialLifecycleSeed
        + CredentialLifecycleWriteWatch
        + ActingSessionSeed,
>() -> Vec<Case<S>> {
    vec![Case {
        id: "AUDB-45/lifecycle",
        run: lifecycle::<S>,
    }]
}

fn pid(n: u8) -> Result<PrincipalId, String> {
    PrincipalId::new(vec![0xE1, n, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        .ok_or_else(|| "principal id".to_owned())
}

fn cid(n: u8) -> Result<CredentialId, String> {
    CredentialId::new(vec![0xE2, n, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14])
        .ok_or_else(|| "credential id".to_owned())
}

fn state(n: u8) -> Result<WebauthnState, String> {
    let id = WebauthnStateId::new(vec![0xE3; 32].into_iter().chain([n]).collect())
        .ok_or_else(|| "state id".to_owned())?;
    let payload = WebauthnStatePayload::new(vec![0xE4, n]).ok_or_else(|| "payload".to_owned())?;
    Ok(WebauthnState::new(id, EXPIRES_AT_MS, payload))
}

/// 段の名前だけで失敗の文を作る。
fn stage(ok: bool, name: &str) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(format!("stage {name}"))
    }
}

fn is_rejected<T>(r: &Result<T, StoreError>) -> bool {
    matches!(r, Err(StoreError::Rejected(_)))
}

fn is_already_consumed<T>(r: &Result<T, StoreError>) -> bool {
    matches!(r, Err(StoreError::Rejected(Rejection::AlreadyConsumed)))
}

fn sorted(mut v: Vec<StoredCredential>) -> Vec<StoredCredential> {
    v.sort_by(|a, b| {
        a.credential_id()
            .as_bytes()
            .cmp(b.credential_id().as_bytes())
    });
    v
}

/// 一覧に載った credential_id を昇順に並べて返す（名前・カウンタは見ない）。
fn listed_ids(list: &[StoredCredential]) -> Vec<Vec<u8>> {
    sorted(list.to_vec())
        .iter()
        .map(|c| c.credential_id().as_bytes().to_vec())
        .collect()
}

/// 1 回の操作を `window` の監視窓で包み、窓の外への書き込みが 0 件のときだけ結果を返す。
///
/// 操作は窓を開いた後に作る（実装が呼んだ時点で書き始めても窓の中に入れるため）。
async fn watched<S: CredentialLifecycleWriteWatch, T, F: Future<Output = T>>(
    store: &S,
    window: WatchWindow,
    op: impl FnOnce() -> F,
) -> Result<T, String> {
    store
        .begin_write_watch(window)
        .await
        .map_err(|_| "stage watch-begin".to_owned())?;
    let out = op().await;
    let outside = store
        .writes_outside_contract()
        .await
        .map_err(|_| "stage watch-count".to_owned())?;
    if outside != 0 {
        return Err(format!("writes outside window {window:?}: {outside}"));
    }
    Ok(out)
}

fn find<'a>(list: &'a [StoredCredential], id: &CredentialId) -> Option<&'a StoredCredential> {
    list.iter().find(|c| c.credential_id() == id)
}

async fn consume_ok<S: WebauthnStateStore + CredentialLifecycleWriteWatch>(
    store: &S,
    st: &WebauthnState,
) -> Result<bool, String> {
    let r = watched(store, WatchWindow::StateWrite, || {
        store.consume_webauthn_state(st.id(), NOW_MS)
    })
    .await?;
    Ok(matches!(r, Ok(Some(_))))
}

/// 1 回の契約の操作を窓で包んで流し、`StoreError` を返す形で結果を取り出す。窓の外への書き込みは `?` で不合格にする。
macro_rules! w {
    ($s:expr, $w:ident, $e:expr) => {
        watched($s, WatchWindow::$w, || $e).await?
    };
}

/// 一連の流れ。時刻は引数で渡す。どの段も `Retryable`・`Unknown`・想定と違う拒否は不合格にする（AUDB-6・AUDB-28・AUDB-30）。
fn lifecycle<
    S: CredentialStore
        + WebauthnStateStore
        + RevocationStore
        + CredentialLifecycleSeed
        + CredentialLifecycleWriteWatch
        + ActingSessionSeed,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let (p, q) = (pid(1)?, pid(2)?);
        let (c1, c2, c3) = (cid(1)?, cid(2)?, cid(3)?);
        let handle = PrincipalHandle::new("lifecycle-handle").ok_or("handle")?;
        let unknown_handle = PrincipalHandle::new("lifecycle-unknown").ok_or("handle")?;

        // 0. 準備（契約の外）。監視は操作ごとの窓で、準備は窓の外。
        store
            .seed_principal_handle(&handle, &p)
            .await
            .map_err(|_| "stage seed".to_owned())?;

        // 1. 登録。
        let (s_reg, s_pending, s_login) = (state(1)?, state(2)?, state(3)?);
        stage(
            w!(store, StateWrite, store.issue_webauthn_state(&s_reg)).is_ok(),
            "issue-reg",
        )?;
        stage(consume_ok(store, &s_reg).await?, "consume-reg")?;
        stage(
            is_already_consumed(&w!(
                store,
                StateWrite,
                store.consume_webauthn_state(s_reg.id(), NOW_MS)
            )),
            "reconsume-reg",
        )?;
        for (who, id, name) in [
            (&p, &c1, "reg-c1"),
            (&p, &c2, "reg-c2"),
            (&q, &c3, "reg-c3"),
        ] {
            let new = NewCredential::new(who.clone(), id.clone());
            let r = w!(store, CredentialWrite, store.register_credential(&new));
            stage(r.is_ok(), name)?;
        }

        // 2. ログイン（応答の検証は契約の外）。
        let found = w!(store, ReadOnly, store.find_principal_by_handle(&handle));
        stage(matches!(&found, Ok(Some(x)) if x == &p), "find-handle")?;
        stage(
            matches!(
                w!(
                    store,
                    ReadOnly,
                    store.find_principal_by_handle(&unknown_handle)
                ),
                Ok(None)
            ),
            "find-unknown-handle",
        )?;
        stage(
            w!(store, StateWrite, store.issue_webauthn_state(&s_pending)).is_ok(),
            "issue-pending",
        )?;
        let list = w!(store, ReadOnly, store.list_credentials(&p))
            .map_err(|_| "stage list-p".to_owned())?;
        let mut want = vec![c1.as_bytes().to_vec(), c2.as_bytes().to_vec()];
        want.sort();
        stage(listed_ids(&list) == want, "list-p-ids")?;
        stage(
            list.iter()
                .all(|c| c.name().is_none() && c.sign_count() == 0),
            "list-p-initial",
        )?;
        stage(
            w!(store, StateWrite, store.issue_webauthn_state(&s_login)).is_ok(),
            "issue-login",
        )?;
        stage(consume_ok(store, &s_login).await?, "consume-login")?;
        stage(
            w!(store, CredentialWrite, store.update_sign_count(&p, &c1, 5)).is_ok(),
            "counter-advance",
        )?;
        stage(
            is_already_consumed(&w!(
                store,
                StateWrite,
                store.consume_webauthn_state(s_login.id(), NOW_MS)
            )),
            "reconsume-login",
        )?;
        stage(
            is_rejected(&w!(
                store,
                CredentialWrite,
                store.update_sign_count(&p, &c1, 5)
            )),
            "counter-repeat",
        )?;
        stage(
            is_rejected(&w!(
                store,
                CredentialWrite,
                store.update_sign_count(&q, &c1, 9)
            )),
            "counter-other-principal",
        )?;
        let list = w!(store, ReadOnly, store.list_credentials(&p))
            .map_err(|_| "stage list-p2".to_owned())?;
        stage(
            find(&list, &c1).is_some_and(|c| c.sign_count() == 5),
            "counter-kept",
        )?;

        // 3. 一覧の分離。
        let list_q = w!(store, ReadOnly, store.list_credentials(&q))
            .map_err(|_| "stage list-q".to_owned())?;
        stage(
            listed_ids(&list_q) == vec![c3.as_bytes().to_vec()],
            "list-q-ids",
        )?;
        let unknown = pid(9)?;
        stage(
            matches!(w!(store, ReadOnly, store.list_credentials(&unknown)), Ok(v) if v.is_empty()),
            "list-unknown",
        )?;

        // 4. 命名。
        let name = CredentialName::new("lifecycle-name").ok_or("name")?;
        let other = CredentialName::new("lifecycle-other").ok_or("name")?;
        stage(
            w!(
                store,
                CredentialWrite,
                store.rename_credential(&p, &c2, &name)
            )
            .is_ok(),
            "rename",
        )?;
        stage(
            is_rejected(&w!(
                store,
                CredentialWrite,
                store.rename_credential(&q, &c2, &other)
            )),
            "rename-other-principal",
        )?;
        let list = w!(store, ReadOnly, store.list_credentials(&p))
            .map_err(|_| "stage list-p3".to_owned())?;
        stage(
            find(&list, &c2).is_some_and(|c| c.name().is_some_and(|n| n.as_str() == name.as_str())),
            "rename-kept",
        )?;
        stage(
            find(&list, &c1).is_some_and(|c| c.sign_count() == 5 && c.name().is_none()),
            "rename-leaves-c1",
        )?;

        // 5. 一覧・更新・命名が state を消費していない（AUDB-9）。
        stage(consume_ok(store, &s_pending).await?, "pending-consumable")?;
        stage(
            is_already_consumed(&w!(
                store,
                StateWrite,
                store.consume_webauthn_state(s_pending.id(), NOW_MS)
            )),
            "pending-once",
        )?;

        // 6. 削除（失効）。
        // TODO(TASK-614): 最後の 1 つを守る削除。TODO(TASK-201): 失効後の更新の拒否は契約の約束にない。
        // 操作中のセッションは残す（後の拒否が、セッションでなく認証手段の条件で起きるようにする）。
        let seeded = store.seed_acting_session(&p, NOW_MS).await;
        let session = seeded.map_err(|_| "stage acting-session".to_owned())?;
        let current = AuthenticatedSession::new(session, p.clone());
        let revoke = async |id: &CredentialId| {
            watched(store, WatchWindow::Revocation, || {
                let acting = ActingSessionCondition::new(current.clone(), NOW_MS);
                let keep = ActingSessionAfter::Keep;
                store.revoke_credential_with_notice(Recorded::new(
                    CredentialRevocation::new(acting, id.clone(), keep),
                    ChangeKind::Revocation,
                ))
            })
            .await
        };
        stage(revoke(&c2).await?.is_ok(), "revoke")?;
        stage(is_rejected(&revoke(&c2).await?), "revoke-twice")?;
        stage(is_rejected(&revoke(&c3).await?), "revoke-other-principal")?;
        let list = w!(store, ReadOnly, store.list_credentials(&p))
            .map_err(|_| "stage list-p4".to_owned())?;
        stage(
            find(&list, &c1).is_some_and(|c| c.sign_count() == 5),
            "kept-after-revoke",
        )?;

        // 契約の外への書き込みは、上の各操作の窓ごとに 0 件を確かめた（`watched`）。
        Ok(())
    })
}
