//! 削除（失効）した credential が、ログインが credential を引く口で引けないことのケース
//! （TASK-234 5/6。PKEY-26・SESS-34・AUDB-45）。
//!
//! 範囲と限界:
//! - 見るのは [`CredentialStore::list_credentials`] まで。応答の検証・finish の最後の確認・外への応答は見ない。
//!   TODO(TASK-201): 削除済みの判定と finish の確認。
//! - `keep_session` は `None` で流す（一覧からの除外は `keep_session` によらない）。
//! - 合格は `SESS-34`・`PKEY-26` の確定にも組込み先の合格にも数えない（ACPT-7）。
//!
//! 失敗の文は段の名前だけで、ID を出さない（SECR-23〜27）。

use crate::contract::session::ActingSessionSeed;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AuthenticatedSession, ChangeKind, CredentialId,
    CredentialRevocation, CredentialStore, NewCredential, PrincipalId, Recorded, RevocationStore,
};

/// 固定の時刻（UTC ミリ秒。AUDB-16）。
const NOW_MS: i64 = 1_700_000_000_000;

/// ケース表（1 件）。
pub fn deleted_login_cases<S: CredentialStore + RevocationStore + ActingSessionSeed>()
-> Vec<Case<S>> {
    vec![Case {
        id: "PKEY-26/deleted-credential-not-listed",
        run: deleted_not_listed::<S>,
    }]
}

fn pid(n: u8) -> Result<PrincipalId, String> {
    PrincipalId::new(vec![0x71, n, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        .ok_or_else(|| "principal id".to_owned())
}

fn cid(n: u8) -> Result<CredentialId, String> {
    CredentialId::new(vec![0x72, n, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14])
        .ok_or_else(|| "credential id".to_owned())
}

/// 本人の一覧の credential ID がちょうど `want` であること。一覧の誤りは不合格（AUDB-28）。
async fn listed_exactly<S: CredentialStore>(
    store: &S,
    principal: &PrincipalId,
    want: &[&CredentialId],
    stage: &str,
) -> Result<(), String> {
    let list = store
        .list_credentials(principal)
        .await
        .map_err(|_| format!("stage {stage}"))?;
    let mut got: Vec<&[u8]> = list.iter().map(|c| c.credential_id().as_bytes()).collect();
    let mut want: Vec<&[u8]> = want.iter().map(|c| c.as_bytes()).collect();
    got.sort_unstable();
    want.sort_unstable();
    if got == want {
        Ok(())
    } else {
        Err(format!("stage {stage}"))
    }
}

fn deleted_not_listed<S: CredentialStore + RevocationStore + ActingSessionSeed>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let (p, q) = (pid(1)?, pid(2)?);
        let (c1, c2, c3) = (cid(1)?, cid(2)?, cid(3)?);
        for (who, id) in [(&p, &c1), (&p, &c2), (&q, &c3)] {
            store
                .register_credential(&NewCredential::new(who.clone(), id.clone()))
                .await
                .map_err(|_| "stage register".to_owned())?;
        }

        // 削除の前に引けることを確かめる（空振りの防止。AUDB-6）。
        listed_exactly(store, &p, &[&c1, &c2], "before-p").await?;
        listed_exactly(store, &q, &[&c3], "before-q").await?;

        let seeded = store.seed_acting_session(&p, NOW_MS).await;
        let session = seeded.map_err(|_| "stage acting-session".to_owned())?;
        let current = AuthenticatedSession::new(session, p.clone());
        let acting = ActingSessionCondition::new(current, NOW_MS);
        store
            .revoke_credential_with_notice(Recorded::new(
                CredentialRevocation::new(acting, c1.clone(), ActingSessionAfter::Keep),
                ChangeKind::Revocation,
            ))
            .await
            .map_err(|_| "stage revoke".to_owned())?;

        listed_exactly(store, &p, &[&c2], "after-p").await?;
        listed_exactly(store, &q, &[&c3], "after-q").await?;
        listed_exactly(store, &p, &[&c2], "after-p-again").await
    })
}
