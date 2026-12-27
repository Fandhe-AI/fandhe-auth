//! 領域「認証セッション」の作成・保存の契約テストの本体（TASK-213 3/8。SESS-2・SESS-13・AUDB-16）。
//!
//! 作った行を `list_principal_sessions` で読み返し、戻り値と一覧だけで判定する。
//! 拒否の種別（`AlreadyRegistered`）は今の trait の記述に合わせた仮置きで未決（決める人は利用者）。
//! 失敗の理由は段の名前・件数だけで、値・ハッシュ・本人を出さない（SECR-23〜27）。
//! 参照実装・偽の実装の合格は、組込み先の合格にも `SESS-2`・`SESS-13` の確定にも数えない（ACPT-7）。

use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, PrincipalId, Recorded, Rejection, SessionLineageId, SessionRecord, SessionStore,
    SessionValueHash, StoreError,
};

const CREATED: i64 = 1_000;
const EXPIRES: i64 = 100_000;
const TAG_FLOW: u8 = 0xE1;
const TAG_DUP: u8 = 0xE2;
const TAG_LINEAGE: u8 = 0xE3;
const TAG_EXPIRY: u8 = 0xE4;
const TAG_OTHER: u8 = 0xE5;
const TAG_ABSENT: u8 = 0xEB;

/// 作成・保存の契約のケース表。
/// [0] 作成後に本人の一覧へ出る、[1] 同じハッシュの再作成の拒否、[2] 同じ系譜の別ハッシュの拒否、
/// [3] 期限ちょうどで一覧に出ない、[4] 別の本人の一覧に出ない、
/// [5] `auth_time` の無い行は保存して読んでも無いまま（`IDLK-24`）。
pub fn insertion_cases<S: SessionStore>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "SESS-2/insert-listed",
            run: listed::<S>,
        },
        Case {
            id: "SESS-2/insert-duplicate-hash-rejected",
            run: duplicate_hash::<S>,
        },
        Case {
            id: "SESS-2/insert-duplicate-lineage-rejected",
            run: duplicate_lineage::<S>,
        },
        Case {
            id: "SESS-2/insert-expiry-boundary",
            run: expiry_boundary::<S>,
        },
        Case {
            id: "SESS-2/insert-other-principal-not-listed",
            run: other_principal::<S>,
        },
        Case {
            id: "SESS-2/insert-absent-auth-time-stays-absent",
            run: absent_auth_time::<S>,
        },
    ]
}

/// 印から 32 バイトを作る（実行ごとに変わらない試験用の値で、本物の資格情報ではない）。
fn hash(tag: u8, n: u8) -> SessionValueHash {
    let mut b = [tag; 32];
    b[0] = n;
    b[31] = tag ^ n;
    SessionValueHash::new(b)
}

fn lineage(tag: u8, n: u8) -> Option<SessionLineageId> {
    SessionLineageId::new(vec![tag, n, 0x5A])
}

fn principal(tag: u8, n: u8) -> Option<PrincipalId> {
    PrincipalId::new(vec![tag, n, 0xA5])
}

fn record(
    tag: u8,
    hash_n: u8,
    lineage_n: u8,
    principal: PrincipalId,
    expires: i64,
) -> Result<Recorded<SessionRecord>, String> {
    Ok(Recorded::new(
        SessionRecord::at_login(
            lineage(tag, lineage_n).ok_or("lineage")?,
            principal,
            hash(tag, hash_n),
            CREATED,
            expires,
            crate::contract::SEED_IDLE_TIMEOUT,
            CREATED,
        )
        // 組み立てに失敗したらケースは不合格。誤りの文言は値を持たない。
        .map_err(|e| format!("record: {e}"))?,
        ChangeKind::Issuance,
    ))
}

fn rejected(r: &Result<(), StoreError>) -> bool {
    matches!(r, Err(StoreError::Rejected(Rejection::AlreadyRegistered)))
}

async fn count<S: SessionStore>(
    store: &S,
    who: &PrincipalId,
    now_ms: i64,
) -> Result<usize, String> {
    store
        .list_principal_sessions(who, None, now_ms)
        .await
        .map(|v| v.len())
        .map_err(|_| "list failed".to_owned())
}

fn listed<S: SessionStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let who = principal(TAG_FLOW, 0).ok_or("principal")?;
        let rec = record(TAG_FLOW, 1, 1, who.clone(), EXPIRES)?;
        if store.insert_session(rec).await.is_err() {
            return Err("insert not ok".to_owned());
        }
        let rows = store
            .list_principal_sessions(&who, None, CREATED + 1)
            .await
            .map_err(|_| "list failed".to_owned())?;
        let [row] = rows.as_slice() else {
            return Err(format!("expected 1 listed row, got {}", rows.len()));
        };
        if row.created_at_ms() != CREATED
            || row.auth_time_ms() != Some(CREATED)
            || row.last_active_at_ms() != CREATED
            || row.expires_at_ms() != EXPIRES
        {
            return Err("login times are not the given times".to_owned());
        }
        Ok(())
    })
}

fn duplicate_hash<S: SessionStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let who = principal(TAG_DUP, 0).ok_or("principal")?;
        let first = record(TAG_DUP, 1, 1, who.clone(), EXPIRES)?;
        if store.insert_session(first).await.is_err() {
            return Err("setup: first insert failed".to_owned());
        }
        let again = record(TAG_DUP, 1, 2, who.clone(), EXPIRES)?;
        if !rejected(&store.insert_session(again).await) {
            return Err("same hash was not rejected as already registered".to_owned());
        }
        match count(store, &who, CREATED + 1).await? {
            1 => Ok(()),
            n => Err(format!("rows after duplicate: {n}")),
        }
    })
}

fn duplicate_lineage<S: SessionStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let who = principal(TAG_LINEAGE, 0).ok_or("principal")?;
        let first = record(TAG_LINEAGE, 1, 1, who.clone(), EXPIRES)?;
        if store.insert_session(first).await.is_err() {
            return Err("setup: first insert failed".to_owned());
        }
        let again = record(TAG_LINEAGE, 2, 1, who.clone(), EXPIRES)?;
        if !rejected(&store.insert_session(again).await) {
            return Err("same lineage was not rejected as already registered".to_owned());
        }
        match count(store, &who, CREATED + 1).await? {
            1 => Ok(()),
            n => Err(format!("rows after duplicate: {n}")),
        }
    })
}

/// AUDB-16: `now == expires_at` は期限切れで一覧に出ない。
fn expiry_boundary<S: SessionStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let who = principal(TAG_EXPIRY, 0).ok_or("principal")?;
        let rec = record(TAG_EXPIRY, 1, 1, who.clone(), EXPIRES)?;
        if store.insert_session(rec).await.is_err() {
            return Err("setup: insert failed".to_owned());
        }
        for (now, want) in [(EXPIRES - 1, 1), (EXPIRES, 0), (EXPIRES + 1, 0)] {
            let n = count(store, &who, now).await?;
            if n != want {
                return Err(format!("at boundary offset {}: {n} rows", now - EXPIRES));
            }
        }
        Ok(())
    })
}

fn other_principal<S: SessionStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let who = principal(TAG_OTHER, 0).ok_or("principal")?;
        let other = principal(TAG_OTHER, 1).ok_or("principal")?;
        let rec = record(TAG_OTHER, 1, 1, who, EXPIRES)?;
        if store.insert_session(rec).await.is_err() {
            return Err("setup: insert failed".to_owned());
        }
        match count(store, &other, CREATED + 1).await? {
            0 => Ok(()),
            n => Err(format!("other principal sees {n} rows")),
        }
    })
}

/// IDLK-24: 能動的な認証の無い行の `auth_time` を、作成時刻などで埋めない。
fn absent_auth_time<S: SessionStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let who = principal(TAG_ABSENT, 0).ok_or("principal")?;
        let rec = SessionRecord::at_login_without_active_auth(
            lineage(TAG_ABSENT, 1).ok_or("lineage")?,
            who.clone(),
            hash(TAG_ABSENT, 1),
            CREATED,
            EXPIRES,
            crate::contract::SEED_IDLE_TIMEOUT,
            CREATED,
        )
        .map_err(|_| "record".to_owned())?;
        if store
            .insert_session(Recorded::new(rec, ChangeKind::Issuance))
            .await
            .is_err()
        {
            return Err("insert not ok".to_owned());
        }
        let rows = store
            .list_principal_sessions(&who, None, CREATED + 1)
            .await
            .map_err(|_| "list failed".to_owned())?;
        let [row] = rows.as_slice() else {
            return Err(format!("expected 1 listed row, got {}", rows.len()));
        };
        if row.auth_time_ms().is_some() {
            return Err("absent auth time was filled".to_owned());
        }
        if row.created_at_ms() != CREATED
            || row.last_active_at_ms() != CREATED
            || row.expires_at_ms() != EXPIRES
        {
            return Err("other times are not the given times".to_owned());
        }
        Ok(())
    })
}
