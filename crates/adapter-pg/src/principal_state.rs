//! `PrincipalStateStore`（本人の停止・再開・削除）の PostgreSQL 参照実装（`LIFE-49`・`LIFE-55`・`AUDB-68`。試験専用）。
//!
//! 状態は `principal_ledger_states`、本人は `principals`、変更の記録は `change_records` に持つ。停止・削除での
//! 未消費の招待と再招待の無効化は、招待の表と一緒に入れる trigger が同じトランザクションで行う。API Key・PAT のまとめての失効は
//! 台帳の番号で持つので、記録の無い停止・削除は台帳の ID の登録によらず拒否する（人の確認待ち。#1870）。

use crate::invitation::kind_name;
use crate::ledger_application::{
    REVOKE_API_KEYS, advance_applied, begin_ledger_backed, check_record_ledgers, classify_sqlx,
    mark_applied, refuse_unrecorded,
};
use crate::session::{require_acting_session, session_id_sha256};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, ChangeKind, ChangeRecord, LedgerRecord, LedgerSeq, PrincipalDeletion,
    PrincipalId, PrincipalResumption, PrincipalState, PrincipalStateSnapshot, PrincipalStateStore,
    PrincipalSuspension, Recorded, Rejection, StoreError,
};
use sqlx::{PgPool, Postgres, Transaction};
use std::fmt;

/// 本人の行と状態を 1 文で読む。行が無ければ本人がいない。
const READ_STATE: &str = "SELECT s.state, s.state_seq FROM principals p \
    LEFT JOIN public.principal_ledger_states s \
    ON sha256(s.principal_id) = sha256(p.principal_id) AND s.principal_id = p.principal_id \
    WHERE p.principal_id = $1";
/// 状態の行が無い本人も行ロックで直列化できるようにする。状態は書かない。
const ENSURE_STATE: &str = "INSERT INTO public.principal_ledger_states (principal_id) VALUES ($1) \
    ON CONFLICT ((sha256(principal_id))) DO NOTHING";
/// 操作者と対象の行を ID の順にロックする。
const LOCK_STATES: &str = "SELECT principal_id, state FROM public.principal_ledger_states \
    WHERE principal_id = ANY($1) ORDER BY principal_id FOR UPDATE";
pub(crate) const PRINCIPAL_EXISTS: &str =
    "SELECT EXISTS (SELECT 1 FROM principals WHERE principal_id = $1)";
/// 状態と版の比較つきの更新。読んでから書かない（AUDB-2）。
const TRANSITION: &str = "UPDATE public.principal_ledger_states SET state = $2, state_seq = $3 \
    WHERE sha256(principal_id) = sha256($1) AND principal_id = $1 \
    AND COALESCE(state, 'active') = ANY($4) AND state_seq IS NOT DISTINCT FROM $5 \
    AND (state_seq IS NULL OR $3::bigint IS NULL OR state_seq < $3)";
const INSERT_RECORD: &str = "INSERT INTO change_records (principal_id, kind) VALUES ($1, $2)";

/// `PrincipalStateStore` の参照実装。DB の誤りコード・文・ID は外へ出さない（AUDB-5・SECR-23）。
pub struct PgPrincipalStateStore {
    pool: PgPool,
}

impl PgPrincipalStateStore {
    /// 業務の DB への接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl fmt::Debug for PgPrincipalStateStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgPrincipalStateStore(..)")
    }
}

/// 1 回の遷移の入力。ID を持つので `Debug` は付けない（SECR-23）。
struct Transition<'a> {
    principal: &'a PrincipalId,
    expected_version: Option<LedgerSeq>,
    acting: &'a ActingSessionCondition,
    record: Option<&'a LedgerRecord>,
    from: &'static [&'static str],
    to: &'static str,
}

/// 保存した状態の名前。値なしは有効。知らない値は `Unknown`。
pub(crate) fn stored_state(name: Option<&str>) -> Result<PrincipalState, StoreError> {
    match name {
        None | Some("active") => Ok(PrincipalState::Active),
        Some("suspended") => Ok(PrincipalState::Suspended),
        Some("deleted") => Ok(PrincipalState::Deleted),
        Some(_) => Err(StoreError::Unknown),
    }
}

/// 本人の状態の行を、無ければ置き、ID の順に `FOR UPDATE` でロックする。返すのは（ID, 状態）。
/// `ids` は整列・重複除去の前でよい。
pub(crate) async fn lock_states(
    tx: &mut Transaction<'_, Postgres>,
    mut ids: Vec<Vec<u8>>,
) -> Result<Vec<(Vec<u8>, Option<String>)>, StoreError> {
    let db = |e| classify_sqlx(&e);
    ids.sort_unstable();
    ids.dedup();
    for id in &ids {
        sqlx::query(ENSURE_STATE)
            .bind(id)
            .execute(&mut **tx)
            .await
            .map_err(db)?;
    }
    sqlx::query_as(LOCK_STATES)
        .bind(&ids)
        .fetch_all(&mut **tx)
        .await
        .map_err(db)
}

/// 変更先が本人の API Key・PAT をまとめて失効させる状態か。
fn revokes_keys(to: &str) -> bool {
    matches!(to, "suspended" | "deleted")
}

/// 記録の種別名。操作の名前の種別 `required` の欠けと未知の種別は `Unknown`（HOST-11・HOST-12）。
fn record_names(
    records: &[ChangeRecord],
    required: ChangeKind,
) -> Result<Vec<&'static str>, StoreError> {
    if !records.iter().any(|r| r.kind() == required) {
        return Err(StoreError::Unknown);
    }
    records
        .iter()
        .map(|r| kind_name(r.kind()).ok_or(StoreError::Unknown))
        .collect()
}

impl PgPrincipalStateStore {
    /// 台帳の ID → 操作中のセッション → 操作者と対象の状態 → 状態と版の更新 → 記録 → 番号、を 1 つの
    /// トランザクションで行う。どれかが不成立なら全部戻る。
    async fn transition(
        &self,
        change: Transition<'_>,
        kinds: &[&'static str],
    ) -> Result<(), StoreError> {
        let db = |e| classify_sqlx(&e);
        let mut tx = self.pool.begin().await.map_err(db)?;
        begin_ledger_backed(&mut tx).await?;
        match change.record {
            Some(record) => check_record_ledgers(&mut tx, [record]).await?,
            // 鍵の失効は台帳の番号でしか書けない（HOST-11）。ID の登録によらず拒む。
            None if revokes_keys(change.to) => {
                return Err(StoreError::Rejected(Rejection::LedgerRecordRequired));
            }
            None => refuse_unrecorded(&mut tx).await?,
        }
        if let Some(record) = change.record {
            mark_applied(&mut tx, record).await?;
        }
        let actor = change.acting.principal().as_bytes();
        let target = change.principal.as_bytes();
        let session = session_id_sha256(change.acting.session());
        require_acting_session(&mut tx, &session, actor, change.acting.at_ms()).await?;

        let states = lock_states(&mut tx, vec![actor.to_vec(), target.to_vec()]).await?;
        let (_, actor_state) = states
            .iter()
            .find(|(id, _)| id.as_slice() == actor)
            .ok_or(StoreError::Unknown)?;
        if stored_state(actor_state.as_deref())? != PrincipalState::Active {
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        }
        let exists: bool = sqlx::query_scalar(PRINCIPAL_EXISTS)
            .bind(target)
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
        if !exists {
            return Err(StoreError::Rejected(Rejection::StateMismatch));
        }
        let updated = sqlx::query(TRANSITION)
            .bind(target)
            .bind(change.to)
            .bind(change.record.map(|r| r.seq().get()))
            .bind(change.from)
            .bind(change.expected_version.map(LedgerSeq::get))
            .execute(&mut *tx)
            .await
            .map_err(db)?
            .rows_affected();
        match updated {
            0 => return Err(StoreError::Rejected(Rejection::StateMismatch)),
            1 => {}
            _ => return Err(StoreError::Unknown),
        }
        for kind in kinds {
            sqlx::query(INSERT_RECORD)
                .bind(target)
                .bind(kind)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
        }
        if let Some(record) = change.record {
            if revokes_keys(change.to) {
                sqlx::query(REVOKE_API_KEYS)
                    .bind(target)
                    .bind(record.seq().get())
                    .execute(&mut *tx)
                    .await
                    .map_err(db)?;
            }
            advance_applied(&mut tx).await?;
        }
        tx.commit().await.map_err(db)
    }
}

impl PrincipalStateStore for PgPrincipalStateStore {
    async fn principal_state(
        &self,
        principal: &PrincipalId,
    ) -> Result<Option<PrincipalStateSnapshot>, StoreError> {
        let row: Option<(Option<String>, Option<i64>)> = sqlx::query_as(READ_STATE)
            .bind(principal.as_bytes())
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| classify_sqlx(&e))?;
        let Some((state, seq)) = row else {
            return Ok(None);
        };
        let version = match seq {
            Some(seq) => Some(LedgerSeq::new(seq).ok_or(StoreError::Unknown)?),
            None => None,
        };
        Ok(Some(PrincipalStateSnapshot::new(
            stored_state(state.as_deref())?,
            version,
        )))
    }

    async fn suspend_principal(
        &self,
        change: Recorded<PrincipalSuspension>,
    ) -> Result<(), StoreError> {
        let (change, records) = change.into_parts();
        let kinds = record_names(&records, ChangeKind::Suspension)?;
        let input = Transition {
            principal: change.principal(),
            expected_version: change.expected_version(),
            acting: change.acting(),
            record: change.ledger_entry(),
            from: &["active"],
            to: "suspended",
        };
        self.transition(input, &kinds).await
    }

    async fn resume_principal(
        &self,
        change: Recorded<PrincipalResumption>,
    ) -> Result<(), StoreError> {
        let (change, records) = change.into_parts();
        let kinds = record_names(&records, ChangeKind::Resumption)?;
        let input = Transition {
            principal: change.principal(),
            expected_version: change.expected_version(),
            acting: change.acting(),
            record: change.ledger_entry(),
            from: &["suspended"],
            to: "active",
        };
        self.transition(input, &kinds).await
    }

    async fn delete_principal(
        &self,
        change: Recorded<PrincipalDeletion>,
    ) -> Result<(), StoreError> {
        let (change, records) = change.into_parts();
        let kinds = record_names(&records, ChangeKind::Deletion)?;
        let input = Transition {
            principal: change.principal(),
            expected_version: change.expected_version(),
            acting: change.acting(),
            record: change.ledger_entry(),
            from: &["active", "suspended"],
            to: "deleted",
        };
        self.transition(input, &kinds).await
    }
}
