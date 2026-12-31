//! 墓標の台帳の `TombstoneLedger` の PostgreSQL 参照実装（TASK-616 4/8。AUDB-68）。試験専用で、本番の保存先ではない。
//!
//! 番号は専用の関数の 1 文で採番して追記し、重複は一意制約でも拒む（`D-2026-12-24-1` の (3)(f)）。
//! 次は型でも DDL でも縛れない構成側（組込み先）の義務:
//!
//! - 台帳のプールは業務の DB と別に渡す。別インスタンスにし、1 台止まっても書き込みが続く同期の複製にする。
//! - 追記の接続で `synchronous_commit` を下げない（下げると commit が同期の複製を待たないことがある）。
//! - 表と関数の所有者は、ログインできない非 superuser のロールにする。
//! - 追記の主体には、関数の実行と、記録の表と ID の表（`tombstone_ledger_identity`）の読み取りだけを許す。
//!   表の更新・挿入・削除は許さない。
//!
//! 合格は組込み先の合格に数えず、AUDB-68・ORST-3 の確定にならない（ACPT-7）。名前は仮称で人の確認待ち。

use std::fmt;
use std::num::NonZeroU32;

use fandhe_auth_core::db_contract::{
    CredentialId, LedgerActor, LedgerChange, LedgerEntryKind, LedgerHead, LedgerId,
    LedgerOperatorId, LedgerPage, LedgerReceipt, LedgerRecord, LedgerSeq, LedgerTarget,
    LedgerWriterId, NewLedgerEntry, PrincipalId, SigningKeyId, StoreError, TombstoneLedger,
};
use fandhe_auth_core::external_login::ConnectionId;
use ring::rand::{SecureRandom, SystemRandom};
use sqlx::PgPool;

/// 採番の行（1 行だけ）。初期値の投入は適用し直しても番号を戻さない。
pub(crate) const COUNTER_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS public.tombstone_ledger_counter (\
    ledger_id smallint PRIMARY KEY CHECK (ledger_id = 1), \
    last_seq bigint NOT NULL CHECK (last_seq >= 0)); \
    INSERT INTO public.tombstone_ledger_counter (ledger_id, last_seq) VALUES (1, 0) \
    ON CONFLICT (ledger_id) DO NOTHING";

/// 追記だけの記録。actor と書き手は、契約を通らずに足された行も読めるよう NULL を許す（ORST-13）。
/// 種類の値の一覧は制約にせず、知らない値は読む側が拒む。
pub(crate) const RECORDS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS public.tombstone_ledger_records (\
    seq bigint NOT NULL CHECK (seq >= 1), \
    kind text NOT NULL, \
    target_kind text NOT NULL, \
    target_id bytea CHECK (octet_length(target_id) > 0), \
    actor_kind text, \
    actor_id bytea, \
    at_ms bigint NOT NULL, \
    writer bytea CHECK (octet_length(writer) = 16), \
    CONSTRAINT tombstone_ledger_records_seq_key UNIQUE (seq), \
    CONSTRAINT tombstone_ledger_records_target_check \
    CHECK ((target_kind = 'none') = (target_id IS NULL)), \
    CONSTRAINT tombstone_ledger_records_mark_check \
    CHECK ((kind = 'mark') = (target_kind = 'none')))";

/// 台帳の ID の 1 行（#8234。名前は仮称）。台帳を作るときに 1 回だけ入れ、書き換えない。
pub(crate) const IDENTITY_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS public.tombstone_ledger_identity (\
    identity_row smallint PRIMARY KEY CHECK (identity_row = 1), \
    id bytea NOT NULL CHECK (octet_length(id) = 16))";

/// 適用し直しても、入っている ID を変えない。
const INSERT_IDENTITY: &str = "INSERT INTO public.tombstone_ledger_identity (identity_row, id) \
    VALUES (1, $1) ON CONFLICT (identity_row) DO NOTHING";

/// 採番と追記の 1 文を持つ専用の関数。定義した主体の権限で動くので、呼ぶ側は表を直接書けなくてよい。
/// 採番の行のロックは commit まで続くため、commit の順と番号の順がそろう。
/// 作成と `PUBLIC` からの取り消しは同じ定数で流し、実行できる隙間を作らない（AUDB-80）。
pub(crate) const APPEND_SCHEMA: &str = "CREATE OR REPLACE FUNCTION public.append_tombstone_ledger(\
    text, text, bytea, text, bytea, bigint, bytea) RETURNS TABLE (seq bigint, ledger bytea) \
    LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ \
    WITH i AS (\
        SELECT id FROM public.tombstone_ledger_identity WHERE identity_row = 1), \
    n AS (\
        UPDATE public.tombstone_ledger_counter SET last_seq = last_seq + 1 \
        WHERE ledger_id = 1 AND last_seq < 9223372036854775807 AND EXISTS (SELECT 1 FROM i) \
        RETURNING last_seq), \
    r AS (\
        INSERT INTO public.tombstone_ledger_records \
        (seq, kind, target_kind, target_id, actor_kind, actor_id, at_ms, writer) \
        SELECT last_seq, $1, $2, $3, $4, $5, $6, $7 FROM n \
        RETURNING seq) \
    SELECT r.seq, i.id FROM r, i $$; \
    REVOKE EXECUTE ON FUNCTION public.append_tombstone_ledger(\
    text, text, bytea, text, bytea, bigint, bytea) FROM PUBLIC";

/// 番号と台帳の ID を、追記と同じ 1 文で返す。ID の行が無ければ何も足さず、行が返らない。
const APPEND: &str =
    "SELECT seq, ledger FROM public.append_tombstone_ledger($1, $2, $3, $4, $5, $6, $7)";

/// ID と最後の番号を 1 文で読む。ID の行が無ければ行が返らない。
const HEAD: &str = "SELECT i.id, (SELECT max(seq) FROM public.tombstone_ledger_records) \
    FROM public.tombstone_ledger_identity i WHERE i.identity_row = 1";

/// ID と記録を 1 文で読む。記録が無くても ID の 1 行（記録の列は NULL）が返る。
const READ_AFTER: &str = "SELECT i.id, r.seq, r.kind, r.target_kind, r.target_id, r.actor_kind, \
    r.actor_id, r.at_ms, r.writer FROM public.tombstone_ledger_identity i LEFT JOIN (\
    SELECT seq, kind, target_kind, target_id, actor_kind, actor_id, at_ms, writer \
    FROM public.tombstone_ledger_records WHERE seq > $1 ORDER BY seq LIMIT $2) r ON true \
    WHERE i.identity_row = 1 ORDER BY r.seq";

/// 表と専用の関数を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
/// ID の行が無ければ新しい ID を入れる。ID の行を失った台帳に流すと、別の台帳になる。
pub async fn install_tombstone_ledger_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    // 複数の文を持つ定数があるので `raw_sql` で流す。
    sqlx::raw_sql(COUNTER_SCHEMA).execute(pool).await?;
    sqlx::raw_sql(RECORDS_SCHEMA).execute(pool).await?;
    // 追記の関数は ID の表を読むので、表を先に作る。
    sqlx::raw_sql(IDENTITY_SCHEMA).execute(pool).await?;
    sqlx::raw_sql(APPEND_SCHEMA).execute(pool).await?;
    let mut id = [0; 16];
    SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| sqlx::Error::Protocol("random source failed".to_owned()))?;
    let insert = sqlx::query(INSERT_IDENTITY).bind(id.to_vec());
    insert.execute(pool).await.map(|_| ())
}

/// `READ_AFTER` の列の順の組。先頭が台帳の ID で、記録の列は記録が無ければ全部 NULL。
type Columns = (
    Vec<u8>,
    Option<i64>,
    Option<String>,
    Option<String>,
    Option<Vec<u8>>,
    Option<String>,
    Option<Vec<u8>>,
    Option<i64>,
    Option<Vec<u8>>,
);

fn ledger_id(bytes: Vec<u8>) -> Result<LedgerId, StoreError> {
    let bytes = <[u8; 16]>::try_from(bytes).map_err(|_| StoreError::Unknown)?;
    Ok(LedgerId::new(bytes))
}

/// 1 行分の値。
struct Row {
    seq: i64,
    kind: String,
    target_kind: String,
    target_id: Option<Vec<u8>>,
    actor_kind: Option<String>,
    actor_id: Option<Vec<u8>>,
    at_ms: i64,
    writer: Option<Vec<u8>>,
}

impl Row {
    /// 記録の列が全部 NULL なら `None`。一部だけ欠けた行は誤り。
    fn from_columns(c: Columns) -> Result<Option<Self>, StoreError> {
        let (_, seq, kind, target_kind, target_id, actor_kind, actor_id, at_ms, writer) = c;
        match (seq, kind, target_kind, at_ms) {
            (None, None, None, None) => Ok(None),
            (Some(seq), Some(kind), Some(target_kind), Some(at_ms)) => Ok(Some(Self {
                seq,
                kind,
                target_kind,
                target_id,
                actor_kind,
                actor_id,
                at_ms,
                writer,
            })),
            _ => Err(StoreError::Unknown),
        }
    }
}

fn kind_text(kind: LedgerEntryKind) -> Result<&'static str, StoreError> {
    use LedgerEntryKind as K;
    Ok(match kind {
        K::CredentialRemoval => "credential_removal",
        K::RecoveryCredentialRemoval => "recovery_credential_removal",
        K::PrincipalSuspension => "principal_suspension",
        K::PrincipalReactivation => "principal_reactivation",
        K::PrincipalDeletion => "principal_deletion",
        K::SigningKeyRetirement => "signing_key_retirement",
        K::PrincipalApiKeysRevocation => "principal_api_keys_revocation",
        K::ContactChange => "contact_change",
        K::ConnectionDisable => "connection_disable",
        K::ConnectionReenable => "connection_reenable",
        K::Mark => "mark",
        // 構築子の無い種類（TODO(#1583)）と、後から足される種類は保存しない。
        _ => return Err(StoreError::Unknown),
    })
}

/// 対象の種別と ID の列。対象なし（印）だけが ID を持たない。
fn target_columns(target: &LedgerTarget) -> Result<(&'static str, Option<Vec<u8>>), StoreError> {
    let (kind, id): (_, &[u8]) = match target {
        LedgerTarget::Principal(id) => ("principal", id.as_bytes()),
        LedgerTarget::Credential(id) => ("credential", id.as_bytes()),
        LedgerTarget::SigningKey(id) => ("signing_key", id.as_str().as_bytes()),
        LedgerTarget::Connection(id) => ("connection", id.as_str().as_bytes()),
        LedgerTarget::NoTarget => return Ok(("none", None)),
        _ => return Err(StoreError::Unknown),
    };
    Ok((kind, Some(id.to_vec())))
}

fn actor_columns(actor: &LedgerActor) -> Result<(&'static str, Option<Vec<u8>>), StoreError> {
    Ok(match actor {
        LedgerActor::Principal(id) => ("principal", Some(id.as_bytes().to_vec())),
        LedgerActor::Operator(id) => ("operator", Some(id.as_bytes().to_vec())),
        LedgerActor::AutomaticMark => ("automatic_mark", None),
        LedgerActor::AutomaticRecord => ("automatic_record", None),
        _ => return Err(StoreError::Unknown),
    })
}

/// 保存した種類と対象から、core の構築子で変更を組み立てる。組の食い違いは拒む。
fn change_from(kind: &str, target_kind: &str, id: Option<Vec<u8>>) -> Option<LedgerChange> {
    type C = LedgerChange;
    let Some(id) = id else {
        return (kind == "mark" && target_kind == "none").then(C::automatic_mark);
    };
    let principal = |id| PrincipalId::new(id);
    let credential = |id| CredentialId::new(id);
    let connection = |id| ConnectionId::new(String::from_utf8(id).ok()?).ok();
    match (kind, target_kind) {
        ("credential_removal", "credential") => credential(id).map(C::credential_removal),
        ("recovery_credential_removal", "credential") => {
            credential(id).map(C::recovery_credential_removal)
        }
        ("principal_suspension", "principal") => principal(id).map(C::principal_suspension),
        ("principal_reactivation", "principal") => principal(id).map(C::principal_reactivation),
        ("principal_deletion", "principal") => principal(id).map(C::principal_deletion),
        ("principal_api_keys_revocation", "principal") => {
            principal(id).map(C::principal_api_keys_revocation)
        }
        ("contact_change", "principal") => principal(id).map(C::contact_change),
        ("signing_key_retirement", "signing_key") => {
            SigningKeyId::new(String::from_utf8(id).ok()?).map(C::signing_key_retirement)
        }
        ("connection_disable", "connection") => connection(id).map(C::connection_disable),
        ("connection_reenable", "connection") => connection(id).map(C::connection_reenable),
        _ => None,
    }
}

/// 両方 NULL は actor なし。知らない種別や ID との食い違いは拒み、人の actor に写さない（ORST-13）。
fn actor_from(kind: Option<&str>, id: Option<Vec<u8>>) -> Result<Option<LedgerActor>, StoreError> {
    let actor = match (kind, id) {
        (None, None) => return Ok(None),
        (Some("principal"), Some(id)) => PrincipalId::new(id).map(LedgerActor::Principal),
        (Some("operator"), Some(id)) => LedgerOperatorId::new(id).map(LedgerActor::Operator),
        (Some("automatic_mark"), None) => Some(LedgerActor::AutomaticMark),
        (Some("automatic_record"), None) => Some(LedgerActor::AutomaticRecord),
        _ => None,
    };
    actor.map(Some).ok_or(StoreError::Unknown)
}

/// 読めない行は落とさず誤りにする。
fn record_from(ledger: LedgerId, row: Row) -> Result<LedgerRecord, StoreError> {
    let seq = LedgerSeq::new(row.seq).ok_or(StoreError::Unknown)?;
    let change = change_from(&row.kind, &row.target_kind, row.target_id);
    let change = change.ok_or(StoreError::Unknown)?;
    let actor = actor_from(row.actor_kind.as_deref(), row.actor_id)?;
    let writer = match row.writer {
        Some(bytes) => {
            let bytes = <[u8; 16]>::try_from(bytes).map_err(|_| StoreError::Unknown)?;
            Some(LedgerWriterId::new(bytes))
        }
        None => None,
    };
    Ok(LedgerRecord::new(
        ledger, seq, change, actor, row.at_ms, writer,
    ))
}

/// 関数が返した番号と台帳の ID。行が無いのは採番できていない（上限か、採番の行・ID の行の欠け）ので成功にしない。
fn appended(row: Option<(i64, Vec<u8>)>) -> Result<LedgerReceipt, StoreError> {
    let (seq, id) = row.ok_or(StoreError::Unknown)?;
    let seq = LedgerSeq::new(seq).ok_or(StoreError::Unknown)?;
    Ok(LedgerReceipt::new(ledger_id(id)?, seq))
}

/// 番号の一意制約の違反は採番の行が壊れた兆候で契約の結果ではないので、`Unknown` に倒す（AUDB-28）。
fn classify(code: Option<&str>) -> StoreError {
    match code {
        Some("40001" | "40P01") => StoreError::Retryable,
        _ => StoreError::Unknown,
    }
}

fn classify_sqlx(e: &sqlx::Error) -> StoreError {
    match e {
        sqlx::Error::PoolTimedOut => StoreError::Retryable,
        sqlx::Error::Database(db) => classify(db.code().as_deref()),
        _ => StoreError::Unknown,
    }
}

/// `TombstoneLedger` の参照実装。DB の誤りコード・文・ID は外へ出さない（AUDB-5・SECR-23）。
pub struct PgTombstoneLedger {
    pool: PgPool,
}

impl PgTombstoneLedger {
    /// 台帳の保存先への接続プールから作る。業務の DB のプールと分けるのは呼び出し元の義務。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl fmt::Debug for PgTombstoneLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgTombstoneLedger(..)")
    }
}

impl TombstoneLedger for PgTombstoneLedger {
    /// 自動 commit の 1 文で送り、応答を最後まで読んでから成功にする。中で再試行しない。
    async fn append_ledger_entry(
        &self,
        entry: &NewLedgerEntry,
    ) -> Result<LedgerReceipt, StoreError> {
        let kind = kind_text(entry.kind())?;
        let (target_kind, target_id) = target_columns(entry.target())?;
        let (actor_kind, actor_id) = actor_columns(entry.actor())?;
        let row: Option<(i64, Vec<u8>)> = sqlx::query_as(APPEND)
            .bind(kind)
            .bind(target_kind)
            .bind(target_id)
            .bind(actor_kind)
            .bind(actor_id)
            .bind(entry.at_ms())
            .bind(entry.writer().to_bytes().to_vec())
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| classify_sqlx(&e))?;
        appended(row)
    }

    async fn ledger_head(&self) -> Result<LedgerHead, StoreError> {
        let (id, max): (Vec<u8>, Option<i64>) = sqlx::query_as(HEAD)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| classify_sqlx(&e))?;
        let max = max.map(|v| LedgerSeq::new(v).ok_or(StoreError::Unknown));
        Ok(LedgerHead::new(ledger_id(id)?, max.transpose()?))
    }

    async fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<LedgerPage, StoreError> {
        let rows: Vec<Columns> = sqlx::query_as(READ_AFTER)
            .bind(after.map_or(0, LedgerSeq::get))
            .bind(i64::from(limit.get()))
            .fetch_all(&self.pool)
            .await
            .map_err(|e| classify_sqlx(&e))?;
        // 行が無いのは ID の行の欠け。空の台帳と読まない。
        let id = ledger_id(rows.first().ok_or(StoreError::Unknown)?.0.clone())?;
        let mut records = Vec::with_capacity(rows.len());
        for columns in rows {
            if let Some(row) = Row::from_columns(columns)? {
                records.push(record_from(id, row)?);
            }
        }
        Ok(LedgerPage::new(id, records))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal() -> PrincipalId {
        PrincipalId::new(vec![1; 16]).expect("principal")
    }

    fn operator() -> LedgerActor {
        LedgerActor::Operator(LedgerOperatorId::new(vec![2; 16]).expect("operator"))
    }

    fn row() -> Row {
        Row {
            seq: 1,
            kind: "principal_deletion".to_owned(),
            target_kind: "principal".to_owned(),
            target_id: Some(vec![1; 16]),
            actor_kind: Some("principal".to_owned()),
            actor_id: Some(vec![1; 16]),
            at_ms: 7,
            writer: Some(vec![3; 16]),
        }
    }

    #[test]
    fn every_buildable_state_change_round_trips_with_human_actors() {
        type C = LedgerChange;
        let c = CredentialId::new(vec![4; 16]).expect("credential");
        let k = SigningKeyId::new("k1".to_owned()).expect("key");
        let n = ConnectionId::new("c1").expect("connection");
        let changes = [
            C::credential_removal(c.clone()),
            C::recovery_credential_removal(c),
            C::principal_suspension(principal()),
            C::principal_reactivation(principal()),
            C::principal_deletion(principal()),
            C::principal_api_keys_revocation(principal()),
            C::contact_change(principal()),
            C::signing_key_retirement(k),
            C::connection_disable(n.clone()),
            C::connection_reenable(n),
        ];
        let writer = LedgerWriterId::new([3; 16]);
        for actor in [LedgerActor::Principal(principal()), operator()] {
            for change in &changes {
                let entry =
                    NewLedgerEntry::new(change.clone(), actor.clone(), 7, writer).expect("entry");
                let (target_kind, target_id) = target_columns(entry.target()).expect("target");
                let (actor_kind, actor_id) = actor_columns(entry.actor()).expect("actor");
                let record = record_from(
                    lid(),
                    Row {
                        seq: 5,
                        kind: kind_text(entry.kind()).expect("kind").to_owned(),
                        target_kind: target_kind.to_owned(),
                        target_id,
                        actor_kind: Some(actor_kind.to_owned()),
                        actor_id,
                        at_ms: entry.at_ms(),
                        writer: Some(entry.writer().to_bytes().to_vec()),
                    },
                )
                .expect("record");
                let want = LedgerRecord::new(
                    lid(),
                    LedgerSeq::new(5).expect("seq"),
                    change.clone(),
                    Some(actor.clone()),
                    7,
                    Some(writer),
                );
                assert_eq!(record, want);
            }
        }
    }

    fn lid() -> LedgerId {
        LedgerId::new([1; 16])
    }

    #[test]
    fn audb70_mark_round_trips_without_a_target() {
        let mark = LedgerChange::automatic_mark();
        let (target_kind, target_id) = target_columns(mark.target()).expect("target");
        assert_eq!((target_kind, &target_id), ("none", &None));
        let record = record_from(
            lid(),
            Row {
                kind: kind_text(mark.kind()).expect("kind").to_owned(),
                target_kind: target_kind.to_owned(),
                target_id,
                actor_kind: Some("automatic_mark".to_owned()),
                actor_id: None,
                ..row()
            },
        )
        .expect("record");
        assert_eq!(record.kind(), LedgerEntryKind::Mark);
        assert_eq!(record.target(), &LedgerTarget::NoTarget);
        assert_eq!(record.actor(), Some(&LedgerActor::AutomaticMark));
    }

    #[test]
    fn missing_and_automatic_actors_are_not_turned_into_people() {
        for (kind, want) in [
            (None, None),
            (Some("automatic_mark"), Some(LedgerActor::AutomaticMark)),
            (Some("automatic_record"), Some(LedgerActor::AutomaticRecord)),
        ] {
            let record = record_from(
                lid(),
                Row {
                    actor_kind: kind.map(str::to_owned),
                    actor_id: None,
                    writer: None,
                    ..row()
                },
            )
            .expect("record");
            assert_eq!(record.actor(), want.as_ref());
            assert_eq!(record.writer(), None);
        }
    }

    #[test]
    fn unreadable_rows_are_errors() {
        assert!(record_from(lid(), row()).is_ok());
        let text = |s: &str| s.to_owned();
        let cases = [
            Row { seq: 0, ..row() },
            Row {
                kind: text("other"),
                ..row()
            },
            Row {
                kind: text("api_key_revocation"),
                ..row()
            },
            Row {
                target_kind: text("credential"),
                ..row()
            },
            Row {
                target_kind: text("other"),
                ..row()
            },
            Row {
                target_id: Some(Vec::new()),
                ..row()
            },
            // 対象の無い形は、印と `none` の組だけ。
            Row {
                target_id: None,
                ..row()
            },
            Row {
                kind: text("mark"),
                target_kind: text("none"),
                ..row()
            },
            Row {
                kind: text("mark"),
                ..row()
            },
            Row {
                target_kind: text("none"),
                target_id: None,
                ..row()
            },
            Row {
                actor_kind: Some(text("other")),
                ..row()
            },
            Row {
                actor_kind: None,
                ..row()
            },
            Row {
                actor_id: None,
                ..row()
            },
            Row {
                actor_id: Some(Vec::new()),
                ..row()
            },
            Row {
                actor_kind: Some(text("automatic_mark")),
                ..row()
            },
            Row {
                writer: Some(vec![3; 15]),
                ..row()
            },
            Row {
                kind: text("signing_key_retirement"),
                target_kind: text("signing_key"),
                target_id: Some(vec![0xff]),
                ..row()
            },
            Row {
                kind: text("connection_disable"),
                target_kind: text("connection"),
                target_id: Some(vec![0xff]),
                ..row()
            },
        ];
        for (i, case) in cases.into_iter().enumerate() {
            assert_eq!(
                record_from(lid(), case),
                Err(StoreError::Unknown),
                "case {i}"
            );
        }
    }

    #[test]
    fn errors_are_never_success_or_contract_rejection() {
        for code in ["40001", "40P01"] {
            assert_eq!(classify(Some(code)), StoreError::Retryable);
        }
        // 23505 は番号の一意制約の違反。
        for code in [Some("23505"), Some("42501"), Some("08006"), None] {
            assert_eq!(classify(code), StoreError::Unknown);
        }
        assert_eq!(
            classify_sqlx(&sqlx::Error::PoolTimedOut),
            StoreError::Retryable
        );
        assert_eq!(classify_sqlx(&sqlx::Error::PoolClosed), StoreError::Unknown);
        let id = || vec![1; 16];
        for row in [None, Some((0, id())), Some((1, vec![1; 15]))] {
            assert_eq!(appended(row), Err(StoreError::Unknown));
        }
        let receipt = appended(Some((1, id()))).expect("receipt");
        assert_eq!((receipt.ledger(), receipt.seq().get()), (lid(), 1));
    }

    #[test]
    fn append_is_one_conditional_statement_in_a_pinned_function() {
        let body = APPEND_SCHEMA.split("$$").nth(1).expect("body");
        assert!(!body.contains(';'));
        assert!(body.contains("SET last_seq = last_seq + 1"));
        assert!(body.contains("last_seq < 9223372036854775807"));
        assert!(!body.contains("max("));
        assert!(APPEND_SCHEMA.contains("SECURITY DEFINER SET search_path = pg_catalog, pg_temp"));
    }

    #[test]
    fn records_are_append_only() {
        for sql in [
            COUNTER_SCHEMA,
            RECORDS_SCHEMA,
            APPEND_SCHEMA,
            APPEND,
            HEAD,
            READ_AFTER,
            IDENTITY_SCHEMA,
            INSERT_IDENTITY,
        ] {
            assert!(!sql.contains("DELETE"));
            assert!(!sql.contains("UPDATE public.tombstone_ledger_records"));
            assert!(!sql.contains("UPDATE public.tombstone_ledger_identity"));
            assert!(!sql.contains("DO UPDATE"));
        }
    }

    #[tokio::test]
    async fn debug_hides_the_pool() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy_with(sqlx::postgres::PgConnectOptions::new());
        let shown = format!("{:?}", PgTombstoneLedger::new(pool));
        assert_eq!(shown, "PgTombstoneLedger(..)");
    }
}
