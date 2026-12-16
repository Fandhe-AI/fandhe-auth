//! 発行物の行と発行の記録が同じトランザクションで書かれたかの読み返し（試験専用。AAUD-9・AUDB-52・HOST-11）。
//!
//! 行を書いたトランザクションの `xmin` で対応づける。件数だけを返し、値・jti・ハッシュは返さない（SECR-23・AAUD-30）。
//! `xmin` は行を UPDATE すると変わるので、再提示の失効や回転で消費した後の行には使えない。
//! 参照実装の観測用の表に依る補助で、組込み先の合格に数えない（ACPT-7）。

use sqlx::PgPool;

/// 認可コードの発行物の行のうち、同じトランザクションの `issuance` の記録が無いものの件数。
pub async fn auth_code_unrecorded_issues(pool: &PgPool) -> i64 {
    sqlx::query_scalar(concat!(
        "SELECT count(*) FROM auth_code_issued_tokens i WHERE NOT EXISTS ( ",
        "SELECT 1 FROM auth_code_change_records r WHERE r.code_sha256 = i.code_sha256 ",
        "AND r.kind = 'issuance' AND r.xmin = i.xmin)",
    ))
    .fetch_one(pool)
    .await
    .expect("unrecorded issues")
}

/// `issuance` の記録があるのに発行物の行が無いものの件数。
pub async fn auth_code_records_without_issue(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        concat!(
"SELECT count(*) FROM auth_code_change_records r WHERE r.kind = 'issuance' AND NOT EXISTS (",
"SELECT 1 FROM auth_code_issued_tokens i WHERE i.code_sha256 = r.code_sha256)",
),
    )
    .fetch_one(pool)
    .await
    .expect("records without issue")
}

/// 消費の行・発行物の行・発行の記録が、全て同じトランザクションのコードの件数。
pub async fn auth_code_same_tx_triples(pool: &PgPool) -> i64 {
    sqlx::query_scalar(concat!(
        "SELECT count(*) FROM auth_codes c ",
        "JOIN auth_code_issued_tokens i ON i.code_sha256 = c.code_sha256 AND i.xmin = c.xmin ",
        "JOIN auth_code_change_records r ON r.code_sha256 = c.code_sha256 ",
        "AND r.kind = 'issuance' AND r.xmin = c.xmin",
    ))
    .fetch_one(pool)
    .await
    .expect("same tx triples")
}

/// 系列の未消費の先頭（最後に発行した refresh）の行と同じトランザクションの `issuance` の記録の件数。
/// 先頭は消費されるまで UPDATE されないので `xmin` で比べられる。
pub async fn refresh_tip_same_tx_records(pool: &PgPool) -> i64 {
    sqlx::query_scalar(concat!(
        "SELECT count(*) FROM refresh_tokens t JOIN refresh_change_records r ",
        "ON r.lineage_id = t.lineage_id AND r.kind = 'issuance' AND r.xmin = t.xmin ",
        "WHERE t.consumed_at_ms IS NULL",
    ))
    .fetch_one(pool)
    .await
    .expect("tip records")
}

/// 未消費の先頭の行の件数。
pub async fn refresh_tip_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM refresh_tokens WHERE consumed_at_ms IS NULL")
        .fetch_one(pool)
        .await
        .expect("tip count")
}

/// 系列ごとの `issuance` の記録の件数の合計と、refresh の行の件数の合計（準備の行を含む）。
pub async fn refresh_rows_and_issuance_records(pool: &PgPool) -> (i64, i64) {
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM refresh_tokens")
        .fetch_one(pool)
        .await
        .expect("rows");
    let recs: i64 =
        sqlx::query_scalar("SELECT count(*) FROM refresh_change_records WHERE kind = 'issuance'")
            .fetch_one(pool)
            .await
            .expect("records");
    (rows, recs)
}

/// 指定の `next` の refresh の行があり、同じ系列・同じトランザクションの `issuance` の記録がちょうど 1 件あるなら true。
/// 行が無いときも true（確かめる対象が無い）。行があって記録が 1 件でないときだけ false。
pub async fn refresh_row_has_one_same_tx_record(pool: &PgPool, refresh_sha256: &[u8]) -> bool {
    sqlx::query_scalar(concat!(
        "SELECT NOT EXISTS (SELECT 1 FROM refresh_tokens t WHERE t.refresh_sha256 = $1) OR ",
        "(SELECT count(*) FROM refresh_tokens t JOIN refresh_change_records r ",
        "ON r.lineage_id = t.lineage_id AND r.kind = 'issuance' AND r.xmin = t.xmin ",
        "WHERE t.refresh_sha256 = $1) = 1",
    ))
    .bind(refresh_sha256)
    .fetch_one(pool)
    .await
    .expect("token record")
}
