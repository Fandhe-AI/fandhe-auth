//! 停止と再起動の後の二重の発行の数え（試験専用。TASK-555 7/10・AVLB-33）。
//!
//! 数え方は PoC-10 手順 5 の第 3 実行の読み（Claude の読みで判定ではない）。交換はセッションごとに、
//! 発行の事象・refresh の行・アクセストークンの行を数え、どれかが 2 以上のセッションを二重とする。
//! 回転は系列ごとに事象と refresh の行を数える（交換の数え方からの延長の読み）。回転にアクセストークンの行は無い。
//! 参照実装での結果で、AVLB-33 の確定にも組込み先の合格にも数えない（ACPT-7・CG-2）。
//! 件数だけを返し、値・jti・ハッシュは返さない（SECR-23・AAUD-30）。

use sqlx::PgPool;

/// 準備で入れる refresh の行（記録なし）。系列ごとの行の数から除く。
const PREPARED_ROWS: i64 = 1;

/// 交換: 事象・refresh の行・アクセストークンの行のどれかが 2 以上のセッションの数 `(events, refresh, access)`。
pub async fn exchange_double_sessions(pool: &PgPool) -> (i64, i64, i64) {
    let events = count_double(
        pool,
        concat!(
            "SELECT count(*) FROM (SELECT 1 FROM auth_code_change_records r ",
            "JOIN auth_codes c ON c.code_sha256 = r.code_sha256 WHERE r.kind = 'issuance' ",
            "GROUP BY c.session_id_sha256 HAVING count(*) > 1) d",
        ),
    )
    .await;
    let refresh = count_double(
        pool,
        concat!(
            "SELECT count(*) FROM (SELECT 1 FROM auth_code_issued_tokens i ",
            "JOIN auth_codes c ON c.code_sha256 = i.code_sha256 ",
            "GROUP BY c.session_id_sha256 HAVING count(i.refresh_sha256) > 1) d",
        ),
    )
    .await;
    let access = count_double(
        pool,
        concat!(
            "SELECT count(*) FROM (SELECT 1 FROM auth_code_issued_tokens i ",
            "JOIN auth_codes c ON c.code_sha256 = i.code_sha256 ",
            "GROUP BY c.session_id_sha256 HAVING count(i.access_jti) > 1) d",
        ),
    )
    .await;
    (events, refresh, access)
}

/// 交換: 指定のコードのセッションの `(events, refresh, access)` の件数。
pub async fn exchange_session_counts(pool: &PgPool, code_sha256: &[u8]) -> (i64, i64, i64) {
    let one = |sql: &'static str| async move {
        sqlx::query_scalar::<_, i64>(sql)
            .bind(code_sha256)
            .fetch_one(pool)
            .await
            .expect("session count")
    };
    let events = one(concat!(
        "SELECT count(*) FROM auth_code_change_records r ",
        "JOIN auth_codes c ON c.code_sha256 = r.code_sha256 WHERE r.kind = 'issuance' ",
        "AND c.session_id_sha256 = (SELECT session_id_sha256 FROM auth_codes WHERE code_sha256 = $1)",
    ))
    .await;
    let refresh = one(concat!(
        "SELECT count(i.refresh_sha256) FROM auth_code_issued_tokens i ",
        "JOIN auth_codes c ON c.code_sha256 = i.code_sha256 ",
        "WHERE c.session_id_sha256 = (SELECT session_id_sha256 FROM auth_codes WHERE code_sha256 = $1)",
    ))
    .await;
    let access = one(concat!(
        "SELECT count(i.access_jti) FROM auth_code_issued_tokens i ",
        "JOIN auth_codes c ON c.code_sha256 = i.code_sha256 ",
        "WHERE c.session_id_sha256 = (SELECT session_id_sha256 FROM auth_codes WHERE code_sha256 = $1)",
    ))
    .await;
    (events, refresh, access)
}

/// 回転: 事象が 2 以上の系列の数と、準備の行を除いた refresh の行が 2 以上の系列の数 `(events, refresh)`。
pub async fn rotate_double_lineages(pool: &PgPool) -> (i64, i64) {
    let events = count_double(
        pool,
        concat!(
            "SELECT count(*) FROM (SELECT 1 FROM refresh_change_records ",
            "WHERE kind = 'issuance' GROUP BY lineage_id HAVING count(*) > 1) d",
        ),
    )
    .await;
    let refresh: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM (SELECT 1 FROM refresh_tokens ",
        "GROUP BY lineage_id HAVING count(*) - $1 > 1) d",
    ))
    .bind(PREPARED_ROWS)
    .fetch_one(pool)
    .await
    .expect("double refresh lineages");
    (events, refresh)
}

/// 回転: 指定の refresh の系列の `(events, 準備を除いた refresh の行)` の件数。
pub async fn rotate_lineage_counts(pool: &PgPool, refresh_sha256: &[u8]) -> (i64, i64) {
    let events: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM refresh_change_records WHERE kind = 'issuance' AND lineage_id = ",
        "(SELECT lineage_id FROM refresh_tokens WHERE refresh_sha256 = $1)",
    ))
    .bind(refresh_sha256)
    .fetch_one(pool)
    .await
    .expect("lineage events");
    let rows: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) - $2 FROM refresh_tokens WHERE lineage_id = ",
        "(SELECT lineage_id FROM refresh_tokens WHERE refresh_sha256 = $1)",
    ))
    .bind(refresh_sha256)
    .bind(PREPARED_ROWS)
    .fetch_one(pool)
    .await
    .expect("lineage rows");
    (events, rows)
}

async fn count_double(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .expect("double count")
}
