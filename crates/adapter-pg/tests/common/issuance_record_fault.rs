//! 発行の記録の書き込みに失敗を注入する試験の DDL（試験専用。TASK-480 2/6・TASK-483 4/6。AAUD-9）。
//! 注入は試験の trigger だけで、本番の経路に切り替えの口を作らない（DPOL-30〜32）。

use sqlx::PgPool;

const FAULT_TABLE: &str =
    "CREATE TABLE IF NOT EXISTS token_record_fault_points (point text PRIMARY KEY)";
const FAULT_FUNCTION: &str = "CREATE OR REPLACE FUNCTION token_record_fault() RETURNS trigger \
    LANGUAGE plpgsql AS $f$ BEGIN \
    IF EXISTS (SELECT 1 FROM token_record_fault_points WHERE point = TG_ARGV[0]) THEN \
        RAISE EXCEPTION 'injected' USING ERRCODE = 'P0001'; \
    END IF; RETURN NEW; END $f$";
/// 発行の記録の INSERT の前と後。発行の記録だけに当てる。
const FAULT_TRIGGERS: [&str; 4] = [
    "CREATE TRIGGER code_record_before BEFORE INSERT ON auth_code_change_records FOR EACH ROW WHEN (NEW.kind = 'issuance') EXECUTE FUNCTION token_record_fault('code_record_before')",
    "CREATE TRIGGER code_record_after AFTER INSERT ON auth_code_change_records FOR EACH ROW WHEN (NEW.kind = 'issuance') EXECUTE FUNCTION token_record_fault('code_record_after')",
    "CREATE TRIGGER refresh_record_before BEFORE INSERT ON refresh_change_records FOR EACH ROW WHEN (NEW.kind = 'issuance') EXECUTE FUNCTION token_record_fault('refresh_record_before')",
    "CREATE TRIGGER refresh_record_after AFTER INSERT ON refresh_change_records FOR EACH ROW WHEN (NEW.kind = 'issuance') EXECUTE FUNCTION token_record_fault('refresh_record_after')",
];
pub const CODE_POINTS: [&str; 2] = ["code_record_before", "code_record_after"];
pub const REFRESH_POINTS: [&str; 2] = ["refresh_record_before", "refresh_record_after"];

/// 注入の表・関数・trigger を入れる。点は `set_fault` で有効にするまで働かない。
pub async fn install_record_faults(pool: &PgPool) {
    sqlx::query(FAULT_TABLE)
        .execute(pool)
        .await
        .expect("fault table");
    sqlx::query(FAULT_FUNCTION)
        .execute(pool)
        .await
        .expect("fault fn");
    for ddl in FAULT_TRIGGERS {
        sqlx::query(ddl).execute(pool).await.expect("fault trigger");
    }
}

pub async fn set_fault(pool: &PgPool, point: &str, on: bool) {
    let sql = if on {
        "INSERT INTO token_record_fault_points (point) VALUES ($1) ON CONFLICT DO NOTHING"
    } else {
        "DELETE FROM token_record_fault_points WHERE point = $1"
    };
    sqlx::query(sql)
        .bind(point)
        .execute(pool)
        .await
        .expect("set fault");
}
