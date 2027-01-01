//! コンテナのログから DB が受けた文の行を読む補助（試験専用。TASK-625・TASK-241）。
//! 行の中身は件数にするだけで、出力・誤りに載せない（SECR-23・SECR-24）。
//! 呼び出し側は、ログを有効にする接続で `log_parameter_max_length=0` を組にする。

use sqlx::PgPool;
use std::process::Command;
use std::time::{Duration, Instant};

/// 区切りの目印になる固定の文を流す。
pub async fn marker(pool: &PgPool, sql: &'static str) {
    sqlx::query(sql).execute(pool).await.expect("marker");
}

/// コンテナのログ（標準エラー）から文の行（execute / statement）だけを取る。
pub fn statement_lines(container: &str) -> Vec<String> {
    let out = Command::new("docker")
        .args(["logs", container])
        .output()
        .expect("docker logs");
    // 標準エラーの本文は出さない（SECR-23・SECR-24）。
    assert!(
        out.status.success(),
        "docker logs failed: status={}",
        out.status
    );
    String::from_utf8_lossy(&out.stderr)
        .lines()
        .filter(|l| l.contains("LOG:  execute ") || l.contains("LOG:  statement: "))
        .map(str::to_owned)
        .collect()
}

/// コンテナのログの全体。中身は表示しない（SECR-23）。
pub fn container_log(container: &str) -> String {
    let out = Command::new("docker")
        .args(["logs", container])
        .output()
        .expect("docker logs");
    assert!(out.status.success(), "docker logs failed");
    let mut log = String::from_utf8_lossy(&out.stdout).into_owned();
    log.push_str(&String::from_utf8_lossy(&out.stderr));
    log
}

/// `done` を満たすまで上限付きで待って行を返す（ログは非同期。満たさなければ失敗）。
pub fn wait_for_lines(container: &str, done: impl Fn(&[String]) -> bool) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let lines = statement_lines(container);
        if done(&lines) {
            return lines;
        }
        assert!(Instant::now() < deadline, "log marker not found");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// 2 つの目印の行の間（目印は含まない）の文の数。
pub fn between(lines: &[String], begin: &str, end: &str) -> usize {
    let b = lines
        .iter()
        .position(|l| l.contains(begin))
        .expect("begin marker");
    let e = lines
        .iter()
        .position(|l| l.contains(end))
        .expect("end marker");
    assert!(b < e, "marker order");
    e - b - 1
}
