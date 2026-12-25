//! 認証 DB の論理バックアップとリストアの口（TASK-510 5/8。SECR-6・SECR-24。試験専用）。
//!
//! どのコマンドもコンテナの中で流し、バックアップはメモリのバイト列だけで扱う（ホストのファイルに書かない）。
//! 復元は認証 DB を捨てる操作なので、読み取りだけの [`super::DumpHandle`] と型を分ける。
//! 接続先と DB 名は固定で、引数で受けない。
//! パスワードは扱わない。コンテナ内の unix socket の `trust`（`dev/postgres/initdb/tls.sh` の管理用の設定）で接続し、
//! TCP・TLS は通らない（SECR-6・SECR-16）。
//! 名前と置き場は仮称で、人の確認待ち（LIB-15）。

use std::fmt;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use super::{
    Database, DatabaseEndpoint, DumpError, EndpointHandle, PASSWORD_ENV, PORT_ENV, has_dump_end,
    has_dump_mark,
};

/// `pg_dump --format=custom` の出力の先頭。
const ARCHIVE_MARK: &[u8] = b"PGDMP";
/// 固定の SQL と接続の文字列が指す DB 名。
const DBNAME: &str = "postgres";
/// compose の必須の補間を満たすだけの値。`exec` はコンテナを作り直さないので使われない。
const UNUSED_PASSWORD: &str = "unused";

const BACKUP_ARGS: &[&str] = &[
    "pg_dump",
    "--format=custom",
    "--encoding=UTF8",
    "--no-password",
    "--dbname=host=/var/run/postgresql port=5432 user=postgres dbname=postgres",
];
const TEXT_ARGS: &[&str] = &["pg_restore", "--format=custom", "--file=-"];
/// `FORCE` は付けない。接続が残っていれば失敗にし、閉じ忘れを隠さない。
const RECREATE_ARGS: &[&str] = &[
    "psql",
    "host=/var/run/postgresql port=5432 user=postgres dbname=template1",
    "--no-password",
    "-v",
    "ON_ERROR_STOP=1",
    "-q",
    "-c",
    "DROP DATABASE postgres",
    "-c",
    "CREATE DATABASE postgres TEMPLATE template0",
];
/// 所有者と権限は落とさない（戻した後の権限を元と同じにする）。
const RESTORE_ARGS: &[&str] = &[
    "pg_restore",
    "--format=custom",
    "--exit-on-error",
    "--single-transaction",
    "--no-password",
    "--dbname=host=/var/run/postgresql port=5432 user=postgres dbname=postgres",
];

/// コンテナの中で `tool` を流す呼び出し。実際のパスワードはどこにも載せない。
fn exec_command(compose_file: &Path, project: &str, port: u16, tool: &[&str]) -> Command {
    let mut cmd = Command::new("docker");
    cmd.arg("compose")
        .arg("-f")
        .arg(compose_file)
        .arg("-p")
        .arg(project)
        .args(["exec", "-T", "postgres"])
        .args(tool)
        .env(PASSWORD_ENV, UNUSED_PASSWORD)
        .env(PORT_ENV, port.to_string())
        .stdin(Stdio::null());
    cmd
}

/// `input` を標準入力へ流して終了を待つ。標準エラーは捨てる。
/// `BrokenPipe` の成否は、呼び出し側が終了コードと出力で決める。
fn run_with_input(mut cmd: Command, input: &[u8]) -> Result<Output, DumpError> {
    cmd.stdin(Stdio::piped()).stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|_| DumpError::Failed)?;
    let mut stdin = child.stdin.take().ok_or(DumpError::Failed)?;
    std::thread::scope(|scope| {
        // 出力と同時に書き、パイプが詰まる停止を避ける。`stdin` は書き終えると閉じる。
        let writer = scope.spawn(move || stdin.write_all(input));
        let output = child.wait_with_output();
        match writer.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) if e.kind() == ErrorKind::BrokenPipe => {}
            _ => return Err(DumpError::Failed),
        }
        output.map_err(|_| DumpError::Failed)
    })
}

/// 認証 DB の論理バックアップを取り、戻す口。[`Database::backup_handle`] で起動の前に取る。
///
/// 戻らないもの: ロールなどクラスタ共通の情報、DB 単位の設定・権限と DB 自体のコメント。
/// バイト列は解放時に消去しない。停止の後は 3 つの口とも `NotRunning`。
#[derive(Clone)]
pub struct BackupHandle {
    compose_file: PathBuf,
    project: String,
    endpoint: EndpointHandle,
}

impl fmt::Debug for BackupHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BackupHandle(..)")
    }
}

impl Database {
    /// 論理バックアップとリストアの口（clone で共有できる。起動の前に取る）。
    pub fn backup_handle(&self) -> BackupHandle {
        BackupHandle {
            compose_file: self.config.compose_file.clone(),
            project: self.project.clone(),
            endpoint: self.handle.clone(),
        }
    }
}

impl BackupHandle {
    /// custom 形式の論理バックアップを返す。成功の終了コードと先頭の印が揃わなければ `Failed`。
    pub fn backup(&self) -> Result<Vec<u8>, DumpError> {
        let ep = self.running()?;
        let mut cmd = self.command(&ep, BACKUP_ARGS);
        cmd.stdout(Stdio::piped()).stderr(Stdio::null());
        let out = cmd.output().map_err(|_| DumpError::Failed)?;
        if out.status.success() && out.stdout.starts_with(ARCHIVE_MARK) {
            Ok(out.stdout)
        } else {
            Err(DumpError::Failed)
        }
    }

    /// `backup` のバイト列をプレーンの SQL にする（DB は変えない）。途切れた入力は `Failed`。
    pub fn backup_text(&self, backup: &[u8]) -> Result<Vec<u8>, DumpError> {
        let ep = self.running()?;
        require_archive(backup)?;
        let mut cmd = self.command(&ep, TEXT_ARGS);
        cmd.stdout(Stdio::piped());
        let out = run_with_input(cmd, backup)?;
        if out.status.success() && has_dump_mark(&out.stdout) && has_dump_end(&out.stdout) {
            Ok(out.stdout)
        } else {
            Err(DumpError::Failed)
        }
    }

    /// 認証 DB を捨てて作り直し、バックアップを戻す。
    ///
    /// - 前提: 認証 DB への接続を全て閉じる。`backup` は同じ試験の [`Self::backup`] の結果に限る
    ///   （中の SQL がそのまま実行される）。
    /// - エラー: 接続が残っていれば DB を変えずに `Failed`。戻す途中の失敗では DB は空か無い状態で残る。
    pub fn restore(&self, backup: &[u8]) -> Result<(), DumpError> {
        let ep = self.running()?;
        require_archive(backup)?;
        if ep.dbname != DBNAME {
            return Err(DumpError::Failed);
        }
        let mut recreate = self.command(&ep, RECREATE_ARGS);
        recreate.stdout(Stdio::null()).stderr(Stdio::null());
        if !recreate.status().is_ok_and(|s| s.success()) {
            return Err(DumpError::Failed);
        }
        let mut cmd = self.command(&ep, RESTORE_ARGS);
        cmd.stdout(Stdio::null());
        if run_with_input(cmd, backup)?.status.success() {
            Ok(())
        } else {
            Err(DumpError::Failed)
        }
    }

    fn running(&self) -> Result<DatabaseEndpoint, DumpError> {
        self.endpoint.get().ok_or(DumpError::NotRunning)
    }

    fn command(&self, ep: &DatabaseEndpoint, tool: &[&str]) -> Command {
        exec_command(&self.compose_file, &self.project, ep.port, tool)
    }
}

/// バックアップの形でない入力は、コマンドを流す前（DB を捨てる前）に拒む。
fn require_archive(backup: &[u8]) -> Result<(), DumpError> {
    if backup.starts_with(ARCHIVE_MARK) {
        Ok(())
    } else {
        Err(DumpError::Failed)
    }
}

#[cfg(test)]
mod tests {
    use super::super::DatabaseConfig;
    use super::*;

    const TOOLS: [&[&str]; 4] = [BACKUP_ARGS, TEXT_ARGS, RECREATE_ARGS, RESTORE_ARGS];

    fn argv(cmd: &Command) -> Vec<String> {
        cmd.get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    fn command(tool: &[&str]) -> Command {
        exec_command(Path::new("compose.yaml"), "fa-it-test", 40000, tool)
    }

    // SECR-6・SECR-16: パスワードをコンテナの中へ渡さず、compose の補間には固定の値を使う。
    #[test]
    fn no_password_is_passed() {
        for tool in TOOLS {
            let cmd = command(tool);
            assert!(argv(&cmd).iter().all(|a| !a.contains("PGPASSWORD")));
            assert!(cmd.get_envs().all(|(k, _)| k != "PGPASSWORD"));
            assert!(
                cmd.get_envs()
                    .any(|(k, v)| k == PASSWORD_ENV && v == Some(UNUSED_PASSWORD.as_ref()))
            );
        }
    }

    // 表・スキーマ・データを絞る引数や FORCE が足されたら落ちる（SECR-6）。
    #[test]
    fn commands_take_and_restore_the_whole_database() {
        assert_eq!(
            argv(&command(&[])),
            [
                "compose",
                "-f",
                "compose.yaml",
                "-p",
                "fa-it-test",
                "exec",
                "-T",
                "postgres",
            ]
        );
        assert_eq!(
            TOOLS.map(|t| t.join(" ")),
            [
                "pg_dump --format=custom --encoding=UTF8 --no-password --dbname=host=/var/run/postgresql port=5432 user=postgres dbname=postgres",
                "pg_restore --format=custom --file=-",
                "psql host=/var/run/postgresql port=5432 user=postgres dbname=template1 --no-password -v ON_ERROR_STOP=1 -q -c DROP DATABASE postgres -c CREATE DATABASE postgres TEMPLATE template0",
                "pg_restore --format=custom --exit-on-error --single-transaction --no-password --dbname=host=/var/run/postgresql port=5432 user=postgres dbname=postgres",
            ]
        );
    }

    #[test]
    fn every_entry_before_start_is_not_running() {
        let handle = Database::new(DatabaseConfig::new()).backup_handle();
        assert_eq!(handle.backup(), Err(DumpError::NotRunning));
        assert_eq!(handle.backup_text(ARCHIVE_MARK), Err(DumpError::NotRunning));
        assert_eq!(handle.restore(ARCHIVE_MARK), Err(DumpError::NotRunning));
        assert_eq!(format!("{handle:?}"), "BackupHandle(..)");
    }

    #[test]
    fn only_a_custom_archive_is_accepted() {
        assert_eq!(require_archive(b"PGDMP\x01\x0e"), Ok(()));
        for wrong in [&b""[..], b"PGDM", b"--\n-- PostgreSQL database dump\n"] {
            assert_eq!(require_archive(wrong), Err(DumpError::Failed));
        }
    }
}
