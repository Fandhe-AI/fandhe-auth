//! ローカルのディレクトリに保存する台帳と復元の世代の、開発・検証用の実装（TASK-558 2/8。名前と保存の形は仮称で Claude の案）。
//!
//! 本番の保存先に使わない（`ORST-2`。本番の保存先は `TASK-559`）。
//!
//! 限界:
//! - 追記だけは API と公開の形で守るもので、ファイルを直接触る者の書き換え・削除は防げない。
//! - 末尾の記録や新しい世代のファイルの削除、ディレクトリごと古い写しへ戻したことは見つけられない。
//! - 同期のファイル操作なので、その間 async の実行器を止める。ハードリンクが使えるローカルのファイルシステムが要る。
//! - 操作のたびにファイルの一覧を読むので、件数に比例して遅くなる。
//! - 台帳の ID は記録のディレクトリ名に入れる。ID を読んだ後で別の台帳へ替わると、そのパスが無いので誤りになる
//!   （ファイルを直接触って同じ名前を作ることは防げない）。
//! - 同期の実装なので、契約テストの並行のケースの合格は排他の証拠にならない。
//!
//! 誤りは `Retryable` にせず [`StoreError::Unknown`] に倒し、パス・ID を出さない（`SECR-23`）。

mod generation;
mod ledger;
mod record;

use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::Path;

use fandhe_auth_core::db_contract::StoreError;
use ring::rand::{SecureRandom, SystemRandom};

pub use generation::LocalDirGenerationStore;
pub use ledger::LocalDirLedger;

/// 書きかけを置くディレクトリの名前。
const PARTIAL: &str = "partial";
/// 番号のファイル名の桁数（`i64::MAX` の桁数）。
const NAME_LEN: usize = 19;
/// 読み書きする 1 ファイルの上限（試験の値）。
const MAX_FILE_BYTES: u64 = 64 * 1024;

/// [`publish`] の結果。
#[derive(Debug, PartialEq, Eq)]
enum Published {
    /// 今回の呼び出しが公開した。
    Done,
    /// 同じ名前が既にある。何も変えていない。
    Exists,
}

fn failed<E>(_: E) -> StoreError {
    StoreError::Unknown
}

fn random_16() -> Result<[u8; 16], StoreError> {
    let mut bytes = [0; 16];
    SystemRandom::new().fill(&mut bytes).map_err(failed)?;
    Ok(bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 小文字の hex だけを受け付ける。
fn unhex(text: &str) -> Option<Vec<u8>> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let pairs = text.as_bytes().chunks(2);
    pairs
        .map(|p| match p {
            [high, low] => Some(digit(*high)? << 4 | digit(*low)?),
            _ => None,
        })
        .collect()
}

fn number_name(number: i64) -> String {
    format!("{number:0NAME_LEN$}")
}

fn parse_name(name: &str) -> Option<i64> {
    let digits = name.len() == NAME_LEN && name.bytes().all(|b| b.is_ascii_digit());
    let number = digits.then(|| name.parse::<i64>().ok())??;
    (number >= 1).then_some(number)
}

fn too_large(len: usize) -> bool {
    u64::try_from(len).map_or(true, |n| n > MAX_FILE_BYTES)
}

/// 上限までの UTF-8 のファイルを読む。超えていれば誤り。
fn read_text(path: &Path) -> Result<String, StoreError> {
    let mut text = String::new();
    let file = File::open(path).map_err(failed)?;
    file.take(MAX_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(failed)?;
    if too_large(text.len()) {
        return Err(StoreError::Unknown);
    }
    Ok(text)
}

/// ディレクトリの項目を確定させる。Unix 以外では何もしない。
fn sync_dir(dir: &Path) -> Result<(), StoreError> {
    if cfg!(unix) {
        File::open(dir).and_then(|d| d.sync_all()).map_err(failed)?;
    }
    Ok(())
}

/// 所有者だけが使える新しいディレクトリを作る。既にあれば誤り。
fn create_private_dir(path: &Path) -> Result<(), StoreError> {
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path).map_err(failed)
}

/// 新しい保存先（`root`・`root/<data>`・`root/partial`）を作る。`root` が既にあれば何も変えず誤り。
fn create_root(root: &Path, data: &str) -> Result<(), StoreError> {
    create_private_dir(root)?;
    create_private_dir(&root.join(data))?;
    create_private_dir(&root.join(PARTIAL))?;
    sync_dir(root)?;
    match root.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => sync_dir(parent),
        _ => sync_dir(Path::new(".")),
    }
}

/// `dir/name` を、中身が揃った状態で、上書きなしで公開する。
///
/// `Err` は公開できたかどうかが分からない場合を含む。
fn publish(root: &Path, dir: &Path, name: &str, bytes: &[u8]) -> Result<Published, StoreError> {
    // 読めない大きさのファイルは公開しない。
    if too_large(bytes.len()) {
        return Err(StoreError::Unknown);
    }
    let partial = root.join(PARTIAL).join(hex(&random_16()?));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&partial)
        .map_err(failed)?;
    let linked = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(failed)
        .and_then(|()| match fs::hard_link(&partial, dir.join(name)) {
            Ok(()) => sync_dir(dir).map(|()| Published::Done),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(Published::Exists),
            Err(e) => Err(failed(e)),
        });
    drop(file);
    // 残っても読み取りと他の書き手に影響しないので、消せなくても結果を変えない。
    let _ = fs::remove_file(&partial);
    linked
}

/// `dir` の番号のファイルの一覧。番号でない名前・通常のファイルでない項目があれば誤り。
///
/// 返した番号が後で消えて見えないよう、返す前にディレクトリを確定させる。
fn numbers(dir: &Path) -> Result<BTreeSet<i64>, StoreError> {
    let mut numbers = BTreeSet::new();
    for item in fs::read_dir(dir).map_err(failed)? {
        let item = item.map_err(failed)?;
        if !item.file_type().map_err(failed)?.is_file() {
            return Err(StoreError::Unknown);
        }
        let number = item.file_name().to_str().and_then(parse_name);
        numbers.insert(number.ok_or(StoreError::Unknown)?);
    }
    sync_dir(dir)?;
    Ok(numbers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let name = format!("fandhe-local-dir-{}", hex(&random_16().expect("random")));
            let root = std::env::temp_dir().join(name);
            create_root(&root, "data").expect("root");
            Self(root)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn publishing_an_existing_name_keeps_the_first_content() {
        let s = Scratch::new();
        let data = s.0.join("data");
        let name = number_name(1);
        assert_eq!(publish(&s.0, &data, &name, b"a"), Ok(Published::Done));
        assert_eq!(publish(&s.0, &data, &name, b"b"), Ok(Published::Exists));
        assert_eq!(fs::read(data.join(&name)).expect("read"), b"a");
        let left = fs::read_dir(s.0.join(PARTIAL)).expect("partial").count();
        assert_eq!(left, 0);
    }

    #[test]
    fn partial_files_are_not_listed_and_other_names_are_errors() {
        let s = Scratch::new();
        let data = s.0.join("data");
        fs::write(s.0.join(PARTIAL).join("left"), b"x").expect("partial");
        assert_eq!(numbers(&data), Ok(BTreeSet::new()));
        for bad in ["1".to_owned(), number_name(0), "x".repeat(NAME_LEN)] {
            fs::write(data.join(&bad), b"x").expect("write");
            assert_eq!(numbers(&data), Err(StoreError::Unknown), "{bad}");
            fs::remove_file(data.join(&bad)).expect("remove");
        }
    }

    #[test]
    fn files_over_the_size_limit_are_neither_published_nor_read() {
        let s = Scratch::new();
        let data = s.0.join("data");
        let max = usize::try_from(MAX_FILE_BYTES).expect("limit");
        let full = "a".repeat(max);
        let over = "a".repeat(max + 1);
        let name = number_name(1);
        assert_eq!(
            publish(&s.0, &data, &name, over.as_bytes()),
            Err(StoreError::Unknown)
        );
        assert_eq!(numbers(&data), Ok(BTreeSet::new()));
        assert_eq!(
            publish(&s.0, &data, &name, full.as_bytes()),
            Ok(Published::Done)
        );
        assert_eq!(read_text(&data.join(&name)), Ok(full));
        fs::write(data.join(&name), &over).expect("write");
        assert_eq!(read_text(&data.join(&name)), Err(StoreError::Unknown));
    }

    #[test]
    fn hex_and_names_are_strict() {
        let bytes: Vec<u8> = (0..=u8::MAX).collect();
        assert_eq!(unhex(&hex(&bytes)), Some(bytes));
        for bad in ["a", "0G", "AA", "+1"] {
            assert_eq!(unhex(bad), None, "{bad}");
        }
        assert_eq!(parse_name(&number_name(i64::MAX)), Some(i64::MAX));
        assert_eq!(parse_name(&"9".repeat(NAME_LEN)), None);
    }
}
