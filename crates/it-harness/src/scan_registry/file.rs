//! 登録簿のファイルへの書き出し・置き場の検査・後片付け（TASK-500 2/6。AAUD-30）。Unix 限定。
//!
//! 置き場は呼び出し元が引数で渡し、環境変数は読まない（DPOL-32）。ファイルは作成時から 600、
//! ディレクトリは 700 で排他的に作り、作った後の `chmod` はしない（作成と権限の間に隙間を作らない）。

use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::{REGISTRY_FORMAT, RegistryError, ValueRegistry};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// 書き出した登録簿のファイル。`close` か `Drop` で、自分が作ったファイルと空のディレクトリだけを消す。
/// 強制終了では残りうる（後始末は #1392）。
pub struct RegistryFile {
    dir: PathBuf,
    file: PathBuf,
    removed: bool,
}

impl fmt::Debug for RegistryFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RegistryFile")
    }
}

impl RegistryFile {
    /// 走査へ渡すためのパス。ログ・記録に出さない。
    pub fn path(&self) -> &Path {
        &self.file
    }

    /// 明示的に消し、失敗を返す。自分が作ったファイル 1 つと空になったディレクトリだけを消す。
    pub fn close(mut self) -> Result<(), RegistryError> {
        let r = self.remove();
        self.removed = true;
        r
    }

    fn remove(&self) -> Result<(), RegistryError> {
        match fs::remove_file(&self.file) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(RegistryError::CleanupFailed),
        }
        match fs::remove_dir(&self.dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(RegistryError::CleanupFailed),
        }
    }
}

impl Drop for RegistryFile {
    fn drop(&mut self) {
        if !self.removed {
            let _ = self.remove();
        }
    }
}

/// 置き場の検査。正規化した置き場を返す。
fn check_placement(parent: &Path, surfaces: &[&Path]) -> Result<PathBuf, RegistryError> {
    if !parent.is_absolute() {
        return Err(RegistryError::PlacementNotAbsolute);
    }
    let canon = parent
        .canonicalize()
        .map_err(|_| RegistryError::PlacementUnavailable)?;
    if !canon.is_dir() {
        return Err(RegistryError::PlacementUnavailable);
    }
    // .git（ディレクトリでもファイルでも）・CACHEDIR.TAG（cargo の target）が祖先にあれば拒否する。
    for a in canon.ancestors() {
        if a.join(".git").symlink_metadata().is_ok()
            || a.join("CACHEDIR.TAG").symlink_metadata().is_ok()
        {
            return Err(RegistryError::PlacementInRepository);
        }
    }
    // .git の無い展開物への備え: この workspace のルートの下も拒否する。
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    match root.canonicalize() {
        Ok(r) if canon.starts_with(&r) => return Err(RegistryError::PlacementInRepository),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(RegistryError::PlacementUnavailable),
    }
    if surfaces.is_empty() {
        return Err(RegistryError::NoSurface);
    }
    for s in surfaces {
        let sc = s
            .canonicalize()
            .map_err(|_| RegistryError::SurfaceUnavailable)?;
        if canon.starts_with(&sc) {
            return Err(RegistryError::PlacementInSurface);
        }
    }
    // ほかの利用者（グループを含む）が書き込めて sticky も無い親では、作ったものを差し替えられる。
    // 見るのは親だけ（祖先・所有者・ACL は見ない）。
    let mode = fs::metadata(&canon)
        .map_err(|_| RegistryError::PlacementUnavailable)?
        .permissions()
        .mode();
    if mode & 0o022 != 0 && mode & 0o1000 == 0 {
        return Err(RegistryError::PlacementWritableByOthers);
    }
    Ok(canon)
}

fn mode_is(meta: &fs::Metadata, want: u32) -> bool {
    meta.permissions().mode() & 0o777 == want
}

impl ValueRegistry {
    /// `parent` の下に専用のディレクトリとファイルを新しく作り、登録簿を書き出す。
    ///
    /// 前提: 登録が 1 件以上。`parent` は絶対パスで既存のディレクトリ、リポジトリ・target の外で、
    /// `surfaces`（成果物・走査の面）が 1 件以上あり、どれの中でもない。失敗したら作った分を消す。
    pub fn write_new(
        &self,
        parent: &Path,
        surfaces: &[&Path],
    ) -> Result<RegistryFile, RegistryError> {
        if self.is_empty() {
            return Err(RegistryError::EmptyRegistry);
        }
        let canon = check_placement(parent, surfaces)?;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = canon.join(format!(
            "fandhe-scan-registry-{}-{nanos}-{seq}",
            std::process::id()
        ));
        DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|_| RegistryError::CreateFailed)?;
        // 以降の失敗は Drop が消す。
        let out = RegistryFile {
            file: dir.join("registry.tsv"),
            dir,
            removed: false,
        };
        let dir_meta = fs::symlink_metadata(&out.dir).map_err(|_| RegistryError::CreateFailed)?;
        if !mode_is(&dir_meta, 0o700) {
            return Err(RegistryError::ModeMismatch);
        }
        let mut f: File = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&out.file)
            .map_err(|_| RegistryError::CreateFailed)?;
        let file_meta = f.metadata().map_err(|_| RegistryError::CreateFailed)?;
        if !mode_is(&file_meta, 0o600) {
            return Err(RegistryError::ModeMismatch);
        }
        self.write_lines(&mut f)?;
        Ok(out)
    }

    /// 1 件ずつ直接書く。全体を 1 つの文字列にまとめない。
    fn write_lines(&self, f: &mut File) -> Result<(), RegistryError> {
        let w = |f: &mut File, b: &[u8]| f.write_all(b).map_err(|_| RegistryError::WriteFailed);
        w(f, REGISTRY_FORMAT.as_bytes())?;
        w(f, b"\n")?;
        for e in &self.entries {
            w(f, e.kind.label().as_bytes())?;
            w(f, b"\t")?;
            w(f, e.stage.as_str().as_bytes())?;
            w(f, b"\t")?;
            w(f, e.hex.expose().as_bytes())?;
            w(f, b"\n")?;
        }
        w(f, format!("count\t{}\n", self.entries.len()).as_bytes())
    }
}
