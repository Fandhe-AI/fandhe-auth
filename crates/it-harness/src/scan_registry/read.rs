//! 登録簿のファイルの読み戻し（TASK-500 3/6。AAUD-30）。Unix 限定。
//!
//! 契約: 通常のファイルでモード 600 のものだけ読む。途切れ・件数の不一致・不正な行は全て `Err` で、
//! 呼び出し元は検査不能（終了コード 2）として扱う。誤りに行番号・値・パスを載せない（SECR-23）。

use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use fandhe_auth_secret::SecretString;

use super::{
    REGISTRY_FORMAT, RegistryEntry, RegistryError, RegistryKind, StageLabel, ValueRegistry,
};

fn is_lower_hex(s: &str) -> bool {
    !s.is_empty()
        && s.len().is_multiple_of(2)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl ValueRegistry {
    /// `write_new` が書いたファイルを読み戻す。生の全文は `SecretString` に移し、すぐ手放す。
    pub fn read_from(path: &Path) -> Result<ValueRegistry, RegistryError> {
        let before = fs::symlink_metadata(path).map_err(|_| RegistryError::ReadFailed)?;
        if !before.file_type().is_file() {
            return Err(RegistryError::ReadFailed);
        }
        if before.permissions().mode() & 0o777 != 0o600 {
            return Err(RegistryError::ModeMismatch);
        }
        let mut f = File::open(path).map_err(|_| RegistryError::ReadFailed)?;
        let after = f.metadata().map_err(|_| RegistryError::ReadFailed)?;
        if after.dev() != before.dev() || after.ino() != before.ino() {
            return Err(RegistryError::ReadFailed);
        }
        // 生バイトは UTF-8 の検査の間だけ通常の `Vec` で持つ（試験専用 crate のため zeroize はしない。
        // 検査に通れば直ちに `SecretString` へ移す。誤り経路では検査の失敗とともに落とす）。
        let mut raw = Vec::new();
        f.read_to_end(&mut raw)
            .map_err(|_| RegistryError::ReadFailed)?;
        let text =
            SecretString::new(String::from_utf8(raw).map_err(|_| RegistryError::MalformedEntry)?);
        parse(text.expose())
    }
}

fn parse(text: &str) -> Result<ValueRegistry, RegistryError> {
    let body = text.strip_suffix('\n').ok_or(RegistryError::Truncated)?;
    let mut lines = body.split('\n');
    if lines.next() != Some(REGISTRY_FORMAT) {
        return Err(RegistryError::UnknownFormat);
    }
    let rest: Vec<&str> = lines.collect();
    let (last, entries) = rest.split_last().ok_or(RegistryError::Truncated)?;
    let count: usize = last
        .strip_prefix("count\t")
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.parse().ok())
        .ok_or(RegistryError::Truncated)?;
    if count != entries.len() {
        return Err(RegistryError::Truncated);
    }
    if entries.is_empty() {
        return Err(RegistryError::EmptyRegistry);
    }
    let mut reg = ValueRegistry::new();
    for line in entries {
        let cols: Vec<&str> = line.split('\t').collect();
        let [kind, stage, hex] = cols[..] else {
            return Err(RegistryError::MalformedEntry);
        };
        let kind = RegistryKind::from_label(kind).ok_or(RegistryError::MalformedEntry)?;
        let stage = StageLabel::new(stage).map_err(|_| RegistryError::MalformedEntry)?;
        if !is_lower_hex(hex) {
            return Err(RegistryError::MalformedEntry);
        }
        reg.entries.push(RegistryEntry {
            kind,
            stage,
            hex: SecretString::new(hex.to_owned()),
        });
    }
    Ok(reg)
}
