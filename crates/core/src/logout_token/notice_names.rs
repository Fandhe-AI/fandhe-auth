//! 通知の独自のクレーム名 2 つと `events` の独自のメンバー名 4 つ（`RVPG-13`・`D-2026-10-23-9`）。
//!
//! 持つのは `<iss>` に続く部分だけで、発行者は固定しない（`DPOL-48`）。最終の文字列は [`NoticeName::under`] で作る。
//! この定数があっても `RVPG-13` を満たしたことにはならない（ACPT-7）。
//! 置き場と名前は提案で、人の確認待ち（`LIB-15`）。

use super::LogoutTokenBuildError;

/// 独自の名前の `<iss>` に続く部分。欄は非公開で、値はこの module の定数だけ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NoticeName(&'static str);

pub(crate) const SESSIONS_CLAIM: NoticeName = NoticeName("/claims/sessions");
pub(crate) const STATE_VERSION_CLAIM: NoticeName = NoticeName("/claims/state_version");
pub(crate) const SESSION_REVOKED_EVENT: NoticeName = NoticeName("/event/session-revoked");
pub(crate) const PRINCIPAL_DELETED_EVENT: NoticeName = NoticeName("/event/principal-deleted");
pub(crate) const PRINCIPAL_SUSPENDED_EVENT: NoticeName = NoticeName("/event/principal-suspended");
pub(crate) const PRINCIPAL_ENABLED_EVENT: NoticeName = NoticeName("/event/principal-enabled");

impl NoticeName {
    /// `iss` に続けた最終の名前を返す。JSON へのエスケープはしないので、書くときに呼び出し元が行う。
    /// - 前提: `iss` は末尾に `/` を付けない発行者の識別子。
    /// - エラー: `iss` が空か末尾が `/` なら、直さずに拒否する。
    pub(crate) fn under(self, iss: &str) -> Result<String, LogoutTokenBuildError> {
        if iss.is_empty() || iss.ends_with('/') {
            return Err(LogoutTokenBuildError);
        }
        Ok(format!("{iss}{}", self.0))
    }
}

#[cfg(test)]
mod tests;
