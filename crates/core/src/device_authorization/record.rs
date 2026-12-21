//! 開始の要求に記録する scope の決定（`DGRT-3`。TASK-411 6/8）。
//!
//! 名前・置き場は仮称で人の確認待ち（ACPT-7・`LIB-15`）。DB の契約への保存は持たず（交換・発行の段の担当）、
//! 記録する値の決定と、承認の要約（`UISF-24`）への受け渡しまでを担う。
//! 以下は〔提案〕で人の確認待ち:
//! - 明示のときは明示した scope だけを記録する（既定は足さない。最小権限の向き）。`OCL-11` の認可経路は既定 ∪ 明示で、デバイスの経路には及ばない。
//! - 省略のときは登録の既定の scope。既定が空なら記録しない（`None`。fail-closed。新しい `error` の値は足さない。登録の読み込みは空の既定を拒否しない）。
//! - 記録は重複なしの辞書順の集合で、要求の順序・重複は残らない。

use std::fmt;

use super::StartScoped;
use crate::db_contract::AuthCodeScope;

/// 開始の要求に記録する scope。`record_start_scope` からしか作れない（検査を通った要求だけが記録に進む。`DGRT-30`〜`DGRT-32`）。
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct StartRecordedScope {
    scope: AuthCodeScope,
}

impl StartRecordedScope {
    /// 記録した scope を辞書順に返す。
    pub(crate) fn iter(&self) -> impl Iterator<Item = &str> {
        self.scope.iter()
    }
}

// 値を出さない固定の文字列（SECR-11）。
impl fmt::Debug for StartRecordedScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StartRecordedScope(..)")
    }
}

/// 記録する scope を決める（`DGRT-3`）。明示ならその集合、省略なら登録の既定。既定が空なら `None`。
#[must_use]
pub(crate) fn record_start_scope(scoped: &StartScoped<'_>) -> Option<StartRecordedScope> {
    let scope = match scoped.requested_scope() {
        Some(s) => s.clone(),
        None => AuthCodeScope::new(
            scoped
                .client()
                .registration()
                .default_scopes()
                .iter()
                .cloned(),
        )?,
    };
    Some(StartRecordedScope { scope })
}

#[cfg(test)]
mod tests;
