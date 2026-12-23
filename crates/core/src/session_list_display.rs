//! 本人の認証セッションの一覧に出してよい値の判定（`UISF-9`・`SESS-37`・`AUDB-47`。TASK-774）。
//!
//! 呼び出し元への契約:
//! - 一覧は結果の [`SessionListView::rows`] だけから描画する。並び順は保証しない（未決）。
//! - `viewer` は同じ要求の `authenticate_session` の戻り値を使う（型では保証できない）。
//! - 一覧を失効の入力にしない（`AUDB-2`）。
//! - 本人での絞り込みと失効済みの除外は store の契約の義務で、行からは確かめ直せない。
//!
//! 期限切れだけは行の期限で重ねて落とす。無操作の期限（`SESS-19`）を条件に入れるかは未決。
//! 描画・HTTP は持たない（LIB-1）。
//! `UISF-9` は検討中で、この module は満たした根拠にも確定にもならない（`ACPT-7`）。名前・置き場・公開は人の確認待ち。

use crate::db_contract::{AuthenticatedSession, PrincipalSessionSummary, SessionStore, StoreError};

/// 一覧の判定の結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SessionListDisplay {
    /// 表示してよい一覧。
    Shown(SessionListView),
    /// 操作中のセッションが有効な行に無い。理由を持たない。
    Invalid,
    /// 保存先の失敗か、契約に反する結果。空の一覧と読ませない。
    Unavailable,
}

/// 表示してよい一覧。操作中の行がちょうど 1 件ある。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionListView {
    rows: Vec<SessionListRow>,
}

impl SessionListView {
    /// 表示してよい行。
    pub(crate) fn rows(&self) -> &[SessionListRow] {
        &self.rows
    }
}

/// 一覧の 1 行。識別子・本人 ID・セッション値・ハッシュ・接続元の欄を持たない（`UISF-9`・`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionListRow {
    created_at_ms: i64,
    last_active_at_ms: i64,
    is_current: bool,
}

impl SessionListRow {
    /// 作成時刻（UTC ミリ秒）。
    pub(crate) fn created_at_ms(&self) -> i64 {
        self.created_at_ms
    }

    /// 最後の操作の時刻（UTC ミリ秒）。
    pub(crate) fn last_active_at_ms(&self) -> i64 {
        self.last_active_at_ms
    }

    /// 操作中のセッションの行か。
    pub(crate) fn is_current(&self) -> bool {
        self.is_current
    }
}

/// `viewer` 本人のセッションの一覧を読み、表示してよい値へ絞る。
///
/// 他の本人を指す引数は持たない。照会は 1 回だけで、再試行しない（`AUDB-28`・`AUDB-30`）。
pub(crate) async fn session_list_display<S: SessionStore>(
    store: &S,
    viewer: &AuthenticatedSession,
    now_ms: i64,
) -> SessionListDisplay {
    let listed = store
        .list_principal_sessions(viewer.principal(), Some(viewer.session()), now_ms)
        .await;
    decide(listed, now_ms)
}

/// 照会の結果から表示を決める。`now_ms == expires_at` は期限切れ（`AUDB-16`）。
fn decide(
    listed: Result<Vec<PrincipalSessionSummary>, StoreError>,
    now_ms: i64,
) -> SessionListDisplay {
    let listed = match listed {
        Ok(listed) => listed,
        // `_` を使わない。列挙子が増えたら、判定の見直しをコンパイルで促す。
        Err(StoreError::Retryable | StoreError::Unknown | StoreError::Rejected(_)) => {
            return SessionListDisplay::Unavailable;
        }
    };
    let rows: Vec<SessionListRow> = listed
        .iter()
        .filter(|s| now_ms < s.expires_at_ms())
        .map(|s| SessionListRow {
            created_at_ms: s.created_at_ms(),
            last_active_at_ms: s.last_active_at_ms(),
            is_current: s.is_current(),
        })
        .collect();
    // 操作中が 2 件以上は契約違反で、どれが正しいかを選ばない。
    match rows.iter().filter(|r| r.is_current).count() {
        0 => SessionListDisplay::Invalid,
        1 => SessionListDisplay::Shown(SessionListView { rows }),
        _ => SessionListDisplay::Unavailable,
    }
}

#[cfg(test)]
mod tests;
