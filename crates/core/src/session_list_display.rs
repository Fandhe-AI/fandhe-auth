//! 本人の認証セッションの一覧に出してよい値の判定（`UISF-9`・`SESS-37`・`AUDB-47`。TASK-774）。
//!
//! 呼び出し元への契約:
//! - 一覧は結果の [`SessionListView::rows`] だけから描画する。並び順は保証しない（未決）。
//! - `viewer` は同じ要求の `authenticate_session` の戻り値を使う（型では保証できない）。
//! - 一覧を失効の入力にしない（`AUDB-2`）。
//! - 復旧セッション（`LIFE-29`）とスコープ未保存のセッションには出さない。この確認は module の中で行う。
//!   有効な復旧セッションだけは [`SessionListDisplay::RecoverySession`] に分ける。
//! - 本人での絞り込みと失効済みの除外は store の契約の義務で、行からは確かめ直せない。
//!
//! 絶対期限だけは行の期限で重ねて落とす。無操作の期限（`SESS-19`）が切れた行の除外は store の契約の義務で、
//! 行は長さを持たないので確かめ直せない。
//! 行は個別失効の識別子（`SESS-37`・`SESS-29`）を store が返したまま持つ。
//! `UISF-9` の残り（未決。store の契約に欄が無い）はブラウザと OS のおおよその名前・国で、この module は持たない。
//!
//! 結果にセッション値を持たない（`UISF-21`・`SESS-36`）。描画・HTTP と、ページ・ヘッダの走査は組込み先（LIB-1）。
//! `UISF-9` は検討中で、この module は満たした根拠にも確定にもならない（`ACPT-7`）。名前・置き場・公開は人の確認待ち。

use crate::db_contract::{
    AuthenticatedSession, PrincipalSessionSummary, SessionAuthentication, SessionHandle,
    SessionScope, SessionStore, StoreError,
};
use crate::reauth_gate::ReauthGateRefusal;
use crate::reauth_gate::rejection::ReauthGateRejection;

/// 一覧の判定の結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SessionListDisplay {
    /// 表示してよい一覧。
    Shown(SessionListView),
    /// スコープが未保存か、操作中のセッションが有効な行に無い。理由を持たない。
    Invalid,
    /// 有効な復旧セッション。一覧は出せず、セッションは有効なまま（`LIFE-29`）。
    RecoverySession,
    /// 保存先の失敗か、契約に反する結果。空の一覧と読ませない。
    Unavailable,
}

impl SessionListDisplay {
    /// セッションを理由とする拒否の外向きの種類（`LIFE-29`・`IRUI-15`）。
    ///
    /// `None` はセッションの拒否の種類を持たないことで、成功を意味しない。
    pub(crate) fn session_rejection(&self) -> Option<ReauthGateRejection> {
        match self {
            Self::Invalid => Some(ReauthGateRefusal::SessionInvalid.fold()),
            Self::RecoverySession => Some(ReauthGateRefusal::RecoverySession.fold()),
            Self::Shown(_) | Self::Unavailable => None,
        }
    }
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

/// 一覧の 1 行。セッション値・ハッシュ（`SESS-37`・`SECR-23`）と接続元アドレス（`UISF-9`）の欄を持たない。
/// 本人 ID の欄も持たない。識別子が `None` の行には個別失効の操作を出さない（`SESS-29`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionListRow {
    created_at_ms: i64,
    last_active_at_ms: i64,
    is_current: bool,
    handle: Option<SessionHandle>,
}

impl SessionListRow {
    /// 個別失効の識別子。
    pub(crate) fn handle(&self) -> Option<&SessionHandle> {
        self.handle.as_ref()
    }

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
/// 他の本人を指す引数は持たない。スコープが `Standard` のときだけ一覧を照会する（`LIFE-29`）。
/// 照会はそれぞれ 1 回だけで、再試行しない（`AUDB-28`・`AUDB-30`）。
pub(crate) async fn session_list_display<S: SessionStore>(
    store: &S,
    viewer: &AuthenticatedSession,
    now_ms: i64,
) -> SessionListDisplay {
    let authentication = store.session_authentication(viewer.session(), now_ms).await;
    if let Err(refused) = require_standard_scope(authentication) {
        return refused;
    }
    let listed = store
        .list_principal_sessions(viewer.principal(), Some(viewer.session()), now_ms)
        .await;
    decide(listed, now_ms)
}

/// 通常のスコープだけを通す。未知・期限切れ・未保存は無効、有効な復旧セッションは別の結果で拒む。
fn require_standard_scope(
    authentication: Result<Option<SessionAuthentication>, StoreError>,
) -> Result<(), SessionListDisplay> {
    let authentication = match authentication {
        Ok(authentication) => authentication,
        Err(StoreError::Retryable | StoreError::Unknown | StoreError::Rejected(_)) => {
            return Err(SessionListDisplay::Unavailable);
        }
    };
    // 列挙子を全部書く。足されたらここでコンパイルが止まる（fail-closed）。
    match authentication.and_then(|a| a.scope()) {
        Some(SessionScope::Standard) => Ok(()),
        Some(SessionScope::RecoveryPasskeyRegistration) => Err(SessionListDisplay::RecoverySession),
        None => Err(SessionListDisplay::Invalid),
    }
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
            handle: s.handle().cloned(),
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
mod contract_tests;
#[cfg(test)]
mod page_tests;
#[cfg(test)]
mod revoke_others_tests;
#[cfg(test)]
mod tests;
