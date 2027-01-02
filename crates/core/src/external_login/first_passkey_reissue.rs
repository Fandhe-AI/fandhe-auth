//! 最初の passkey の登録の許可の再発行の本体側の口（仮称。`IDLK-22` の (3)・`IDLK-25`・`AUDB-79`）。
//!
//! 役割: 目的がログインの外部ログインの完了（[`ExternalLinkedLogin`]）と、その完了で作ったログイン状態
//! （[`NewLoginSession`]）だけを入力に取る。識別子は `Rng`、期限は設定と `Clock` から作り、呼ぶ側の値を受けない。
//! 登録状態の事前の確認の後の競合の確定は、保存の操作が行う。
//!
//! 限界: 2 つの入力が同じ完了のものであることは、本人の一致までしか見ない（#8337）。停止した本人の拒否と
//! 復元の後の停止の判定は持たないので、本番の経路につながない（#8217・#1999）。
//! 引き当ての後に連結が解除されたかも見ない。解除と消費の同時と、連結し直した後に前の許可が使えるかは未決（#5526）。
//! 保存の契約の公開の型（`NewFirstPasskeyGrant::new`）は任意の値を受けたまま残る。
//!
//! 名前と置き場は仮称で人の確認待ち。この module があることは `IDLK-22` を満たしたことを意味しない（`ACPT-7`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no production caller until the external login flow is wired (#8337)"
    )
)]

use core::fmt;

use super::accepted_login::AcceptedUser;
use super::linked_login::ExternalLinkedLogin;
use crate::auth_config::ValidConfig;
use crate::db_contract::{
    AuthenticatedSession, ChangeKind, EnrollmentStore, FirstPasskeyGrantId, NewFirstPasskeyGrant,
    Recorded, StoreError,
};
use crate::first_enrollment::{FirstEnrollmentError, require_not_enrolled};
use crate::ports::{Clock, Rng, RngError};

/// 外部ログインの完了で作ったばかりのログイン状態の印。複製できず、`Debug` は値を出さない。
///
/// 本番の構築の口はまだ無いので、既存のセッションや passkey のログインからは作れない。
// TODO(#8337): 完了の処理がログイン状態を作った直後にだけ呼ぶ口を足す。
#[must_use]
pub(crate) struct NewLoginSession {
    session: AuthenticatedSession,
}

impl NewLoginSession {
    /// 試験の準備用。
    #[cfg(test)]
    pub(super) fn for_test(session: AuthenticatedSession) -> Self {
        Self { session }
    }
}

impl fmt::Debug for NewLoginSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NewLoginSession(..)")
    }
}

/// 再発行の失敗。内部の分類で、本人・識別子・時刻を持たない。
///
/// 外向きの理由は分けない（`THRT-25`・`PLG-32`）。`Store(Unknown)` は成功とも未発行とも読まない（`AUDB-28`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GrantReissueError {
    /// 連結された本人がいない。
    NoLinkedUser,
    /// ログイン状態の本人が、引き当てた本人と違う。
    SessionMismatch,
    /// 未登録と確かに読めない（登録済み・未知・読み取りの失敗）。
    Enrollment(FirstEnrollmentError),
    /// 期限を作れない。
    Expiry,
    /// 乱数の失敗。
    Random(RngError),
    /// 保存の失敗。
    Store(StoreError),
}

/// 検査済みの設定から取った許可の期限の長さ（ミリ秒）。作る道は [`ValidGrantTtl::from_config`] だけ。
///
/// 発行の口が設定の全体を受けない形にする。
#[derive(Debug, Clone, Copy)]
pub(crate) struct ValidGrantTtl(i64);

impl ValidGrantTtl {
    /// 検査済みの設定の長さを読む。既定値で埋めない。
    ///
    /// # Errors
    ///
    /// 未設定か、ミリ秒に表せなければ `Expiry`。
    pub(crate) fn from_config(config: &ValidConfig) -> Result<Self, GrantReissueError> {
        config
            .config()
            .first_passkey_grant_ttl()
            .and_then(|ttl| i64::try_from(ttl.as_millis()).ok())
            .map(Self)
            .ok_or(GrantReissueError::Expiry)
    }
}

/// 未登録の本人の新しい外部ログインの完了の直後に、許可を 1 件発行する。旧い許可は保存の操作が取り消す。
///
/// - 前提: `session` は `login` と同じ完了で作ったもの。どちらも値で受けて 1 回だけ使う。完了からの経過時間は
///   見ない（#8337）。
/// - 副作用: 全ての確認を通ったときだけ、保存を 1 回呼ぶ。
///
/// # Errors
///
/// [`GrantReissueError`]。どの失敗も自動でやり直さない。
pub(crate) async fn reissue_first_passkey_grant<S: EnrollmentStore + ?Sized>(
    store: &S,
    rng: &dyn Rng,
    clock: &dyn Clock,
    ttl: ValidGrantTtl,
    login: ExternalLinkedLogin,
    session: NewLoginSession,
) -> Result<(), GrantReissueError> {
    let (AcceptedUser::Linked(principal), Some(identity)) =
        (login.login().user(), login.linked_identity())
    else {
        return Err(GrantReissueError::NoLinkedUser);
    };
    let (sid, owner) = session.session.into_parts();
    if owner != *principal {
        return Err(GrantReissueError::SessionMismatch);
    }
    let not_enrolled = require_not_enrolled(store, principal)
        .await
        .map_err(GrantReissueError::Enrollment)?;
    let expires_at_ms = clock
        .now()
        .checked_add(ttl.0)
        .ok_or(GrantReissueError::Expiry)?;
    let id = FirstPasskeyGrantId::generate(rng).map_err(GrantReissueError::Random)?;
    let grant = NewFirstPasskeyGrant::new(
        id,
        not_enrolled.principal().clone(),
        identity.clone(),
        sid,
        expires_at_ms,
    );
    store
        .issue_first_passkey_grant(Recorded::new(grant, ChangeKind::FirstPasskeyGrantIssuance))
        .await
        .map_err(GrantReissueError::Store)
}
