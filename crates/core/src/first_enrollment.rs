//! 登録済みの本人に最初の登録のモードを使わせない規則（仮称。`TASK-758` 4/6。`IDLK-21`・`IDLK-25`）。
//!
//! 役割: 保存された登録状態を読み、未登録と確かに読めたときだけ [`NotEnrolledPrincipal`] を返す。
//! 登録済みは passkey が 0 件でも拒否する。件数・`CredentialStore` は引数に取らない（`IDLK-25`）。
//! 外へ出す拒否は [`FirstEnrollmentRejectReason::fold`] で一様な失敗の 1 種類に畳む（`THRT-25`・`PLG-32`）。
//!
//! 限界: 入口の事前の確認で、読んだ後に登録済みへ進む競合は防げない。確定の判定は許可の消費と同じ原子的な
//! 操作の中の条件付き更新が行う（`AUDB-79`・`IDLK-23`。`TASK-759`）。印は有効な許可があることを意味しない（`IDLK-22`）。
//! 結線（`start_first`／`finish_first`）は `TASK-782`。名前・形は仮称で人の確認待ち。満たしたことにはならない（`ACPT-7`）。

use core::fmt;

use crate::db_contract::{EnrollmentStore, PrincipalId, StoreError};
use crate::uniform_failure::UniformFailure;

/// 最初の登録のモードに入れない内部の理由。外に出さず、[`Self::fold`] の結果だけを渡す（`THRT-25`）。
/// 欄を持たず、`Debug` は固定の文字列だけを書く（`SECR-23`）。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum FirstEnrollmentRejectReason {
    /// 登録済み。passkey が 0 件でも変わらない（`IDLK-25`）。
    AlreadyEnrolled,
    /// 本人が未知。
    PrincipalUnknown,
}

impl FirstEnrollmentRejectReason {
    /// 理由を捨てて一様な失敗に畳む。逆向きの道は無い（wildcard を使わない）。
    pub(crate) const fn fold(self) -> UniformFailure {
        match self {
            Self::AlreadyEnrolled | Self::PrincipalUnknown => UniformFailure::new(),
        }
    }
}

impl fmt::Debug for FirstEnrollmentRejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FirstEnrollmentRejectReason")
    }
}

/// 判定の誤り。拒否と、読めなかった場合（成否不明を含む）を混ぜない（`AUDB-28`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FirstEnrollmentError {
    /// 通さない。
    Rejected(FirstEnrollmentRejectReason),
    /// 読めなかった。未登録とは読まず、通さない。
    Store(StoreError),
}

/// 未登録と確かに読めた本人の印。作る道は [`require_not_enrolled`] の成功だけ。許可の確認の代わりにはならない。
#[must_use]
pub(crate) struct NotEnrolledPrincipal {
    principal: PrincipalId,
}

impl NotEnrolledPrincipal {
    /// 読んだ本人。
    pub(crate) fn principal(&self) -> &PrincipalId {
        &self.principal
    }
}

impl fmt::Debug for NotEnrolledPrincipal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NotEnrolledPrincipal(..)")
    }
}

/// 本人が未登録と確かに読めるときだけ印を返す。読み取りは 1 回で、どの行も変えない。
///
/// 通るのは `Ok(Some(NotEnrolled))` だけ。登録済み・未知・誤りは通さない（fail-closed）。
pub(crate) async fn require_not_enrolled<S: EnrollmentStore + ?Sized>(
    store: &S,
    principal: &PrincipalId,
) -> Result<NotEnrolledPrincipal, FirstEnrollmentError> {
    use crate::db_contract::CredentialEnrollment;
    match store.credential_enrollment(principal).await {
        Ok(Some(CredentialEnrollment::NotEnrolled)) => Ok(NotEnrolledPrincipal {
            principal: principal.clone(),
        }),
        Ok(Some(CredentialEnrollment::Enrolled)) => Err(FirstEnrollmentError::Rejected(
            FirstEnrollmentRejectReason::AlreadyEnrolled,
        )),
        Ok(None) => Err(FirstEnrollmentError::Rejected(
            FirstEnrollmentRejectReason::PrincipalUnknown,
        )),
        Err(e) => Err(FirstEnrollmentError::Store(e)),
    }
}

#[cfg(test)]
mod tests;
