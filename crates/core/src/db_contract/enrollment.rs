//! 領域「本人の登録状態」の契約（TASK-758 1/6。`IDLK-21`・`IDLK-25`・`AUDB-79`）。
//!
//! 本人ごとの登録状態の型と、それを読む trait だけを置く。名前・型・操作の形は仮称で人の確認待ち（ACPT-7）。
//! 型を置いただけで `IDLK-21` を満たしたことにはならず、満たすかは実装（組込み先）と契約テストで確かめる。
//! 単独の書き込みの口は置かない。更新は credential を保存する各操作の義務で、同じ単位で未登録のときだけの条件付き更新を行う（`AUDB-79`・`IDLK-21`。許可の消費は `TASK-759`）。
//! 範囲外: 許可の消費の経路と許可の扱い（`TASK-759`）・契約テスト（5/6）。最初の登録のモードの規則は `crate::first_enrollment`（4/6）。

use std::future::Future;

use super::{PrincipalId, StoreError};

/// 本人の登録状態（`IDLK-21`。名前は仮称で人の確認待ち）。
///
/// 判定は passkey の件数から導かず、保存された状態を読む。`NotEnrolled` から `Enrolled` へ進むだけで、戻す操作は無い。
/// `NotEnrolled` は許す側の状態なので `Default` と、真偽値・件数からの変換を置かない。
/// 集合は 2 つで閉じていて、網羅の `match` を使うため `non_exhaustive` にしない（`LIB-22`）。
///
/// ```
/// // 陽性対照: `_` の腕なしで網羅できる
/// use fandhe_auth_core::db_contract::CredentialEnrollment;
/// fn f(e: CredentialEnrollment) -> bool {
///     match e {
///         CredentialEnrollment::NotEnrolled => false,
///         CredentialEnrollment::Enrolled => true,
///     }
/// }
/// assert!(f(CredentialEnrollment::Enrolled));
/// ```
///
/// ```compile_fail
/// // `Default` は無い
/// use fandhe_auth_core::db_contract::CredentialEnrollment;
/// let _ = CredentialEnrollment::default();
/// ```
///
/// ```compile_fail
/// // 真偽値からは作れない
/// use fandhe_auth_core::db_contract::CredentialEnrollment;
/// let _ = CredentialEnrollment::from(true);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialEnrollment {
    /// 未登録。最初の登録の経路に入れる側の状態。
    NotEnrolled,
    /// 登録済み。passkey の件数が 0 でも変わらない（`IDLK-25`）。
    Enrolled,
}

impl CredentialEnrollment {
    /// 登録済みか。読むだけで状態は変えない。
    #[must_use]
    pub const fn is_enrolled(self) -> bool {
        matches!(self, Self::Enrolled)
    }
}

/// 本人の登録状態を読む契約（`IDLK-21`・`AUDB-79`。名前は仮称で人の確認待ち）。
///
/// - 戻り値: 本人の登録状態。読み取りだけで、どの行も変えない。本人が未知なら `Ok(None)`。
/// - 呼び出し側の義務: `None` と `Err` を `NotEnrolled` と読まない（fail-closed）。
/// - エラー: 成否不明は [`StoreError::Unknown`]（`AUDB-28`）。DB の誤りコード・問い合わせ文を運ばない（`AUDB-5`）。
/// - 保存された状態を返し、passkey の件数から導かない（`IDLK-21`・`IDLK-25`）。
/// - 書き込みの口は無い。更新は credential を保存する操作と同じ単位の、未登録のときだけの条件付き更新（`AUDB-79`）。
///
/// ```
/// use fandhe_auth_core::db_contract::{CredentialEnrollment, EnrollmentStore, PrincipalId, StoreError};
/// struct Unit;
/// impl EnrollmentStore for Unit {
///     fn credential_enrollment(&self, _: &PrincipalId) -> impl std::future::Future<Output = Result<Option<CredentialEnrollment>, StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
/// }
/// fn assert_store<T: EnrollmentStore>() {}
/// assert_store::<Unit>();
/// ```
pub trait EnrollmentStore: Send + Sync {
    /// 本人の登録状態を読む。
    fn credential_enrollment(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Option<CredentialEnrollment>, StoreError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::CredentialEnrollment;

    #[test]
    fn is_enrolled_follows_the_state() {
        assert!(!CredentialEnrollment::NotEnrolled.is_enrolled());
        assert!(CredentialEnrollment::Enrolled.is_enrolled());
        assert_ne!(
            CredentialEnrollment::NotEnrolled,
            CredentialEnrollment::Enrolled
        );
    }
}
