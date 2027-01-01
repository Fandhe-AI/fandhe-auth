//! 領域「本人の登録状態」の契約（TASK-758 1/6。`IDLK-21`・`IDLK-25`・`AUDB-79`）。
//!
//! 本人ごとの登録状態の型と、それを読む trait だけを置く。名前・型・操作の形は仮称で人の確認待ち（ACPT-7）。
//! 型を置いただけで `IDLK-21` を満たしたことにはならず、満たすかは実装（組込み先）と契約テストで確かめる。
//! 単独の書き込みの口は置かない。更新は credential を保存する各操作の義務で、同じ単位で未登録のときだけの条件付き更新を行う（`AUDB-79`・`IDLK-21`）。
//! 許可の発行（再発行の単位）・消費・読み取りの操作と型は `TASK-796` 2/6 で足した（案で人の確認待ち）。
//! 保存の義務は `EnrollmentStore` の「登録状態の保存の契約」に 1 か所でまとめた（`TASK-796` 3/6）。新しい操作は足さない。
//! 範囲外: 許可の規則（結び付けの判定・認証強度・期限の設定）と消費の経路の結線（`TASK-759`）・契約テスト（5/6）。最初の登録のモードの規則は `crate::first_enrollment`（4/6）。

use std::future::Future;

use super::{
    FirstPasskeyGrantRedemption, NewFirstPasskeyGrant, PendingFirstPasskeyGrant, PrincipalId,
    Recorded, SessionId, StoreError,
};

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
///
/// # 登録状態の保存の契約（`TASK-796` 3/6。文言は案で人の確認待ち）
///
/// - 遷移は `NotEnrolled` から `Enrolled` への 1 方向だけ。単独の書き込みの口は置かない（`AUDB-79`・`IDLK-21`）。
/// - 更新する操作の固定の一覧: [`CredentialStore::register_credential`](super::CredentialStore::register_credential)・
///   [`InvitationStore::redeem_invitation`](super::InvitationStore::redeem_invitation)・
///   [`InvitationStore::redeem_reinvitation`](super::InvitationStore::redeem_reinvitation)・
///   [`RecoveryFlowStore::complete_recovery`](super::RecoveryFlowStore::complete_recovery)・
///   [`Self::consume_first_passkey_grant`]。どれも credential の保存と同じ単位で、未登録のときだけの条件付きで更新する。
/// - [`CredentialStore::register_additional_credential`](super::CredentialStore::register_additional_credential) は登録済みの本人にだけ保存し、登録状態を変えない（`IDLK-17`）。
/// - credential を取り除く操作（`revoke_credential_with_notice`・`complete_recovery` の旧い passkey の削除）は登録状態を変えない（`IDLK-25`）。
/// - 登録状態は passkey の件数から導かない。成否不明は成功と読まず、読み直す（`AUDB-28`）。
/// - 外部ログイン・JIT で作る本人の作成時の `NotEnrolled` の記録の口は未決（受諾・JIT の発行の口と同じ）。
/// - 型は原子性を縛れない。実装（組込み先）の義務で、契約テストで確かめる。
///
/// `credential_enrollment` は必須。許可の 3 操作は互換を保つ追加のため既定の実装を持つ（必須にするかは人の確認待ち）。
/// 既定の実装は何も読まず書かず `Err(StoreError::Unknown)` を返す（fail-closed。未対応を成功・該当なしと読ませない。`HOST-23`）。
pub trait EnrollmentStore: Send + Sync {
    /// 本人の登録状態を読む。
    fn credential_enrollment(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Option<CredentialEnrollment>, StoreError>> + Send;

    /// 最初の passkey の登録の許可を再発行の単位で保存する（`AUDB-79` の (a)・`IDLK-22` の (3)・`D-2026-10-31-1`）。
    ///
    /// 上書きする実装の義務:
    /// - 本人の登録状態が未登録のときだけ成立する。登録済みなら `Rejected(AlreadyRegistered)` で何も書かない。
    /// - その本人の未消費で取り消されていない許可を期限によらず全て取り消し済みにし、新しい許可を保存し、
    ///   `Recorded` の記録（種別 `FirstPasskeyGrantIssuance`）を書く。3 つを 1 つの原子的な単位で行い、有効な許可は 1 本人に高々 1 件にする。
    ///   途中の失敗の後は旧い許可のままか新しい許可だけで、0 件にも 2 件にもならない。同じ識別子の重複は拒否して全体を巻き戻す。
    /// - 記録を書けないときは操作ごと失敗にする（`HOST-11`・`HOST-12`）。監査に許可の識別子を含めない（`IDLK-22`）。
    /// - 範囲は再発行だけ。受諾・JIT の発行は招待の消費・本人の作成・連結・セッションの確立と同じ単位に入れる必要があり、
    ///   この操作では行わない（その口は未決）。
    /// - 新しいセッションの確立はこの単位に入れない。`grant` の `sid` は確立済みのセッションのものを渡す前提で、
    ///   確立を同じ単位に含めるかは未決（`task-796-grant-store.md` の 2 章の注。`AUDB-2`・`AUDB-79`）。
    ///
    /// 既定の実装は `Err(StoreError::Unknown)`。
    fn issue_first_passkey_grant(
        &self,
        grant: Recorded<NewFirstPasskeyGrant>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async move {
            let _ = grant;
            Err(StoreError::unsupported())
        }
    }

    /// 許可を消費して最初の passkey を保存する（`AUDB-79`・`IDLK-22`・`IDLK-23`・`AUDB-8`）。
    ///
    /// 上書きする実装の義務:
    /// - 許可の条件付き更新・判定・credential の挿入・未登録のときだけの登録状態の条件付き更新・記録（種別 `FirstPasskeyGrantConsumption`）を
    ///   1 つのトランザクションで行う。割らない（`AUDB-2`）。
    /// - 成立の条件は全て: 未消費・取り消しでない・`now_ms < expires_at`（ちょうどは期限切れ。DB の時刻を使わない。`AUDB-16`）・
    ///   本人と鍵と `sid` の一致・連結が残る・接続が有効・本人が有効・未登録。
    /// - 連結・接続・本人の有効・登録状態は入力で受けない。先に本人の行を固定し、固定した後に、消費と同じトランザクションの中で
    ///   保存された行を読んで判定する（固定を待つ前に読んだ値を使わない）。呼び出し側が先に確かめた結果を理由に省かない。
    ///   接続の無効化は本人の行を固定しないことがある。同時に出しても、いずれかの順に直列に実行した結果と一致させる（`AUDB-79`・`IDLK-20`）。
    ///   （案で人の確認待ち）
    /// - 登録状態の保存（`IDLK-21`・`AUDB-79`）: credential の保存と同じ原子的な単位で、登録状態を未登録のときだけ登録済みへ進める条件付き更新を行う。確定した拒否・ロールバックでは登録状態を変えない。`Unknown` は credential と登録状態が一体で反映済みかもしれない（`AUDB-28`）。
    /// - 同時の消費の成功は高々 1 件で、DB の条件で守る（`AUDB-15`）。
    /// - 拒否と失敗の後は何も残さず、許可は未消費のまま残す。
    /// - 拒否の種類: 結び付きの不一致・無い・取り消し済み・消費済み・連結の解除・接続や本人の無効は一様に `Rejected(AlreadyConsumed)`
    ///   （存在を区別しない。`THRT-25`）。結び付きが一致して期限切れのときだけ `Rejected(Expired)`。
    ///   credential ID の重複と登録済みは `Rejected(AlreadyRegistered)`。
    /// - 成否不明は `Unknown`。呼び出し側は成功と読まず、登録状態を読み直す（`AUDB-28`）。
    /// - WebAuthn の検証に失敗したときは呼ばない（呼び出し側の義務。`IDLK-23`）。
    ///
    /// 既定の実装は `Err(StoreError::Unknown)`。
    fn consume_first_passkey_grant(
        &self,
        redemption: Recorded<FirstPasskeyGrantRedemption>,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async move {
            let _ = (redemption, now_ms);
            Err(StoreError::unsupported())
        }
    }

    /// 本人と `sid` が一致する有効な許可を、状態を変えずに返す（`AUDB-79` の (c)・`IDLK-22`）。
    ///
    /// 上書きする実装の義務:
    /// - 返すのは未消費・取り消しでない・`now_ms < expires_at` の許可だけ。`now_ms` は呼び出し側が `Clock` から読んだ値で、DB の時刻を使わない（`AUDB-16`）。
    /// - 一致しない・登録済み・期限切れ・消費済み・取り消しは存在を区別せず `Ok(None)` にする（`THRT-25`）。
    /// - 保存の障害と結果不明は `Err`。呼び出し側は `Err` を `None` と読まない（fail-closed）。
    ///
    /// 既定の実装は `Err(StoreError::Unknown)`。
    fn find_pending_first_passkey_grant(
        &self,
        principal: &PrincipalId,
        sid: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<PendingFirstPasskeyGrant>, StoreError>> + Send {
        async move {
            let _ = (principal, sid, now_ms);
            Err(StoreError::unsupported())
        }
    }
}

// TODO(TASK-796): 復元の後の全部の取り消し（`ORST-23`・`D-2026-12-12-15`）の操作と取り消しの記録の種別。置き場は契約テスト（#5609）の前に伺う。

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
