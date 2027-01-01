//! 領域「招待」の契約 trait（TASK-584 2/8・TASK-592 1/4・TASK-610 2/8・4/8。AUDB-1・AUDB-14・AUDB-49）。
//!
//! 名前・型・置き場はすべて仮称で人の確認待ち（ACPT-7）。型を置いただけで AUDB-14 を満たしたことにはならず、
//! 満たすかは DB ごとの実装（組込み先）と契約テスト（TASK-592 3/4・4/4）で確かめる。

use std::fmt;
use std::future::Future;
use std::time::Duration;

use fandhe_auth_secret::SecretString;

use crate::auth_config::MAX_INVITATION_TTL;
use crate::invitation::{InviteRecord, has_invitation_shape};

use super::{
    ActingSessionCondition, Contact, CredentialId, InvitationHandle, InvitationListLimit,
    InvitationListPosition, NewCredential, OpenInvitationList, PrincipalId, PrincipalRole,
    Recorded, StoreError, WebauthnStateId,
};

/// 提示された招待の値（仮称）。平文を [`SecretString`] で受ける。
///
/// ハッシュ化と照会は実装（組込み先）が行う（core に暗号の依存を足さない。DPOL-47・LIB-2）。
/// `Debug` は固定の文字列で、`Display`・`PartialEq`・`Clone` は実装しない（SECR-11・SECR-30）。
pub struct PresentedInvitation(SecretString);

impl PresentedInvitation {
    /// 空なら `None`。
    pub fn new(secret: SecretString) -> Option<Self> {
        if secret.expose().is_empty() {
            None
        } else {
            Some(Self(secret))
        }
    }

    /// 招待の値。`expose` はハッシュ化の直前だけで呼ぶ（SECR-16）。
    pub fn secret(&self) -> &SecretString {
        &self.0
    }
}

impl fmt::Debug for PresentedInvitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PresentedInvitation(<redacted>)")
    }
}

/// 招待の消費・本人の作成・最初の credential の登録・冪等の記録の入力（仮称）。欄は private。
///
/// 作る本人と credential の持ち主は同じ `principal` から導くので、食い違う値は作れない。
/// 冪等の記録（AUDB-53・LIFE-11）は `state` と `binding` を必須で受け、残りの値（招待・本人・credential）は
/// 同じ入力から導く。連絡先と role は入力に持たない（どちらも招待の行の値を使う。LIFE-10・LIFE-18）。
/// `Clone`・`PartialEq` は実装せず、`Debug` は固定の文字列（秘密値を含むため。SECR-11）。
///
/// ```
/// use fandhe_auth_core::db_contract::{
///     CredentialId, InvitationRedemption, PresentedInvitation, PrincipalId, RegistrationBinding,
///     WebauthnStateId,
/// };
/// fn f(i: PresentedInvitation, p: PrincipalId, c: CredentialId, s: WebauthnStateId, b: RegistrationBinding) {
///     let _ = InvitationRedemption::new(i, p, c, s, b);
/// }
/// ```
///
/// 連絡先を引数で渡す口は無い（LIFE-18）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{
///     Contact, CredentialId, InvitationRedemption, PresentedInvitation, PrincipalId,
///     RegistrationBinding, WebauthnStateId,
/// };
/// fn f(i: PresentedInvitation, p: PrincipalId, c: CredentialId, s: WebauthnStateId, b: RegistrationBinding, x: Contact) {
///     let _ = InvitationRedemption::new(i, p, c, s, b, x);
/// }
/// ```
///
/// 役割を引数で渡す口も無い。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{
///     CredentialId, InvitationRedemption, PresentedInvitation, PrincipalId, PrincipalRole,
///     RegistrationBinding, WebauthnStateId,
/// };
/// fn f(i: PresentedInvitation, p: PrincipalId, c: CredentialId, s: WebauthnStateId, b: RegistrationBinding, x: PrincipalRole) {
///     let _ = InvitationRedemption::new(i, p, c, s, b, x);
/// }
/// ```
pub struct InvitationRedemption {
    invitation: PresentedInvitation,
    principal: PrincipalId,
    first_credential: CredentialId,
    state: WebauthnStateId,
    binding: RegistrationBinding,
}

impl InvitationRedemption {
    /// 招待・作る本人・最初の credential の識別子と、冪等の記録のキー（`state`・`binding`）から作る。
    pub fn new(
        invitation: PresentedInvitation,
        principal: PrincipalId,
        first_credential: CredentialId,
        state: WebauthnStateId,
        binding: RegistrationBinding,
    ) -> Self {
        Self {
            invitation,
            principal,
            first_credential,
            state,
            binding,
        }
    }

    /// 冪等のキー（AUDB-53・LIFE-11）。
    pub fn state(&self) -> &WebauthnStateId {
        &self.state
    }

    /// 登録を開始したブラウザへの結び付け。
    pub fn binding(&self) -> &RegistrationBinding {
        &self.binding
    }

    /// 提示された招待。
    pub fn invitation(&self) -> &PresentedInvitation {
        &self.invitation
    }

    /// 作る本人。
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// 最初の credential（持ち主は [`Self::principal`]）。
    pub fn first_credential(&self) -> NewCredential {
        NewCredential::new(self.principal.clone(), self.first_credential.clone())
    }
}

impl fmt::Debug for InvitationRedemption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InvitationRedemption(<redacted>)")
    }
}

/// 電話番号だけの招待の扱い（`D-2026-12-27-1` の (3)(e)・`D-2026-12-27-2` の (3)(e)）。
///
/// 値を省いたときに「許す」になる道は置かない（`Default` も変換も持たない）。
/// `Allow` は SMS の確認コードを有効にすることではない（`AMTH-28`〜`AMTH-32`）。
/// SMS を使わない構成で許すと、招待された本人は復旧できない。
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhoneOnlyInvitation {
    /// 電話番号の連絡先への発行を拒否する（既定）。
    Reject,
    /// 電話番号の連絡先への発行を許す。
    Allow,
}

/// 招待の発行 1 回分の入力（仮称）。欄は private。`Debug` は固定の文字列（SECR-11）。
///
/// 本人と時刻は `acting` からだけ取る。連絡先は必須（IDLK-26）。電話番号の連絡先は
/// [`PhoneOnlyInvitation::Allow`] を明示した [`Self::with_phone_policy`] でだけ受ける。`Clone`・`PartialEq` は実装しない。
/// 役割は指定が無ければ `Member`（[`Self::with_role`]）。期限は発行の時刻から 7 日以内。
/// 識別子（[`Self::with_handle`]）の無い入力は、保存先が受け付けない。
///
/// ```
/// use fandhe_auth_core::db_contract::{
///     ActingSessionCondition, AuthenticatedSession, ChangeKind, Contact, InvitationIssuance,
///     PresentedInvitation, PrincipalId, Recorded, SecretString,
/// };
/// use std::hash::{BuildHasher, Hasher};
/// // 模擬値は実行ごとに変わる値から作る（SECR-23。リテラルを書かない）。
/// let mock = format!("{:016x}", std::collections::hash_map::RandomState::new().build_hasher().finish());
/// let acting = ActingSessionCondition::new(
///     AuthenticatedSession::new(
///         fandhe_auth_core::db_contract::SessionId::new(mock.clone()).unwrap(),
///         PrincipalId::new(vec![1]).unwrap(),
///     ),
///     10,
/// );
/// let issuance = InvitationIssuance::new(
///     acting,
///     PresentedInvitation::new(SecretString::new(format!("i{mock}"))).unwrap(),
///     Contact::new("a@example.invalid".to_owned()).unwrap(),
///     20,
/// )
/// .unwrap();
/// let _ = Recorded::new(issuance, ChangeKind::Issuance);
/// ```
///
/// 電話番号の連絡先は、明示に許したときだけ作れる。
///
/// ```
/// use fandhe_auth_core::db_contract::{
///     ActingSessionCondition, AuthenticatedSession, Contact, InvitationIssuance,
///     PhoneOnlyInvitation, PresentedInvitation, PrincipalId, SecretString, SessionId,
/// };
/// use std::hash::{BuildHasher, Hasher};
/// let mock = format!("{:016x}", std::collections::hash_map::RandomState::new().build_hasher().finish());
/// let acting = || ActingSessionCondition::new(
///     AuthenticatedSession::new(SessionId::new(mock.clone()).unwrap(), PrincipalId::new(vec![1]).unwrap()),
///     10,
/// );
/// let value = || PresentedInvitation::new(SecretString::new(format!("i{mock}"))).unwrap();
/// let phone = Contact::new("+12025550100".to_owned()).unwrap();
/// assert!(InvitationIssuance::new(acting(), value(), phone.clone(), 20).is_none());
/// let allow = PhoneOnlyInvitation::Allow;
/// assert!(InvitationIssuance::with_phone_policy(acting(), value(), phone, 20, allow).is_some());
/// ```
///
/// 連絡先の無い発行は作れない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{ActingSessionCondition, InvitationIssuance, PresentedInvitation};
/// fn f(a: ActingSessionCondition, i: PresentedInvitation) {
///     let _ = InvitationIssuance::new(a, i, 20);
/// }
/// ```
///
/// 構造体リテラルでは作れない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{
///     ActingSessionCondition, Contact, InvitationIssuance, PresentedInvitation,
/// };
/// fn f(acting: ActingSessionCondition, invitation: PresentedInvitation, contact: Contact) {
///     let _ = InvitationIssuance { acting, invitation, contact, expires_at_ms: 20 };
/// }
/// ```
pub struct InvitationIssuance {
    acting: ActingSessionCondition,
    invitation: PresentedInvitation,
    contact: Contact,
    expires_at_ms: i64,
    role: PrincipalRole,
    handle: Option<InvitationHandle>,
}

impl InvitationIssuance {
    /// 操作中のセッションの条件・招待の値・連絡先・期限（UTC の Unix ミリ秒）から作る。
    ///
    /// 期限が発行の時刻（`acting.at_ms()`）以前なら `None`（作った時点で期限切れの招待を作らない。AUDB-16）。
    /// 電話番号の連絡先も `None`（[`PhoneOnlyInvitation::Reject`] と同じ）。
    /// 期限が発行の時刻から 7 日を超えるとき、差が桁あふれするときも `None`（LIFE-8・LIFE-17）。
    /// 設定（`AuthConfig::invitation_ttl`）の値との一致は、この型では見ない。
    /// 招待の値の形も見ない。43 文字の base64url（詰めなし。256 ビットの乱数）でない値は、
    /// 保存できても [`verify_invitation`](crate::invitation::verify_invitation) が受けない。
    pub fn new(
        acting: ActingSessionCondition,
        invitation: PresentedInvitation,
        contact: Contact,
        expires_at_ms: i64,
    ) -> Option<Self> {
        Self::with_phone_policy(
            acting,
            invitation,
            contact,
            expires_at_ms,
            PhoneOnlyInvitation::Reject,
        )
    }

    /// 電話番号の連絡先の扱いを指定して作る。ほかの条件は [`Self::new`] と同じ。
    ///
    /// `phone_only` には設定（`AuthConfig::phone_only_invitation`）の値を渡す。
    pub fn with_phone_policy(
        acting: ActingSessionCondition,
        invitation: PresentedInvitation,
        contact: Contact,
        expires_at_ms: i64,
        phone_only: PhoneOnlyInvitation,
    ) -> Option<Self> {
        if expires_at_ms <= acting.at_ms() {
            return None;
        }
        let lifetime_ms = expires_at_ms.checked_sub(acting.at_ms())?;
        if u128::try_from(lifetime_ms).ok()? > MAX_INVITATION_TTL.as_millis() {
            return None;
        }
        if contact.is_phone() && phone_only != PhoneOnlyInvitation::Allow {
            return None;
        }
        Some(Self {
            acting,
            invitation,
            contact,
            expires_at_ms,
            role: PrincipalRole::Member,
            handle: None,
        })
    }

    /// 招待で作る本人の役割を指定する。
    ///
    /// - 前提: 呼び出し側が、その役割の招待を組込み先の認可に問うている（`HOST-14`）。
    /// - 保存の操作には、役割に対応する記録の種別を添える（[`InvitationStore::issue_invitation`]）。
    #[must_use]
    pub fn with_role(mut self, role: PrincipalRole) -> Self {
        self.role = role;
        self
    }

    /// 一覧と取り消しで招待を指す識別子を付ける。
    #[must_use]
    pub fn with_handle(mut self, handle: InvitationHandle) -> Self {
        self.handle = Some(handle);
        self
    }

    /// 招待を指す識別子。`None` の入力は保存しない（[`InvitationStore::issue_invitation`]）。
    pub fn handle(&self) -> Option<&InvitationHandle> {
        self.handle.as_ref()
    }

    /// 招待で作る本人の役割。
    pub fn role(&self) -> PrincipalRole {
        self.role
    }

    /// 書き込みの条件にする操作中のセッション。
    pub fn acting_session(&self) -> &ActingSessionCondition {
        &self.acting
    }

    /// 発行する招待の値。
    pub fn invitation(&self) -> &PresentedInvitation {
        &self.invitation
    }

    /// 招待に結び付ける連絡先。
    pub fn contact(&self) -> &Contact {
        &self.contact
    }

    /// 期限（UTC の Unix ミリ秒）。
    pub fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }
}

impl fmt::Debug for InvitationIssuance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InvitationIssuance(<redacted>)")
    }
}

/// 未使用の招待の取り消しの入力（仮称）。欄は private。`Debug` は固定の文字列。
///
/// 本人と時刻は `acting` からだけ取る。
pub struct InvitationRevocation {
    acting: ActingSessionCondition,
    handle: InvitationHandle,
}

impl InvitationRevocation {
    /// 操作中のセッションの条件と、取り消す招待の識別子から作る。
    pub fn new(acting: ActingSessionCondition, handle: InvitationHandle) -> Self {
        Self { acting, handle }
    }

    /// 書き込みの条件にする操作中のセッション。
    pub fn acting_session(&self) -> &ActingSessionCondition {
        &self.acting
    }

    /// 取り消す招待の識別子。
    pub fn handle(&self) -> &InvitationHandle {
        &self.handle
    }
}

impl fmt::Debug for InvitationRevocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InvitationRevocation(<redacted>)")
    }
}

/// 未使用の招待の一覧の 1 行（仮称）。欄は private。`Debug` は固定の文字列（連絡先を持つため）。
///
/// 発行した本人の ID・招待の値・そのハッシュは持たない。
#[derive(Clone)]
pub struct OpenInvitation {
    handle: InvitationHandle,
    contact: Contact,
    role: PrincipalRole,
    expires_at_ms: i64,
}

impl OpenInvitation {
    /// 保存した行の値から作る。
    pub fn new(
        handle: InvitationHandle,
        contact: Contact,
        role: PrincipalRole,
        expires_at_ms: i64,
    ) -> Self {
        Self {
            handle,
            contact,
            role,
            expires_at_ms,
        }
    }

    /// 取り消しで指す識別子。
    pub fn handle(&self) -> &InvitationHandle {
        &self.handle
    }

    /// 招待に結び付く連絡先。
    pub fn contact(&self) -> &Contact {
        &self.contact
    }

    /// 招待で作る本人の役割。
    pub fn role(&self) -> PrincipalRole {
        self.role
    }

    /// 期限（UTC の Unix ミリ秒）。
    pub fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }
}

impl fmt::Debug for OpenInvitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpenInvitation(<redacted>)")
    }
}

/// 提示された再招待の値（仮称）。平文を [`SecretString`] で受ける。
///
/// [`PresentedInvitation`] とは別の型で、招待と再招待の値を型で取り違えない。
/// ハッシュ化と照会は実装（組込み先）が行う（DPOL-47・LIB-2）。
/// `Debug` は固定の文字列で、`Display`・`PartialEq`・`Clone` は実装しない（SECR-11・SECR-30）。
pub struct PresentedReinvitation(SecretString);

impl PresentedReinvitation {
    /// 招待と同じ 43 文字の base64url（詰めなし）でなければ、理由を区別せず `None`（#8333。人の確認待ち）。
    ///
    /// 末尾の余りの 2 ビットは見ない。
    pub fn new(secret: SecretString) -> Option<Self> {
        // SECR-16: expose は形の検査の中だけ。
        if has_invitation_shape(secret.expose()) {
            Some(Self(secret))
        } else {
            None
        }
    }

    /// 再招待の値。`expose` はハッシュ化の直前だけで呼ぶ（SECR-16）。
    pub fn secret(&self) -> &SecretString {
        &self.0
    }
}

impl fmt::Debug for PresentedReinvitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PresentedReinvitation(<redacted>)")
    }
}

/// 再招待の消費と、既存の本人への新しい credential の登録の入力（仮称）。欄は private。
///
/// 本人 ID の欄を持たない。呼び出し側は作る本人も付け替え先の本人も選べず、本人は再招待の行に
/// 結び付いた既存の本人として実装が引く（AUDB-49・LIFE-5）。
/// `Clone`・`PartialEq` は実装せず、`Debug` は固定の文字列（秘密値を含むため。SECR-11）。
pub struct ReinvitationRedemption {
    reinvitation: PresentedReinvitation,
    new_credential: CredentialId,
}

impl ReinvitationRedemption {
    /// 再招待と、登録する新しい credential の識別子から作る。
    pub fn new(reinvitation: PresentedReinvitation, new_credential: CredentialId) -> Self {
        Self {
            reinvitation,
            new_credential,
        }
    }

    /// 提示された再招待。
    pub fn reinvitation(&self) -> &PresentedReinvitation {
        &self.reinvitation
    }

    /// 登録する新しい credential の識別子。持ち主は再招待に結び付いた既存の本人。
    pub fn new_credential(&self) -> &CredentialId {
        &self.new_credential
    }
}

impl fmt::Debug for ReinvitationRedemption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReinvitationRedemption(<redacted>)")
    }
}

/// 管理者が発行する再招待の有効期間（`LIFE-17`。設定の対象外〔`D-2026-12-28-1` の (3)(l)〕。招待の期間とは別の値）。
const REINVITATION_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// 管理者の再招待の発行 1 回分の入力（仮称）。欄は private。`Debug` は固定の文字列（SECR-11）。
///
/// 発行した本人と時刻は `acting` からだけ取り、期限は「発行の時刻 + 24 時間」（`LIFE-17`）で、どちらも引数で渡せない。
/// `Clone`・`PartialEq` は実装しない。
///
/// ```
/// use fandhe_auth_core::db_contract::{
///     ActingSessionCondition, ChangeKind, PresentedReinvitation, PrincipalId, Recorded,
///     ReinvitationIssuance,
/// };
/// fn f(a: ActingSessionCondition, t: PrincipalId, r: PresentedReinvitation) {
///     if let Some(one) = ReinvitationIssuance::new(a, t, r) {
///         let _ = Recorded::new(one, ChangeKind::AdministratorReinvitationIssuance);
///     }
/// }
/// ```
///
/// 期限を渡す口は無い。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{
///     ActingSessionCondition, PresentedReinvitation, PrincipalId, ReinvitationIssuance,
/// };
/// fn f(a: ActingSessionCondition, t: PrincipalId, r: PresentedReinvitation) {
///     let _ = ReinvitationIssuance::new(a, t, r, 20);
/// }
/// ```
///
/// 発行した本人を渡す口も無い。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{
///     ActingSessionCondition, PresentedReinvitation, PrincipalId, ReinvitationIssuance,
/// };
/// fn f(a: ActingSessionCondition, t: PrincipalId, r: PresentedReinvitation, by: PrincipalId) {
///     let _ = ReinvitationIssuance::new(a, t, r, by);
/// }
/// ```
///
/// 構造体リテラルでは作れない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{
///     ActingSessionCondition, PresentedReinvitation, PrincipalId, ReinvitationIssuance,
/// };
/// fn f(acting: ActingSessionCondition, target: PrincipalId, reinvitation: PresentedReinvitation) {
///     let _ = ReinvitationIssuance { acting, target, reinvitation, expires_at_ms: 20 };
/// }
/// ```
///
/// 記録で包まない素の入力は渡せない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{InvitationStore, ReinvitationIssuance};
/// async fn f(s: &impl InvitationStore, i: ReinvitationIssuance) {
///     let _ = s.issue_reinvitation(i).await;
/// }
/// ```
pub struct ReinvitationIssuance {
    acting: ActingSessionCondition,
    target: PrincipalId,
    reinvitation: PresentedReinvitation,
    expires_at_ms: i64,
}

impl ReinvitationIssuance {
    /// 操作中のセッションの条件・再招待する本人・再招待の値から作る。
    ///
    /// 対象が操作者自身（`LIFE-40`）と、期限の和が桁あふれするときは `None`。
    /// 値の形は [`PresentedReinvitation::new`] が見る。
    pub fn new(
        acting: ActingSessionCondition,
        target: PrincipalId,
        reinvitation: PresentedReinvitation,
    ) -> Option<Self> {
        if target == *acting.principal() {
            return None;
        }
        let ttl_ms = i64::try_from(REINVITATION_TTL.as_millis()).ok()?;
        let expires_at_ms = acting.at_ms().checked_add(ttl_ms)?;
        Some(Self {
            acting,
            target,
            reinvitation,
            expires_at_ms,
        })
    }

    /// 書き込みの条件にする操作中のセッション。本人が発行した本人になる。
    pub fn acting_session(&self) -> &ActingSessionCondition {
        &self.acting
    }

    /// 再招待する既存の本人。
    pub fn target(&self) -> &PrincipalId {
        &self.target
    }

    /// 発行する再招待の値。
    pub fn reinvitation(&self) -> &PresentedReinvitation {
        &self.reinvitation
    }

    /// 期限（UTC の Unix ミリ秒）。
    pub fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }
}

impl fmt::Debug for ReinvitationIssuance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReinvitationIssuance(<redacted>)")
    }
}

/// 登録を開始したブラウザへの結び付けの値（仮称）。平文を [`SecretString`] で受ける。
///
/// ハッシュ化と照会は実装（組込み先）が行う（DPOL-47・LIB-2）。
/// `Debug` は固定の文字列で、`Display`・`PartialEq`・`Clone` は実装しない（SECR-11・SECR-30）。
pub struct RegistrationBinding(SecretString);

impl RegistrationBinding {
    /// 空なら `None`。
    pub fn new(secret: SecretString) -> Option<Self> {
        if secret.expose().is_empty() {
            None
        } else {
            Some(Self(secret))
        }
    }

    /// 結び付けの値。`expose` はハッシュ化の直前だけで呼ぶ（SECR-16）。
    pub fn secret(&self) -> &SecretString {
        &self.0
    }
}

impl fmt::Debug for RegistrationBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RegistrationBinding(<redacted>)")
    }
}

/// 登録の冪等の記録の書き込みの入力（仮称）。欄は private。
///
/// 冪等のキーは `state`。結び付けは必須で、無いまま照合を通す経路を作らない。
/// `Clone`・`PartialEq` は実装せず、`Debug` は固定の文字列（SECR-11）。
///
/// 構造体リテラルでは作れず、複製できない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::RegistrationAttempt;
/// fn f(a: RegistrationAttempt) { let _ = a.clone(); }
/// ```
pub struct RegistrationAttempt {
    state: WebauthnStateId,
    invitation: PresentedInvitation,
    principal: PrincipalId,
    credential: CredentialId,
    binding: RegistrationBinding,
    at_ms: i64,
}

impl RegistrationAttempt {
    /// 状態・招待・登録された本人と credential・結び付け・時刻（UTC の Unix ミリ秒）から作る。
    pub fn new(
        state: WebauthnStateId,
        invitation: PresentedInvitation,
        principal: PrincipalId,
        credential: CredentialId,
        binding: RegistrationBinding,
        at_ms: i64,
    ) -> Self {
        Self {
            state,
            invitation,
            principal,
            credential,
            binding,
            at_ms,
        }
    }

    /// 冪等のキー。
    pub fn state(&self) -> &WebauthnStateId {
        &self.state
    }

    /// 登録に使った招待。
    pub fn invitation(&self) -> &PresentedInvitation {
        &self.invitation
    }

    /// 登録された本人。
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// 登録された credential。
    pub fn credential(&self) -> &CredentialId {
        &self.credential
    }

    /// 登録を開始したブラウザへの結び付け。
    pub fn binding(&self) -> &RegistrationBinding {
        &self.binding
    }

    /// 時刻（UTC の Unix ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
}

impl fmt::Debug for RegistrationAttempt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RegistrationAttempt(<redacted>)")
    }
}

/// 登録の再送の照合の入力（仮称）。欄は private。`Debug` は固定の文字列（SECR-11）。
pub struct RegistrationReplay {
    state: WebauthnStateId,
    invitation: PresentedInvitation,
    credential: CredentialId,
    binding: RegistrationBinding,
}

impl RegistrationReplay {
    /// 再送された状態・招待・credential・結び付けから作る。
    pub fn new(
        state: WebauthnStateId,
        invitation: PresentedInvitation,
        credential: CredentialId,
        binding: RegistrationBinding,
    ) -> Self {
        Self {
            state,
            invitation,
            credential,
            binding,
        }
    }

    /// 冪等のキー。
    pub fn state(&self) -> &WebauthnStateId {
        &self.state
    }

    /// 再送された招待。
    pub fn invitation(&self) -> &PresentedInvitation {
        &self.invitation
    }

    /// 再送された credential。
    pub fn credential(&self) -> &CredentialId {
        &self.credential
    }

    /// 再送した側の結び付け。
    pub fn binding(&self) -> &RegistrationBinding {
        &self.binding
    }

    /// 照合で一致しなかった要求の招待と結び付けを、平文を複製せずに戻す。
    pub(crate) fn into_presented(self) -> (PresentedInvitation, RegistrationBinding) {
        (self.invitation, self.binding)
    }
}

impl fmt::Debug for RegistrationReplay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RegistrationReplay(<redacted>)")
    }
}

/// 招待の永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// 原子的な単位: 招待の消費・本人の作成・最初の credential の登録は 1 つの操作で、置き場はこの trait（AUDB-14）。
/// 本人を単独で作る操作は `PrincipalStore` に置かない。
///
/// 破壊的変更（TASK-610 2/8）: 必須メソッド `redeem_reinvitation` を足した。既存の実装者は足さないとコンパイルできない。
/// 破壊的変更（TASK-610 4/8）: 必須メソッド `record_registration_attempt`・`match_registration_attempt` を足した。同様に足さないとコンパイルできない。
/// 破壊的変更（TASK-815）: 必須メソッド `find_invitation` を足した。同様に足さないとコンパイルできない。
///
/// ```
/// use fandhe_auth_core::db_contract::{
///     InvitationRedemption, InvitationStore, PresentedInvitation, PrincipalId, Recorded, RegistrationAttempt,
///     RegistrationReplay, ReinvitationRedemption, StoreError,
/// };
/// use fandhe_auth_core::invitation::InviteRecord;
/// struct Unit;
/// impl InvitationStore for Unit {
///     fn redeem_invitation(
///         &self,
///         _redemption: Recorded<InvitationRedemption>,
///         _now_ms: i64,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Ok(()))
///     }
///     fn redeem_reinvitation(
///         &self,
///         _redemption: Recorded<ReinvitationRedemption>,
///         _now_ms: i64,
///     ) -> impl std::future::Future<Output = Result<PrincipalId, StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
///     fn record_registration_attempt(
///         &self,
///         _attempt: Recorded<RegistrationAttempt>,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
///     fn match_registration_attempt(
///         &self,
///         _replay: &RegistrationReplay,
///     ) -> impl std::future::Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
///     fn find_invitation(
///         &self,
///         _invitation: &PresentedInvitation,
///     ) -> impl std::future::Future<Output = Result<InviteRecord, StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
/// }
/// ```
///
/// 消費・照会・冪等の記録の操作は必須で、本体の無い実装は通らない（既定の実装で緩めない。HOST-23）。
/// 発行・取り消し・一覧は、何も書かず未対応の誤りを返す既定の実装を持つ（fail-closed）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::InvitationStore;
/// struct Unit;
/// impl InvitationStore for Unit {}
/// ```
///
/// 欄は private で、構造体リテラルでは作れない（`new` で作る）。
///
/// ```
/// use fandhe_auth_core::db_contract::{
///     CredentialId, InvitationRedemption, PresentedInvitation, PrincipalId, RegistrationBinding, WebauthnStateId,
/// };
/// use fandhe_auth_secret::SecretString;
/// use std::hash::{BuildHasher, Hasher};
/// // 模擬値は実行ごとに変わる値から作る（SECR-23。リテラルを書かない）。
/// let mock = format!("{:016x}", std::collections::hash_map::RandomState::new().build_hasher().finish());
/// let r = InvitationRedemption::new(
///     PresentedInvitation::new(SecretString::new(mock.clone())).unwrap(),
///     PrincipalId::new(vec![1]).unwrap(),
///     CredentialId::new(vec![2]).unwrap(),
///     WebauthnStateId::new(vec![3]).unwrap(),
///     RegistrationBinding::new(SecretString::new(format!("b{mock}"))).unwrap(),
/// );
/// assert_eq!(r.first_credential().principal(), r.principal());
/// ```
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::InvitationRedemption;
/// let _ = InvitationRedemption {
///     invitation: todo!(), principal: todo!(), first_credential: todo!(), state: todo!(), binding: todo!(),
/// };
/// ```
///
/// 招待の値は複製できない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::PresentedInvitation;
/// fn f(p: PresentedInvitation) { let _ = p.clone(); }
/// ```
///
/// 再招待の値も複製できない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::PresentedReinvitation;
/// fn f(p: PresentedReinvitation) { let _ = p.clone(); }
/// ```
///
/// 再招待の入力は構造体リテラルでは作れず、本人 ID を渡す口も無い（`new` は 2 引数）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::ReinvitationRedemption;
/// let _ = ReinvitationRedemption { reinvitation: todo!(), new_credential: todo!() };
/// ```
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{CredentialId, PresentedReinvitation, PrincipalId, ReinvitationRedemption};
/// fn f(r: PresentedReinvitation) {
///     let _ = ReinvitationRedemption::new(r, CredentialId::new(vec![1]).unwrap(), PrincipalId::new(vec![2]).unwrap());
/// }
/// ```
///
/// 再招待も記録で包まない素の入力は渡せない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{InvitationStore, ReinvitationRedemption};
/// async fn f(s: &impl InvitationStore, r: ReinvitationRedemption) {
///     let _ = s.redeem_reinvitation(r, 0).await;
/// }
/// ```
///
/// 記録で包まない素の入力は渡せない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{InvitationRedemption, InvitationStore};
/// async fn f(s: &impl InvitationStore, r: InvitationRedemption) {
///     let _ = s.redeem_invitation(r, 0).await;
/// }
/// ```
///
/// 記録で包まない素の発行の入力は渡せない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{InvitationIssuance, InvitationStore};
/// async fn f(s: &impl InvitationStore, i: InvitationIssuance) {
///     let _ = s.issue_invitation(i).await;
/// }
/// ```
///
/// 招待の発行の操作は連絡先を必須で受ける（IDLK-26。[`InvitationIssuance`] に連絡先の無い形は無い）。
pub trait InvitationStore: Send + Sync {
    /// 招待を消費し、本人を作り、最初の credential を登録する（AUDB-14）。
    ///
    /// 契約:
    /// - 招待の条件付きの消費・本人の作成・最初の credential の登録・`Recorded` の全ての記録の書き込みを、
    ///   1 つのトランザクションで行う。成功なら全部が残り、失敗なら全部が無かったことになる（AUDB-2・HOST-11・HOST-12）。
    ///   読んでから書く 2 往復に分けない。消費は未消費・未失効のときだけの条件付き更新で守る（AUDB-15）。
    /// - 同じトランザクションで、連絡先（必須。連絡先の無い招待は拒否する。下記）・role（招待の行の値）・冪等の記録（`state` で一意）も書く
    ///   （AUDB-53・LIFE-12）。成功なら全部が残り、失敗なら全部が無かったことになる。
    ///   連絡先は招待の行から実装が引き、呼び出し側は渡せない（LIFE-18）。role は発行のときに招待の行へ保存した値を使い、
    ///   完了の呼び出し側は渡せない（LIFE-10。知らない値は [`StoreError::Unknown`] で全体を巻き戻す）。行の連絡先は [`Contact`](super::Contact) の規則に通して元の値を保存し、一意は比較用キーで判定する。
    ///   行の値が規則から外れるときは、消費せず全体を巻き戻して [`StoreError::Unknown`] を返す（AUDB-28）。
    ///   移行: 規則に合わない連絡先を持つ未消費の招待は完了できないので、規則に合う連絡先で発行し直す。招待に連絡先が無いときは消費せず、
    ///   [`Rejection::AlreadyConsumed`](super::Rejection::AlreadyConsumed) を返して何も書かない（IDLK-26。無い・消費済みと区別しない一様な拒否〔THRT-25〕。
    ///   期限切れなら連絡先の有無によらず `Expired`）。拒否の種類を一様の `AlreadyConsumed` に寄せることは Claude の案で、決める人は利用者。
    /// - `state` が既に記録されている・連絡先が別の本人と重なるときは [`Rejection::AlreadyRegistered`](super::Rejection::AlreadyRegistered)
    ///   を返して全体を巻き戻す。上書きしない（AUDB-15）。この分類は契約の内側で、連絡先が他の本人にあることの手掛かりに
    ///   なりうるので利用者への応答にそのまま出さない（THRT-25）。一様の拒否に揃えるかは未決（決める人は利用者）。
    /// - 招待が無い・消費済みは区別せず、同じ [`StoreError::Rejected`]
    ///   （[`Rejection::AlreadyConsumed`](super::Rejection::AlreadyConsumed)）を返す（THRT-25）。
    ///   存在し未消費だが `now_ms >= expires_at`（ちょうども）の期限切れだけは
    ///   [`Rejection::Expired`](super::Rejection::Expired)（AUDB-16）。分類はこの 2 つで一意に決まる。
    ///   期限は渡した `now_ms`（UTC の Unix ミリ秒）だけで判定し、DB・プロセスの時計を読まない。
    /// - 発行した本人の確認: 招待の行の発行者（[`Self::issue_invitation`] が保存する）の状態と役割を、同じ原子的な操作の中で読む。
    ///   停止・削除されておらず、役割が `Administrator` のときだけ成功にする。一般の招待でも同じ。役割の行が無いとき・
    ///   発行者の無い行（この列ができる前の行を含む）は拒否する。状態が読めないとき・未知の値は成功にせず [`StoreError::Unknown`]。
    ///   これらの拒否と取り消し済み（[`Self::revoke_invitation`]）は [`Rejection::AlreadyConsumed`](super::Rejection::AlreadyConsumed) で、
    ///   拒否では本人・招待・記録を変えない（THRT-25）。取り消し済みは期限切れでも `AlreadyConsumed`。
    ///   未消費・未取り消しで期限切れの行は、発行者を確かめるより先に `Expired` にする（連絡先の無い招待と同じ。Claude の案）。
    /// - 並行の義務: 発行者の停止・削除・降格がこの操作の確定より前に確定したら、成功を残さない。
    ///   停止・削除・降格の操作は、この確認が読む状態を同じ単位で書く。
    /// - 停止・削除・降格（役割の行を無くすことを含む）の操作の義務: 同じ単位で、その本人が発行した未消費の招待を使えなくする。
    ///   停止の解除や役割の戻しの後も使えないままにする（拒否は取り消し済みと同じ）。消費の時点の状態の確認だけでは足りない。
    ///   台帳の再適用（[`super::LedgerApplicationStore::reapply_ledger_records`]）も停止・削除を適用するので、この義務を負う。
    ///   停止と削除の操作（[`super::PrincipalStateStore::suspend_principal`]・
    ///   [`super::PrincipalStateStore::delete_principal`]）も同じ義務を負う。
    ///   降格の操作は今の契約に無く、足すときに同じ義務を当てる（追跡先は未定）。
    /// - 管理者の再招待にも同じ規則を当てる（`D-2026-12-31-3` の (3)(l)）。別の行と別の操作で、確認は
    ///   [`Self::redeem_reinvitation`] が持つ。
    /// - 発行した本人がいない招待: bootstrap の招待は今の契約に無く、作るときは発行者の無い行をこの操作に通さず、別の契約で扱う。
    /// - 本人 ID または credential ID が既にあれば [`Rejection::AlreadyRegistered`](super::Rejection::AlreadyRegistered)
    ///   を返す（AUDB-8・AUDB-30）。上書き・付け替えはしない。
    /// - 原子性: 成功なら全部が残り、拒否（`Rejected`）で確定したときは既存の状態を一切変えず、部分的に残る行は 0 件。
    ///   未消費の招待は未消費のまま残る（消費済みの招待を再提示した拒否では、消費済みのまま変えない）。
    ///   `Unknown` では反映の有無が全体として不明で、未消費のままとは保証しない（上の原子性は保たれ、全部か無しのどちらか）。
    /// - 同じ招待を同時に出しても、成功と作られる本人はちょうど 1 件（契約テストは TASK-592 3/4）。
    /// - `Retryable` は実装の中でトランザクションの最初から再試行してよい。`Unknown` は成功と読まず、
    ///   要求 ID を持たないのでそのまま繰り返さない（AUDB-28）。
    /// - トランザクション・接続・ロック・DB の誤りコード・問い合わせ文・秘密値を引数・戻り値・誤りに出さない
    ///   （AUDB-3・AUDB-5・DPOL-37・SECR-23）。拒否の種類は利用者への応答にそのまま出さない（THRT-25）。
    ///
    /// 登録状態の保存（`IDLK-21`・`AUDB-79`）: credential の保存と同じ原子的な単位で、登録状態を未登録のときだけ登録済みへ進める条件付き更新を行う。確定した拒否・ロールバックでは登録状態を変えない。`Unknown` は credential と登録状態が一体で反映済みかもしれない（`AUDB-28`）。
    ///
    /// 型は原子性を縛れない。実装（組込み先）の義務で、契約テストで確かめる。
    ///
    /// 記録の種別は `ChangeKind::PrincipalCreation` を使う。連絡先・role・冪等の記録ごとの種別は足さない。型で縛るかは未決（決める人は利用者）。
    /// 未決（決める人は利用者）: 名前・置き場、一様の拒否に `AlreadyConsumed` を使うこと、
    /// ハンドル（LIFE-13）を入力に入れるか（TASK-620・TASK-247 と合わせて決める）、WebAuthn の state の消費を同じ単位に入れるか。
    fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 結び付いた既存の本人への再招待を消費し、新しい credential を登録する（AUDB-49・LIFE-5）。
    ///
    /// 契約:
    /// - 再招待の条件付きの消費・結び付いた既存の本人への新しい credential の登録・`Recorded` の全ての記録の書き込みを、
    ///   1 つのトランザクションで行う（AUDB-2・HOST-11・HOST-12）。読んでから書く 2 往復に分けない。
    ///   消費は未消費・未失効のときだけの条件付き更新で守る（AUDB-15）。
    /// - 本人を作らない。本人の行を挿入する経路を持たない。成功の戻り値は結び付いた本人の ID で、消費の前後で変わらない
    ///   （AUDB-49・LIFE-5）。
    /// - 再招待が無い・消費済み・失効済み・結び付いた本人が無いは区別せず、同じ
    ///   [`Rejection::AlreadyConsumed`](super::Rejection::AlreadyConsumed) を返す（THRT-25）。
    ///   存在し未消費で `now_ms >= expires_at`（ちょうども）のときだけ [`Rejection::Expired`](super::Rejection::Expired)
    ///   （AUDB-16。時刻は引数だけで判定し、DB・プロセスの時計を読まない）。
    /// - credential ID が既にあれば [`Rejection::AlreadyRegistered`](super::Rejection::AlreadyRegistered)。
    ///   上書き・付け替えはしない（AUDB-8・AUDB-30）。
    /// - 拒否で確定したときは既存の状態を一切変えない。`Unknown` は成功と読まず、そのまま繰り返さない（AUDB-28）。
    ///   同じ再招待を同時に出しても、成功はちょうど 1 件。
    /// - 発行した本人の確認（`D-2026-12-31-3` の (3)(l)）: 再招待の行の発行者（[`Self::issue_reinvitation`] が保存する）が
    ///   停止・削除されていない `Administrator` かを、消費と同じ原子的な操作の中で読む。満たさないとき・役割の行が
    ///   無いとき・発行者の無い行は [`Rejection::AlreadyConsumed`](super::Rejection::AlreadyConsumed) で、何も変えない
    ///   （発行者の無い行の拒否は Claude の案）。状態が読めないとき・未知の値は [`StoreError::Unknown`]。
    ///   消費済み・失効済みの行は期限を過ぎても `AlreadyConsumed`。未失効で期限切れの行は、発行者を確かめるより先に
    ///   `Expired`（Claude の案）。
    ///   運用コマンドの再招待（`TASK-265`）の扱いは未決。発行者の無い行や仮の発行者の行をこの操作に通さず、
    ///   着手の前に利用者に伺う。
    /// - 停止・削除・降格（役割の行を無くすことを含む）の操作の義務: 同じ単位で、その本人が発行した未消費の再招待を
    ///   使えなくする。解除や復帰の後も使えないままにする。消費の時点の状態の確認だけでは足りない。
    ///   停止と削除の操作（[`super::PrincipalStateStore::suspend_principal`]・
    ///   [`super::PrincipalStateStore::delete_principal`]）はこの義務を負う。
    /// - 並行の義務: 発行者の停止・削除・降格がこの操作の確定より前に確定したら、成功を残さない。
    /// - トランザクション・接続・ロック・DB の誤りコード・問い合わせ文・秘密値を引数・戻り値・誤りに出さない
    ///   （AUDB-3・AUDB-5・DPOL-37・SECR-23）。
    ///
    /// この操作に含めないもの: 旧い passkey の全削除、旧いセッション・refresh の失効と通知（LIFE-41・LIFE-34・LIFE-60）、
    /// 認証セッションの発行、再招待の発行（[`Self::issue_reinvitation`]）、停止中の本人の拒否（TASK-267）。
    /// この操作だけで LIFE-41 を満たしたと読まない。
    ///
    /// 登録状態の保存（`IDLK-21`・`AUDB-79`）: credential の保存と同じ原子的な単位で、登録状態を未登録のときだけ登録済みへ進める条件付き更新を行う。確定した拒否・ロールバックでは登録状態を変えない。`Unknown` は credential と登録状態が一体で反映済みかもしれない（`AUDB-28`）。
    ///
    /// 型は原子性を縛れない。実装（組込み先）の義務で、契約テストで確かめる。
    ///
    /// 記録の種別は `ChangeKind::PrincipalCreation` を使わない（本人を作らないため）。どの種別を使うかは未決（決める人は利用者）。
    /// 未決（決める人は利用者）: 名前・置き場、一様の拒否に `AlreadyConsumed` を使うこと、戻り値で本人 ID を返すこと。
    // TODO(TASK-264): 完了の 1 操作（旧い passkey の全削除・失効と同じ単位）を足し、完了の経路では本操作だけを呼ばない。
    fn redeem_reinvitation(
        &self,
        redemption: Recorded<ReinvitationRedemption>,
        now_ms: i64,
    ) -> impl Future<Output = Result<PrincipalId, StoreError>> + Send;

    /// 登録の冪等の記録を 1 度だけ書く（AUDB-49・LIFE-11）。
    ///
    /// 契約:
    /// - 状態と `Recorded` の記録を 1 つの原子的な操作で書く（HOST-11・HOST-12・AUDB-2）。時刻は引数だけで受ける（AUDB-16）。
    /// - 一意は `state` に置き、DB の条件で守る。読んでから書く 2 往復にしない（AUDB-15・AUDB-3）。
    /// - 同じ `state` が既にあれば [`Rejection::AlreadyRegistered`](super::Rejection::AlreadyRegistered)。上書きしない。
    /// - 本人が無ければ [`Rejection::AlreadyConsumed`](super::Rejection::AlreadyConsumed) を返し、行を作らない
    ///   （本人を作る経路にしない。LIFE-5）。分類は未決（決める人は利用者）。
    /// - `Unknown` は成功と読まず、そのまま繰り返さない（AUDB-28）。
    ///   トランザクション・DB の誤りコード・問い合わせ文・秘密値を誤りに出さない（AUDB-3・AUDB-5・SECR-23）。
    ///
    /// 登録の完了の経路では `redeem_invitation` が同じ記録を同じトランザクションで書くので、この操作を使わない（AUDB-53。TASK-620 2/4）。
    /// 型は原子性を縛れない。実装（組込み先）の義務で、契約テストで確かめる。記録の種別は未決（決める人は利用者）。
    // TODO(TASK-620): 3/4・4/4 の試験を足した後で、この単独の口を残すかを利用者に伺う。
    fn record_registration_attempt(
        &self,
        attempt: Recorded<RegistrationAttempt>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 登録の再送が記録と全て一致するかを照合し、一致したときだけ記録済みの本人を返す（LIFE-11）。
    ///
    /// 契約:
    /// - 読み取りだけで、1 文で行う。トランザクション・接続・ロックを外に出さない（AUDB-2・AUDB-3・DPOL-37）。
    /// - `state`・招待・credential・結び付けの全てが一致したときだけ `Some`。比較は実装がハッシュで行う。
    /// - 記録が無いときと一部だけ一致したときは、どちらも `None` で区別しない（THRT-25）。
    /// - 照会の失敗は `None` に倒さず `Err` を返す。セッションを発行する経路は持たない（LIFE-11）。
    /// - 結果を利用者への応答にそのまま出さない。
    fn match_registration_attempt(
        &self,
        replay: &RegistrationReplay,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send;

    /// 管理者の再招待を 1 件発行して保存する（LIFE-40・SESS-38）。
    ///
    /// 契約:
    /// - 判定の順は「記録の種別 → 操作中のセッションの条件 → 発行した本人が停止・削除されていない管理者か → 対象 →
    ///   値の重複」。全部の判定と書き込みと `Recorded` の記録を 1 つの原子的な操作で行う。読んでから書く 2 往復にしない
    ///   （AUDB-2・HOST-11・HOST-12）。
    /// - 操作中のセッションの条件（定義は [`ActingSessionCondition`]）の不成立・発行した本人の失格・対象がいない・対象が
    ///   停止中か削除済みは区別せず [`Rejection::AlreadyConsumed`](super::Rejection::AlreadyConsumed) を返し、行・記録・
    ///   旧い再招待を変えない（THRT-25）。この種類を使うのは Claude の案。
    /// - 対象が管理者か、全ての手段を失ったかは、この操作では見ない（どちらを持つ側が見るかは未定。決める人は利用者）。
    /// - 値の重複は [`Rejection::AlreadyRegistered`](super::Rejection::AlreadyRegistered)。上書きしない。
    /// - 保存するのは値の鍵なし SHA-256 だけ（SECR-1・SECR-34）。発行した本人（`acting_session().principal()`）も行に
    ///   保存する。平文と発行した本人の ID は戻り値・誤り・ログに出さない（SECR-23）。
    /// - 同じ操作で、同じ対象の未消費の旧い再招待を、発行した本人によらず全部使えなくする。失敗した発行は旧い再招待を
    ///   変えない。
    /// - 記録は [`ChangeKind::AdministratorReinvitationIssuance`](super::ChangeKind::AdministratorReinvitationIssuance) がちょうど 1 件で、記録の対象は
    ///   発行した本人（Claude の案）。欠け・余分・別の種別は何も書かず [`StoreError::Unknown`]。
    /// - 時刻は `acting.at_ms()` だけを使う（AUDB-16）。`Unknown` は成功と読まず、そのまま繰り返さない（AUDB-28）。
    /// - 並行の義務: 操作中のセッションの失効、発行した本人の停止・削除・降格（役割の行を無くすことを含む）、対象の
    ///   停止・削除がこの操作の確定より前に確定したら、成功を残さない。この操作が先に確定したら、後から確定する
    ///   発行した本人の停止・削除・降格は、この操作が書いた再招待も使えなくし、解除や復帰の後も戻さない。
    ///   同じ対象への発行を同時に出しても、使える再招待は 1 件以下（最後の文は Claude の案）。
    /// - 既定の実装は何も書かず未対応の誤り（`StoreError::unsupported()`）を返す（fail-closed。`HOST-23`）。
    fn issue_reinvitation(
        &self,
        issuance: Recorded<ReinvitationIssuance>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async move {
            let _ = issuance;
            Err(StoreError::unsupported())
        }
    }

    /// 招待を 1 件発行して保存する（LIFE-7・SESS-38）。
    ///
    /// 契約:
    /// - 操作中のセッションの条件（定義は [`ActingSessionCondition`]）の確認・招待の挿入・`Recorded` の全記録を
    ///   1 つの原子的な操作で行う。読んでから書く 2 往復にしない（AUDB-2・HOST-11・HOST-12）。
    /// - 保存するのは招待の値の鍵なし SHA-256 だけ。平文・可逆な形を列・記録・誤り・ログに出さない
    ///   （SECR-1・SECR-34・SECR-23）。連絡先と期限は入力のとおり招待の行に持つ。
    /// - 条件の不成立は理由を区別せず [`Rejection::AlreadyConsumed`](super::Rejection::AlreadyConsumed) を返し、
    ///   行も記録も変えない（THRT-25）。この種類を使うのは Claude の案で、決める人は利用者。
    /// - 入力の連絡先の比較用キー（[`Contact::comparison_key`](super::Contact::comparison_key)）が登録済みの本人の
    ///   連絡先と一致すれば、同じ 1 操作の中で拒否し、行も記録も書かない（`LIFE-18`）。比べる相手は登録済みの本人の連絡先である。
    ///   未消費の招待どうしの重複をどう扱うかは、この契約では決めない（未決。決める人は利用者）。
    ///   発行と同時に登録が確定した場合は招待が残りうるが、消費の操作の一意の検査が拒否する。
    /// - 判定の順は条件が先、重複（連絡先・値）が後。重複はどちらも
    ///   [`Rejection::AlreadyRegistered`](super::Rejection::AlreadyRegistered) で区別せず、上書きしない。
    ///   この拒否は連絡先の有無の手掛かりになるので、利用者への応答にそのまま出さない（`THRT-25`）。
    ///   種類は Claude の案で、決める人は利用者。
    /// - 時刻は `acting.at_ms()` だけを使う（AUDB-16）。成否不明は `Unknown` で、成功と読まず、そのまま繰り返さない（AUDB-28）。
    /// - 招待の行に役割（[`InvitationIssuance::role`]）を保存する（`LIFE-10`）。
    /// - 同じ 1 操作で、発行した本人（`acting_session().principal()`）を招待の行に保存する。呼び出し側が別の本人を
    ///   指定する口は無い。この ID は戻り値・一覧・誤り・ログに出さない。
    /// - 同じ 1 操作で、発行した本人が停止・削除されていない管理者であることも確かめる。満たさなければ何も書かず、
    ///   操作中のセッションの条件の不成立と同じ拒否にする（失格の間に出た招待が復帰の後に使えないようにする）。
    /// - 識別子（[`InvitationIssuance::handle`]）を招待の行に保存し、一意にする。識別子の無い入力は何も書かず
    ///   [`StoreError::Unknown`]（取り消せない招待を作らない）。識別子の重複は `AlreadyRegistered`。
    /// - 記録の種別は役割が一般なら `Issuance`、管理者なら `AdministratorInvitationIssuance` で、記録の対象は
    ///   発行した本人（Claude の案）。
    /// - 保存先の義務: 記録に役割に対応する種別が無い（0 件を含む）か、もう一方の種別か未知の種別があれば、何も書かず
    ///   [`StoreError::Unknown`] を返す（HOST-11・HOST-12）。この検査は操作中のセッションの条件と重複より先に行う。
    /// - 既定の実装は何も書かず未対応の誤り（`StoreError::unsupported()`）を返す（fail-closed。`HOST-23`）。
    fn issue_invitation(
        &self,
        issuance: Recorded<InvitationIssuance>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async move {
            let _ = issuance;
            Err(StoreError::unsupported())
        }
    }

    /// 提示された招待を照会する。登録の開始の検証（[`verify_invitation`](crate::invitation::verify_invitation)）が使う。
    ///
    /// 契約:
    /// - 読み取りだけで、1 文で行う。招待を消費せず、何も書かない。
    /// - 消費（`redeem_invitation`）と同じ保存先・同じハッシュ（招待の値の鍵なし SHA-256。SECR-34）で引く。
    /// - 該当が無い・連絡先の無い招待（IDLK-26。消費できない）は `Ok(InviteRecord::NotFound)`。
    /// - 該当があれば、行の期限（UTC の Unix ミリ秒）と状態をそのまま返す。期限は判定せず、DB・プロセスの時計を
    ///   読まない（AUDB-16。判定は本体）。使用済み・失効の行は、その状態か `NotFound` を返し、未使用と返さない。
    /// - 取り消し済みの行・発行者の無い行・発行者が [`Self::redeem_invitation`] の条件を満たさない行も未使用と返さない
    ///   （`Revoked` か `NotFound`）。最終の判定は消費が持つ。
    /// - `Err` は照会の失敗だけに使い、招待の状態を表すのに使わない（列挙の差になる。THRT-25）。
    ///   誤りに DB の誤りコード・問い合わせ文・秘密値を出さない（AUDB-5・SECR-23）。
    /// - 前段の試行の制限を通らずに直接呼べる。型では防げないので、登録の開始の経路は `verify_invitation` を通す（HOST-26）。
    ///
    /// 必須のメソッドで、既定の実装は置かない（HOST-23）。
    fn find_invitation(
        &self,
        invitation: &PresentedInvitation,
    ) -> impl Future<Output = Result<InviteRecord, StoreError>> + Send;

    /// 未使用の招待を 1 件取り消す。
    ///
    /// 前提: 呼び出し側が、管理者の操作として組込み先の認可に問うている（`HOST-14`）。
    ///
    /// 契約:
    /// - 操作中のセッションの条件（定義は [`ActingSessionCondition`]）の確認・未消費かつ未取り消しの行の条件付き更新・
    ///   `Recorded` の全記録を 1 つの原子的な操作で行う。読んでから書く 2 往復にしない（AUDB-2・HOST-11・HOST-12）。
    /// - 同じ 1 操作で、操作した本人が停止・削除されていない管理者であることも確かめる。満たさなければ何も書かず、
    ///   操作中のセッションの条件の不成立と同じ拒否にする。
    ///   失効・停止・削除・降格がこの操作の確定より前に確定したら、成立させない。変化を待たせて先に確定するのはよい。
    /// - 条件の不成立・未知の識別子・消費済み・取り消し済みは区別せず
    ///   [`Rejection::AlreadyConsumed`](super::Rejection::AlreadyConsumed) を返し、何も変えない（THRT-25）。
    /// - 管理者は、ほかの管理者が発行した招待も取り消せる。招待を発行した本人で絞らない（`D-2026-12-28-4` の (3)(g)。#8169 の記録による）。
    /// - 同じ招待の消費（[`Self::redeem_invitation`]）と同時に起きても、成立するのは片方だけ。
    /// - 期限切れの未消費の行は取り消してよい。時刻は `acting.at_ms()` だけを使う（AUDB-16）。
    /// - 記録の種別は `Revocation` で、記録の対象は操作した本人（Claude の案）。`Revocation` が無いか、ほかの種別があれば、
    ///   何も書かず [`StoreError::Unknown`]。この検査は先に行う。
    /// - `Unknown` は成功と読まない（AUDB-28）。
    /// - 既定の実装は何も書かず未対応の誤り（`StoreError::unsupported()`）を返す（fail-closed。`HOST-23`）。
    fn revoke_invitation(
        &self,
        revocation: Recorded<InvitationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async move {
            let _ = revocation;
            Err(StoreError::unsupported())
        }
    }

    /// 未使用の招待の一覧を 1 ページ返す。
    ///
    /// 前提: 呼び出し側が、管理者の操作として組込み先の認可に毎ページ問うている（`HOST-14`）。
    ///
    /// 契約:
    /// - 読み取りだけで、何も書かない。1 ページは 1 文の読み取り。対象は未消費かつ未取り消しで `now_ms < expires_at` の行。
    /// - 停止・削除・降格で使えなくした行（[`Self::redeem_invitation`]）を含めるかは問わない（参照実装は含めない）。
    /// - 識別子・連絡先の無い行（この列ができる前の行）は含めない。
    /// - 並びは識別子の文字列のバイト順の昇順。DB の照合順序に任せない。
    /// - 返すのは `position` より後の行だけで、`limit` 件以下。後ろに対象の行がまだあるときは、ちょうど `limit` 件と
    ///   続きありを返す。無ければ続きなし。
    /// - `position` の識別子の行が対象から外れていても存在しなくても、誤りにせず値の比較で続ける。件数で飛ばさない。
    /// - 増減の保証: 最初のページから最後のページまで対象であり続けた行は、ちょうど 1 回出る。途中で発行された行は
    ///   出ても出なくてもよい。途中で対象から外れた行は、まだ読んでいなければ出ない。返した行は再び出ない。
    ///   続きありの後のページが 0 件になることはある。
    /// - 照会の失敗は、空のページや続きなしに倒さず `Err`。行の値が規則から外れるときは [`StoreError::Unknown`]。
    /// - 既定の実装は未対応の誤り（`StoreError::unsupported()`）を返す（`HOST-23`）。
    fn list_open_invitations(
        &self,
        limit: InvitationListLimit,
        position: &InvitationListPosition,
        now_ms: i64,
    ) -> impl Future<Output = Result<OpenInvitationList, StoreError>> + Send {
        async move {
            let _ = (limit, position, now_ms);
            Err(StoreError::unsupported())
        }
    }
}
