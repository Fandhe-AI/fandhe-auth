//! 墓標の台帳の記録を組み立てる型（actor・対象・変更・書き手の ID。名前は仮称で人の確認待ち）。
//!
//! 連絡先の値・scope・外部の subject・秘密値・自由文の欄は置かない（`ORST-4`）。
//! actor の規則は [`super::LedgerEntryKind::accepts_actor`] の 1 か所にある。

use super::{CredentialId, LedgerEntryKind, PrincipalId, SigningKeyId};
use crate::external_login::ConnectionId;
use std::fmt;

/// 運用担当の人の識別子（不透明な非空のバイト列）。`Debug` は値を出さない（SECR-23）。
///
/// 名前・メールアドレスなどの個人情報を入れないことは型で防げないので、呼び出し元の義務。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct LedgerOperatorId(Vec<u8>);

impl LedgerOperatorId {
    /// 空なら `None`。
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        (!bytes.is_empty()).then_some(Self(bytes))
    }

    /// 元のバイト列。
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for LedgerOperatorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LedgerOperatorId(..)")
    }
}

/// 台帳の記録の actor。
///
/// 認証済みであることは型では示せない。確かめるのは呼び出し元の義務。
/// 有無と種類を機械的に検査するためだけの値で、本人確認・復旧・権限を判断しない（`ORST-13`）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LedgerActor {
    /// 認証済みの人（本人・管理者）。
    Principal(PrincipalId),
    /// 運用担当の人。
    Operator(LedgerOperatorId),
    /// 自動の印。
    AutomaticMark,
    /// 自動の記録。
    AutomaticRecord,
}

/// 台帳に書いたサービスの起動ごとの ID（`D-2026-12-12-17`）。
///
/// 誰が生成するか、[`crate::auth_event_sink::InstanceId`] とどう対応するかは未決（決める人は利用者）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LedgerWriterId([u8; 16]);

impl LedgerWriterId {
    /// バイト列から作る。
    pub fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// 元のバイト列。
    pub fn to_bytes(self) -> [u8; 16] {
        self.0
    }
}

/// 台帳の ID（16 バイトの乱数。名前は仮称で Claude の案）。台帳を作るときに 1 回だけ作り、台帳に保存して変えない。
///
/// - 乱数は作る側（組込み先）が出す（HOST-1）。本体は作らない。
/// - DB の側の再適用・欠番の記録・番号の比較が、登録した ID と照らす。印の適用と記録を添えた通常の操作は
///   まだ照らさない（#8234）。
/// - 同じ台帳の写し・複製は同じ ID になる。
/// - `Debug` は値を出さない。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct LedgerId([u8; 16]);

impl LedgerId {
    /// バイト列から作る（台帳を作る側と、台帳を読む実装が使う）。
    pub const fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// 元のバイト列（保存する側が使う）。
    pub fn to_bytes(self) -> [u8; 16] {
        self.0
    }
}

impl std::fmt::Debug for LedgerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LedgerId(..)")
    }
}

/// 台帳の記録の対象の ID。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LedgerTarget {
    /// 本人。
    Principal(PrincipalId),
    /// passkey の credential。
    Credential(CredentialId),
    /// 署名鍵。
    SigningKey(SigningKeyId),
    /// 接続。
    Connection(ConnectionId),
    /// 対象なし（印の記録だけ）。
    NoTarget,
}

/// 記録する変更（種類と対象の組）。取り違えた組を作れないよう、種類ごとの構築子からだけ作る。
///
/// API Key の 1 本・外部 Identity・TOTP・同意の種類は、対象の公開の ID 型が無いので作れない。TODO(#1583)
///
/// 復旧での全削除は credential 1 件につき 1 記録とする案（人の確認待ち）。
/// 複数件の途中で失敗したときの扱いは未決。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LedgerChange {
    kind: LedgerEntryKind,
    target: LedgerTarget,
}

impl LedgerChange {
    fn of(kind: LedgerEntryKind, target: LedgerTarget) -> Self {
        Self { kind, target }
    }

    /// passkey の削除。
    pub fn credential_removal(id: CredentialId) -> Self {
        Self::of(
            LedgerEntryKind::CredentialRemoval,
            LedgerTarget::Credential(id),
        )
    }

    /// 復旧での旧い passkey の削除。
    pub fn recovery_credential_removal(id: CredentialId) -> Self {
        Self::of(
            LedgerEntryKind::RecoveryCredentialRemoval,
            LedgerTarget::Credential(id),
        )
    }

    /// 本人の停止。
    pub fn principal_suspension(id: PrincipalId) -> Self {
        Self::of(
            LedgerEntryKind::PrincipalSuspension,
            LedgerTarget::Principal(id),
        )
    }

    /// 本人の再開。
    pub fn principal_reactivation(id: PrincipalId) -> Self {
        Self::of(
            LedgerEntryKind::PrincipalReactivation,
            LedgerTarget::Principal(id),
        )
    }

    /// 本人の削除。
    ///
    /// 残り: その本人に出した pairwise の `sub` の欄はまだ無い（`ORST-4` の (5)）。TODO(#1584)
    pub fn principal_deletion(id: PrincipalId) -> Self {
        Self::of(
            LedgerEntryKind::PrincipalDeletion,
            LedgerTarget::Principal(id),
        )
    }

    /// 本人の API Key と PAT のまとめての失効。
    pub fn principal_api_keys_revocation(id: PrincipalId) -> Self {
        Self::of(
            LedgerEntryKind::PrincipalApiKeysRevocation,
            LedgerTarget::Principal(id),
        )
    }

    /// 本人の連絡先の変更（値は持たない）。
    pub fn contact_change(id: PrincipalId) -> Self {
        Self::of(LedgerEntryKind::ContactChange, LedgerTarget::Principal(id))
    }

    /// 署名鍵の退役。
    pub fn signing_key_retirement(id: SigningKeyId) -> Self {
        Self::of(
            LedgerEntryKind::SigningKeyRetirement,
            LedgerTarget::SigningKey(id),
        )
    }

    /// 接続の無効化。
    pub fn connection_disable(id: ConnectionId) -> Self {
        Self::of(
            LedgerEntryKind::ConnectionDisable,
            LedgerTarget::Connection(id),
        )
    }

    /// 接続の再有効化。
    pub fn connection_reenable(id: ConnectionId) -> Self {
        Self::of(
            LedgerEntryKind::ConnectionReenable,
            LedgerTarget::Connection(id),
        )
    }

    /// 印（`AUDB-70`）。本人・資格情報・鍵・接続の ID を持たない空の記録。
    pub fn automatic_mark() -> Self {
        Self::of(LedgerEntryKind::Mark, LedgerTarget::NoTarget)
    }

    /// 記録の種類。
    pub fn kind(&self) -> LedgerEntryKind {
        self.kind
    }

    /// 対象。
    pub fn target(&self) -> &LedgerTarget {
        &self.target
    }
}

/// 追記する記録を組み立てられない理由。値を運ばない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LedgerEntryError {
    /// 状態を変える記録に、人（運用担当を含む）の actor が無い。
    HumanActorRequired,
    /// 印の記録の actor が自動の印でない。
    AutomaticMarkRequired,
}

// `ledger_append::refused` は種類によらず actor の拒否にする。列挙子が増えたらここで build を止め、その扱いを見直す。
const _: fn(LedgerEntryError) = |error| match error {
    LedgerEntryError::HumanActorRequired | LedgerEntryError::AutomaticMarkRequired => (),
};

impl fmt::Display for LedgerEntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HumanActorRequired => f.write_str("a human actor is required"),
            Self::AutomaticMarkRequired => f.write_str("the automatic mark actor is required"),
        }
    }
}

impl std::error::Error for LedgerEntryError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_constructor_pairs_kind_with_its_target() {
        use LedgerEntryKind as K;
        use LedgerTarget as T;
        let p = PrincipalId::new(vec![1]).unwrap();
        let c = CredentialId::new(vec![2]).unwrap();
        let k = SigningKeyId::new("k1".to_string()).unwrap();
        let n = ConnectionId::new("c1").unwrap();
        type C = LedgerChange;
        let cases = [
            (
                C::credential_removal(c.clone()),
                K::CredentialRemoval,
                T::Credential(c.clone()),
            ),
            (
                C::recovery_credential_removal(c.clone()),
                K::RecoveryCredentialRemoval,
                T::Credential(c),
            ),
            (
                C::principal_suspension(p.clone()),
                K::PrincipalSuspension,
                T::Principal(p.clone()),
            ),
            (
                C::principal_reactivation(p.clone()),
                K::PrincipalReactivation,
                T::Principal(p.clone()),
            ),
            (
                C::principal_deletion(p.clone()),
                K::PrincipalDeletion,
                T::Principal(p.clone()),
            ),
            (
                C::principal_api_keys_revocation(p.clone()),
                K::PrincipalApiKeysRevocation,
                T::Principal(p.clone()),
            ),
            (
                C::contact_change(p.clone()),
                K::ContactChange,
                T::Principal(p),
            ),
            (
                C::signing_key_retirement(k.clone()),
                K::SigningKeyRetirement,
                T::SigningKey(k),
            ),
            (
                C::connection_disable(n.clone()),
                K::ConnectionDisable,
                T::Connection(n.clone()),
            ),
            (
                C::connection_reenable(n.clone()),
                K::ConnectionReenable,
                T::Connection(n),
            ),
            (C::automatic_mark(), K::Mark, T::NoTarget),
        ];
        for (change, kind, target) in cases {
            assert_eq!((change.kind(), change.target()), (kind, &target));
        }
    }

    #[test]
    fn operator_id_rejects_empty_and_hides_value() {
        assert!(LedgerOperatorId::new(Vec::new()).is_none());
        let id = LedgerOperatorId::new(vec![213, 214]).unwrap();
        assert_eq!(id.as_bytes(), [213, 214]);
        assert_eq!(format!("{id:?}"), "LedgerOperatorId(..)");
        assert_eq!(
            format!("{:?}", LedgerActor::Operator(id)),
            "Operator(LedgerOperatorId(..))"
        );
    }

    #[test]
    fn writer_id_round_trips() {
        assert_eq!(LedgerWriterId::new([7; 16]).to_bytes(), [7; 16]);
    }

    #[test]
    fn error_message_is_fixed() {
        assert_eq!(
            LedgerEntryError::HumanActorRequired.to_string(),
            "a human actor is required"
        );
        assert_eq!(
            LedgerEntryError::AutomaticMarkRequired.to_string(),
            "the automatic mark actor is required"
        );
    }
}
