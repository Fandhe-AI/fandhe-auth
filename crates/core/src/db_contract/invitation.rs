//! 領域「招待」の契約 trait（TASK-584 2/8・TASK-592 1/4・TASK-610 2/8。AUDB-1・AUDB-14・AUDB-49）。
//!
//! 名前・型・置き場はすべて仮称で人の確認待ち（ACPT-7）。型を置いただけで AUDB-14 を満たしたことにはならず、
//! 満たすかは DB ごとの実装（組込み先）と契約テスト（TASK-592 3/4・4/4）で確かめる。

use std::fmt;
use std::future::Future;

use fandhe_auth_secret::SecretString;

use super::{CredentialId, NewCredential, PrincipalId, Recorded, StoreError};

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

/// 招待の消費・本人の作成・最初の credential の登録の入力（仮称）。欄は private。
///
/// 作る本人と credential の持ち主は同じ `principal` から導くので、食い違う値は作れない。
/// `Clone`・`PartialEq` は実装せず、`Debug` は固定の文字列（秘密値を含むため。SECR-11）。
pub struct InvitationRedemption {
    invitation: PresentedInvitation,
    principal: PrincipalId,
    first_credential: CredentialId,
}

impl InvitationRedemption {
    /// 招待・作る本人・最初の credential の識別子から作る。
    pub fn new(
        invitation: PresentedInvitation,
        principal: PrincipalId,
        first_credential: CredentialId,
    ) -> Self {
        Self {
            invitation,
            principal,
            first_credential,
        }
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

/// 提示された再招待の値（仮称）。平文を [`SecretString`] で受ける。
///
/// [`PresentedInvitation`] とは別の型で、招待と再招待の値を型で取り違えない。
/// ハッシュ化と照会は実装（組込み先）が行う（DPOL-47・LIB-2）。
/// `Debug` は固定の文字列で、`Display`・`PartialEq`・`Clone` は実装しない（SECR-11・SECR-30）。
pub struct PresentedReinvitation(SecretString);

impl PresentedReinvitation {
    /// 空なら `None`。
    pub fn new(secret: SecretString) -> Option<Self> {
        if secret.expose().is_empty() {
            None
        } else {
            Some(Self(secret))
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

/// 招待の永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// 原子的な単位: 招待の消費・本人の作成・最初の credential の登録は 1 つの操作で、置き場はこの trait（AUDB-14）。
/// 本人を単独で作る操作は `PrincipalStore` に置かない。
///
/// 破壊的変更（TASK-610 2/8）: 必須メソッド `redeem_reinvitation` を足した。既存の実装者は足さないとコンパイルできない。
///
/// ```
/// use fandhe_auth_core::db_contract::{
///     InvitationRedemption, InvitationStore, PrincipalId, Recorded, ReinvitationRedemption, StoreError,
/// };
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
/// }
/// ```
///
/// 操作は必須で、本体の無い実装は通らない（既定の実装で緩めない。HOST-23）。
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
/// use fandhe_auth_core::db_contract::{CredentialId, InvitationRedemption, PresentedInvitation, PrincipalId};
/// use fandhe_auth_secret::SecretString;
/// use std::hash::{BuildHasher, Hasher};
/// // 模擬値は実行ごとに変わる値から作る（SECR-23。リテラルを書かない）。
/// let mock = format!("{:016x}", std::collections::hash_map::RandomState::new().build_hasher().finish());
/// let r = InvitationRedemption::new(
///     PresentedInvitation::new(SecretString::new(mock)).unwrap(),
///     PrincipalId::new(vec![1]).unwrap(),
///     CredentialId::new(vec![2]).unwrap(),
/// );
/// assert_eq!(r.first_credential().principal(), r.principal());
/// ```
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::InvitationRedemption;
/// let _ = InvitationRedemption { invitation: todo!(), principal: todo!(), first_credential: todo!() };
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
pub trait InvitationStore: Send + Sync {
    /// 招待を消費し、本人を作り、最初の credential を登録する（AUDB-14）。
    ///
    /// 契約:
    /// - 招待の条件付きの消費・本人の作成・最初の credential の登録・`Recorded` の全ての記録の書き込みを、
    ///   1 つのトランザクションで行う。成功なら全部が残り、失敗なら全部が無かったことになる（AUDB-2・HOST-11・HOST-12）。
    ///   読んでから書く 2 往復に分けない。消費は未消費・未失効のときだけの条件付き更新で守る（AUDB-15）。
    /// - 招待が無い・消費済みは区別せず、同じ [`StoreError::Rejected`]
    ///   （[`Rejection::AlreadyConsumed`](super::Rejection::AlreadyConsumed)）を返す（THRT-25）。
    ///   存在し未消費だが `now_ms >= expires_at`（ちょうども）の期限切れだけは
    ///   [`Rejection::Expired`](super::Rejection::Expired)（AUDB-16）。分類はこの 2 つで一意に決まる。
    ///   期限は渡した `now_ms`（UTC の Unix ミリ秒）だけで判定し、DB・プロセスの時計を読まない。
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
    /// 型は原子性を縛れない。実装（組込み先）の義務で、契約テストで確かめる。
    ///
    /// 記録の種別は `ChangeKind::PrincipalCreation` を使う。型で縛るかは未決（決める人は利用者）。
    /// 未決（決める人は利用者）: 名前・置き場、一様の拒否に `AlreadyConsumed` を使うこと、
    /// ハンドル（LIFE-13）を入力に入れるか（TASK-620・TASK-247 と合わせて決める）。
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
    ///   登録状態を持つ実装は、未登録から登録済みへの更新も同じ単位で行う（AUDB-49・AUDB-79・IDLK-21。口は未定で実装の義務）。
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
    /// - トランザクション・接続・ロック・DB の誤りコード・問い合わせ文・秘密値を引数・戻り値・誤りに出さない
    ///   （AUDB-3・AUDB-5・DPOL-37・SECR-23）。
    ///
    /// この操作に含めないもの: 旧い passkey の全削除、旧いセッション・refresh の失効と通知（LIFE-41・LIFE-34・LIFE-60）、
    /// 認証セッションの発行、再招待の発行と旧い再招待の失効（TASK-263・TASK-264）、停止中の本人の拒否（TASK-267）。
    /// この操作だけで LIFE-41 を満たしたと読まない。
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
}
