//! 外部ログインの完了と、連結された本人の引き当て（仮称 `complete_linked_login`。`PLG-19`・`PLG-40`・`IDLK-2`）。
//!
//! 役割: 完了の入口（`complete`）の検査を全て通った結果だけから鍵を作り、本人を引き当てる。連結が無ければ
//! 本人なしを返すだけで、本人・連結・セッション・最初の passkey の登録の許可は作らない。
//!
//! 前提: 結果は、crate の中でもセッションの確立につなげない。停止した本人の拒否がまだ無い（#2327・#2328 が入るまで）。
//!
//! 戻り値は [`ExternalLinkedLogin`]。結果（[`AcceptedLogin`]）に、本人がいるときだけ引き当てた鍵を並べる（最初の
//! passkey の登録の許可の再発行の入力。`IDLK-22`）。作るのはこの module だけで、本人と鍵の組は同じ照合の印から作る。
//!
//! 契約: 受ける保存の口は [`IdentityLinkStore`] だけで、呼ぶのは読み取りの `find_linked_principal` だけ。
//! 引き当ての誤りは本人なしに畳まず拒否する（`AUDB-28`）。利用許可は判定しない（`PLG-18`）。
//!
//! 使い方: `docs/records/task-735-usage.md`。
//!
//! 状態: crate 内だけ。名前・置き場は仮称で人の確認待ち。この module があることは `PLG-19`・`PLG-40` を満たしたことを
//! 意味しない（`ACPT-7`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until publication (#8217); do not wire before suspended principals are rejected (TASK-267); only tests call this"
    )
)]

use core::fmt;

use super::CompleteError;
use super::accepted_login::{AcceptedLogin, AcceptedUser};
use super::complete::{
    CompletePorts, CompleteRequest, PluginCompletePort, complete_external_login,
};
use super::complete_error::CompleteRejectReason;
use super::evidence_match::EvidenceMatched;
use super::flow_store::FlowStateStore;
use crate::db_contract::{IdentityLinkStore, PrincipalId};
use crate::external_assertion::ExternalIdentityKey;
use crate::outbound_http::OutboundHttp;
use crate::secret_provider::SecretProvider;

/// 外部ログインの結果と、引き当てた鍵の組。利用許可や所属は持たない（`PLG-18`）。
///
/// `Debug` は認証根拠の種別だけを出し、本人・鍵・本人の有無は出さない（`IDLK-18`・`SECR-23`）。
#[must_use]
pub(crate) struct ExternalLinkedLogin {
    login: AcceptedLogin,
    /// 引き当てた鍵。本人がいるときだけ持つ。
    linked_identity: Option<ExternalIdentityKey>,
}

impl ExternalLinkedLogin {
    /// 照合の印と引き当ての成功の値から作る。鍵は同じ印から導く。この module の外へ出さない。
    fn new(
        matched: &EvidenceMatched<'_, '_>,
        linked: Option<PrincipalId>,
    ) -> Result<Self, CompleteError> {
        let login = AcceptedLogin::new(matched, linked)?;
        let linked_identity = match login.user() {
            AcceptedUser::Linked(_) => Some(matched.assertion().identity_key()),
            AcceptedUser::NoLinkedUser => None,
        };
        Ok(Self {
            login,
            linked_identity,
        })
    }

    /// 試験の準備用。照合の印を要る点は本番と同じ。
    #[cfg(test)]
    pub(super) fn for_test(
        matched: &EvidenceMatched<'_, '_>,
        linked: Option<PrincipalId>,
    ) -> Result<Self, CompleteError> {
        Self::new(matched, linked)
    }

    /// 欄を固定する試験用。`..` を置かないので、欄を足すとコンパイルが落ちる（`PLG-18`）。
    #[cfg(test)]
    pub(super) fn into_fields_for_test(self) -> (AcceptedLogin, Option<ExternalIdentityKey>) {
        let Self {
            login,
            linked_identity,
        } = self;
        (login, linked_identity)
    }

    /// 外部ログインの結果。
    pub(crate) fn login(&self) -> &AcceptedLogin {
        &self.login
    }

    /// 外部ログインの結果だけを取り出す。
    pub(crate) fn into_login(self) -> AcceptedLogin {
        self.login
    }

    /// 連結された本人を引き当てた鍵。本人なしでは `None`。
    pub(super) fn linked_identity(&self) -> Option<&ExternalIdentityKey> {
        self.linked_identity.as_ref()
    }
}

impl fmt::Debug for ExternalLinkedLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalLinkedLogin")
            .field("login", &self.login)
            .finish_non_exhaustive()
    }
}

/// 外部ログインの完了を流し、連結された本人を引き当てる。
///
/// - 戻り値: 本人または本人なし。`Linked` は連結があることだけを表し、ログインの成立や利用許可ではない。
///   停止・無効な本人の拒否は未実装なので、このままセッションの確立につながない。
/// - エラー: 入口の拒否か引き当ての失敗。どちらも [`CompleteError`]。`state` は消費済みのまま（`PLG-3`）。
// TODO(TASK-267): 停止・無効な本人を拒否する（`IDLK-11`）。入るまで、この結果を crate の外へ出さず、セッションの
// 確立にもつなげない。ここで見るだけでは確立までの間の停止を見逃すので、確立の操作の中でも見る（`LIFE-51`）。
pub(crate) async fn complete_linked_login<S, P, V, H, J, L>(
    request: CompleteRequest<'_>,
    ports: CompletePorts<'_, S, P, V, H, J>,
    links: &L,
) -> Result<ExternalLinkedLogin, CompleteError>
where
    S: FlowStateStore,
    P: SecretProvider,
    V: PluginCompletePort,
    H: OutboundHttp + ?Sized,
    J: OutboundHttp + ?Sized,
    L: IdentityLinkStore,
{
    complete_external_login(request, ports, async move |matched| {
        find_user(matched, links).await
    })
    .await
}

/// 照合の印が無いと呼べないように、この module の外へ出さない（`PLG-40`）。
async fn find_user<L: IdentityLinkStore>(
    matched: &EvidenceMatched<'_, '_>,
    links: &L,
) -> Result<ExternalLinkedLogin, CompleteError> {
    // 鍵は接続 ID・issuer・subject だけ（`IDLK-1`）。
    let key = matched.assertion().identity_key();
    // 失敗の種別は運ばず、再試行もしない（`AUDB-28`・`AUDB-30`）。
    let linked = links
        .find_linked_principal(&key)
        .await
        .map_err(|_| CompleteError::new(CompleteRejectReason::DependencyUnavailable))?;
    ExternalLinkedLogin::new(matched, linked)
}
