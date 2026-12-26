//! 外部ログイン Plugin の契約テスト（`PLG-36`・`PLG-44`・`LIB-12`。名前は全て仮称で人の確認待ち）。
//!
//! - 本番の Plugin の trait ではない。形と名前は未決で、ここは作者・組込み先が自分の Plugin を包む試験側の口である。
//! - 外部 IdP の応答は模擬で、署名は作らない。何が不正かはケース表が決め、wire 形式は作者の `encode` が作る。
//! - 流した実装が本番と同じこと、`encode` が正しいことは型で防げない。
//! - 全部流す入口は [`crate::suite::plugin`]。見ない範囲は `docs/records/t718-plugin-suite.md`。

use std::future::Future;

use fandhe_auth_core::external_login::PluginError;
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundHttp, OutboundRequest, OutboundResponse,
};
use fandhe_auth_core::plugin_registry::PluginDescriptor;
use fandhe_auth_secret::SecretString;

mod flow;
mod idp;

pub mod common;
pub mod oauth;
pub mod oidc;
pub mod saml;

pub use flow::{PluginFlow, PluginOutcome};
pub use idp::{IdpAnswer, IdpBody, IdpSignature};

/// 契約テストにかける Plugin。
///
/// - 渡すのは当該の接続と流れの値だけ（`PLG-20`）。
/// - 次のどれかが当てはまれば、何も送らず `Err` を返すことを合格の条件にする: 接続の Plugin が自分でない、
///   秘密の接続が違う、`http` の接続が違う。
/// - OIDC・OAuth 型のコード交換の本文は `application/x-www-form-urlencoded` の形を前提にする。
pub trait PluginUnderTest: Send + Sync {
    /// 登録する記述子。呼ぶたびに同じ値を返す。
    fn descriptor(&self) -> PluginDescriptor;

    /// 接続の許可リスト（`OutboundAllowlist`）に載せる宛先。クエリの無い https。
    fn destinations(&self) -> Vec<String>;

    /// 認可要求の URL を返す。同じ流れには同じ URL を返し、再認証の要求があれば変える（`PLG-39`）。
    ///
    /// # Errors
    /// 流れを始められないとき。
    fn begin(&self, flow: &PluginFlow) -> Result<SecretString, PluginError>;

    /// コールバックを受けて検証を終える。
    ///
    /// # Errors
    /// 通信か検証に失敗したとき。
    fn complete<H: OutboundHttp>(
        &self,
        flow: &PluginFlow,
        http: &ConnectionOutbound<'_, H>,
    ) -> impl Future<Output = Result<PluginOutcome, PluginError>> + Send;

    /// 模擬 IdP の応答の中身を、この Plugin の wire 形式にする。状態コードは成功（2xx）にする。
    fn encode(&self, request: &OutboundRequest, answer: &IdpAnswer) -> OutboundResponse;
}
