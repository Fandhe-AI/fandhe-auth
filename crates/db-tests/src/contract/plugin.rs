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

mod bench;
mod flow;
mod idp;
mod inspect;

pub mod common;
pub mod oauth;
pub mod oidc;
pub mod saml;

pub use flow::{IdpIdentifier, PluginFlow, PluginOutcome, ReauthenticationParameter};
pub use idp::{IdpAnswer, IdpBody, IdpClaim, IdpSignature};

/// 契約テストにかける Plugin。
///
/// - 渡すのは当該の接続と流れの値だけ（`PLG-20`）。
/// - 次のどれかが当てはまれば、何も送らず `Err` を返すことを合格の条件にする: 接続の Plugin が自分でない、
///   秘密の接続が違う、`http` の接続が違う。
/// - OIDC・OAuth 型のコード交換の本文は `application/x-www-form-urlencoded` の形を前提にする。
/// - client secret を送ってよいのは、宣言したトークンの宛先と発行先の照会の宛先のヘッダと本文。
///   認可コードと `code_verifier` はトークンの宛先だけ。`state`・`nonce` はどの要求にも載せない。
pub trait PluginUnderTest: Send + Sync {
    /// 登録する記述子。呼ぶたびに同じ値を返す。
    fn descriptor(&self) -> PluginDescriptor;

    /// 接続の許可リスト（`OutboundAllowlist`）に載せる宛先。クエリの無い https。
    fn destinations(&self) -> Vec<String>;

    /// トークン要求の宛先。client secret・認可コード・`code_verifier` を送ってよい。
    fn token_destination(&self) -> String;

    /// アクセストークンの発行先を確かめる照会の宛先（無ければ `None`）。client secret だけは送ってよい。
    /// 宣言できるのは OAuth だけで、トークンの宛先と違う許可リストの宛先にする。
    fn issued_to_destination(&self) -> Option<String>;

    /// OAuth の Plugin が、再認証の要求で認可要求に足す引数の宣言（`PLG-39`）。OIDC の Plugin は
    /// 標準の引数を見るので使わない。認可要求の必須の引数などの名前は宣言できない。
    fn reauthentication_parameter(&self) -> Option<ReauthenticationParameter>;

    /// 接続の番号 `n` の利用者の識別子。`n` が違えば違う値にする。
    fn identifier(&self, n: u32) -> IdpIdentifier;

    /// 受ける応答の本文の上限（バイト。`PLG-30`）。値は実装の設定で、試験は値を決めない。
    /// 本体の通信の口は上限を持たないので、Plugin が拒む。
    fn max_response_bytes(&self) -> usize;

    /// 認可要求の URL を返す。同じ流れには同じ URL を返す。再認証の要求があれば、OIDC は `prompt` の値の
    /// 一覧の `login` か `max_age` を付け、OAuth は [`Self::reauthentication_parameter`] で宣言した引数を
    /// 付ける（`PLG-39`）。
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

    /// `request` への応答を、この Plugin の wire 形式にする。状態コードは 200 にする。
    ///
    /// 通信が複数回のときは要求ごとに呼び、[`IdpAnswer::body`] の崩し方はその要求の応答に当てる。
    /// 署名の状態と崩し方は、それぞれ違う応答にする（同じになると不合格）。
    fn encode(&self, request: &OutboundRequest, answer: &IdpAnswer) -> OutboundResponse;
}
