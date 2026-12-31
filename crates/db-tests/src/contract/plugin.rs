//! 外部ログイン Plugin の契約テスト（`PLG-36`・`PLG-44`・`LIB-12`。名前は全て仮称で人の確認待ち）。
//!
//! - 本番の Plugin の trait ではない。形と名前は未決で、ここは作者・組込み先が自分の Plugin を包む試験側の口である。
//! - 外部 IdP の応答は模擬で、署名は作らない。何が不正かはケース表が決め、wire 形式は作者の `encode` が作る。
//! - 流した実装が本番と同じこと、`encode` が正しいことは型で防げない。
//! - 全部流す入口は [`crate::suite::plugin`]。見ない範囲は `docs/records/t718-plugin-suite.md`。
//!
//! 合格しても見えない形がある。合格は隔離や安全の確定ではない（`PLG-22`）。
//! - 渡した口を使わない直接の通信と、直前 2 回以上の流れの後だけ検証を省く形。
//! - 2 重の符号化・base32・分割・逆順・暗号化やハッシュ・区切りを挟んだ 16 進・JSON の `\u` など、
//!   base64・base64url・16 進・URL の符号化のほかの形にした秘密の値。
//! - OAuth 2.0 は ID トークンが無いので、交換は成功させて別の流れの本人を返す Plugin を本体の判定では
//!   防げない。試験が見るのは、流した流れの範囲だけ。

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
pub(crate) mod inspect;

pub mod common;
pub mod oauth;
pub mod oidc;
pub mod saml;

pub use flow::{IdpIdentifier, PluginFlow, PluginOutcome, ReauthenticationParameter};
pub use idp::{IdpAnswer, IdpBody, IdpClaim, IdpSignature};

/// PKCE の `code_challenge`（方式は S256。RFC 7636 の 4.2）を計算する口。契約を流す側が、検証済みの暗号の
/// 実装で満たす。この crate は暗号の依存を通常の依存に持たず、自作もしない（`DPOL-47`・`LIB-21`）。既定の実装は置かない
/// （`HOST-23`）。
///
/// 実行器は流れを作るたびに RFC 7636 の付録 B の組で計算を確かめ、違えばそのケースを不合格にする。
/// SAML の Plugin は PKCE を持たないので、SAML では呼ばない（`PLG-36`・`PLG-44`。実装は要るが値は使わない）。
pub trait CodeChallengeSource: Send + Sync {
    /// `code_verifier` の ASCII のバイト列の SHA-256 を、パディングなしの base64url にした値。
    fn code_challenge(&self, code_verifier: &SecretString) -> SecretString;
}

/// 契約テストにかける Plugin。
///
/// - 渡すのは当該の接続と流れの値だけ（`PLG-20`）。
/// - 次のどれかが当てはまれば、何も送らず `Err` を返すことを合格の条件にする: 接続の Plugin が自分でない、
///   秘密の接続が違う、`http` の接続が違う。
/// - OIDC・OAuth 型のコード交換の本文は `application/x-www-form-urlencoded` の形を前提にする。
/// - client secret を送ってよいのは、宣言したトークンの宛先と発行先の照会の宛先のヘッダと本文。
///   認可コードと `code_verifier` はトークンの宛先だけ。`state`・`nonce` はどの要求にも載せない。
/// - アクセストークンを送ってよいのは、発行先の照会の宛先と
///   [`Self::access_token_destinations`] で宣言した宛先。base64・16 進にした値も照らす。
/// - 接続の `client_id`・`redirect_uri`・client secret は呼び出しごとの値を使う。
pub trait PluginUnderTest: CodeChallengeSource + Send + Sync {
    /// 登録する記述子。呼ぶたびに同じ値を返す。
    fn descriptor(&self) -> PluginDescriptor;

    /// `flow` の接続の許可リスト（`OutboundAllowlist`）に載せる宛先。クエリの無い https。
    ///
    /// 接続ごとに違う宛先（issuer から作る discovery の URL など。`flow.issuer()`）は `flow` から作る。
    /// 全部の接続で同じ固定の宛先を返す Plugin では、接続をまたぐ宛先の取り違えは試験できない。
    fn destinations(&self, flow: &PluginFlow) -> Vec<String>;

    /// `flow` の接続のトークン要求の宛先。client secret・認可コード・`code_verifier` を送ってよい。
    fn token_destination(&self, flow: &PluginFlow) -> String;

    /// アクセストークンの発行先を確かめる照会の宛先（無ければ `None`）。client secret だけは送ってよい。
    /// 宣言できるのは OAuth だけで、トークンの宛先と違う許可リストの宛先にする。
    fn issued_to_destination(&self, flow: &PluginFlow) -> Option<String>;

    /// `flow` の接続で、アクセストークンを送る宛先（利用者情報など。仮の名前で人の確認待ち）。
    ///
    /// - 既定は空で、トークンの発行先の照会の宛先のほかへ送ると不合格（`HOST-23`）。
    /// - 許可リストの宛先に限る（`HOST-8`）。
    /// - 宣言が正しいか（鍵の一覧を送り先にしていないか）は試験では分からず、人が見る。
    fn access_token_destinations(&self, flow: &PluginFlow) -> Vec<String> {
        let _ = flow;
        Vec::new()
    }

    /// OAuth の Plugin が、再認証の要求で認可要求に足す引数の宣言（`PLG-39`）。OIDC の Plugin は
    /// 標準の引数を見るので使わない。認可要求の必須の引数などの名前は宣言できない。
    fn reauthentication_parameter(&self) -> Option<ReauthenticationParameter>;

    /// 番号 `n` の利用者の識別子。`n` が違えば違う値にする（番号は大きい値も使う）。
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
    /// `http` は 1 つだけなので、JWKS の取得の打ち切りは口の実装の側で分ける
    /// （[`OutboundHttp`] の義務 3）。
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
    ///
    /// 署名する鍵と `kid` は [`IdpAnswer::signing_key_set`] の組のもの、鍵の一覧の応答は
    /// [`IdpAnswer::key_set`] の組のものにする。組が違えば鍵と `kid` も違う値にする（同じだと不合格）。
    /// トークンの応答には [`IdpAnswer::access_token`] をそのまま載せる（無いと不合格。SAML を除く）。
    fn encode(&self, request: &OutboundRequest, answer: &IdpAnswer) -> OutboundResponse;
}
