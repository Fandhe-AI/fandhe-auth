//! 外部ログイン Plugin の OIDC 共通部品を置く同梱 Plugin の crate。
//!
//! - 置き場の根拠は `LIB-14`（段階 1 の同梱 Plugin）と `PLG-26`。本体（`core`・`secret`・`db-tests`・`client`）には含めず、`plugin-` 接頭辞で区別する。
//! - crate 名 `fandhe-auth-plugin-oidc` は `D-2026-11-20-2` で決定済み。crates.io の空きは未照会で、公開するかは別に決める（同決定）。
//! - 依存の向き: Plugin から本体の公開 API へ向ける一方向だけ。本体からこの crate へ依存させない（`PLG-26`・`LIB-2`）。
//! - 役割の区別: 自社 Provider と RP 向けの `fandhe-auth-client` とは別の役割・別の型・別の設定にする。
//!   外部 OIDC の検証設定は自社発行用と共有しない（`PLG-28`・`LIB-19`）。
//! - 信頼の範囲: この crate は本体と同じプロセスで動く信頼済みのコードで、本体と同じ依存監査・レビューの対象にする。
//!   本体の型が渡すものを絞るのは誤りを防ぐためで、悪意のあるコードからの隔離ではない（`PLG-22`）。
//! - 外向きの通信は本体の外向き通信の口を通し、独自の HTTP クライアントを持たない（`PLG-22`・`HOST-9`）。
//! - Google は共通部品の設定として扱い、専用の SDK に依存しない（`PLG-27`。定数は `google`）。
//! - 署名・暗号は検証済みの既存実装に任せ、自前で実装しない（`DPOL-47`・`PLG-8`）。
//! - 置き場: Plugin の入口は `plugin`、ID トークンの検証は `id_token`・`id_token_verify`・`signature`・`claims`・`jose`、
//!   discovery の照合は `discovery`、鍵の取得と保持は `jwks`、PKCE は `pkce`、再認証は `reauth`、
//!   認可要求の引数は `authorization_request`、認可コードの交換は `token_exchange`。

#![forbid(unsafe_code)]

pub mod discovery;
pub mod google;
pub mod id_token;
pub mod jwks;
pub mod plugin;
pub mod reauth;
pub mod token_exchange;

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "called by the begin entry point once the plugin trait is wired (#8216)"
    )
)]
mod authorization_request;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired by the production port (#7561)")
)]
mod claims;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "called once the production port (#7561) and the plugin trait (#8216, #8217) exist"
    )
)]
mod id_token_verify;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired by the production port (#7561)")
)]
mod jose;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "code_challenge is called once the plugin trait is wired (#8216)"
    )
)]
mod pkce;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired by the production port (#7561)")
)]
mod signature;

mod form;
mod https_url;
mod outbound;

#[cfg(test)]
mod id_token_negative_tests;

// TODO(TASK-730): 認可コードフローの PKCE と nonce を実装する。
// TODO(TASK-743): #8202。1/10 で入力（id_token）と鍵の取得の口（jwks）、2/10 で署名の検証（signature）、3/10（#5467）で alg の接続の固定値との照合、4/10（#5468）で iss、5/10（#5469）で aud、6/10（#5470）で azp、7/10（#5471）で exp、8/10（#5472）で iat・nbf の照合（claims）を置き、9/10（#5473）で全段を通す負の試験（PLG-8〜PLG-10）を置いた。残りの受け先は
// 本体の照合と候補の集合（G10）が TASK-743。
