//! RP の検証用 stub を置く crate（TASK-7）。試験専用で、実物の RP ではない。
//!
//! 役割: 実物の RP が契約の文書・RP の stub での試験・照合表のとおりに振る舞うという仮定
//! （A-2026-10-28-9）の下で、統合を試す拠り所になる。最小の組込み先（TASK-716）の代わりではなく、
//! 本体と通信する RP 側の模擬である。
//!
//! 本体ではないこと:
//! - `publish = false` で、本体（`core`・`secret`・`db-tests`・`client`）と Plugin（`plugin-oidc`）からは
//!   依存しない。この向きは `scripts/check-crate-deps.sh` の許可表で守る（LIB-4）。
//! - 段階 1 のリリースのメンバーではない（LIB-14）。名前・置き場は仮称で、人が確定する。
//!
//! 設定: RP の値は設定で受ける（[`config::RpStubConfig`]）。数値はここには書かない。本番の値として扱わない
//! （A-2026-10-28-1）。環境変数・ファイルは読まない（DPOL-32）。各値は [`config::StubValue`] と [`config::ValueMark`] で
//! 「仮置き」の印を必ず持ち、[`config::RpStubConfig::provisional_record`] で記録に残す。
//!
//! 受け口と模擬: [`presentation::IdentityTokenReceiver`]（本人トークンの提示）、[`assertion::RpAssertionCaller`]
//! （`private_key_jwt` の assertion で口を呼ぶ）、[`logout::LogoutTokenReceiver`]（失効の通知 `logout_token`）、
//! [`feed::ChangeFeedFetcher`]（変更のフィードの取得）、[`heartbeat::HeartbeatReceiver`]（生存確認）、
//! [`jwks::RpJwksEndpoint`]（RP の JWKS を返す）、[`jwks::AuthJwksFetcher`]（`fandhe-auth` の JWKS の取得）、
//! [`fault::RpFaultInjector`]（応答の遅れ・拒否の注入）、[`apply::RevocationApplier`]（失効の適用を `jti` で 1 回にする）。
//! 実物との差は `docs/stubs/rp-stub.md`。

#![forbid(unsafe_code)]

pub mod apply;
pub mod assertion;
pub mod config;
pub mod fault;
pub mod feed;
pub mod heartbeat;
pub mod jwks;
pub mod logout;
pub mod presentation;
