//! Logout Token の必須・禁止クレームの集合（TASK-352 の 3/8）。
//!
//! 集合の持ち主は `RVPG-7`・`RVPG-14` で、検証部はそれを設定として使う（SIGN-12）。値は〔案〕で人の確認待ち（ACPT-7）。
//! 置き場と名前は提案（`LIB-15`）。client のリテラルとは独立に持つ。

/// 必須クレーム（`sub` か `sid` は別に「少なくとも 1 つ」で要る）。
pub(super) const LOGOUT_REQUIRED_CLAIMS: [&str; 6] = ["iss", "aud", "exp", "iat", "jti", "events"];

/// 禁止クレーム（最上位の名前だけを見る）。
pub(super) const LOGOUT_FORBIDDEN_CLAIMS: [&str; 4] = ["nonce", "scope", "at_hash", "client_id"];

/// 少なくとも 1 つが要るクレーム。
pub(super) const LOGOUT_ONE_OF_CLAIMS: [&str; 2] = ["sub", "sid"];

/// `events` が持つべきイベント名（OpenID Connect Back-Channel Logout 1.0 の 2.4）。
pub(super) const BACKCHANNEL_LOGOUT_EVENT: &str =
    "http://schemas.openid.net/event/backchannel-logout";
