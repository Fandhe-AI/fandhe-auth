//! 外部ログインの client secret の送り方（`PLG-42`）。接続の登録の検査（本体）と送信（共通部品）で同じ型を使う。
//! 定義を本体に 1 つだけ置く（`D-2026-12-25-1` の (3)(g)。この repo の submodule の pin より後の spec にある）。
//!
//! 接続ごとに 1 つを必ず指定し、既定値と自動の選択は無い（`D-2026-12-24-6` の (3)(a)）。名前は仮称で人の確認待ち。
//!
//! 送り方は 2 つの名前の完全一致だけで作れる。
//!
//! ```
//! use fandhe_auth_core::external_login::ClientSecretMethod;
//! assert_eq!(
//!     ClientSecretMethod::from_name("client_secret_post"),
//!     Some(ClientSecretMethod::ClientSecretPost)
//! );
//! assert_eq!(ClientSecretMethod::from_name(""), None);
//! ```
//!
//! `Default` と `FromStr` は無い（`compile_fail` は別の誤りでも合格になるため、上の例を陽性対照にする）。
//!
//! ```compile_fail
//! use fandhe_auth_core::external_login::ClientSecretMethod;
//! let _ = ClientSecretMethod::default();
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_core::external_login::ClientSecretMethod;
//! let _: ClientSecretMethod = "client_secret_basic".parse().unwrap();
//! ```

/// トークンエンドポイントへの client secret の送り方（RFC 6749 の 2.3.1）。
///
/// 値は接続の登録済みの設定からだけ渡す。discovery などの応答から作らない。
/// non_exhaustive を付けない理由: 値は 2 つに限り、足すときは送信側の網羅の match が落ちて気づけるようにする（LIB-22）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientSecretMethod {
    /// `Authorization: Basic` ヘッダで送る。
    ClientSecretBasic,
    /// 本文の `client_secret` で送る。
    ClientSecretPost,
}

impl ClientSecretMethod {
    /// 設定の名前から作る。`client_secret_basic`・`client_secret_post` の完全一致だけを受け、ほかは `None`。
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "client_secret_basic" => Some(Self::ClientSecretBasic),
            "client_secret_post" => Some(Self::ClientSecretPost),
            _ => None,
        }
    }
}
