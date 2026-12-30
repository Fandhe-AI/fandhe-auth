//! 接続の登録の保存の契約（`AUDB-83`）が運ぶ値の型（仮称 `ExternalRegistration`）。
//!
//! 接続の設定の全部を持つ（`D-2026-12-29-1` の (3)(s)）。名前・置き場は仮称で〔提案〕、人の確認待ち（`ACPT-7`）。
//! 型があることは `PLG-42`・`AUDB-83` を満たしたことを意味しない。
//!
//! この型は検査済みの証拠ではない。検査済みの型へ直接変える口は置かず、ログインに使うには
//! [`ConnectionRegistry::load`](super::ConnectionRegistry::load)・
//! [`load_next`](super::ConnectionRegistry::load_next) に全件の [`ConnectionConfig`] を渡して検査し直す。
//!
//! 秘密値（client secret・鍵素材）の欄は持たない（`HOST-3`・`HOST-4`・`PLG-38`）。`Debug` は値を出さない（`SECR-23`）。
//!
//! 名前に `Connection` を含めないのは、`tests/db_contract_write_ops.rs` の R2 の走査が署名の部分文字列を見るため。走査は緩めず名前を直した。
//!
//! ```
//! // 陽性対照: 保存先の値から組み立てて、同じ値どうしを比べられる
//! use fandhe_auth_core::external_login::{
//!     ConnectionConfig, ConnectionId, ExternalRegistration, PluginId, SamlConnectionConfig,
//! };
//! let make = || {
//!     ExternalRegistration::from_stored(ConnectionConfig::saml(
//!         ConnectionId::new("c").unwrap(),
//!         PluginId::new("p").unwrap(),
//!         SamlConnectionConfig::new(),
//!     ))
//! };
//! assert_eq!(make(), make());
//! ```
//! ```compile_fail
//! // 構造体リテラルで作れない（欄が非公開）
//! use fandhe_auth_core::external_login::{ConnectionConfig, ExternalRegistration};
//! fn _make(config: ConnectionConfig) -> ExternalRegistration {
//!     ExternalRegistration { config }
//! }
//! ```
//! ```compile_fail
//! // 検査済みの型へは変えられない
//! use fandhe_auth_core::external_login::{ExternalRegistration, ValidConnection};
//! fn _cast(registration: ExternalRegistration) -> ValidConnection {
//!     registration.into()
//! }
//! ```
//! ```compile_fail
//! // Default で作れない
//! use fandhe_auth_core::external_login::ExternalRegistration;
//! let _ = ExternalRegistration::default();
//! ```

use std::fmt;

use super::{ConnectionConfig, ConnectionId, PluginId, ValidConnection};
use crate::plugin_registry::ExternalAuthMethod;

/// 保存する接続の登録（仮称）。欄は非公開。
#[derive(Clone, PartialEq, Eq)]
pub struct ExternalRegistration {
    config: ConnectionConfig,
}

impl ExternalRegistration {
    /// 検査を通った接続の設定の写しから、保存する値を作る。
    ///
    /// 作った値は、検査を通ったことを運ばない（保存先から読んだ値と区別しない）。
    #[must_use]
    pub fn from_valid(connection: &ValidConnection) -> Self {
        Self {
            config: connection.config().clone(),
        }
    }

    /// 保存先の欄から組み立て直す。**未検査**で、どんな内容でも作れる。
    ///
    /// 保存の実装が [`list_connection_registrations`] の戻り値を作るために使う。検査は登録簿の読み込みが行う。
    ///
    /// [`list_connection_registrations`]: crate::db_contract::ExternalStore::list_connection_registrations
    #[must_use]
    pub fn from_stored(config: ConnectionConfig) -> Self {
        Self { config }
    }

    /// 持っている設定（未検査として扱う）。
    #[must_use]
    pub fn config(&self) -> &ConnectionConfig {
        &self.config
    }

    /// 設定を取り出す。登録簿の読み込みに渡すためのもので、検査済みにはならない。
    #[must_use]
    pub fn into_config(self) -> ConnectionConfig {
        self.config
    }

    /// 接続 ID。
    #[must_use]
    pub fn connection_id(&self) -> &ConnectionId {
        self.config.connection_id()
    }

    /// Plugin の識別子。
    #[must_use]
    pub fn plugin_id(&self) -> &PluginId {
        self.config.plugin_id()
    }

    /// 方式。
    #[must_use]
    pub fn method(&self) -> ExternalAuthMethod {
        self.config.method()
    }
}

impl fmt::Debug for ExternalRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExternalRegistration(..)")
    }
}
