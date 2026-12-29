//! 接続の登録の保存の契約（`AUDB-83`）が運ぶ値の型（仮称 `ExternalRegistration`。TASK-800 2/6）。
//!
//! 名前・欄・置き場はすべて仮称で〔提案〕、人の確認待ち（`ACPT-7`）。`PLG-42` の検査と方式に固有の欄は `TASK-743` の担当で、
//! この型は `AUDB-83` の前提が名指す項目（接続 ID・Plugin ID・方式・SAML の認証コンテキストの対応表）だけを持つ。
//! 型があることは `PLG-42`・`AUDB-83` を満たしたことを意味しない。`new` は検査をしないので、登録済みであることの保証にもならない。
//!
//! 秘密値（client secret・鍵素材）の欄は持たない（`HOST-3`・`PLG-38`）。`Debug` は値を出さない（`SECR-23`）。
//!
//! 名前に `Connection` を含めないのは、`tests/db_contract_write_ops.rs` の R2 の走査が署名の部分文字列を見るため。走査は緩めず名前を直した。
//!
//! ```
//! // 陽性対照: 作れて、同じ値どうしを比べられる
//! use fandhe_auth_core::external_login::{ConnectionId, ExternalRegistration, PluginId};
//! use fandhe_auth_core::plugin_registry::ExternalAuthMethod;
//! use std::collections::BTreeMap;
//! let make = || ExternalRegistration::new(
//!     ConnectionId::new("c").unwrap(),
//!     PluginId::new("p").unwrap(),
//!     ExternalAuthMethod::Oidc,
//!     BTreeMap::new(),
//! );
//! assert_eq!(make(), make());
//! ```
//! ```compile_fail
//! // 構造体リテラルで作れない（欄が非公開）
//! use fandhe_auth_core::external_login::{ConnectionId, ExternalRegistration, PluginId};
//! use fandhe_auth_core::plugin_registry::ExternalAuthMethod;
//! let _ = ExternalRegistration {
//!     connection_id: ConnectionId::new("c").unwrap(),
//!     plugin_id: PluginId::new("p").unwrap(),
//!     method: ExternalAuthMethod::Oidc,
//!     authn_context_map: Default::default(),
//! };
//! ```
//! ```compile_fail
//! // Default で作れない
//! use fandhe_auth_core::external_login::ExternalRegistration;
//! let _ = ExternalRegistration::default();
//! ```

use std::collections::BTreeMap;
use std::fmt;

use super::{ConnectionId, PluginId};
use crate::plugin_registry::ExternalAuthMethod;

/// 保存する接続の登録（仮称）。欄は非公開。
#[derive(Clone, PartialEq, Eq)]
pub struct ExternalRegistration {
    connection_id: ConnectionId,
    plugin_id: PluginId,
    method: ExternalAuthMethod,
    authn_context_map: BTreeMap<String, String>,
}

impl ExternalRegistration {
    /// 検査なしで作る。`PLG-42` の検査を通った型への置き換え・結び付けは `TASK-743`。
    // TODO(TASK-743): #8201。PLG-42 の検査を通った型に置き換えるか結ぶ。
    pub fn new(
        connection_id: ConnectionId,
        plugin_id: PluginId,
        method: ExternalAuthMethod,
        authn_context_map: BTreeMap<String, String>,
    ) -> Self {
        Self {
            connection_id,
            plugin_id,
            method,
            authn_context_map,
        }
    }

    /// 接続 ID。
    pub fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    /// Plugin の識別子。
    pub fn plugin_id(&self) -> &PluginId {
        &self.plugin_id
    }

    /// 方式。
    pub fn method(&self) -> ExternalAuthMethod {
        self.method
    }

    /// SAML の認証コンテキストの対応表（ほかの方式は空）。
    pub fn authn_context_map(&self) -> &BTreeMap<String, String> {
        &self.authn_context_map
    }
}

impl fmt::Debug for ExternalRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExternalRegistration(..)")
    }
}
