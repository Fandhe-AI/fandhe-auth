//! OIDC 共通部品を、組込み先が本体の登録簿へ渡せる Plugin にする入口（骨組み）。呼び出し元は組込み先の起動処理。
//!
//! - 登録は組込み先が明示的に行う。この crate は自分では登録せず、登録簿も持たない（`PLG-23`）。
//! - 状態・通信・秘密値を持たない（`PLG-21`・`PLG-22`）。
//! - 識別子は組込み先が渡し、subject の出所は OIDC の `sub` に固定する（`PLG-15`）。
//! - 置き場は段階 1 の同梱 Plugin（`LIB-14`・`PLG-26`）。
//! - 持たないもの: 開始・完了の trait と実体の持ち方は #8216（完了の公開は #8217）。
//!
//! 型名・module 名と契約の版の宣言の形は提案で、人の確認待ち。この module があることは `PLG-26` を
//! 満たしたことを意味しない（`ACPT-7`）。
//!
//! ```
//! use fandhe_auth_core::external_login::PluginId;
//! use fandhe_auth_core::plugin_registry::PluginRegistry;
//! use fandhe_auth_plugin_oidc::plugin::OidcPlugin;
//!
//! let plugin = OidcPlugin::new(PluginId::new("example-oidc").unwrap());
//! let mut registry = PluginRegistry::new();
//! registry.register(plugin.descriptor()).unwrap();
//! assert!(registry.contains(plugin.plugin_id()));
//! ```
//! 欄は非公開で、構造体リテラルでは作れない。
//! ```compile_fail
//! use fandhe_auth_core::external_login::PluginId;
//! use fandhe_auth_plugin_oidc::plugin::OidcPlugin;
//!
//! let _ = OidcPlugin { plugin_id: PluginId::new("example-oidc").unwrap() };
//! ```
//! 識別子の既定値は無い。
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::plugin::OidcPlugin;
//!
//! let _ = OidcPlugin::default();
//! ```

use std::collections::BTreeSet;

use fandhe_auth_core::external_login::PluginId;
use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor, SubjectSource,
};

/// この crate が合わせて作った契約の版。`CURRENT` を使わないのは、本体の major が上がったときに
/// 追随させず、登録で拒否される側に倒すため（`PLG-37`・`LIB-10`）。
const CONTRACT_VERSION: PluginContractVersion = PluginContractVersion::new(1, 0);

/// OIDC 共通部品の同梱 Plugin。
#[derive(Debug, Clone)]
pub struct OidcPlugin {
    plugin_id: PluginId,
}

impl OidcPlugin {
    /// 組込み先が決めた識別子で作る。
    #[must_use]
    pub fn new(plugin_id: PluginId) -> Self {
        Self { plugin_id }
    }

    /// Plugin の識別子。
    #[must_use]
    pub fn plugin_id(&self) -> &PluginId {
        &self.plugin_id
    }

    /// 登録簿へ渡す記述子。能力は宣言しない（`PLG-24`）。
    #[must_use]
    pub fn descriptor(&self) -> PluginDescriptor {
        PluginDescriptor::new_with_subject_source(
            self.plugin_id.clone(),
            ExternalAuthMethod::Oidc,
            CONTRACT_VERSION,
            BTreeSet::new(),
            SubjectSource::OidcSub,
        )
    }
}
