//! 3 種類目の模擬 Plugin（`PLG-25`・`TASK-738`）。試験専用で、本番のビルドに入らない。
//!
//! Plugin の trait が未決のため、持つのは記述子だけ。公開 API だけで作って登録簿へ渡せることを示す。
//! 使う側の組込み先の役の試験が、`crates/plugin-*/` では `make plugin-args` の P3 に当たるため、この crate の試験に置く。〔モック〕の合格を確定の根拠にしない（ACPT-7）。

use std::collections::BTreeSet;

use fandhe_auth_core::external_login::PluginId;
use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor,
};

/// 3 種類目の模擬 Plugin。状態・通信・秘密値を持たない（`PLG-21`・`PLG-22`）。
pub struct MockThirdPlugin {
    method: ExternalAuthMethod,
}

impl MockThirdPlugin {
    pub const PLUGIN_ID: &'static str = "mock-third";

    pub fn new(method: ExternalAuthMethod) -> Self {
        Self { method }
    }

    /// 現行の契約の版・能力なしの記述子を返す。
    pub fn descriptor(&self) -> PluginDescriptor {
        PluginDescriptor::new_with_subject_source(
            PluginId::new(Self::PLUGIN_ID).expect("fixed id is valid"),
            self.method,
            PluginContractVersion::CURRENT,
            BTreeSet::new(),
            match self.method {
                ExternalAuthMethod::OAuth => {
                    fandhe_auth_core::plugin_registry::SubjectSource::OauthStableId
                }
                _ => fandhe_auth_core::plugin_registry::SubjectSource::OidcSub,
            },
        )
    }
}
