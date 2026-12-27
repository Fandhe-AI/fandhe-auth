//! SAML の方式の組。0 件で、SAML の Plugin は入口に合格しない（`PLG-44`。具体の入力は `TASK-743`）。

use super::PluginUnderTest;
use crate::runner::Case;

/// SAML の組（0 件。`suite::EMPTY_TABLES`）。
pub fn saml_cases<S: PluginUnderTest>() -> Vec<Case<S>> {
    Vec::new()
}
