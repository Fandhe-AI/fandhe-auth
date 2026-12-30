//! 開始した値の保存の鍵の導出と、直列化（`sealed`）。同じ `state` の 2 回目と、保存に無い `state` を拒む
//! 契約（`OCL-49`）は、公開の口 [`crate::pending_port`] が持つ。

use fandhe_auth_secret::SecretString;

use super::request_values::{Sha256Port, state_store_key};
use crate::pending_port::PendingStartKey;

mod sealed;

#[cfg(test)]
pub(super) mod tests;

impl PendingStartKey {
    /// 未検証の提示値を渡してもよい。
    pub(super) fn derive(value: &SecretString, sha256: &dyn Sha256Port) -> Self {
        Self::new(state_store_key(value, sha256))
    }
}
