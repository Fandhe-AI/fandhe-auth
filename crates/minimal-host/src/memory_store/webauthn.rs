//! WebAuthn の state の発行と一度だけの消費（`AUDB-9`・`AUDB-16`）。

use fandhe_auth_core::db_contract::{Rejection, StoreError, WebauthnState, WebauthnStateId};

use super::{MemoryStore, rejected};

#[derive(Clone)]
pub(super) struct WebauthnRow {
    state: WebauthnState,
    pub(super) consumed: bool,
}

impl MemoryStore {
    pub(super) fn put_webauthn(&self, state: &WebauthnState) -> Result<(), StoreError> {
        self.atomically(|s| {
            if s.webauthn.contains_key(state.id()) {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            let row = WebauthnRow {
                state: state.clone(),
                consumed: false,
            };
            s.webauthn.insert(state.id().clone(), row);
            Ok(())
        })
    }

    pub(super) fn take_webauthn(
        &self,
        id: &WebauthnStateId,
        now_ms: i64,
    ) -> Result<Option<WebauthnState>, StoreError> {
        self.atomically(|s| {
            let Some(row) = s.webauthn.get_mut(id) else {
                return Ok(None);
            };
            if row.consumed {
                return Err(rejected(Rejection::AlreadyConsumed));
            }
            if now_ms >= row.state.expires_at_ms() {
                return Err(rejected(Rejection::Expired));
            }
            row.consumed = true;
            Ok(Some(row.state.clone()))
        })
    }
}
