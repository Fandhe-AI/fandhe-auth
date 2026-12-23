//! デバイスコードの要求の状態の遷移（`AUDB-13`・`AUDB-16`・`DGRT-23`）。遷移表は `DeviceRequestState::after` を使う。

use fandhe_auth_core::db_contract::{
    DeviceRequestId, DeviceRequestState, DeviceRequestStep, NewDeviceRequest, Rejection,
    StoreError, UserCodeHmac,
};

use super::{MemoryStore, rejected};

#[derive(Clone)]
pub(super) struct DeviceRow {
    state: DeviceRequestState,
    expires_at_ms: i64,
    user_code: Option<UserCodeHmac>,
}

impl DeviceRow {
    /// 期限に達した終端でない要求は `Expired` と見える。
    fn observed(&self, now_ms: i64) -> DeviceRequestState {
        if !self.state.is_terminal() && now_ms >= self.expires_at_ms {
            DeviceRequestState::Expired
        } else {
            self.state
        }
    }
}

fn hmac_bytes(user_code: &UserCodeHmac) -> [u8; 32] {
    user_code.expose()
}

impl MemoryStore {
    /// `user_code` があるときは、有効な要求との重なりを同じ単位で拒否する。
    pub(super) fn put_device(
        &self,
        request: &NewDeviceRequest,
        user_code: Option<(&UserCodeHmac, i64)>,
    ) -> Result<(), StoreError> {
        self.atomically(|s| {
            if s.devices.contains_key(request.id()) {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            if let Some((code, now_ms)) = user_code {
                let wanted = hmac_bytes(code);
                let taken = s.devices.values().any(|row| {
                    matches!(
                        row.observed(now_ms),
                        DeviceRequestState::Pending | DeviceRequestState::Approved
                    ) && row
                        .user_code
                        .as_ref()
                        .is_some_and(|c| hmac_bytes(c) == wanted)
                });
                if taken {
                    return Err(rejected(Rejection::Collision));
                }
            }
            let row = DeviceRow {
                state: DeviceRequestState::INITIAL,
                expires_at_ms: request.expires_at_ms(),
                user_code: user_code.map(|(c, _)| c.clone()),
            };
            s.devices.insert(request.id().clone(), row);
            Ok(())
        })
    }

    pub(super) fn step_device(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
        step: DeviceRequestStep,
    ) -> Result<(), StoreError> {
        self.atomically(|s| {
            let Some(row) = s.devices.get_mut(id) else {
                return Err(rejected(Rejection::AlreadyConsumed));
            };
            if row.observed(now_ms) == DeviceRequestState::Expired {
                return Err(rejected(Rejection::Expired));
            }
            row.state = row
                .state
                .after(step)
                .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
            Ok(())
        })
    }

    pub(super) fn read_device(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> Result<Option<DeviceRequestState>, StoreError> {
        Ok(self.lock()?.devices.get(id).map(|r| r.observed(now_ms)))
    }
}
