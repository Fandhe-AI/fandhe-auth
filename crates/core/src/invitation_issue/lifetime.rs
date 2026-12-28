//! 新しい本人への招待の有効期間の検査と、期限の時刻の計算（`LIFE-8`・`LIFE-17`）。
//!
//! 発行の入口はこの型だけから期限を作り、呼び出し側は期限を渡せない。再招待と bootstrap には使わない。

use crate::auth_config::{AuthConfig, MAX_INVITATION_TTL};

/// 検査を通した有効期間（ミリ秒）。欄は非公開で、`from_config` でしか作れない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InvitationLifetime {
    millis: i64,
}

impl InvitationLifetime {
    /// 設定から検査して作る。7 日超と 1 ミリ秒未満は、丸めず `None`。ミリ秒未満は切り捨てる。
    pub(crate) fn from_config(config: &AuthConfig) -> Option<Self> {
        let value = config.invitation_ttl();
        if value > MAX_INVITATION_TTL {
            return None;
        }
        let millis = i64::try_from(value.as_millis()).ok()?;
        (millis > 0).then_some(Self { millis })
    }

    /// 期限の時刻（UTC ミリ秒）を「発行の時刻 + 長さ」で計算する。桁あふれは `None`。
    pub(crate) fn expires_at_ms(self, issued_at_ms: i64) -> Option<i64> {
        issued_at_ms.checked_add(self.millis)
    }
}
