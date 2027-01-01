//! 設定の検査関数の入口（`HOST-17`・`D-2026-12-19-2` の (3)(b)(ii)）。
//!
//! 未設定の項目、各領域の検査が拒否する値、時間の境界と関係式（`time_rules`）や件数の上限（`limit_rules`）を破る値を、
//! 項目名つきで拒否する。I/O はしない（`HOST-22`）。
//! `provider_issuer`（`DPOL-48`）だけは未設定を通し、値があるときに形を検査する。
//! 拒否された設定で起動しないことの実行は組込み先の担当で、本体は `Result` を返すまで。
//! 名前・置き場・最初の 1 件だけを返す形は仮称・〔提案〕で、人の確認待ち。
//!
//! TODO(TASK-476): `THRT-26` の回数・窓・待ち時間の検査。
//! TODO(TASK-764): `LIFE-63` の確認コードの失敗・送信回数の上限の検査。

use core::fmt;

use super::{AuthConfig, limit_rules, time_rules};
use crate::api_key::{ApiKeyLifetimePolicy, LifetimePolicyError};
use crate::clock_offset::{TSkew, TSkewError};
use crate::db_contract::{OutboxLeaseError, outbox_lease_ms};
use crate::delivered_code::{CodeFormat, CodeFormatError};
use crate::external_login::flow_ttl::{FlowTtl, FlowTtlError};
use crate::issuer::{Issuer, IssuerError};
use crate::logout_token::{LogoutTokenLifetime, LogoutTokenLifetimeError};
use crate::session_value::lifetime::{SessionAbsoluteLifetime, SessionAbsoluteLifetimeError};
use crate::status_observer::timing::{StatusTiming, StatusTimingError};

/// [`AuthConfig::validate`] を通った設定（仮称）。欄は非公開で、`validate` でしか作れない。
///
/// `THRT-26` の回数・窓・待ち時間、`LIFE-63` の回数、登録ごとの寿命の上限（`OPRV-39`・`OCL-7`・`SESS-25`）、招待・開始・challenge・TOTP・
/// クライアント認証の上限などは検査せず、この型はそれらを保証しない（一覧は `docs/records/` の TASK-726 の `-checks` の記録の 12.3）。
/// 登録ごとの寿命の上限は、登録の読み込みの入口 [`load_registrations`](crate::client_registry::load_registrations) が検査する。
/// `client_assertion_max_lifetime` は設定値が 1 時間未満であることを見るだけで、assertion の実行時の検査はしない（`OCL-25`）。
/// 発行者（`provider_issuer`）が設定済みであることも保証しない。発行者を使う側は `Issuer::from_config`（crate 内）で取り出し、
/// 未設定なら進めない。
/// この型があることは `HOST-17` を満たしたことを意味しない（`ACPT-7`）。
///
/// `#[non_exhaustive]` を付けない理由: 欄が非公開で、crate の外から構造体リテラルで作れないため。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidConfig {
    config: AuthConfig,
}

impl ValidConfig {
    /// 検査を通った設定。
    #[must_use]
    pub fn config(&self) -> &AuthConfig {
        &self.config
    }
}

/// 設定の拒否（仮称）。項目名と種類だけを持ち、設定の値を持たない（`HOST-17`・`SECR-23`）。
///
/// `#[non_exhaustive]` を付けない理由: 欄が非公開で、crate の外から構造体リテラルで作れないため。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigError {
    item: &'static str,
    kind: ConfigErrorKind,
}

impl ConfigError {
    /// 拒否した項目名（`AuthConfig` の欄の名前）。
    #[must_use]
    pub fn item(&self) -> &'static str {
        self.item
    }

    /// 拒否の種類。
    #[must_use]
    pub fn kind(&self) -> ConfigErrorKind {
        self.kind
    }
}

/// 設定の拒否の種類（仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigErrorKind {
    /// 未設定。
    Unset,
    /// 長さ・時間が短すぎる。
    TooShort,
    /// 長すぎる。
    TooLong,
    /// 内部の表現に収まらない。
    NotRepresentable,
    /// 秒未満の端数がある。
    NotWholeSeconds,
    /// 受け付けない指定。
    NotAllowed,
    /// 回数・件数が小さすぎる。
    TooSmall,
    /// 回数・件数が大きすぎる。
    TooLarge,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.kind {
            ConfigErrorKind::Unset => "unset",
            ConfigErrorKind::TooShort => "too short",
            ConfigErrorKind::TooLong => "too long",
            ConfigErrorKind::TooSmall => "too small",
            ConfigErrorKind::TooLarge => "too large",
            ConfigErrorKind::NotRepresentable => "not representable",
            ConfigErrorKind::NotWholeSeconds => "not whole seconds",
            ConfigErrorKind::NotAllowed => "not allowed",
        };
        write!(f, "invalid {}: {kind}", self.item)
    }
}

impl std::error::Error for ConfigError {}

impl AuthConfig {
    /// 設定を検査する（仮称）。範囲の外は丸めず、既定値で埋めずに拒否する（fail-closed。`HOST-17`）。
    ///
    /// `Ok` は、`THRT-26` の回数・窓・待ち時間、`LIFE-63` の回数、登録ごとの寿命の上限（`OPRV-39`・`OCL-7`・`SESS-25`）、招待・開始・challenge・
    /// TOTP・クライアント認証の上限などを保証しない（一覧は `docs/records/` の TASK-726 の `-checks` の記録の 12.3）。
    /// 登録ごとの寿命の上限は [`load_registrations`](crate::client_registry::load_registrations) が検査する。
    /// `client_assertion_max_lifetime` は設定値が 1 時間未満であることを見るだけで、assertion の実行時の検査はせず、`OCL-25` の
    /// 「`exp − iat` が 1 時間の assertion の受理 0 件」の期待は `Ok` だけでは保証されない。
    ///
    /// # Errors
    ///
    /// 未設定か、範囲・関係式を破る値があるとき。未設定を先に見て、最初に見つけた 1 件の [`ConfigError`] を返す。
    /// `provider_issuer` だけは未設定を通し、値があるときに形を検査する。
    pub fn validate(&self) -> Result<ValidConfig, ConfigError> {
        // `..` を使わない。欄を足したら、ここの検査の見直しをコンパイルで強いる。
        let Self {
            notice_retry_cutoff: _,
            change_feed_retention: _,
            max_partition,
            first_passkey_grant_ttl,
            status_probe_interval,
            status_snapshot_max_age,
            external_login_flow_ttl,
            outbox_lease,
            delivered_code_length: _,
            delivered_code_alphabet: _,
            logout_token_lifetime: _,
            logout_receiver_clock_skew: _,
            session_absolute_lifetime: _,
            session_idle_timeout: _,
            session_touch_interval: _,
            ledger_mark_interval: _,
            reauth_window: _,
            passkey_state_ttl: _,
            pending_authz_ttl: _,
            clock_skew: _,
            rp_iat_future_tolerance,
            pending_authz_capacity: _,
            authz_requests_per_source: _,
            delivered_code_max_failures: _,
            session_country_retention: _,
            auth_code_ttl: _,
            client_assertion_max_lifetime,
            rp_jwks_max_stale: _,
            delivered_code_ttl: _,
            device_code_expires_in: _,
            device_poll_interval: _,
            api_key_default_lifetime: _,
            api_key_max_lifetime: _,
            // 列挙のどちらの値も受ける。
            phone_only_invitation: _,
            invitation_ttl: _,
            outbound_timeout: _,
            issuance_transfer_wait: _,
            provider_issuer: _,
        } = self;

        require("max_partition", *max_partition)?;
        require("first_passkey_grant_ttl", *first_passkey_grant_ttl)?;
        require("status_probe_interval", *status_probe_interval)?;
        require("status_snapshot_max_age", *status_snapshot_max_age)?;
        require("external_login_flow_ttl", *external_login_flow_ttl)?;
        require("outbox_lease", *outbox_lease)?;
        require("rp_iat_future_tolerance", *rp_iat_future_tolerance)?;
        require(
            "client_assertion_max_lifetime",
            *client_assertion_max_lifetime,
        )?;
        // 未設定は通す（Provider を使わない組込み先がある）。未設定の拒否は `Issuer::from_config` の `Unset` が持つ。
        match Issuer::from_config(self) {
            Ok(_) | Err(IssuerError::Unset) => {}
            Err(IssuerError::Invalid) => {
                return Err(rejected("provider_issuer", ConfigErrorKind::NotAllowed));
            }
        }
        StatusTiming::from_config(self).map_err(status_error)?;
        FlowTtl::from_config(self).map_err(flow_error)?;
        outbox_lease_ms(self).map_err(outbox_error)?;
        CodeFormat::from_config(self).map_err(code_error)?;
        LogoutTokenLifetime::from_config(self).map_err(logout_error)?;
        SessionAbsoluteLifetime::from_config(self).map_err(session_error)?;
        TSkew::from_config(self).map_err(skew_error)?;
        time_rules::check(self)?;
        limit_rules::check(self)?;
        ApiKeyLifetimePolicy::from_config(self).map_err(|error| api_key_error(self, error))?;

        Ok(ValidConfig {
            config: self.clone(),
        })
    }
}

pub(super) fn require<T>(item: &'static str, value: Option<T>) -> Result<T, ConfigError> {
    value.ok_or(rejected(item, ConfigErrorKind::Unset))
}

pub(super) fn rejected(item: &'static str, kind: ConfigErrorKind) -> ConfigError {
    ConfigError { item, kind }
}

fn api_key_error(config: &AuthConfig, error: LifetimePolicyError) -> ConfigError {
    use ConfigErrorKind::{TooLong, TooShort};
    match error {
        LifetimePolicyError::ExceedsLimit => rejected("api_key_max_lifetime", TooLong),
        // `ApiKeyLifetimePolicy::new` と同じ「ミリ秒で 0」で、どちらの欄かを決める。
        LifetimePolicyError::Zero if config.api_key_default_lifetime().as_millis() == 0 => {
            rejected("api_key_default_lifetime", TooShort)
        }
        LifetimePolicyError::Zero => rejected("api_key_max_lifetime", TooShort),
        LifetimePolicyError::DefaultExceedsMax => rejected("api_key_default_lifetime", TooLong),
    }
}

fn status_error(error: StatusTimingError) -> ConfigError {
    use ConfigErrorKind::{TooShort, Unset};
    match error {
        StatusTimingError::ProbeIntervalUnset => rejected("status_probe_interval", Unset),
        StatusTimingError::MaxAgeUnset => rejected("status_snapshot_max_age", Unset),
        StatusTimingError::ProbeIntervalTooShort => rejected("status_probe_interval", TooShort),
        StatusTimingError::MaxAgeShorterThanProbeInterval => {
            rejected("status_snapshot_max_age", TooShort)
        }
    }
}

fn flow_error(error: FlowTtlError) -> ConfigError {
    let kind = match error {
        FlowTtlError::Unset => ConfigErrorKind::Unset,
        FlowTtlError::TooShort => ConfigErrorKind::TooShort,
        FlowTtlError::TooLong => ConfigErrorKind::TooLong,
        FlowTtlError::NotRepresentable => ConfigErrorKind::NotRepresentable,
    };
    rejected("external_login_flow_ttl", kind)
}

fn outbox_error(error: OutboxLeaseError) -> ConfigError {
    let kind = match error {
        OutboxLeaseError::Unset => ConfigErrorKind::Unset,
        OutboxLeaseError::TooShort => ConfigErrorKind::TooShort,
        OutboxLeaseError::NotRepresentable => ConfigErrorKind::NotRepresentable,
    };
    rejected("outbox_lease", kind)
}

fn code_error(error: CodeFormatError) -> ConfigError {
    match error {
        CodeFormatError::TooShort => rejected("delivered_code_length", ConfigErrorKind::TooShort),
        CodeFormatError::TooLong => rejected("delivered_code_length", ConfigErrorKind::TooLong),
        CodeFormatError::UnsupportedAlphabet => {
            rejected("delivered_code_alphabet", ConfigErrorKind::NotAllowed)
        }
    }
}

fn logout_error(error: LogoutTokenLifetimeError) -> ConfigError {
    use ConfigErrorKind::{NotWholeSeconds, TooLong, TooShort};
    match error {
        LogoutTokenLifetimeError::ReceiverSkewTooShort => {
            rejected("logout_receiver_clock_skew", TooShort)
        }
        LogoutTokenLifetimeError::TooLong => rejected("logout_token_lifetime", TooLong),
        LogoutTokenLifetimeError::NotWholeSeconds => {
            rejected("logout_token_lifetime", NotWholeSeconds)
        }
        LogoutTokenLifetimeError::TooShort => rejected("logout_token_lifetime", TooShort),
    }
}

fn session_error(error: SessionAbsoluteLifetimeError) -> ConfigError {
    let kind = match error {
        SessionAbsoluteLifetimeError::TooLong => ConfigErrorKind::TooLong,
        SessionAbsoluteLifetimeError::TooShort => ConfigErrorKind::TooShort,
    };
    rejected("session_absolute_lifetime", kind)
}

fn skew_error(error: TSkewError) -> ConfigError {
    let kind = match error {
        TSkewError::TooLong => ConfigErrorKind::TooLong,
        TSkewError::TooShort => ConfigErrorKind::TooShort,
    };
    rejected("clock_skew", kind)
}
