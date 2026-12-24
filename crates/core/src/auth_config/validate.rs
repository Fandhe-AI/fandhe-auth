//! 設定の検査関数の入口（`HOST-17`・`D-2026-12-19-2` の (3)(b)(ii)）。
//!
//! 未設定の項目と、各領域の既存の検査が拒否する値を、項目名つきで拒否する。I/O はしない（`HOST-22`）。
//! 拒否された設定で起動しないことの実行は組込み先の担当で、本体は `Result` を返すまで。
//! 名前・置き場・最初の 1 件だけを返す形は仮称・〔提案〕で、人の確認待ち。
//!
//! TODO(#5296): 試行の制限の項目。
//! TODO(#5297): 残りの項目の検査と登録の結線。

use core::fmt;

use super::AuthConfig;
use crate::db_contract::{OutboxLeaseError, outbox_lease_ms};
use crate::delivered_code::{CodeFormat, CodeFormatError};
use crate::external_login::flow_ttl::{FlowTtl, FlowTtlError};
use crate::logout_token::{LogoutTokenLifetime, LogoutTokenLifetimeError};
use crate::session_value::lifetime::{SessionAbsoluteLifetime, SessionAbsoluteLifetimeError};
use crate::status_observer::timing::{StatusTiming, StatusTimingError};

/// [`AuthConfig::validate`] を通った設定（仮称）。欄は非公開で、`validate` でしか作れない。
///
/// まだ検査していない境界がある（`TODO(#5295)`〜`TODO(#5297)`）。この型があることは `HOST-17` を
/// 満たしたことを意味しない（`ACPT-7`）。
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
    /// 短すぎる、または小さすぎる。
    TooShort,
    /// 長すぎる。
    TooLong,
    /// 内部の表現に収まらない。
    NotRepresentable,
    /// 秒未満の端数がある。
    NotWholeSeconds,
    /// 受け付けない指定。
    NotAllowed,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.kind {
            ConfigErrorKind::Unset => "unset",
            ConfigErrorKind::TooShort => "too short",
            ConfigErrorKind::TooLong => "too long",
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
    /// `Ok` でも、R・F・B の関係式と `first_passkey_grant_ttl` の範囲はまだ検査していない（`TODO(#5295)`）。
    /// `max_partition`・`status_probe_interval` などの長さ 0 の拒否もまだ（`TODO(#5295)`）。
    ///
    /// # Errors
    ///
    /// 未設定か、各領域の検査が拒否する値があるとき。最初に見つけた 1 件の [`ConfigError`] を返す。
    pub fn validate(&self) -> Result<ValidConfig, ConfigError> {
        // `..` を使わない。欄を足したら、ここの検査の見直しをコンパイルで強いる。
        let Self {
            // TODO(#5295): R ≥ F ≥ B。
            notice_retry_cutoff: _,
            // TODO(#5295): R ≥ F ≥ B。
            change_feed_retention: _,
            max_partition,
            first_passkey_grant_ttl,
            status_probe_interval: _,
            status_snapshot_max_age: _,
            external_login_flow_ttl: _,
            outbox_lease: _,
            delivered_code_length: _,
            delivered_code_alphabet: _,
            logout_token_lifetime: _,
            logout_receiver_clock_skew: _,
            session_absolute_lifetime: _,
        } = self;

        require("max_partition", *max_partition)?;
        require("first_passkey_grant_ttl", *first_passkey_grant_ttl)?;
        StatusTiming::from_config(self).map_err(status_error)?;
        FlowTtl::from_config(self).map_err(flow_error)?;
        outbox_lease_ms(self).map_err(outbox_error)?;
        CodeFormat::from_config(self).map_err(code_error)?;
        LogoutTokenLifetime::from_config(self).map_err(logout_error)?;
        SessionAbsoluteLifetime::from_config(self).map_err(session_error)?;

        Ok(ValidConfig {
            config: self.clone(),
        })
    }
}

fn require<T>(item: &'static str, value: Option<T>) -> Result<T, ConfigError> {
    value.ok_or(rejected(item, ConfigErrorKind::Unset))
}

fn rejected(item: &'static str, kind: ConfigErrorKind) -> ConfigError {
    ConfigError { item, kind }
}

fn status_error(error: StatusTimingError) -> ConfigError {
    use ConfigErrorKind::{TooShort, Unset};
    match error {
        StatusTimingError::ProbeIntervalUnset => rejected("status_probe_interval", Unset),
        StatusTimingError::MaxAgeUnset => rejected("status_snapshot_max_age", Unset),
        StatusTimingError::MaxAgeShorterThanProbeInterval => {
            rejected("status_snapshot_max_age", TooShort)
        }
    }
}

fn flow_error(error: FlowTtlError) -> ConfigError {
    let kind = match error {
        FlowTtlError::Unset => ConfigErrorKind::Unset,
        FlowTtlError::TooShort => ConfigErrorKind::TooShort,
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
