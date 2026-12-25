//! 外部ログインの進行中の状態の期限を、設定の検査から導く（仮称。TASK-729 6/10。`PLG-4`・`HOST-17`・`AUDB-16`）。
//!
//! 役割: [`AuthConfig`] の `external_login_flow_ttl` を [`FlowTtl::from_config`] で検査し、時刻 `now_ms`（引数で受ける。`DPOL-3`）
//! から期限 [`FlowExpiry`] を作る。開始の入口は検査を通した [`FlowExpiry`] だけを受け、期限の直書きと検査の飛ばしを型で塞ぐ。
//!
//! 拒否するのは、未設定・ミリ秒で 0 になる値・`i64` に収まらない値と桁あふれと、15 分を超える値。15 分ちょうどは受ける。既定値は置かない。
//! 上限の出典は利用者の決定（2026-12-25 の一括の答え。#7894）で、spec の行（`PLG-4`・`AUDB-73`）は値を定めていない。
//! 数値の下限は置いていない（`HOST-17` は出典の無い数値を禁じる）。
//! 試験の数値は要件の値ではない。この module があることは `PLG-4` を満たしたことを意味しない（`ACPT-7`）。
//!
//! 名前・形は仮称で crate の外に出さない。
//!
//! TODO(TASK-726): 数値の下限を置くかは #7916 で伺い中（答えはまだ無い。`docs/records/` の TASK-726 の `-checks` の記録の 12.3）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no production caller derives the expiry time while the entry points are unpublished (TODO(TASK-726): #7917); only tests call these"
    )
)]

use core::fmt;
use std::time::Duration;

use crate::auth_config::AuthConfig;

/// 期限の長さの上限（ちょうどは受ける。`PLG-4`。2026-12-25 の一括の答え。#7894）。
const MAX_FLOW_TTL: Duration = Duration::from_secs(15 * 60);

/// 検査を通した期限の長さ（ミリ秒で 1 以上、15 分以下）。欄は非公開で、`from_config` でしか作れない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FlowTtl {
    millis: i64,
}

/// 検査を通した期限の時刻（UTC のミリ秒。`AUDB-16`）。`FlowTtl::expires_at` でしか作れない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FlowExpiry {
    at_ms: i64,
}

/// 期限の検査の拒否の理由。設定値は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FlowTtlError {
    /// 未設定。
    Unset,
    /// ミリ秒に切り捨てると 0 になる。
    TooShort,
    /// 上限（15 分）を超える。
    TooLong,
    /// `i64` のミリ秒に収まらない、または時刻との和が桁あふれする。
    NotRepresentable,
}

impl FlowTtl {
    /// 設定から検査して作る。未設定は拒否する（fail-closed。`HOST-17`）。
    pub(crate) fn from_config(config: &AuthConfig) -> Result<Self, FlowTtlError> {
        let ttl: Duration = config
            .external_login_flow_ttl()
            .ok_or(FlowTtlError::Unset)?;
        // 切り捨ては期限が短くなる側で安全。
        let millis = i64::try_from(ttl.as_millis()).map_err(|_| FlowTtlError::NotRepresentable)?;
        if millis == 0 {
            return Err(FlowTtlError::TooShort);
        }
        // 上限は切り捨ての前の値で比べる（厳しい側）。
        if ttl > MAX_FLOW_TTL {
            return Err(FlowTtlError::TooLong);
        }
        Ok(Self { millis })
    }

    /// 時刻 `now_ms`（UTC のミリ秒）から期限の時刻を作る。桁あふれは拒否し、飽和も折り返しもしない。
    pub(crate) fn expires_at(self, now_ms: i64) -> Result<FlowExpiry, FlowTtlError> {
        let at_ms = now_ms
            .checked_add(self.millis)
            .ok_or(FlowTtlError::NotRepresentable)?;
        Ok(FlowExpiry { at_ms })
    }
}

impl FlowExpiry {
    /// 期限の時刻（UTC のミリ秒）。
    pub(crate) fn as_millis(self) -> i64 {
        self.at_ms
    }
}

impl fmt::Display for FlowTtlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::Unset => "unset",
            Self::TooShort => "too short",
            Self::TooLong => "too long",
            Self::NotRepresentable => "not representable",
        };
        write!(f, "invalid external_login_flow_ttl: {kind}")
    }
}

impl std::error::Error for FlowTtlError {}
