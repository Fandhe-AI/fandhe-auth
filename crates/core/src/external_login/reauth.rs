//! 外部 IdP への再認証の要求の印（仮称 `ReauthRequirement`。`PLG-39` の core の部分）。
//!
//! 役割: 流れの目的から「外部 IdP に再認証を要求するか」を一意に決める。具体の手段（引数の名前・値）は方式ごとで、
//! Plugin の側が持つ。ここには方式の語を置かない（`PLG-41` の考え方）。
//!
//! 根拠: `PLG-39`・`A-2026-10-30-3`・`A-2026-10-30-7`・`D-2026-12-09-2` の (3)(P-09)。要求の有無はブラウザの入力から決めず、
//! 外す設定・feature も置かない（`DPOL-30`〜`DPOL-32`）。
//!
//! 状態: 名前は仮称で〔提案〕、人の確認待ち。`PLG-39` は検討中のままで、この module があることは `PLG-39` を満たしたことを意味しない（`ACPT-7`）。
//! I/O・時刻・乱数・ログを持たない（`DPOL-1`）。

use super::FlowPurpose;

// TODO(TASK-752): 開始で step-up を受け付けたら、FlowState の目的からこの印を読んで Plugin へ渡す。

/// 外部 IdP に再認証を要求するか。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReauthRequirement {
    /// 要求しない。
    NotRequired,
    /// 再認証を要求する。
    Required,
}

impl ReauthRequirement {
    /// 再認証を要求するなら真。`#[non_exhaustive]` のため、crate の外はこの関数で判断する。
    #[must_use]
    pub fn is_required(self) -> bool {
        match self {
            Self::Required => true,
            Self::NotRequired => false,
        }
    }
}

impl FlowPurpose {
    /// この目的で外部 IdP に要求する再認証の印。目的が足されたらここでコンパイルが止まる（fail-closed）。
    #[must_use]
    pub fn reauth_requirement(self) -> ReauthRequirement {
        match self {
            Self::StepUp => ReauthRequirement::Required,
            Self::Login | Self::Link => ReauthRequirement::NotRequired,
        }
    }
}
