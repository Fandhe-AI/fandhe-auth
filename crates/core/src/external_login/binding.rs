//! ブラウザとの結び付けの値の発行と照合（仮称。TASK-729 4/10。`PLG-2` の (1)・`PLG-5`・`AUDB-73`）。
//!
//! 役割: 値を `Rng` から 128 ビット以上で発行し、`FlowState` には比較用の形 [`BindingDigest`] だけを持たせ、
//! 完了のときに提示された値を照らす。通ったときだけ印 [`BrowserBindingVerified`] を返す（fail-closed）。
//!
//! 境界: ハッシュ化と定数時間の比較は組込み先が [`BrowserBindingPort`] の中で行う（`DPOL-47`。保存の形は `SECR-34`）。
//! 本体は秘密値を `==` で比べず、口の結果の列挙で判定する。Cookie の発行と属性は組込み先（`CSRF-50`）。
//!
//! 限界: 口が不可逆で定数時間であることは型では縛れず、組込み先の実装と契約テストに頼る。
//! 外向きの拒否は `CompleteError` の 1 種類に畳む（`PLG-32`）。名前・形は仮称で crate の外に出さない。
//! この module があることは `PLG-2` を満たしたことを意味しない（`ACPT-7`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private while the flow TTL bounds are undecided (TODO(TASK-726): no owner yet) and the store contract is crate-private; only tests call these"
    )
)]

use core::fmt;

use fandhe_auth_secret::SecretString;

use super::complete_error::CompleteRejectReason;
use super::{BrowserBinding, CompleteError, FlowState, random_hex};
use crate::ports::{Rng, RngError};

/// 結び付けの値の乱数の量（バイト）。`PLG-5` の下限 128 ビット。
pub(crate) const BINDING_ENTROPY_BYTES: usize = 16;
const _: () = assert!(BINDING_ENTROPY_BYTES * 8 >= 128);

/// 発行した結び付けの値。組込み先が Cookie に載せる直前だけ [`IssuedBrowserBinding::expose`] で取り出す（`SECR-16`）。
/// `Debug` は固定の文字列で、`Display`・`PartialEq`・`Default` は実装しない（`SECR-11`・`SECR-12`）。
#[derive(Clone)]
pub(crate) struct IssuedBrowserBinding {
    value: SecretString,
}

impl IssuedBrowserBinding {
    /// 値を取り出す唯一の口。
    pub(crate) fn expose(&self) -> &str {
        self.value.expose()
    }

    /// 開始の要求に渡す形にする。
    pub(crate) fn to_binding(&self) -> BrowserBinding {
        BrowserBinding::new(self.value.clone())
    }
}

impl fmt::Debug for IssuedBrowserBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuedBrowserBinding(<redacted>)")
    }
}

/// `Rng` から結び付けの値を発行する（`HOST-2`）。失敗したら何も作らず `Err`。
pub(crate) fn issue_browser_binding(rng: &dyn Rng) -> Result<IssuedBrowserBinding, RngError> {
    Ok(IssuedBrowserBinding {
        value: random_hex(rng, BINDING_ENTROPY_BYTES)?,
    })
}

/// 比較用の保存形。組込み先の口だけが作る。空は作れない。`Debug` は固定の文字列（ハッシュも出さない。`SECR-11`）。
#[derive(Clone)]
pub(crate) struct BindingDigest {
    value: SecretString,
}

impl BindingDigest {
    /// 口の実装が作る。空なら `None`。
    pub(crate) fn new(value: SecretString) -> Option<Self> {
        (!value.expose().is_empty()).then_some(Self { value })
    }

    /// 口の実装が照らすために読む。
    pub(crate) fn expose(&self) -> &str {
        self.value.expose()
    }
}

impl fmt::Debug for BindingDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BindingDigest(<redacted>)")
    }
}

/// 口の照合の結果。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BindingMatch {
    /// 一致した。
    Matched,
    /// 一致しなかった。
    Mismatched,
}

impl fmt::Debug for BindingMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BindingMatch")
    }
}

/// 口の失敗。理由も値も運ばない（`SECR-23`〜`SECR-27`）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct BindingPortFailed;

impl fmt::Debug for BindingPortFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BindingPortFailed")
    }
}

/// 組込み先が実装する口。既定の実装は置かない（`HOST-23`）。
/// - 前提: `protect` は不可逆な形を返し（`AUDB-73`・`SECR-34`）、`matches` は定数時間で比べる。
/// - 戻り値: 値・ハッシュをログに出さない（`SECR-23`）。失敗は `Err` で返し、一致扱いにしない。
pub(crate) trait BrowserBindingPort: Send + Sync {
    /// 提示された値から保存形を作る。
    fn protect(&self, value: &SecretString) -> Result<BindingDigest, BindingPortFailed>;
    /// 保存形と提示された値を照らす。
    fn matches(
        &self,
        stored: &BindingDigest,
        presented: &SecretString,
    ) -> Result<BindingMatch, BindingPortFailed>;
}

/// 照合が通った印。同じ `FlowState` を指し、複製できない。作る道は [`verify_browser_binding`] の成功だけ。
pub(crate) struct BrowserBindingVerified<'a> {
    flow_state: &'a FlowState,
}

impl<'a> BrowserBindingVerified<'a> {
    /// 照合した流れ。
    pub(crate) fn flow_state(&self) -> &'a FlowState {
        self.flow_state
    }
}

impl fmt::Debug for BrowserBindingVerified<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BrowserBindingVerified")
    }
}

/// 提示された結び付けの値を、開始で保存した形と照らす（`PLG-2` の (1)）。
/// 欠落・空・不一致は `BindingMismatch`、口の失敗は `DependencyUnavailable`（通さない）。
pub(crate) fn verify_browser_binding<'a>(
    state: &'a FlowState,
    presented: Option<&BrowserBinding>,
    port: &dyn BrowserBindingPort,
) -> Result<BrowserBindingVerified<'a>, CompleteError> {
    let reject = |r| CompleteError::new(r);
    let Some(presented) = presented.filter(|b| !b.value.expose().is_empty()) else {
        return Err(reject(CompleteRejectReason::BindingMismatch));
    };
    match port.matches(&state.binding, &presented.value) {
        Ok(BindingMatch::Matched) => Ok(BrowserBindingVerified { flow_state: state }),
        Ok(BindingMatch::Mismatched) => Err(reject(CompleteRejectReason::BindingMismatch)),
        Err(BindingPortFailed) => Err(reject(CompleteRejectReason::DependencyUnavailable)),
    }
}
