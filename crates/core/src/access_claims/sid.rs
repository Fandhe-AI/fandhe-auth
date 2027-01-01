//! `(系譜 ID, client_id)` から `sid` を導く部品（CLM-12・CLM-14。TASK-335 1/6。#487）。
//!
//! 組の初回の導出にだけ使い、導いた値は認証 DB に保存して、以後の発行は保存した値を使う（D-2026-10-23-5・CLM-41。保存の契約は AUDB-72）。
//! この module は初回だけ呼ぶことを強制しない。保存は TASK-707（#1080）、保存つきの取得への接続は TASK-708（#4478）、鍵の回転・喪失の前後の試験は、部品の段が `key_rotation_tests`、全体が TASK-709（#4783）。
//! 鍵つき MAC は組込み先の口 `SidMacPort` で受け、鍵は core に入れない（SECR-5・SECR-16・DPOL-47・LIB-21）。
//! 導出の鍵は全インスタンスで共有する（CLM-15・TASK-334）。鍵が無ければ失敗し、代わりの鍵で導かない（CLM-11）。
//! 形は 128 ビットの base64url の 22 文字、上限 64 文字（D-2026-10-21-5 の (1)。上限は PoC 未測定の初期値）。
//! 発行の側と失効の通知の側（TASK-379・TASK-383）は同じ `derive_sid` を使い、通知向けの別の導き方は持たない（#491）。
//! 通知の `sid`・`sub` とトークンの値の一致を数えるのは TASK-379（RVPG-7）。
//! 試験は `constancy_tests`（#488）・`matrix_tests`（#489・#490）・`notice_tests`（#491）。範囲外: 発行と通知への結線。
//! この module があっても CLM-12 を満たしたことにはならない（ACPT-7）。
//! 用途の語・型の名前・置き場は〔提案〕で、人の確認待ち（LIB-15）。

use core::fmt;

use crate::dpop::base64url;

/// 導出に使う MAC 出力の先頭バイト数（128 ビット）。
pub(crate) const SID_DERIVED_BYTES: usize = 16;

/// パディングなしの base64url にした文字数。
pub(crate) const SID_CHARS: usize = 22;

/// `sid` の文字数の上限（初期値。PoC で測っていない）。
pub(crate) const SID_MAX_CHARS: usize = 64;

const _: () = assert!(SID_CHARS <= SID_MAX_CHARS);
const _: () =
    assert!(SID_DERIVED_BYTES * 8 == 128 && (SID_DERIVED_BYTES * 4).div_ceil(3) == SID_CHARS);

/// 用途の語。`sub` の導出と値が混ざらないよう分ける（〔提案〕。値は未決）。
const SID_PURPOSE: &[u8] = b"fandhe-auth/sid/v1";

/// 系譜 ID（不透明なバイト列）。セッション値とは別で、外へ返す口を持たない（AAUD-42）。
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct SidLineageId(Vec<u8>);

impl SidLineageId {
    /// 空は拒否する（安全側の追加）。
    pub(crate) fn new(bytes: Vec<u8>) -> Option<Self> {
        if bytes.is_empty() {
            None
        } else {
            Some(Self(bytes))
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SidLineageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SidLineageId(..)")
    }
}

/// 口の失敗。理由を運ばない（AGCR-27）。
pub(crate) struct SidMacPortFailed;

impl fmt::Debug for SidMacPortFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SidMacPortFailed")
    }
}

/// 組込み先が実装する鍵つき MAC の口。既定の実装は置かない（HOST-23）。
/// - 実装: HMAC-SHA-256。鍵は全インスタンスで共有する導出の鍵（SECR-9・TASK-334）。
/// - 鍵は認証 DB と同じ保存面（少なくとも DB・バックアップ・復元後の DB。範囲は仮の読み）に置かない（SECR-9）。
///   仮の読み（利用者の確認待ち。task-509 の記録の 8.4）: KEK で包んだ形でも置かず、ほかの用途の鍵と兼ねない（`sub` の導出の鍵とは同じでもよい）。
/// - 鍵の材料は口の中に留める（SECR-5）。無いときは `Err` を返し、乱数の鍵や仮の鍵で `Ok` を返さない（CLM-11・CLM-15）。
/// - 入力・鍵・出力をログに出さない（SECR-23）。
///
/// 呼ぶ側の条件（実装の義務ではない）: 保存済みの値を引けた組では、鍵を替えても失ってもこの口を使わない（`D-2026-10-23-5`・`CLM-41`）。
pub(crate) trait SidMacPort: Send + Sync {
    fn mac_sha256(&self, input: &[u8]) -> Result<[u8; 32], SidMacPortFailed>;
}

/// 導出した `sid`。作れるのは `derive_sid` の成功だけ。
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct DerivedSid(String);

impl DerivedSid {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for DerivedSid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DerivedSid(..)")
    }
}

/// 導出の失敗。値も原因も運ばない。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SidDeriveError {
    /// 空の `client_id`、または長さが `u32` を超える入力。
    InvalidInput,
    /// 口の失敗。部分的な値では続けない。
    Unavailable,
}

impl fmt::Debug for SidDeriveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidInput => "SidDeriveError::InvalidInput",
            Self::Unavailable => "SidDeriveError::Unavailable",
        })
    }
}

/// MAC の入力。用途の語・系譜 ID・`client_id` を `u32` の big-endian の長さ前置きで連結する。
fn sid_mac_input(lineage: &SidLineageId, client_id: &str) -> Option<Vec<u8>> {
    let parts: [&[u8]; 3] = [SID_PURPOSE, lineage.as_bytes(), client_id.as_bytes()];
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(&u32::try_from(p.len()).ok()?.to_be_bytes());
        out.extend_from_slice(p);
    }
    Some(out)
}

/// 組の初回の `sid` を導く。口が失敗したら `Unavailable` で終わる（fail-closed）。
/// 発行の側と通知の側が共有する唯一の導き方で、呼んでよいのは組の初回だけ（D-2026-10-23-5）。
/// 保存済みの値の有無はここでは見ない。保存した値との呼び分けは TASK-708。
pub(crate) fn derive_sid(
    lineage: &SidLineageId,
    client_id: &str,
    port: &dyn SidMacPort,
) -> Result<DerivedSid, SidDeriveError> {
    if client_id.is_empty() {
        return Err(SidDeriveError::InvalidInput);
    }
    let input = sid_mac_input(lineage, client_id).ok_or(SidDeriveError::InvalidInput)?;
    let mac = port
        .mac_sha256(&input)
        .map_err(|_| SidDeriveError::Unavailable)?;
    Ok(DerivedSid(base64url::encode(&mac[..SID_DERIVED_BYTES])))
}

#[cfg(test)]
pub(crate) mod constancy_tests;
#[cfg(test)]
mod matrix_tests;
#[cfg(test)]
mod notice_tests;
#[cfg(test)]
mod tests;
