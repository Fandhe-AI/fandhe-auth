//! pairwise の `sub` を、本人と sector から決定的に導く部品（TASK-330 2/8。#472。`CLM-4`・`CLM-6`・`CLM-7`）。
//!
//! sector の識別子が無いクライアントは自分の `client_id` を sector とみなす（`A-2026-10-16-22` の (1)）。
//! 組の初回の導出にだけ使う。導いた値は認証 DB に保存し、以後の発行は保存した値を使う（`D-2026-10-23-5`・`CLM-41`。保存の契約は `AUDB-72`）。
//! この module は初回だけ呼ぶことを強制しない。保存は TASK-707（#1080）、保存つきの取得への接続は TASK-708（#4478）、鍵の回転・喪失の前後の試験は、部品の段が `key_rotation_tests`、全体が TASK-709（#4783）。
//! 鍵は core に入れず、HMAC-SHA-256 は口で受ける（`SECR-5`・`SECR-16`・`DPOL-47`・`LIB-21`。鍵の共有は TASK-334）。
//! 鍵が無ければ失敗し、代わりの鍵で導かない（`CLM-11`）。
//! 43 文字は `CLM-4` では PoC の観測値で要件の値ではない。導き方の規定は検討中の `CLM-9`（TASK-331）にある。
//! 形式条件の検査は `format`（#473）。3×1,000 件の発行の試験は `issuance_tests`（#474）。ログインをまたいだ安定性は `stability_tests`（#475）。範囲外: #476 の試験・保存と発行の経路への結線（TASK-707・TASK-708）。
//! この部品があっても `CLM-4`・`CLM-6`・`CLM-7` を満たしたことにはならない（ACPT-7）。置き場と名前は仮称で、人の確認待ち（`LIB-15`）。

use core::fmt;

use crate::client_registry::ClientRegistration;
use crate::db_contract::PrincipalId;
use crate::dpop::base64url;

mod format;
#[expect(
    unused_imports,
    reason = "issuance-path callers are pending a human decision on wiring and the limit source (TASK-330 3/8 record); remove this expect when they start using it"
)]
pub(crate) use format::{SubFormatViolation, SubLengthLimit, check_sub_format};

/// 用途の語（〔提案〕。値は未決）。`sid` の導出の用途の語とは別の値にし、同じ鍵で導く値が混ざらないようにする。
const SUB_PURPOSE: &[u8] = b"fandhe-auth/sub/v1";

/// 導いた `sub` の文字数（32 バイトの base64url、パディングなし）。
const SUB_CHARS: usize = 43;
const _: () = assert!((32usize * 4).div_ceil(3) == SUB_CHARS);

/// `sub` の単位（sector）。登録の値か、省略時の `client_id` によるみなし。
///
/// 両者は区分のバイトで別の名前空間にする（〔提案〕。最終は人が決める）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SubjectSector<'a> {
    /// 登録の sector の識別子。
    Registered(&'a str),
    /// 省略のため `client_id` を sector とみなした値。
    ClientIdDeemed(&'a str),
}

impl<'a> SubjectSector<'a> {
    /// 登録から sector を解決する。
    pub(crate) fn of(reg: &'a ClientRegistration) -> Self {
        match reg.sector_identifier() {
            Some(s) => Self::Registered(s.as_str()),
            None => Self::ClientIdDeemed(reg.client_id().as_str()),
        }
    }

    fn text(&self) -> &'a str {
        match self {
            Self::Registered(s) | Self::ClientIdDeemed(s) => s,
        }
    }

    fn tag(&self) -> u8 {
        match self {
            Self::Registered(_) => 0x01,
            Self::ClientIdDeemed(_) => 0x02,
        }
    }
}

impl fmt::Debug for SubjectSector<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Registered(_) => f.write_str("SubjectSector::Registered(..)"),
            Self::ClientIdDeemed(_) => f.write_str("SubjectSector::ClientIdDeemed(..)"),
        }
    }
}

/// MAC の口の失敗。理由を運ばない（`AGCR-27`）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct SubMacPortFailed;

impl fmt::Debug for SubMacPortFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SubMacPortFailed")
    }
}

/// `sub` の導出に使う HMAC-SHA-256 の口。既定の実装は置かない（`HOST-23`）。
///
/// 実装が守ること: HMAC-SHA-256 であること。鍵は全インスタンスで共有すること（`SECR-9`・TASK-334）。
/// 鍵は認証 DB と同じ保存面（少なくとも DB・バックアップ・復元後の DB。範囲は仮の読み）に置かない（`SECR-9`）。
/// 仮の読み（利用者の確認待ち。task-509 の記録の 8.4）: KEK で包んだ形でも置かず、ほかの用途の鍵と兼ねない（`sid` の導出の鍵とは同じでもよい）。
/// 鍵が無いときは `Err` を返し、乱数や仮の鍵で `Ok` を返さないこと（`CLM-11`・`CLM-15`）。
/// 入力・鍵・出力をログに出さないこと（`SECR-23`）。
///
/// 呼ぶ側の条件（実装の義務ではない）: 保存済みの値を引けた組では、鍵を替えても失ってもこの口を使わない（`D-2026-10-23-5`・`CLM-41`）。
pub(crate) trait SubMacPort: Send + Sync {
    /// `input` の MAC（32 バイト）を返す。
    fn mac_sha256(&self, input: &[u8]) -> Result<[u8; 32], SubMacPortFailed>;
}

/// 導いた `sub`。作れるのは `derive_sub` の成功だけで、`Debug` は値を出さない。
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct DerivedSub(String);

impl DerivedSub {
    /// `sub` の文字列。
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for DerivedSub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DerivedSub(..)")
    }
}

/// 導出の失敗。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SubDeriveError {
    /// 入力が不正（空の sector など）。口は呼ばない。
    InvalidInput,
    /// 口が失敗した。部分的な値では続けない。
    Unavailable,
}

impl fmt::Debug for SubDeriveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput => f.write_str("SubDeriveError::InvalidInput"),
            Self::Unavailable => f.write_str("SubDeriveError::Unavailable"),
        }
    }
}

/// 長さ（u32 BE）を前に付けた 4 部分の連結。長さが `u32` を超えたら `None`。
fn sub_mac_input(principal: &PrincipalId, sector: &SubjectSector<'_>) -> Option<Vec<u8>> {
    let tag = [sector.tag()];
    let parts: [&[u8]; 4] = [
        SUB_PURPOSE,
        &tag,
        principal.as_bytes(),
        sector.text().as_bytes(),
    ];
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(&u32::try_from(p.len()).ok()?.to_be_bytes());
        out.extend_from_slice(p);
    }
    Some(out)
}

/// 本人と sector から `sub` を決定的に導く。時刻・乱数・認証セッションの値は入力に取らない（`CLM-6`）。
/// 呼んでよいのは組の初回だけ（`D-2026-10-23-5`）。保存済みの値の有無はここでは見ない。保存した値との呼び分けは TASK-708（#4478）。
pub(crate) fn derive_sub(
    principal: &PrincipalId,
    sector: &SubjectSector<'_>,
    port: &dyn SubMacPort,
) -> Result<DerivedSub, SubDeriveError> {
    if sector.text().is_empty() {
        return Err(SubDeriveError::InvalidInput);
    }
    let input = sub_mac_input(principal, sector).ok_or(SubDeriveError::InvalidInput)?;
    let mac = port
        .mac_sha256(&input)
        .map_err(|_| SubDeriveError::Unavailable)?;
    let sub = base64url::encode(&mac);
    debug_assert_eq!(sub.len(), SUB_CHARS);
    Ok(DerivedSub(sub))
}

#[cfg(test)]
pub(crate) mod issuance_tests;
#[cfg(test)]
mod stability_tests;
#[cfg(test)]
mod tests;
