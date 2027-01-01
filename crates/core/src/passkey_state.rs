//! passkey の state の種類と本人を持つ型（TASK-190 1/8。`PKEY-9` の core の部分・`PKEY-14`）。
//!
//! 名前・置き場はすべて仮称で人の確認待ち（ACPT-7）。crate 内にとどめる。
//! passkey の一部は任意の別 crate へ移る予定（`D-2026-12-03-20`）。`LIB-15` の判定の記録までは今の置き場で扱う。
//! 保存（store 用の ID への変換を含む。生のバイトへの変換は保存境界の直前に限る）は 2/8 で `issue`・`payload` に置く（TASK-190 2/8）。
//! 消費・期限は `consume`（3/8）に置く。login/finish の種類の照合と拒否は `login`（追記 1/2）に置く。
//! 本人の照合とほかの finish の種類・本人の照合は `finish` に置く。外へ返すコードは後の段で扱い、ここには置かない。

mod consume;
#[cfg(test)]
mod consume_count_tests;
#[cfg(test)]
pub(crate) mod consume_tests;
mod finish;
#[cfg(test)]
mod finish_count_tests;
#[cfg(test)]
mod finish_tests;
mod issue;
#[cfg(test)]
mod issue_tests;
mod login;
#[cfg(test)]
mod login_count_tests;
#[cfg(test)]
mod login_response_tests;
#[cfg(test)]
mod login_tests;
mod payload;
#[cfg(test)]
mod payload_tests;
#[cfg(test)]
mod start_output_tests;

pub(crate) use finish::{
    FinishExpectation, FinishStateError, FinishStateRejection, consume_finish_state_id,
};
pub(crate) use issue::{IssueStateError, issue_state};

use crate::db_contract::{PrincipalId, WebauthnStateId};
use crate::ports::{Rng, RngError};
use fandhe_auth_secret::SecretString;

/// state の種類（登録・認証・再認証・追加登録。`PKEY-14`）。文字列のラベルは持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChallengeKind {
    /// 登録。
    Register,
    /// 認証。
    Login,
    /// 再認証。
    Reauth,
    /// 追加登録。
    AddPasskey,
}

/// UUID（RFC 9562 の version 4）の形の state ID（`PKEY-9` の `state_id`）。
///
/// 乱数で作る値なので、正規形の文字列（小文字 16 進のハイフン区切り 36 文字だけ。解析はそれ以外を受けない）を
/// `SecretString` で持つ（HOST-4・SECR-30・SECR-33）。取り出しは [`StateId::expose`] だけ（SECR-16）。
/// `Debug` は値を出さず、`Display`・`PartialEq`・`Hash` は実装しない（SECR-23）。
#[derive(Clone)]
pub(crate) struct StateId(SecretString);

const HEX: &[u8; 16] = b"0123456789abcdef";
/// ハイフンの位置（正規形の文字列中）。
const DASHES: [usize; 4] = [8, 13, 18, 23];

/// 16 バイトを正規形の文字列にする。
fn encode(bytes: &[u8; 16]) -> String {
    let mut s = String::with_capacity(36);
    for (i, b) in bytes.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        s.push(char::from(HEX[usize::from(b >> 4)]));
        s.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    s
}

/// 正規形（小文字・ハイフン区切り 36 文字・version 4・RFC の variant）だけを 16 バイトに戻す。それ以外は `None`。
fn decode(text: &str) -> Option<[u8; 16]> {
    let s = text.as_bytes();
    if s.len() != 36 {
        return None;
    }
    let mut out = [0u8; 16];
    let mut nibbles = 0usize;
    for (i, c) in s.iter().enumerate() {
        if DASHES.contains(&i) {
            if *c != b'-' {
                return None;
            }
            continue;
        }
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => return None,
        };
        let byte = nibbles / 2;
        out[byte] = if nibbles.is_multiple_of(2) {
            v << 4
        } else {
            out[byte] | v
        };
        nibbles += 1;
    }
    if out[6] >> 4 != 4 || out[8] >> 6 != 0b10 {
        return None;
    }
    Some(out)
}

/// 保存の鍵（UUID の 16 バイトの生の値。仮の選択で人の確認待ち）。保存境界の直前だけで呼ぶ（SECR-16）。
///
/// 引数は [`StateId::expose`] の結果で、`StateId` から取り出す経路は `expose` だけに保つ。正規形でなければ `None`。
pub(crate) fn store_id_from_text(text: &str) -> Option<WebauthnStateId> {
    WebauthnStateId::new(decode(text)?.to_vec())
}

impl StateId {
    /// `rng` から 16 バイトを得て version 4・variant の bit を立てる（`HOST-2`）。
    ///
    /// # Errors
    ///
    /// `rng` が失敗したときはその誤りを返し、部分の値で ID を作らない。
    pub(crate) fn generate(rng: &dyn Rng) -> Result<Self, RngError> {
        let mut b = [0u8; 16];
        rng.fill(&mut b)?;
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        Ok(Self(SecretString::new(encode(&b))))
    }

    /// 正規形だけを受ける。それ以外は `None`。
    pub(crate) fn parse(text: &str) -> Option<Self> {
        decode(text)?;
        Some(Self(SecretString::new(text)))
    }

    /// 正規形の文字列。値を取り出す唯一の経路で、外への送信・照合の直前だけで呼ぶ（SECR-16）。
    pub(crate) fn expose(&self) -> &str {
        self.0.expose()
    }
}

impl std::fmt::Debug for StateId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StateId(..)")
    }
}

/// state の種類と本人の組。再認証・追加登録は必ず本人を持ち、登録・認証は持たない（`PKEY-14`）。
///
/// 本人のない再認証・追加登録は作れない。登録・認証に本人（招待など）を持たせるかはここでは決めない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StateBinding {
    /// 登録。
    Register,
    /// 認証。
    Login,
    /// 再認証（作った本人）。
    Reauth(PrincipalId),
    /// 追加登録（作った本人）。
    AddPasskey(PrincipalId),
}

impl StateBinding {
    /// 種類。
    pub(crate) fn kind(&self) -> ChallengeKind {
        match self {
            Self::Register => ChallengeKind::Register,
            Self::Login => ChallengeKind::Login,
            Self::Reauth(_) => ChallengeKind::Reauth,
            Self::AddPasskey(_) => ChallengeKind::AddPasskey,
        }
    }

    /// 本人。登録・認証では `None`。
    pub(crate) fn principal(&self) -> Option<&PrincipalId> {
        match self {
            Self::Register | Self::Login => None,
            Self::Reauth(p) | Self::AddPasskey(p) => Some(p),
        }
    }
}
