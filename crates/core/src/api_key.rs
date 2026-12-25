//! 自社 API Key／PAT の値の形式（`AMTH-15`）。`<接頭辞>_<乱数部>_<チェックサム>` の生成と解析だけを持つ。
//!
//! 平文を返す経路は発行の戻り値 `IssuedApiKey` の 1 回だけ（`AMTH-16`）。保存の形は `ApiKeyHash`（鍵なしの SHA-256。`AMTH-17`・`SECR-34`）で、照合（`verify_api_key`）は `verify` に置く（7/10）。
//! 保存の契約（`ApiKeyStore`）は `store` に置く（`AUDB-77`）。発行時の期限の既定と上限の検査は `expiry`、scope と付与者の権限の照合は `scope` に置く（`AMTH-19`）。
//! 照合の期限は `Clock` の時刻で、引き当ての前と認可の後に確かめる（`audit`。`AMTH-19`）。
//! 乱数は `Rng`、SHA-256 は口で受け、暗号を自作しない（`DPOL-47`・`LIB-21`）。
//! 乱数部は 128 ビットの固定で、下げる設定も長くする口も置かない（`D-2026-12-08-4`・`D-2026-12-09-2`）。
//! 名前・置き場・区切り・チェックサムの長さは仮称で人の確認待ち（`crate-amth` の予定だが `LIB-15` の判定まで core の crate 内）。
//! 接頭辞の値は未決で設定で受ける（`AMTH-15`・`PoC-18`）。`AMTH-15` は検討中のままで、この module は確定を意味しない（`ACPT-7`）。
//! 発行・失効は有効な本人のセッションと最近の認証の門の後ろに置く（`session_gate`・`flow`。判定は共通の関門 `reauth_gate`。`AMTH-24`。TASK-768 4/6）。発行と他の本人のキーの失効は、さらに組込み先の認可を通す（TASK-768 5/6）。
//! 照合を通った結果は人の本人の結果と別の型 `ApiKeyPrincipal`（`principal`。`AMTH-23` の型の分離だけ）。
//! 照合の流れの中での拒否の順序は `checked_hash`（`check_before_lookup`・`verify_api_key` が通す）が持つ（`AMTH-18`）。秘密スキャン向けの口は `scan_pattern`・`has_valid_checksum`（`AMTH-21`）。

use core::fmt;

use fandhe_auth_secret::SecretString;

use crate::dpop::base64url;
use crate::dpop::thumbprint::Sha256Port;
use crate::ports::{Rng, RngError};

use self::ct::ct_eq;

/// 乱数部のバイト数。128 ビット以上（`AMTH-15`）。
const RANDOM_BYTES: usize = 16;
/// チェックサムに使う SHA-256 の先頭のバイト数。
const CHECKSUM_BYTES: usize = 4;
/// 乱数部の base64url の文字数（パディングなし）。
const RANDOM_CHARS: usize = 22;
/// チェックサムの base64url の文字数。
const CHECKSUM_CHARS: usize = 6;
const SEP: u8 = b'_';

const _: () = assert!(RANDOM_BYTES * 8 >= 128);
const _: () = assert!(RANDOM_CHARS == RANDOM_BYTES.div_ceil(3) * 4 - (3 - RANDOM_BYTES % 3) % 3);
const _: () =
    assert!(CHECKSUM_CHARS == CHECKSUM_BYTES.div_ceil(3) * 4 - (3 - CHECKSUM_BYTES % 3) % 3);

/// 接頭辞の設定。英小文字で始まり、英小文字・数字だけの 1 文字以上（区切りの位置の解析を曖昧にしない）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ApiKeyPrefix(String);

impl ApiKeyPrefix {
    /// 規則に合わなければ `None`。
    pub(crate) fn new(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        let ok = b.first().is_some_and(u8::is_ascii_lowercase)
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
        ok.then(|| Self(s.to_owned()))
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

/// 解析の失敗。入力の値・長さ・位置を持たない。外向きへは `ApiKeyVerifyError::fold` で 1 種類に畳む（`THRT-25`・`AMTH-18`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApiKeyFormatError {
    /// 接頭辞・長さ・文字集合・区切り・正準でない符号化。
    Shape,
    /// チェックサムの不一致。
    Checksum,
}

impl fmt::Display for ApiKeyFormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Shape => "malformed api key",
            Self::Checksum => "api key checksum mismatch",
        })
    }
}

/// 自社 API Key／PAT の値。外部の資格情報・ただの文字列との相互変換、比較、複製、`Display` を持たない（`AMTH-15`・`SECR-11`）。
pub(crate) struct ApiKeyValue {
    value: SecretString,
}

// SECR-23: 値を出さない固定の文字列。
impl fmt::Debug for ApiKeyValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKeyValue(<redacted>)")
    }
}

/// 保存・引き当ての鍵に使う、値の全体の鍵なしの SHA-256（`AMTH-17`・`SECR-34`）。
///
/// 作れるのは `ApiKeyValue` からだけ。入力は値の全体で、チェックサムの入力（`<接頭辞>_<乱数部>`）と分ける
/// （保存するハッシュの先頭がキーの文字列のチェックサムと重ならないようにする）。salt・鍵は足さない。
/// `Clone`・`PartialEq`・`Display` を持たず、`Debug` は固定の文字列。比べるのは `StoredApiKeyHash::matches` の 1 経路（定数時間。7/10）。
pub(crate) struct ApiKeyHash([u8; 32]);

impl ApiKeyHash {
    /// 保存の鍵に使うバイト列。
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

// SECR-11: ハッシュも出さない固定の文字列。
impl fmt::Debug for ApiKeyHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKeyHash(..)")
    }
}

/// 先頭 `CHECKSUM_BYTES` バイトの base64url。誤入力・形の誤りを引き当ての前に除くためのもので、秘密を守る仕組みではない。
fn checksum(body: &str, sha: &dyn Sha256Port) -> String {
    let d = sha.digest(body.as_bytes());
    base64url::encode(&d[..CHECKSUM_BYTES])
}

/// base64url の 1 文字の 6 ビットの値。範囲外は `None`。
fn tail_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// 形とチェックサムの検査。形が先で、その間は `sha` を呼ばない。チェックサムは 1 回だけ計算する。
fn check(raw: &str, prefix: &ApiKeyPrefix, sha: &dyn Sha256Port) -> Result<(), ApiKeyFormatError> {
    let p = prefix.as_str().len();
    let b = raw.as_bytes();
    let sep2 = p + 1 + RANDOM_CHARS;
    if b.len() != sep2 + 1 + CHECKSUM_CHARS
        || !raw.is_ascii()
        || !raw.starts_with(prefix.as_str())
        || b[p] != SEP
        || b[sep2] != SEP
    {
        return Err(ApiKeyFormatError::Shape);
    }
    let random = &b[p + 1..sep2];
    let presented = &b[sep2 + 1..];
    // 乱数部は復号せずに形だけ確かめる（復号した複製を作らない。`SECR-22`）。
    // 16 バイト = 128 ビットを 22 文字（132 ビット）で表すので、末尾の文字の下位 4 ビットは余りで 0 になる。
    // つまり末尾の文字の値は 16 の倍数（0・16・32・48）で、base64url では `A`・`Q`・`g`・`w` の 4 種になる。
    let alphabet_ok = random
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'));
    let canonical_tail = random
        .last()
        .is_some_and(|c| tail_value(*c).is_some_and(|v| v & 0x0f == 0));
    if !alphabet_ok || !canonical_tail || base64url::decode(presented).is_none() {
        return Err(ApiKeyFormatError::Shape);
    }
    let expected = checksum(&raw[..sep2], sha);
    let same = match (
        <&[u8; CHECKSUM_CHARS]>::try_from(expected.as_bytes()),
        <&[u8; CHECKSUM_CHARS]>::try_from(presented),
    ) {
        (Ok(e), Ok(p)) => ct_eq(e, p),
        _ => false,
    };
    if !same {
        return Err(ApiKeyFormatError::Checksum);
    }
    Ok(())
}

/// チェックサムを確かめた値だけを引き当てへ渡す。検査が `Err` なら `lookup` を呼ばない（`AMTH-18`・fail-closed）。
///
/// 照合（`verify_api_key`）は同じ `checked_hash` を通す。引き当てへ渡すのは保存用のハッシュだけで、平文は渡さない（`AMTH-17`）。誤りは crate 内で分類のまま返し、外向きは `fold` で畳む（`THRT-25`）。
///
/// # Errors
///
/// `parse` と同じ。
pub(crate) fn check_before_lookup<T>(
    raw: &str,
    prefix: &ApiKeyPrefix,
    sha: &dyn Sha256Port,
    lookup: impl FnOnce(&ApiKeyHash) -> T,
) -> Result<T, ApiKeyFormatError> {
    Ok(lookup(&checked_hash(raw, prefix, sha)?))
}

/// 形とチェックサムを確かめた値の保存用ハッシュ。形が先で、チェックサムの計算は 1 回（`AMTH-18`）。
///
/// # Errors
///
/// `parse` と同じ。
fn checked_hash(
    raw: &str,
    prefix: &ApiKeyPrefix,
    sha: &dyn Sha256Port,
) -> Result<ApiKeyHash, ApiKeyFormatError> {
    let v = ApiKeyValue::parse(raw, prefix, sha)?;
    Ok(v.storage_hash(sha))
}

/// スキャナが拾った候補のチェックサムを、保存を使わずに確かめる（`AMTH-21`）。値の複製は持たず、真偽だけを返す（`SECR-22`・`SECR-23`）。
pub(crate) fn has_valid_checksum(raw: &str, prefix: &ApiKeyPrefix, sha: &dyn Sha256Port) -> bool {
    check(raw, prefix, sha).is_ok()
}

/// 秘密スキャン用の正規表現のソース（lookaround・後方参照なし）。末尾の文字は正準の 4 種（`A`・`Q`・`g`・`w`）に絞る。
///
/// `_` と `-` は文字集合にも入り `_` は区切りも兼ねるので、境界（前後が `[A-Za-z0-9_-]` でないこと）は
/// スキャナ側の前後の条件で付ける。誤検出は `has_valid_checksum` で落とす。
pub(crate) fn scan_pattern(prefix: &ApiKeyPrefix) -> String {
    format!(
        "{}_[A-Za-z0-9_-]{{{}}}[AQgw]_[A-Za-z0-9_-]{{{}}}",
        prefix.as_str(),
        RANDOM_CHARS - 1,
        CHECKSUM_CHARS
    )
}

/// 発行の戻り値。平文を返す唯一の経路で、取り出しは 1 回だけ（`AMTH-16`）。
///
/// 再取得の口（`expose`・`Clone`・`Display`・`Serialize`・`parse` からの変換）を持たない（`SECR-11`・`SECR-17`）。
/// 取り出した `SecretString` をログ・誤り・記録に渡さないのは受け取った側の責務（`SECR-16`）。
/// 保存用のハッシュは発行時に導いて持ち、取り出しの前後で同じものが得られる（`AMTH-17`）。
pub(crate) struct IssuedApiKey {
    value: Option<ApiKeyValue>,
    hash: ApiKeyHash,
}

// SECR-23: 取り出しの前後で同じ固定の文字列（状態も長さも出さない）。
impl fmt::Debug for IssuedApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuedApiKey(<redacted>)")
    }
}

impl IssuedApiKey {
    /// 平文を 1 回だけ move で渡す。2 回目以降は `None`。`expose` も複製もしない（`AMTH-16`）。
    pub(crate) fn take_plaintext(&mut self) -> Option<SecretString> {
        self.value.take().map(|v| v.value)
    }

    /// 保存してよい唯一の形。
    pub(crate) fn hash(&self) -> &ApiKeyHash {
        &self.hash
    }
}

/// 新しい値を発行する。`Rng` の失敗はそのまま返し、値を作らない（`HOST-2`）。
///
/// # Errors
///
/// `rng` の失敗。
pub(crate) fn issue(
    prefix: &ApiKeyPrefix,
    rng: &dyn Rng,
    sha: &dyn Sha256Port,
) -> Result<IssuedApiKey, RngError> {
    let value = ApiKeyValue::generate(prefix, rng, sha)?;
    let hash = value.storage_hash(sha);
    Ok(IssuedApiKey {
        value: Some(value),
        hash,
    })
}

impl ApiKeyValue {
    /// 値の全体を 1 回だけ SHA-256 にかける。`expose` はこの直前だけ（`SECR-16`）。
    fn storage_hash(&self, sha: &dyn Sha256Port) -> ApiKeyHash {
        ApiKeyHash(sha.digest(self.value.expose().as_bytes()))
    }

    /// 新しい値を作る。`Rng` が失敗したら誤りをそのまま返し、部分的な値や 0 埋めの値で続けない（`HOST-2`）。
    /// module の外へは出さず、発行は `issue` だけが通す（`AMTH-16`）。
    ///
    /// # Errors
    ///
    /// `rng` の失敗。
    fn generate(
        prefix: &ApiKeyPrefix,
        rng: &dyn Rng,
        sha: &dyn Sha256Port,
    ) -> Result<Self, RngError> {
        let mut buf = [0u8; RANDOM_BYTES];
        // 失敗したらバッファは符号化せず捨てる（`HOST-2`）。消去は `fandhe-auth-secret` の共有実装に任せ、ここに独自の処理を置かない（`SECR-22`）。
        rng.fill(&mut buf)?;
        let random = SecretString::new(base64url::encode(&buf));
        let mut s =
            String::with_capacity(prefix.as_str().len() + RANDOM_CHARS + CHECKSUM_CHARS + 2);
        s.push_str(prefix.as_str());
        s.push(char::from(SEP));
        s.push_str(random.expose());
        let sum = checksum(&s, sha);
        s.push(char::from(SEP));
        s.push_str(&sum);
        Ok(Self {
            value: SecretString::new(s),
        })
    }

    /// 形とチェックサムを確かめる。チェックサムを見ない「使える値」は作らない（fail-closed）。
    ///
    /// 形の検査の間は `sha` を呼ばない。チェックサムは `ct_eq` で比べ、`==` を使わない
    /// （時間差は測っていない。コードの読みだけ）。
    ///
    /// # Errors
    ///
    /// 形の誤りは `Shape`、チェックサムの不一致は `Checksum`。
    pub(crate) fn parse(
        raw: &str,
        prefix: &ApiKeyPrefix,
        sha: &dyn Sha256Port,
    ) -> Result<Self, ApiKeyFormatError> {
        check(raw, prefix, sha)?;
        Ok(Self {
            value: SecretString::new(raw),
        })
    }
}

#[cfg(test)]
macro_rules! assert_not_impl {
    ($t:ty: $($bound:tt)+) => {
        const _: fn() = || {
            trait AmbiguousIfImpl<A> {
                fn some_item() {}
            }
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            impl<T: ?Sized + $($bound)+> AmbiguousIfImpl<u8> for T {}
            let _ = <$t as AmbiguousIfImpl<_>>::some_item;
        };
    };
}

mod audit;
#[cfg(test)]
mod audit_secrecy_tests;
#[cfg(test)]
mod audit_tests;
mod ct;
mod expiry;
#[cfg(test)]
mod expiry_tests;
mod flow;
#[cfg(test)]
mod flow_contract_tests;
#[cfg(test)]
mod flow_session_value_tests;
#[cfg(test)]
mod flow_tests;
#[cfg(test)]
mod format_tests;
#[cfg(test)]
mod hash_tests;
#[cfg(test)]
mod issue_tests;
#[cfg(test)]
mod memory_store;
#[cfg(test)]
mod plaintext_scan;
#[cfg(test)]
mod plaintext_scan_tests;
mod principal;
#[cfg(test)]
mod principal_tests;
mod reject;
#[cfg(test)]
mod reject_tests;
mod scope;
#[cfg(test)]
mod scope_tests;
mod session_gate;
#[cfg(test)]
mod session_gate_skew_tests;
#[cfg(test)]
mod session_gate_tests;
mod store;
#[cfg(test)]
mod store_contract_tests;
#[cfg(test)]
mod store_tests;
mod verify;
#[cfg(test)]
mod verify_expiry_tests;
#[cfg(test)]
mod verify_tests;

pub use self::audit::ApiKeyEventDetail;
pub(crate) use self::expiry::{ApiKeyLifetimePolicy, LifetimePolicyError};
pub(crate) use self::expiry::{
    DEFAULT_LIFETIME as DEFAULT_API_KEY_LIFETIME, LIFETIME_LIMIT as API_KEY_LIFETIME_LIMIT,
};
