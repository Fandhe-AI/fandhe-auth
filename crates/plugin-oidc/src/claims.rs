//! ID トークンの `iss`（4/10）・`aud`（5/10）・`azp`（6/10）・`exp`（7/10）・`iat`/`nbf`（8/10）の照合（`TASK-731`。名前・置き場・誤りの対応付けは〔提案〕で人の確認待ち）。
//!
//! 根拠: `PLG-9` の (1)(2)(3)(4)・`PLG-38`・`SECR-23`。入力は署名が合ったペイロード（[`VerifiedSignature`]）だけで、
//! 署名の検証の前には呼べない。後段（`aud`・`azp`・`exp`・`iat`）は [`IssuerVerified`] を受ける形にして `iss` を飛ばせなくする。
//! 比較は JSON のエスケープを解いた後のバイト単位の完全一致だけ。正規化・大文字小文字の畳み込み・URL の解析はしない。
//! 接続 ID が期待値と違えば拒否する。誤りは値を運ばない [`PluginError`] だけ。
//! `aud` は [`IssuerVerified`] を受け、`client_id` を含むことだけを見る。`azp` は [`AudienceVerified`] を受ける。
//! 本体の照合は `TASK-743`。この段を通っても受理ではない（`ACPT-7`・`D-2026-12-19-4` の (3)(b)）。

use core::fmt;

use fandhe_auth_core::external_assertion::AssertionIssuer;
use fandhe_auth_core::external_login::PluginError;

use crate::id_token::{ClockSkewTolerance, ConnectionClientId, ConnectionIssuer};
use crate::jose::json;
use crate::signature::VerifiedSignature;

/// `iss` の照合を通った印。作れるのは [`verify_id_token_issuer`] の成功だけ。
/// `Clone`・`Default`・`Display` は実装せず、`Debug` は値を出さない。
pub(crate) struct IssuerVerified {
    signature: VerifiedSignature,
    issuer: AssertionIssuer,
}

impl IssuerVerified {
    /// 署名の検証の結果。
    pub(crate) fn signature(&self) -> &VerifiedSignature {
        &self.signature
    }

    /// 応答から読んだ `iss`（観測値。期待値と一致済み）。
    pub(crate) fn issuer(&self) -> &AssertionIssuer {
        &self.issuer
    }
}

impl fmt::Debug for IssuerVerified {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuerVerified(<redacted>)")
    }
}

/// ペイロードの最上位の `iss` を `expected` と完全一致で照らす（`PLG-9` の (1)(2)）。
///
/// 順序: 接続 ID → ペイロードの形 → `iss` の有無と型 → 一致。接続の取り違え・欠落・型違い・不一致は
/// [`PluginError::Issuer`]、ペイロードが単一の JSON object でない・重複キーは [`PluginError::InvalidResponse`]
/// （対応付けは〔提案〕。`PLG-38`）。
pub(crate) fn verify_id_token_issuer(
    verified: VerifiedSignature,
    expected: &ConnectionIssuer,
) -> Result<IssuerVerified, PluginError> {
    let rejected = PluginError::Issuer;
    if verified.connection_id() != expected.connection_id() {
        return Err(rejected);
    }
    let observed = {
        let members = json::top_level_members(verified.payload().expose())
            .ok_or(PluginError::InvalidResponse)?;
        let raw = members.iter().find(|m| m.key == "iss").ok_or(rejected)?.raw;
        json::decode_string(raw).ok_or(rejected)?
    };
    if observed != expected.issuer().as_str() {
        return Err(rejected);
    }
    let issuer = AssertionIssuer::new(observed).map_err(|_| rejected)?;
    Ok(IssuerVerified {
        signature: verified,
        issuer,
    })
}

/// `aud` の照合を通った印。作れるのは [`verify_id_token_audience`] の成功だけ。
/// `azp` の照合（6/10）はこれを受ける。`Clone`・`Default`・`Display` は実装せず、`Debug` は値を出さない。
pub(crate) struct AudienceVerified {
    issuer: IssuerVerified,
    audiences: Vec<String>,
}

impl AudienceVerified {
    /// `iss` の照合の結果。
    pub(crate) fn issuer_verified(&self) -> &IssuerVerified {
        &self.issuer
    }

    /// 応答から読んだ `aud`（観測値。重複を除かず順も保つ。`client_id` を含む）。
    pub(crate) fn audiences(&self) -> &[String] {
        &self.audiences
    }

    /// 配列の要素が 2 以上（重複も数える）なら true。`azp` の必須の判定（`PLG-9` の (5)）に使う。
    pub(crate) fn has_multiple_audiences(&self) -> bool {
        self.audiences.len() >= 2
    }
}

impl fmt::Debug for AudienceVerified {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AudienceVerified(<redacted>)")
    }
}

/// ペイロードの最上位の `aud` が `expected` の `client_id` を含むかを完全一致で照らす（`PLG-9` の (3)(4)）。
///
/// - 前提: `iss` の照合を通った [`IssuerVerified`] だけを受ける。
/// - 受ける形: 文字列、または文字列だけの空でない配列。空文字列・非文字列の要素が 1 つでもあれば全体を拒否する。
/// - エラー: 接続の取り違え・欠落・型違い・不含は [`PluginError::Claim`]。
pub(crate) fn verify_id_token_audience(
    verified: IssuerVerified,
    expected: &ConnectionClientId,
) -> Result<AudienceVerified, PluginError> {
    let rejected = PluginError::Claim;
    if verified.signature().connection_id() != expected.connection_id() {
        return Err(rejected);
    }
    let audiences = {
        let payload = verified.signature().payload().expose();
        let members = json::top_level_members(payload).ok_or(PluginError::InvalidResponse)?;
        let raw = members.iter().find(|m| m.key == "aud").ok_or(rejected)?.raw;
        parse_audiences(raw).ok_or(rejected)?
    };
    if !audiences.iter().any(|a| a == expected.client_id()) {
        return Err(rejected);
    }
    Ok(AudienceVerified {
        issuer: verified,
        audiences,
    })
}

fn parse_audiences(raw: &str) -> Option<Vec<String>> {
    let values = match json::array_elements(raw) {
        Some(elements) => elements
            .into_iter()
            .map(json::decode_string)
            .collect::<Option<Vec<_>>>()?,
        None => vec![json::decode_string(raw)?],
    };
    if values.is_empty() || values.iter().any(String::is_empty) {
        return None;
    }
    Some(values)
}

/// `azp` の照合を通った印。作れるのは [`verify_id_token_authorized_party`] の成功だけ。
/// `Clone`・`Default`・`Display` は実装せず、`Debug` は値を出さない。
pub(crate) struct AuthorizedPartyVerified {
    audience: AudienceVerified,
}

impl AuthorizedPartyVerified {
    /// `aud` の照合の結果。
    pub(crate) fn audience_verified(&self) -> &AudienceVerified {
        &self.audience
    }
}

/// 試験専用: 前段を通さず `azp` 照合の入力を作る（前段の重複キー拒否を迂回して直接呼ぶ試験のため）。
#[cfg(test)]
pub(crate) fn audience_verified_for_test(
    issuer: IssuerVerified,
    audiences: Vec<String>,
) -> AudienceVerified {
    AudienceVerified { issuer, audiences }
}

impl fmt::Debug for AuthorizedPartyVerified {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthorizedPartyVerified(<redacted>)")
    }
}

/// `azp` を `expected` の `client_id` と照らす（`PLG-9` の (5)。`D-2026-12-17-5` の (3)(a)）。
///
/// - 前提: `aud` の照合を通った [`AudienceVerified`] だけを受ける。
/// - 規則: `azp` があれば文字列 1 個で `client_id` と完全一致。無ければ `aud` が 1 つのときだけ通す。
///   `aud` が 1 つで `azp` が不一致のものの拒否は〔提案〕（安全側。人の確認待ち。確認の追跡は `TASK-731` の 6/10 と
///   本体の照合の `TASK-743`。確認が済むまで挙動は変えない）。
/// - 重複キー: この関数自身が `top_level_members` でペイロード全体を走査し、最上位の重複キー（`azp` を含む全て）は
///   前段の結果によらず `None` になる。`azp` を 1 件目だけ読んで通す経路は無い。
/// - エラー: 接続・`client_id` の取り違え、欠落、型違い、不一致は [`PluginError::Claim`]。重複キーは [`PluginError::InvalidResponse`]。
pub(crate) fn verify_id_token_authorized_party(
    verified: AudienceVerified,
    expected: &ConnectionClientId,
) -> Result<AuthorizedPartyVerified, PluginError> {
    let rejected = PluginError::Claim;
    if verified.issuer_verified().signature().connection_id() != expected.connection_id()
        || !verified
            .audiences()
            .iter()
            .any(|a| a == expected.client_id())
    {
        return Err(rejected);
    }
    let azp = {
        let payload = verified.issuer_verified().signature().payload().expose();
        let members = json::top_level_members(payload).ok_or(PluginError::InvalidResponse)?;
        // `top_level_members` の `key` はエスケープを解いた名前（`\u0061zp` も `azp`）で、重複もその名前で判定して
        // `None` にする。よって `azp` は 0 件か 1 件。1 件を超えたら失敗させる。
        let mut found = members.iter().filter(|m| m.key == "azp");
        let first = found.next().map(|m| m.raw);
        if found.next().is_some() {
            return Err(PluginError::InvalidResponse);
        }
        first
    };
    match azp {
        // PLG-9 (5)、複数の `aud` では必須。単一でも不一致は拒否する（〔提案〕）。
        Some(raw) => {
            let observed = json::decode_string(raw).ok_or(rejected)?;
            if observed != expected.client_id() {
                return Err(rejected);
            }
        }
        None if verified.has_multiple_audiences() => return Err(rejected),
        None => {}
    }
    Ok(AuthorizedPartyVerified { audience: verified })
}

/// `exp` の検証を通った印。作れるのは [`verify_id_token_expiry`] の成功だけ。
/// `iat`・`nbf` の検証（8/10）はこれを受ける。`Clone`・`Default`・`Display` は実装せず、`Debug` は値を出さない。
pub(crate) struct ExpiryVerified {
    authorized_party: AuthorizedPartyVerified,
}

impl ExpiryVerified {
    /// `azp` の照合の結果。
    pub(crate) fn authorized_party_verified(&self) -> &AuthorizedPartyVerified {
        &self.authorized_party
    }
}

impl fmt::Debug for ExpiryVerified {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExpiryVerified(<redacted>)")
    }
}

/// 最上位の `exp`（UTC 秒の整数）が `now_unix_ms`（UTC ミリ秒。`Clock::now` と同じ単位）より後のときだけ通す
/// （`PLG-10`・`AUDB-16`: `now < exp`。ちょうどは拒否）。
///
/// - 時刻は呼び出し側が渡す値だけで決め、OS の時刻を読まない。`id_token_verify` が 1 回読んで渡す
///   （`Clock` の公開の形は #5234）。この引数の形は〔提案〕。
/// - 時刻のずれの許容は当てない（`D-2026-12-19-13` の (3)(a)。許容は `iat`・`nbf` だけ）。
/// - `exp` は JSON 整数の字句だけを受ける（小数・指数・文字列は拒否。〔提案〕）。比較は `i128` で行い桁あふれしない。
/// - エラー: 欠落・型違い・期限切れは [`PluginError::Claim`]。非 object・重複キーは [`PluginError::InvalidResponse`]。
///   値は運ばない（`SECR-23`）。通っても受理ではない（本体の照合は `TASK-743`。`ACPT-7`）。
pub(crate) fn verify_id_token_expiry(
    verified: AuthorizedPartyVerified,
    now_unix_ms: i64,
) -> Result<ExpiryVerified, PluginError> {
    let rejected = PluginError::Claim;
    let exp = {
        let payload = verified
            .audience_verified()
            .issuer_verified()
            .signature()
            .payload()
            .expose();
        let members = json::top_level_members(payload).ok_or(PluginError::InvalidResponse)?;
        let raw = members.iter().find(|m| m.key == "exp").ok_or(rejected)?.raw;
        json::decode_integer(raw).ok_or(rejected)?
    };
    if i128::from(now_unix_ms) >= i128::from(exp) * 1000 {
        return Err(rejected);
    }
    Ok(ExpiryVerified {
        authorized_party: verified,
    })
}

/// `iat`・`nbf` の検証を通った印。作れるのは [`verify_id_token_issued_at`] の成功だけ。
/// `Clone`・`Default`・`Display` は実装せず、`Debug` は値を出さない。
pub(crate) struct IssuedAtVerified {
    expiry: ExpiryVerified,
    auth_time_unix_secs: Option<i64>,
}

impl IssuedAtVerified {
    /// `exp` の検証の結果。
    pub(crate) fn expiry_verified(&self) -> &ExpiryVerified {
        &self.expiry
    }

    /// 署名を検証したペイロードの `auth_time`（1970 年からの秒）。無ければ `None`（不明）。
    /// 0 以上で、ミリ秒にしてもあふれない値だけ。鮮度は判定していない（`PLG-39`。判定は #7171）。
    pub(crate) fn auth_time_unix_secs(&self) -> Option<i64> {
        self.auth_time_unix_secs
    }
}

impl fmt::Debug for IssuedAtVerified {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuedAtVerified(<redacted>)")
    }
}

/// 最上位の `iat`（必須）と `nbf`（任意）が `now_unix_ms + tolerance` を越えて未来なら拒否する
/// （`PLG-10`・`D-2026-12-19-4` の (3)(b)・`D-2026-12-19-13` の (3)(a)）。許容ちょうどは通し、1 ms でも越えれば拒否する。
///
/// - 時刻は引数だけで決め、OS の時刻を読まない（`id_token_verify` が渡す）。名前・引数の形は〔提案〕。
/// - `iat` の欠落・非整数は拒否する。`nbf` は無ければ通すが、あるのに整数でない値（`null` を含む）は拒否する。
/// - 過去側の下限は置かない。比較は `i128` で行い桁あふれしない。
/// - `auth_time` は無ければ不明として通す。あるのに JSON の整数でない値（`null`・小数を含む）・負・ミリ秒で表せない値は、
///   `nbf` と同じく ID トークンごと拒否する（壊れた claim を黙って捨てない側。〔提案〕）。時刻の新しさと未来は見ない。
/// - エラー: 欠落・型違い・未来は [`PluginError::Claim`]。非 object・重複キーは [`PluginError::InvalidResponse`]。
///   値は運ばない（`SECR-23`）。通っても受理ではない（本体の照合は `TASK-743`。`ACPT-7`）。
pub(crate) fn verify_id_token_issued_at(
    verified: ExpiryVerified,
    now_unix_ms: i64,
    tolerance: &ClockSkewTolerance,
) -> Result<IssuedAtVerified, PluginError> {
    let rejected = PluginError::Claim;
    let limit = i128::from(now_unix_ms) + i128::from(tolerance.as_millis());
    let auth_time_unix_secs = {
        let payload = verified
            .authorized_party_verified()
            .audience_verified()
            .issuer_verified()
            .signature()
            .payload()
            .expose();
        let members = json::top_level_members(payload).ok_or(PluginError::InvalidResponse)?;
        let iat = {
            let raw = members.iter().find(|m| m.key == "iat").ok_or(rejected)?.raw;
            json::decode_integer(raw).ok_or(rejected)?
        };
        if i128::from(iat) * 1000 > limit {
            return Err(rejected);
        }
        if let Some(m) = members.iter().find(|m| m.key == "nbf") {
            let nbf = json::decode_integer(m.raw).ok_or(rejected)?;
            if i128::from(nbf) * 1000 > limit {
                return Err(rejected);
            }
        }
        match members.iter().find(|m| m.key == "auth_time") {
            Some(m) => Some(
                json::decode_integer(m.raw)
                    .filter(|secs| *secs >= 0 && secs.checked_mul(1000).is_some())
                    .ok_or(rejected)?,
            ),
            None => None,
        }
    };
    Ok(IssuedAtVerified {
        expiry: verified,
        auth_time_unix_secs,
    })
}

#[cfg(test)]
mod aud_tests;
#[cfg(test)]
mod auth_time_tests;
#[cfg(test)]
mod azp_tests;
#[cfg(test)]
mod exp_tests;
#[cfg(test)]
mod iat_tests;
#[cfg(test)]
mod tests;
