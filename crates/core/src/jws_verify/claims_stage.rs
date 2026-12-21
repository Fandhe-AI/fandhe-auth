//! クレームの段（SIGN-5・SIGN-17。TASK-353 の 5/8）。
//!
//! 役割: 署名の段を通ったペイロードの `iss`・`aud`・`exp` を設定と照合する。入力は [`SignatureChecked`] だけで、
//! 署名の段の前には呼べない。照合の順序は `iss` → `aud` → `exp` で固定（複数が誤るときの理由はこの順で決まる）。
//! `iss` は完全一致（正規化しない）。`aud` は文字列の一致か、文字列の配列が期待値を含むこと（RFC 7519 4.1.3）。
//! `exp` は JSON の整数だけを秒として読み、`now >= exp` を拒む。許容幅・外す設定は置かない（SIGN-17・DPOL-28）。
//! 無い・型違いのクレームは `Malformed`〔提案〕。全ての種別で `iss` の前に必須・禁止の集合を照合する（`claim_sets`。SIGN-11・SIGN-12。Logout は `RVPG-7`・`RVPG-14`）。
//! `org_id` のポリシー（`org_id_policy`。SIGN-13・TASK-352 の 6/8）は禁止 → 必須の直後に照合し、`NotRequired` だけで何も拒まない。
//! `nbf` は任意で、あるなら整数の秒として `exp` の後に照合し、`now < nbf` を `NotYetValid` で拒む（許容 0。TASK-355 の 2/6・SIGN-16）。
//! ペイロードが UTF-8 でない（生の NUL・BOM を含む）ときは `InvalidEncoding`（TASK-355 の 3/6・SIGN-60）。
//! `exp == now` は同じ秒の全ミリ秒を含めて拒む（SIGN-17）。判定は JWT ライブラリの既定に委ねず、この段の比較で行う（本番の依存に該当のライブラリは無い。
//! 読みは人の確認待ち。ACPT-7）。境界の試験は `exp_boundary_tests`（TASK-353 の 6/8）。
//! `typ` は署名の段で照合済みで、ここでは印の種別が設定と同じことだけ確かめる（SIGN-10）。範囲外: ID トークンの `azp`・`nonce`・`at_hash` の関係（OIDC の規則）。
//! [`ClaimsChecked`] は受理ではない（ACPT-7）。置き場と名前は提案で、人の確認待ち（`LIB-15`・`D-2026-12-03-20`）。

use core::fmt;

use super::signature_stage::SignatureChecked;
use super::{VerifierConfig, VerifyRejection};
use crate::dpop::json_shape::{TopMember, decode_string, decode_string_array, top_level_members};
use crate::dpop::{base64url, parse_integer};
use crate::signing_alg::SigningAlg;

/// クレームの段を通った印。受理ではない（`typ` は照合済み。TASK-352・ACPT-7）。
pub(crate) struct ClaimsChecked<'t> {
    alg: SigningAlg,
    payload: &'t str,
}

impl<'t> ClaimsChecked<'t> {
    pub(crate) fn alg(&self) -> SigningAlg {
        self.alg
    }

    /// 署名の段が確かめた、未解析のペイロードの部（base64url）。
    pub(crate) fn payload_part(&self) -> &'t str {
        self.payload
    }
}

// SECR-23: ペイロードを出さない。
impl fmt::Debug for ClaimsChecked<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimsChecked")
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

fn raw_of<'a>(members: &[TopMember<'a>], name: &str) -> Result<&'a str, VerifyRejection> {
    members
        .iter()
        .find(|m| m.key == name)
        .map(|m| m.raw)
        .ok_or(VerifyRejection::Malformed)
}

/// `aud` は文字列か文字列の配列。期待値と完全一致する要素があれば `true`。他の型は `Malformed`。
fn aud_contains(raw: &str, expected: &str) -> Result<bool, VerifyRejection> {
    if let Some(s) = decode_string(raw) {
        return Ok(s == expected);
    }
    let items = decode_string_array(raw).ok_or(VerifyRejection::Malformed)?;
    Ok(items.iter().any(|i| i == expected))
}

impl VerifierConfig {
    /// 署名の段を通ったトークンの `iss`・`aud`・`exp` を照合する。`now_unix_ms` は UTC のミリ秒（時計は読まない）。
    /// 設定の方式と印の方式が違うときは `AlgNotAllowed`、種別が違うときは `TypMismatch`（別の設定で通した印の流用を拒む）。
    pub(crate) fn check_claims<'t>(
        &self,
        checked: SignatureChecked<'t>,
        now_unix_ms: i64,
    ) -> Result<ClaimsChecked<'t>, VerifyRejection> {
        if checked.alg() != self.alg() {
            return Err(VerifyRejection::AlgNotAllowed);
        }
        if checked.kind() != self.kind() {
            return Err(VerifyRejection::TypMismatch);
        }
        let payload = checked.payload_part();
        let bytes = base64url::decode(payload.as_bytes()).ok_or(VerifyRejection::Malformed)?;
        let text = super::json_text(&bytes)?;
        let members = top_level_members(text).ok_or(VerifyRejection::Malformed)?;
        // SIGN-11・SIGN-12: 禁止 → 必須の順（client の薄い検証部と同じ）。`iss` より先。
        let sets = self.claim_sets();
        sets.check(&members)?;
        // SIGN-13: 本人トークンの経路は `org_id` を要求しないポリシーで構成する。
        self.org_id_policy().check(&members)?;
        // 型の照合の順: `iat` は整数 → 必須の文字列 → あるときだけの文字列 → `events` のメンバー（client の薄い検証部と同じ綴り）。
        parse_integer(raw_of(&members, "iat")?).ok_or(VerifyRejection::Malformed)?;
        for name in sets.string_claims() {
            match decode_string(raw_of(&members, name)?) {
                Some(v) if !v.is_empty() => {}
                _ => return Err(VerifyRejection::Malformed),
            }
        }
        for name in sets.optional_string_claims() {
            if let Some(m) = members.iter().find(|m| m.key == *name) {
                match decode_string(m.raw) {
                    Some(v) if !v.is_empty() => {}
                    _ => return Err(VerifyRejection::Malformed),
                }
            }
        }
        if let Some(event) = sets.events_member() {
            let events =
                top_level_members(raw_of(&members, "events")?).ok_or(VerifyRejection::Malformed)?;
            if !events.iter().any(|m| m.key == event) {
                return Err(VerifyRejection::MissingClaim);
            }
        }

        let iss = decode_string(raw_of(&members, "iss")?).ok_or(VerifyRejection::Malformed)?;
        if iss != self.issuer().as_str() {
            return Err(VerifyRejection::IssMismatch);
        }
        if !aud_contains(raw_of(&members, "aud")?, self.audience().as_str())? {
            return Err(VerifyRejection::AudMismatch);
        }
        let exp = parse_integer(raw_of(&members, "exp")?).ok_or(VerifyRejection::Malformed)?;
        // exp は秒、now はミリ秒。i128 で桁あふれしない。`now >= exp` は期限切れ（SIGN-17）。
        if i128::from(exp) * 1000 <= i128::from(now_unix_ms) {
            return Err(VerifyRejection::Expired);
        }
        // SIGN-16（TASK-355 の 2/6）: `nbf` は任意。あるなら整数で、`now < nbf` を拒む。許容幅は置かない。
        if let Some(m) = members.iter().find(|m| m.key == "nbf") {
            let nbf = parse_integer(m.raw).ok_or(VerifyRejection::Malformed)?;
            if i128::from(nbf) * 1000 > i128::from(now_unix_ms) {
                return Err(VerifyRejection::NotYetValid);
            }
        }
        Ok(ClaimsChecked {
            alg: checked.alg(),
            payload,
        })
    }
}
