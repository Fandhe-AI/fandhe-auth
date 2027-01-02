//! 検証部の設定の型（SIGN-5 の前提・SIGN-6。TASK-353 の 1/8）。
//!
//! 役割: `fandhe-auth` 自身が JWT を検証するときの設定を、発行者ごとの登録の署名方式 1 つ・
//! 種別（`typ` の引き元）・期待する `iss`・`aud` として、全て必須の引数で受ける。
//! ヘッダの `alg` は信用しない。方式・`typ` をヘッダ・JWKS・discovery の文字列から作る・上書きする経路は型に置かない
//! （SIGN-6・RFC 8725 3.1。`Default`・`FromStr`・`Deserialize`・setter・検証を外す設定も置かない。DPOL-28）。
//! 範囲外: `alg` 以外のヘッダ項目の解析・後続の段で足す拒否の区分（`VerifyRejection` は足した分のみ）・署名の口。
//! 許可リスト（`AlgAllowlist`）は設定の登録の方式 1 つだけを持ち、作る口は `VerifierConfig::allowlist` の 1 つ（TASK-353 の 2/8）。
//! ヘッダの段（TASK-353 の 3/8）: compact のトークンからヘッダの `alg` だけを取り出して許可リストと照合する。`none`・HS 系・
//! `alg` の書き換えは `alg_not_allowed`（SIGN-5）。署名の部・`kid`・鍵は見ない。
//! 署名の段（TASK-353 の 4/8。`signature_stage`）: `kid` で鍵の集合から鍵を引き、鍵の方式の食い違い・署名の不一致を拒む
//! （`unknown_kid`・`key_alg_mismatch`・`bad_signature`。SIGN-5・SIGN-6）。鍵は組込み先が型付きで渡す集合だけから引き、
//! ヘッダの `jwk`・`jku`・`x5u`・`x5c` から取る口は置かない（SIGN-16）。`typ` は `alg` の次・`kid` の前に完全一致で照合する（TASK-351 の 3/6。SIGN-10・SIGN-14・SIGN-15）。範囲外: JWKS の解析・本番の口の実装（ES256 は TODO(#7172)、RS256 は TODO(#8434)）。
//! クレームの段（TASK-353 の 5/8。`claims_stage`）: 署名の段を通ったペイロードの `iss`・`aud`・`exp` を照合する
//! （`iss_mismatch`・`aud_mismatch`・`expired`。SIGN-5・SIGN-17）。`exp == now`（同じ秒の全ミリ秒）の拒否の境界は `exp_boundary_tests`（TASK-353 の 6/8）。
//! ダミーの方式を足しても既存の 2 方式が変わらないことの試験（TASK-374 の 5/6。`SIGN-53`。`dummy_alg_tests`〔モック〕）。
//! 導く構成との対照（TASK-353 の 7/8。`derived_allowlist_control_tests`）: 試験の中だけのモデルで、本番に導く経路は置かない（SIGN-6）。
//! 検証部の間の一致（TASK-353 の 8/8。`cross_verifier_agreement_tests`）: client と同一の対照表で 78 組の判定を確かめる。下流の接続は TASK-371・ACPT-45。
//! `typ` の取り違えの行列は `typ_confusion_tests`（SIGN-10。TASK-351 の 4/6）。外部の綴りの拒否の件数は `external_typ_tests`（SIGN-15。5/6）。
//! 発行した 3 種類 × 2 方式の全件受理は `issued_typ_acceptance_tests`（SIGN-14。6/6）。
//! 禁止のヘッダ項目（TASK-355 の 1/6。SIGN-16）: `verify_compact` が `typ` の次・`kid` を引く前に `crit`・`jku`・`x5u`・`jwk`・`x5c` を `forbidden_header` で拒む。`check_compact` は見ない。
//! アクセストークン・ID トークン・Logout Token の必須・禁止クレームの集合（TASK-352 の 1/8〜3/8。`claim_sets`。取り違えの件数は `claim_shape_confusion_tests`〔4/8〕、欠け・追加の件数は `claim_presence_matrix_tests`〔5/8〕。Logout の持ち主は `RVPG-7`・`RVPG-14`）: `claims_stage` が `iss` の前に禁止 → 必須の順で照合する（`forbidden_claim`・`missing_claim`。SIGN-11・SIGN-12〔検討中。ID は案〕）。
//! 符号化・`nbf`・署名長の負の入力（TASK-355 の 2/6。SIGN-16。`encoding_negative_tests`）: `nbf` が未来のトークンは `claims_stage` が `not_yet_valid` で拒む。
//! UTF-8 以外の符号化（TASK-355 の 3/6。SIGN-60。`non_utf8_encoding_tests`）: ヘッダ・ペイロードの UTF-16・UTF-32・不正な UTF-8 は `invalid_encoding`。
//! `org_id` のポリシー（TASK-352 の 6/8。SIGN-13。`org_id_policy`・`org_id_policy_tests`。7/8 の必須の対照も同じ試験）: 本人トークンの経路は `org_id` を要求しない。
//! 解析の panic 0 件と UTF-8 の対照（TASK-355 の 4/6。SIGN-60。`parse_panic_tests`）。
//! `logout_token` の長さ（TASK-355 の 5/6。`SIGN-16` の関連・`RVPG-16`。`logout_token_length_tests`）: 本体の検証部は長さの上限を置かず、最悪の形の N_max 件の組を載せた Logout Token が通る。
//! 置き場と名前は提案で、人の確認待ち（`LIB-15`・`D-2026-12-03-20`）。この型があっても
//! SIGN-5・SIGN-6・SIGN-17 を満たしたことにはならない（ACPT-7）。

use core::fmt;

use crate::issuer::Issuer;
use crate::jws_issue::TokenKind;
use crate::signing_alg::SigningAlg;

/// 設定の入力を拒んだ区分。入力の値は運ばない。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerifierConfigRejected {
    /// `iss` が `https://` で始まらない・本体が空・ホストが空・末尾が `/`・`?`・`#`・`@` や空白・制御文字を含む（CLM-17）。
    IssuerInvalid,
    /// `aud` が空。
    AudienceEmpty,
}

impl fmt::Debug for VerifierConfigRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::IssuerInvalid => "IssuerInvalid",
            Self::AudienceEmpty => "AudienceEmpty",
        })
    }
}

/// 期待する `iss`。固定値は置かず呼び出し側から受ける（DPOL-48）。
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct VerifyIssuer(String);

impl VerifyIssuer {
    pub(crate) fn new(value: impl Into<String>) -> Result<Self, VerifierConfigRejected> {
        let value = value.into();
        let ok = value
            .strip_prefix("https://")
            .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'))
            && !value.ends_with('/')
            && !value.contains(['?', '#', '@'])
            && !value.chars().any(|c| c.is_whitespace() || c.is_control());
        if ok {
            Ok(Self(value))
        } else {
            Err(VerifierConfigRejected::IssuerInvalid)
        }
    }

    /// 設定で検査済みの発行者から作る。
    pub(crate) fn from_issuer(issuer: &Issuer) -> Self {
        Self(issuer.as_str().to_owned())
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// 期待する `aud`。空でない値だけを受ける。
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct VerifyAudience(String);

impl VerifyAudience {
    pub(crate) fn new(value: impl Into<String>) -> Result<Self, VerifierConfigRejected> {
        let value = value.into();
        if value.is_empty() {
            Err(VerifierConfigRejected::AudienceEmpty)
        } else {
            Ok(Self(value))
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// 発行者 1 つ分の検証の設定。方式は登録の値で 1 つだけ持つ（SIGN-5）。
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct VerifierConfig {
    issuer: VerifyIssuer,
    audience: VerifyAudience,
    kind: TokenKind,
    alg: SigningAlg,
}

impl VerifierConfig {
    pub(crate) fn new(
        issuer: VerifyIssuer,
        audience: VerifyAudience,
        kind: TokenKind,
        alg: SigningAlg,
    ) -> Self {
        Self {
            issuer,
            audience,
            kind,
            alg,
        }
    }

    pub(crate) fn issuer(&self) -> &VerifyIssuer {
        &self.issuer
    }

    pub(crate) fn audience(&self) -> &VerifyAudience {
        &self.audience
    }

    pub(crate) fn kind(&self) -> TokenKind {
        self.kind
    }

    pub(crate) fn alg(&self) -> SigningAlg {
        self.alg
    }

    /// 期待する `typ`。種別から引く（対応表は `TokenKind::typ` の 1 か所。SIGN-9）。
    pub(crate) fn expected_typ(&self) -> &'static str {
        self.kind.typ()
    }
}

/// 拒否の区分。入力の値は運ばない。区分は後続の段で足す。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerifyRejection {
    /// ヘッダの `alg` が、登録の方式と一致しない（SIGN-5・SIGN-6）。
    AlgNotAllowed,
    /// トークンの形が崩れている（部の数・base64url・JSON・重複キー）。SIGN-5 の表に無い区分で、綴りは人の確認待ち〔提案〕。
    Malformed,
    /// `kid` が無い・空・鍵の集合に無い（SIGN-5）。
    UnknownKid,
    /// `kid` の指す鍵の方式が、登録の方式と違う（SIGN-5・SIGN-6）。
    KeyAlgMismatch,
    /// 署名が合わない・長さが合わない・空（SIGN-5）。署名の部が base64url として不正（非正準を含む）な場合は `Malformed`。
    BadSignature,
    /// `iss` が設定の期待値と完全一致しない（SIGN-5）。
    IssMismatch,
    /// `aud` が設定の期待値を含まない（SIGN-5）。
    AudMismatch,
    /// `exp` を過ぎている（`now >= exp`。SIGN-5・SIGN-17。許容幅は置かない）。
    Expired,
    /// ヘッダの `typ` が、設定の種別の綴りと大文字小文字を区別して完全一致しない・欠落・文字列でない
    /// （SIGN-10・SIGN-14・SIGN-15）。綴り `typ_mismatch` は PoC と client に揃えた〔提案〕で、人の確認待ち。
    TypMismatch,
    /// 種別の必須クレームが 1 つ以上無い（SIGN-11）。綴り `missing_claim` は client と PoC に揃えた〔提案〕で、人の確認待ち。
    MissingClaim,
    /// 種別の禁止クレームがある（SIGN-11）。値は問わない。綴り `forbidden_claim` は同じく〔提案〕。
    ForbiddenClaim,
    /// ヘッダに `crit`・`jku`・`x5u`・`jwk`・`x5c` のいずれかがある（SIGN-16。値は問わない）。
    /// `x5c` の拒否と綴り `forbidden_header` は〔提案〕で、人の確認待ち。
    ForbiddenHeader,
    /// `nbf` が未来（`now < nbf`。許容 0。SIGN-16）。綴り `not_yet_valid`・許容 0・置き場は〔提案〕で、人の確認待ち（`LIB-15`・ACPT-7）。
    NotYetValid,
    /// ヘッダかペイロードの JSON が UTF-8 でない（UTF-16・UTF-32・不正なバイト列。SIGN-60・RFC 8725 3.7）。
    /// 綴り `invalid_encoding`・生の NUL と UTF-8 の BOM をこの区分に数える判定・置き場は〔提案〕で、人の確認待ち（`LIB-15`・ACPT-7）。
    InvalidEncoding,
}

impl VerifyRejection {
    /// 外へ出す理由の綴り。固定の文字列だけで、入力の値は運ばない。区分を足すときはこの `match` も伸ばす。
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::AlgNotAllowed => "alg_not_allowed",
            Self::Malformed => "malformed",
            Self::UnknownKid => "unknown_kid",
            Self::KeyAlgMismatch => "key_alg_mismatch",
            Self::BadSignature => "bad_signature",
            Self::IssMismatch => "iss_mismatch",
            Self::AudMismatch => "aud_mismatch",
            Self::Expired => "expired",
            Self::TypMismatch => "typ_mismatch",
            Self::MissingClaim => "missing_claim",
            Self::ForbiddenClaim => "forbidden_claim",
            Self::ForbiddenHeader => "forbidden_header",
            Self::NotYetValid => "not_yet_valid",
            Self::InvalidEncoding => "invalid_encoding",
        }
    }
}

impl fmt::Debug for VerifyRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AlgNotAllowed => "AlgNotAllowed",
            Self::Malformed => "Malformed",
            Self::UnknownKid => "UnknownKid",
            Self::KeyAlgMismatch => "KeyAlgMismatch",
            Self::BadSignature => "BadSignature",
            Self::IssMismatch => "IssMismatch",
            Self::AudMismatch => "AudMismatch",
            Self::Expired => "Expired",
            Self::TypMismatch => "TypMismatch",
            Self::MissingClaim => "MissingClaim",
            Self::ForbiddenClaim => "ForbiddenClaim",
            Self::ForbiddenHeader => "ForbiddenHeader",
            Self::NotYetValid => "NotYetValid",
            Self::InvalidEncoding => "InvalidEncoding",
        })
    }
}

/// 許可する署名方式。登録の方式 1 つだけで、要素数を型で固定する（SIGN-5）。
/// 作る口は [`VerifierConfig::allowlist`] だけで、ヘッダ・JWKS・discovery から導く口は置かない（SIGN-6）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct AlgAllowlist {
    alg: SigningAlg,
    kind: TokenKind,
}

impl AlgAllowlist {
    /// ヘッダの `alg` を登録の方式の綴りと完全一致で照合する。一致したときは設定側の方式を返す。
    pub(crate) fn check(&self, header_alg: &str) -> Result<SigningAlg, VerifyRejection> {
        if header_alg == self.alg.header_name() {
            Ok(self.alg)
        } else {
            Err(VerifyRejection::AlgNotAllowed)
        }
    }
}

impl AlgAllowlist {
    /// compact のトークンのヘッダの `alg` を取り出し、[`Self::check`] に渡す。鍵・`kid`・署名の部は見ない。
    /// `Ok` は「`alg` の段を通った」だけで、トークンの受理ではない（検証は後続の段。ACPT-7）。
    pub(crate) fn check_compact(&self, token: &str) -> Result<SigningAlg, VerifyRejection> {
        let alg = header_alg(token)?;
        self.check(&alg)
    }
}

/// ヘッダの最上位の `alg`（エスケープを解いた文字列）。欠落・文字列でない値は `AlgNotAllowed`、形の崩れは `Malformed`、UTF-8 でない符号化は `InvalidEncoding`。
/// 署名の部は空でもここでは見ない（`none` を `alg_not_allowed` に落とす）。
fn header_alg(token: &str) -> Result<String, VerifyRejection> {
    parse_header(token)?
        .alg
        .ok_or(VerifyRejection::AlgNotAllowed)
}

/// 最上位にあれば値によらず拒むヘッダのメンバー名（SIGN-16）。`crit` は理解する拡張を持たないため（RFC 7515 4.1.11）。
/// `x5c` は安全側の追加〔提案〕。
const FORBIDDEN_HEADER_MEMBERS: [&str; 5] = ["crit", "jku", "x5u", "jwk", "x5c"];

/// ヘッダの `alg`・`typ`・`kid`（エスケープを解いた文字列。欠落・文字列でない値は `None`）と、禁止のメンバーの有無。
struct ParsedHeader {
    alg: Option<String>,
    typ: Option<String>,
    kid: Option<String>,
    forbidden: bool,
}

/// 復号したヘッダ・ペイロードのバイト列を JSON のテキストとして読む（SIGN-60）。UTF-8 の BOM・不正な UTF-8・生の NUL
/// （BOM なしの UTF-16・UTF-32 は必ず含む）は `InvalidEncoding`。文法の誤りは呼び出し側が `Malformed` で拒む。
fn json_text(bytes: &[u8]) -> Result<&str, VerifyRejection> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(VerifyRejection::InvalidEncoding);
    }
    let text = core::str::from_utf8(bytes).map_err(|_| VerifyRejection::InvalidEncoding)?;
    if text.contains('\0') {
        return Err(VerifyRejection::InvalidEncoding);
    }
    Ok(text)
}

/// 部が 3 つちょうどのトークンのヘッダを 1 回の走査で解析する。形の崩れは `Malformed`。
fn parse_header(token: &str) -> Result<ParsedHeader, VerifyRejection> {
    let mut parts = token.split('.');
    let (Some(h), Some(_), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(VerifyRejection::Malformed);
    };
    let bytes = crate::dpop::base64url::decode(h.as_bytes()).ok_or(VerifyRejection::Malformed)?;
    let text = json_text(&bytes)?;
    let members =
        crate::dpop::json_shape::top_level_members(text).ok_or(VerifyRejection::Malformed)?;
    let get = |name: &str| {
        members
            .iter()
            .find(|m| m.key == name)
            .and_then(|m| crate::dpop::json_shape::decode_string(m.raw))
    };
    Ok(ParsedHeader {
        alg: get("alg"),
        typ: get("typ"),
        kid: get("kid"),
        forbidden: members
            .iter()
            .any(|m| FORBIDDEN_HEADER_MEMBERS.contains(&&*m.key)),
    })
}

impl VerifierConfig {
    /// 登録の方式だけの許可リスト（SIGN-5・SIGN-6）。
    pub(crate) fn allowlist(&self) -> AlgAllowlist {
        AlgAllowlist {
            alg: self.alg,
            kind: self.kind,
        }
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

#[cfg(test)]
mod allowlist_tests;
#[cfg(test)]
mod claim_presence_matrix_tests;
mod claim_sets;
#[cfg(test)]
mod claim_sets_tests;
#[cfg(test)]
mod claim_shape_confusion_tests;
#[cfg(test)]
mod claims_mismatch_tests;
mod claims_stage;
#[cfg(test)]
mod claims_stage_tests;
#[cfg(test)]
mod config_tests;
#[cfg(test)]
mod configured_issuer_tests;
#[cfg(test)]
mod cross_verifier_agreement_tests;
#[cfg(test)]
mod derived_allowlist_control_tests;
#[cfg(test)]
mod dummy_alg_tests;
#[cfg(test)]
mod encoding_negative_tests;
#[cfg(test)]
mod exp_boundary_tests;
#[cfg(test)]
mod external_iss_leak_tests;
#[cfg(test)]
mod external_iss_rejection_tests;
#[cfg(test)]
mod external_iss_tests;
#[cfg(test)]
mod external_typ_tests;
#[cfg(test)]
mod forbidden_header_tests;
#[cfg(test)]
mod forged_alg_tests;
#[cfg(test)]
mod generated_key_tests;
#[cfg(test)]
mod header_stage_tests;
#[cfg(test)]
mod id_nonce_at_hash_tests;
#[cfg(test)]
mod issued_tokens_acceptance_tests;
#[cfg(test)]
mod issued_typ_acceptance_tests;
#[cfg(test)]
mod key_mixup_tests;
#[cfg(test)]
mod key_rotation_order_tests;
#[cfg(test)]
mod logout_claim_set_tests;
#[cfg(test)]
mod logout_token_delivery_tests;
#[cfg(test)]
mod logout_token_issue_tests;
#[cfg(test)]
mod logout_token_length_tests;
#[cfg(test)]
mod logout_token_resend_tests;
#[cfg(test)]
mod logout_token_revocation_tests;
#[cfg(test)]
mod non_utf8_encoding_tests;
mod org_id_policy;
#[cfg(test)]
mod org_id_policy_tests;
#[cfg(test)]
mod parse_panic_tests;
#[cfg(test)]
mod provider_token_bulk_tests;
#[cfg(test)]
mod provider_token_claim_shape_tests;
#[cfg(test)]
mod reloaded_key_tests;
#[cfg(test)]
mod rs256_key_range_tests;
mod signature_stage;
#[cfg(test)]
mod signature_stage_tests;
#[cfg(test)]
mod typ_confusion_tests;
#[cfg(test)]
mod typ_match_tests;
