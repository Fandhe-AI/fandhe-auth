//! OIDC の `amr`・`acr` を接続ごとの対応表で自社の認証強度へ写す判定（仮称。TASK-733 2/8）。
//!
//! 役割: 署名で守られた値を、信頼すると明示した設定がある場合だけ写し、他は「不明」にする（`PLG-16`）。
//!
//! 根拠: `PLG-16`・`PLG-13`・`PLG-17`・`PLG-31`・`PLG-41`・`DPOL-1`・`DPOL-3`。本体は既定の対応表を持たない。
//! 読みが分かれる入力を「不明」にする規則は暫定で、決定ではない（`docs/records/task-733-authn-strength.md`）。
//! 「不明」は誤りではなく、ログインを拒む理由にしない。強度は重要な操作の再認証や step-up を満たした
//! ことを表さない（`IDLK-17`・`PLG-39`）。
//!
//! 状態: 名前は仮称で〔提案〕、人の確認待ち。この module があることは `PLG-16` を満たしたことを意味しない（`ACPT-7`）。
//! I/O・時刻・乱数・ログを持たない。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no external login entry calls this yet (TASK-733, call site not assigned); only tests call these"
    )
)]

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use super::IdentifierError;
use crate::external_assertion::{EvidenceKind, VerificationScope};

// TODO(TASK-743): #8018。接続の設定と認証根拠の欄を足し、ID トークンの JSON の型違いは `Unreadable` に写す。
// TODO(TASK-733): 完了の処理から呼ぶ。呼び出しを足す作業の受け先は未定（記録の 2/8 の節）。追跡は #8018。

/// 自社の認証強度の値。本体は意味を読まず、順序も持たない。
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct MappedStrength(String);

impl MappedStrength {
    /// 空文字なら誤り。
    pub(crate) fn new(value: impl Into<String>) -> Result<Self, IdentifierError> {
        let value = value.into();
        if value.is_empty() {
            return Err(IdentifierError);
        }
        Ok(Self(value))
    }
}

impl fmt::Debug for MappedStrength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MappedStrength(..)")
    }
}

/// クレームの読み取り結果。型違いを「無い」に畳まない。
#[derive(Clone)]
pub(crate) enum ClaimReading<T> {
    /// クレームが無い。
    Absent,
    /// クレームはあるが型が違う。
    Unreadable,
    Present(T),
}

/// 署名を検証した ID トークンから読んだ `amr`・`acr`。
///
/// 呼び出し元の契約: userinfo などの署名で守られていない値を入れない。
#[derive(Clone)]
pub(crate) struct SignedOidcClaims {
    amr: ClaimReading<Vec<String>>,
    acr: ClaimReading<String>,
}

impl SignedOidcClaims {
    pub(crate) fn new(
        _scope: &VerificationScope,
        amr: ClaimReading<Vec<String>>,
        acr: ClaimReading<String>,
    ) -> Self {
        Self { amr, acr }
    }
}

impl fmt::Debug for SignedOidcClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignedOidcClaims(..)")
    }
}

/// 対応表を作れない理由。値は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StrengthTableError {
    EmptyExternalValue,
    DuplicateExternalValue,
}

/// 接続ごとの対応表。`amr` 用と `acr` 用は別で、互いに引かない。
#[derive(Clone)]
pub(crate) struct OidcStrengthTable {
    amr: BTreeMap<String, MappedStrength>,
    acr: BTreeMap<String, MappedStrength>,
}

impl OidcStrengthTable {
    /// 組の並びから作る。
    /// - エラー: 外部の値が空、または同じ表の中で重複（後勝ちにしない）
    pub(crate) fn new(
        amr: impl IntoIterator<Item = (String, MappedStrength)>,
        acr: impl IntoIterator<Item = (String, MappedStrength)>,
    ) -> Result<Self, StrengthTableError> {
        Ok(Self {
            amr: unique_map(amr)?,
            acr: unique_map(acr)?,
        })
    }
}

impl fmt::Debug for OidcStrengthTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OidcStrengthTable(..)")
    }
}

pub(super) fn unique_map(
    pairs: impl IntoIterator<Item = (String, MappedStrength)>,
) -> Result<BTreeMap<String, MappedStrength>, StrengthTableError> {
    let mut map = BTreeMap::new();
    for (external, strength) in pairs {
        if external.is_empty() {
            return Err(StrengthTableError::EmptyExternalValue);
        }
        if map.insert(external, strength).is_some() {
            return Err(StrengthTableError::DuplicateExternalValue);
        }
    }
    Ok(map)
}

/// 接続が IdP の認証強度の主張を信頼するか。既定は信頼しない。
#[derive(Debug, Clone, Default)]
pub(crate) enum OidcStrengthTrust {
    #[default]
    NotTrusted,
    Trusted(OidcStrengthTable),
}

/// 判定の結果。
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub(crate) enum ExternalStrength {
    Unknown,
    Mapped(MappedStrength),
}

/// 片方のクレームの評価。
enum ClaimOutcome<'a> {
    Absent,
    Undecided,
    Found(&'a MappedStrength),
}

/// `amr`・`acr` から自社の認証強度を決める。
/// - 前提: `trust` は、この結果を返した接続の設定
/// - 戻り値: OIDC で信頼の設定があり、あるクレームが全て同じ 1 つの強度に写るときだけ `Mapped`。他は `Unknown`
pub(crate) fn decide_oidc_strength(
    kind: EvidenceKind,
    trust: &OidcStrengthTrust,
    claims: &SignedOidcClaims,
) -> ExternalStrength {
    // 方式が足されたらここでコンパイルが止まる（fail-closed）。
    match kind {
        EvidenceKind::Oidc => {}
        // OAuth 型は認証強度の主張を受けない（`PLG-13`）。
        EvidenceKind::OAuth => return ExternalStrength::Unknown,
        // SAML は `saml_strength::decide_saml_strength` で決める。
        EvidenceKind::Saml => return ExternalStrength::Unknown,
    }
    let OidcStrengthTrust::Trusted(table) = trust else {
        return ExternalStrength::Unknown;
    };
    let amr = match &claims.amr {
        ClaimReading::Absent => ClaimOutcome::Absent,
        ClaimReading::Unreadable => ClaimOutcome::Undecided,
        ClaimReading::Present(values) => evaluate_amr(values, &table.amr),
    };
    let acr = match &claims.acr {
        ClaimReading::Absent => ClaimOutcome::Absent,
        ClaimReading::Unreadable => ClaimOutcome::Undecided,
        ClaimReading::Present(value) => table
            .acr
            .get(value)
            .map_or(ClaimOutcome::Undecided, ClaimOutcome::Found),
    };
    use ClaimOutcome as C;
    match (amr, acr) {
        (C::Found(a), C::Found(b)) if a == b => ExternalStrength::Mapped(a.clone()),
        (C::Found(s), C::Absent) | (C::Absent, C::Found(s)) => ExternalStrength::Mapped(s.clone()),
        _ => ExternalStrength::Unknown,
    }
}

/// 全要素が表に載り、同じ強度になるときだけ採る。空の配列・重複は決められない。
fn evaluate_amr<'a>(
    values: &[String],
    map: &'a BTreeMap<String, MappedStrength>,
) -> ClaimOutcome<'a> {
    let mut seen = BTreeSet::new();
    let mut found: Option<&MappedStrength> = None;
    for value in values {
        if !seen.insert(value) {
            return ClaimOutcome::Undecided;
        }
        let Some(strength) = map.get(value) else {
            return ClaimOutcome::Undecided;
        };
        if found.is_some_and(|first| first != strength) {
            return ClaimOutcome::Undecided;
        }
        found = Some(strength);
    }
    found.map_or(ClaimOutcome::Undecided, ClaimOutcome::Found)
}
