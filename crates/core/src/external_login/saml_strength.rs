//! SAML の `AuthnContext` を接続ごとの対応表で自社の認証強度へ写す判定（仮称。TASK-733 3/8）。
//!
//! 役割: 署名の内の値を、信頼すると明示した設定がある場合だけ写し、他は「不明」にする（`PLG-16`）。
//! 根拠: `PLG-16`・`PLG-13`・`PLG-33`・`PLG-39`・`DPOL-47`。XML の解釈と署名の検証はここで行わない。
//! 署名の内外は呼び出し元の申告で、この層では確かめられない。
//! 読みが分かれる入力を「不明」にする規則は暫定で、決定ではない（`docs/records/task-733-authn-strength.md`）。
//! 「不明」はログインを拒む理由にせず、強度は再認証や step-up を満たしたことを表さない（`IDLK-17`・`PLG-39`）。
//!
//! 状態: 名前は仮称で〔提案〕、人の確認待ち（`ACPT-7`）。I/O・時刻・乱数・ログを持たない。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no external login entry calls this yet (TASK-733, call site not assigned); only tests call these"
    )
)]

use core::fmt;
use std::collections::BTreeMap;

use super::oidc_strength::{
    ClaimReading, ExternalStrength, MappedStrength, StrengthTableError, unique_map,
};
use crate::external_assertion::{EvidenceKind, VerificationScope};

// TODO(TASK-743): #8018。認証根拠と接続の設定の欄を足す。
// TODO(TASK-742): XML 署名を検証し、署名の範囲を確かめる。
// TODO(TASK-742): Assertion から `AuthnContextClassRef` を読む。受け先は読みによる候補で未定（記録の 3/8 の節）。
// TODO(TASK-733): 完了の処理から呼ぶ。呼び出しを足す作業の受け先は未定（記録の 2/8 の節）。追跡は #8018。

/// 値を読んだ要素が、検証済みの署名の範囲の内か外か。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignatureCoverage {
    Covered,
    NotCovered,
}

/// `AuthnContextClassRef` の読み取り結果。署名の外の値は持たない。
#[derive(Clone)]
pub(crate) struct SamlAuthnContext {
    class_refs: ClaimReading<Vec<String>>,
}

impl SamlAuthnContext {
    /// 呼び出し元の契約:
    /// - `coverage` は、署名を検証した要素そのものから読んだときだけ `Covered`（`PLG-33`）
    /// - 複数ある値は先頭を選ばず全部渡す。要素が無ければ `Absent`、読めなければ `Unreadable`
    ///
    /// `NotCovered` の値はここで捨て、`Absent` にする。
    pub(crate) fn new(
        _scope: &VerificationScope,
        coverage: SignatureCoverage,
        class_refs: ClaimReading<Vec<String>>,
    ) -> Self {
        let class_refs = match coverage {
            SignatureCoverage::Covered => class_refs,
            SignatureCoverage::NotCovered => ClaimReading::Absent,
        };
        Self { class_refs }
    }
}

impl fmt::Debug for SamlAuthnContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SamlAuthnContext(..)")
    }
}

/// 接続ごとの `AuthnContextClassRef` の対応表。
#[derive(Clone)]
pub(crate) struct SamlStrengthTable {
    class_refs: BTreeMap<String, MappedStrength>,
}

impl SamlStrengthTable {
    /// 組の並びから作る。
    /// - エラー: 外部の値が空、または重複（後勝ちにしない）
    pub(crate) fn new(
        pairs: impl IntoIterator<Item = (String, MappedStrength)>,
    ) -> Result<Self, StrengthTableError> {
        Ok(Self {
            class_refs: unique_map(pairs)?,
        })
    }
}

impl fmt::Debug for SamlStrengthTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SamlStrengthTable(..)")
    }
}

/// 接続が IdP の認証コンテキストを信頼するか。既定は信頼しない。
#[derive(Debug, Clone, Default)]
pub(crate) enum SamlStrengthTrust {
    #[default]
    NotTrusted,
    Trusted(SamlStrengthTable),
}

/// `AuthnContextClassRef` から自社の認証強度を決める。
/// - 前提: `trust` は、この結果を返した接続の設定
/// - 戻り値: SAML で信頼の設定があり、値がちょうど 1 つで表と完全一致するときだけ `Mapped`。他は `Unknown`
pub(crate) fn decide_saml_strength(
    kind: EvidenceKind,
    trust: &SamlStrengthTrust,
    class_refs: &SamlAuthnContext,
) -> ExternalStrength {
    // 方式が足されたらここでコンパイルが止まる（fail-closed）。
    match kind {
        EvidenceKind::Saml => {}
        EvidenceKind::Oidc | EvidenceKind::OAuth => return ExternalStrength::Unknown,
    }
    let SamlStrengthTrust::Trusted(table) = trust else {
        return ExternalStrength::Unknown;
    };
    let ClaimReading::Present(values) = &class_refs.class_refs else {
        return ExternalStrength::Unknown;
    };
    let [value] = values.as_slice() else {
        return ExternalStrength::Unknown;
    };
    table
        .class_refs
        .get(value)
        .map_or(ExternalStrength::Unknown, |strength| {
            ExternalStrength::Mapped(strength.clone())
        })
}
