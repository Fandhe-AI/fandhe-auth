//! 失敗応答の説明が固定の文字集合の中にあるかの検査（TASK-430 4/4・AGCR-27・`D-2026-10-17-40` の (4)）。試験専用。
//!
//! 役割: 記録した応答の模型の本文とヘッダから「説明」を取り出し、`[a-z0-9_-]`・64 文字以内・小文字の検査 ID を含むことを確かめる。
//! proof の値は base64url で大文字を含むため、この検査は値の写しの検出にもなる。
//! 取り出しは fail-closed: 型板の接頭辞と接尾辞を外した残り全部を説明とし、型板に合わない面は違反として数える。
//!
//! 限界: 英小文字・数字・`-`・`_` だけの短い写しは拾えない（値の写しは 3/4 の走査と `&'static str` の語が担う）。
//! 対象は試験専用の模型で、組込み先の実際の応答ではない（LIB-1）。
//! `DPoP-Nonce` は説明ではないので、`use_dpop_nonce` の応答にちょうど 1 個あることと値の形だけを見る。
//! 出力に説明の本文を出さない（SECR-11）。合格は AGCR-27 を満たした証拠ではない（ACPT-7）。

use super::DpopCheck;
use super::failure_record::RecordedFailure;
use super::rejection::{DPOP_NONCE_HEADER, DpopRejection, ProofPlace};
use super::response_word::FIXED_WORD_MAX_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DescShape {
    Body,
    Header,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Violation {
    OutsideCharset,
    BadLength,
    MissingCheckId,
    Unparseable,
    /// `DPoP-Nonce` の欠け・重複・形の違い・ほかの種類での出現。
    NonceHeader,
}

/// 値を持たない違反の記録。
#[derive(Debug)]
pub(super) struct CharsetFinding {
    pub(super) record: usize,
    pub(super) check: DpopCheck,
    pub(super) place: ProofPlace,
    pub(super) shape: DescShape,
    pub(super) violation: Violation,
}

const BODY_PREFIX: &str = "{\"error\":\"";
const BODY_MID: &str = "\",\"error_description\":\"";
const BODY_SUFFIX: &str = "\"}";
const HEADER_NAME: &str = "WWW-Authenticate";
const HEADER_PREFIX: &str = "DPoP error_description=\"";
const HEADER_SUFFIX: &str = "\"";

type Extracted<'a> = Result<(DescShape, &'a str), DescShape>;

/// 面の全体から説明を取り出す。型板に合わなければ `Err`。
fn extract_descriptions(r: &RecordedFailure) -> Vec<Extracted<'_>> {
    let mut out = vec![];
    let expected_error = r.kind.oauth_error();
    if r.body.is_empty() {
        if expected_error.is_some() {
            out.push(Err(DescShape::Body));
        }
    } else {
        out.push(extract_body(&r.body, expected_error));
    }
    for (name, value) in &r.headers {
        if *name == DPOP_NONCE_HEADER {
            continue;
        }
        if *name != HEADER_NAME {
            out.push(Err(DescShape::Header));
            continue;
        }
        out.push(
            value
                .strip_prefix(HEADER_PREFIX)
                .and_then(|v| v.strip_suffix(HEADER_SUFFIX))
                .map(|d| (DescShape::Header, d))
                .ok_or(DescShape::Header),
        );
    }
    out
}

fn extract_body<'a>(body: &'a str, expected_error: Option<&str>) -> Extracted<'a> {
    let rest = body
        .strip_prefix(BODY_PREFIX)
        .and_then(|b| b.strip_suffix(BODY_SUFFIX))
        .ok_or(DescShape::Body)?;
    let expected = expected_error.ok_or(DescShape::Body)?;
    let rest = rest.strip_prefix(expected).ok_or(DescShape::Body)?;
    let desc = rest.strip_prefix(BODY_MID).ok_or(DescShape::Body)?;
    Ok((DescShape::Body, desc))
}

/// `DPoP-Nonce` の規則を満たすか。値は 43 文字の base64url（MAC の 32 バイト）。
fn nonce_header_ok(r: &RecordedFailure) -> bool {
    let values: Vec<&str> = r
        .headers
        .iter()
        .filter(|(name, _)| *name == DPOP_NONCE_HEADER)
        .map(|(_, value)| value.as_str())
        .collect();
    if r.kind != DpopRejection::UseDpopNonce {
        return values.is_empty();
    }
    matches!(values.as_slice(), [v] if v.len() == 43
        && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
}

pub(super) fn check_description(check: DpopCheck, desc: &str) -> Vec<Violation> {
    let mut v = vec![];
    if !desc
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        v.push(Violation::OutsideCharset);
    }
    if desc.is_empty() || desc.len() > FIXED_WORD_MAX_LEN {
        v.push(Violation::BadLength);
    }
    let id = check.id().to_ascii_lowercase();
    if !desc.split(['-', '_']).any(|s| s == id) {
        v.push(Violation::MissingCheckId);
    }
    v
}

/// 違反の一覧と、検査した説明の数を返す。
pub(super) fn charset_findings(records: &[RecordedFailure]) -> (Vec<CharsetFinding>, usize) {
    let mut findings = vec![];
    let mut checked = 0;
    for (i, r) in records.iter().enumerate() {
        let mut push = |shape, violation| {
            findings.push(CharsetFinding {
                record: i,
                check: r.check,
                place: r.place,
                shape,
                violation,
            });
        };
        if !nonce_header_ok(r) {
            push(DescShape::Header, Violation::NonceHeader);
        }
        let descs = extract_descriptions(r);
        if descs.is_empty() {
            push(DescShape::Body, Violation::Unparseable);
        }
        for d in descs {
            match d {
                Err(shape) => push(shape, Violation::Unparseable),
                Ok((shape, desc)) => {
                    checked += 1;
                    for v in check_description(r.check, desc) {
                        push(shape, v);
                    }
                }
            }
        }
    }
    (findings, checked)
}

/// 違反 0 件・検査数が 1 以上を確かめる。失敗の文言は件数と値を持たない `Debug` だけ。
pub(super) fn assert_charset_clean(label: &str, records: &[RecordedFailure]) {
    let (findings, checked) = charset_findings(records);
    assert!(checked > 0, "{label}: no description was checked");
    assert!(
        findings.is_empty(),
        "{label}: {} charset findings: {findings:?}",
        findings.len()
    );
}
