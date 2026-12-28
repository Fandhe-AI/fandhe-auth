//! 認可コードフローの PKCE の値の生成（仮称。TASK-730 2/8。`PLG-6`・`HOST-2`）。
//!
//! 役割: `code_verifier` を `Rng` から作り（[`generate_code_verifier`]）、S256 の `code_challenge` を計算する（[`code_challenge`]）。
//! 乱数が使えなければ何も作らず `Err`（fail-closed）。方式は S256 の 1 つだけで、選ぶ設定・feature・例外を置かない
//! （`PLG-43`・`DPOL-30`〜`DPOL-32`）。SHA-256 は自作せず `dpop` と同じ口で受ける（`DPOL-47`・`LIB-21`）。
//!
//! 3/8 の役割: 方式から PKCE の扱いを決め（[`pkce_for_method`]）、Plugin が組んだ認可の要求の引数が S256 の
//! `code_challenge` を 1 つずつ持つことを照合する（[`check_authorization_pkce`]。`PLG-6` の R3 の本体の部分）。
//!
//! 4/8 の役割: `code_verifier` を組込み先の鍵で暗号化する口 [`CodeVerifierCipherPort`] と暗号文の型 [`SealedCodeVerifier`] を置く。
//! 復号は交換のときだけ（`pkce_exchange`）で、復号した値は生成の形と完全に一致するときだけ [`CodeVerifier`] にする。
//!
//! やらないこと: 保存の契約・口の公開（`TASK-793`）／S256 非対応の IdP の拒否・
//! 接続の方式との照合（`TASK-743`）／Plugin の開始の型の公開（`TASK-714`。crate 内の結線は `start`）。計算を本体と Plugin のどちらが
//! 持つかは未決（記録票 7 章の 1）で、この関数は本体の部品の〔提案〕にとどまり、Plugin 側の計算（`TASK-739`）を置き換えない。
//! この module があることは `PLG-6` を満たしたことを意味しない（`ACPT-7`・`CG-2`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private: the start step is unpublished (TASK-793, TASK-726) and the exchange is not wired (#5459)"
    )
)]

use core::fmt;

use fandhe_auth_secret::SecretString;

use super::{FlowId, random_hex};
use crate::dpop::base64url;
use crate::dpop::thumbprint::Sha256Port;
use crate::plugin_registry::ExternalAuthMethod;
use crate::ports::{Rng, RngError};

/// `code_verifier` の乱数の量（バイト）。仮の値で、人が決める未決（記録票 7 章の 4）。
/// 16 進で 2 倍の長さになり、RFC 7636 の 43〜128 文字と、128 ビット以上の下限に収まることだけを縛る。
pub(crate) const CODE_VERIFIER_ENTROPY_BYTES: usize = 32;
const _: () =
    assert!(CODE_VERIFIER_ENTROPY_BYTES * 2 >= 43 && CODE_VERIFIER_ENTROPY_BYTES * 2 <= 128);
const _: () = assert!(CODE_VERIFIER_ENTROPY_BYTES * 8 >= 128);

/// 生成した `code_verifier`。交換のとき Plugin に渡す直前だけ [`CodeVerifier::expose`] で取り出す（`SECR-16`）。
/// `Debug` は固定の文字列で、`Display`・`PartialEq`・`Default`・`Clone` は実装しない（`SECR-11`・`SECR-12`）。
pub(crate) struct CodeVerifier {
    value: SecretString,
}

impl CodeVerifier {
    /// 値を取り出す唯一の口。
    pub(crate) fn expose(&self) -> &str {
        self.value.expose()
    }
}

impl fmt::Debug for CodeVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CodeVerifier(<redacted>)")
    }
}

/// 暗号化した `code_verifier`（`AUDB-73` の保存形）。組込み先の口だけが作る。空は作れない。
/// `Debug` は固定の文字列で、`Display`・`PartialEq`・`Default` は実装しない（`SECR-11`・`SECR-12`）。
#[derive(Clone)]
pub(crate) struct SealedCodeVerifier {
    value: SecretString,
}

impl SealedCodeVerifier {
    /// 口の実装が作る。空なら `None`。
    pub(crate) fn new(value: SecretString) -> Option<Self> {
        (!value.expose().is_empty()).then_some(Self { value })
    }

    /// 保存の実装・口の実装が読む。
    pub(crate) fn expose(&self) -> &str {
        self.value.expose()
    }
}

impl fmt::Debug for SealedCodeVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealedCodeVerifier(<redacted>)")
    }
}

/// 暗号化の口の失敗。理由も値も運ばない（`SECR-23`〜`SECR-27`）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct VerifierCipherFailed;

impl fmt::Debug for VerifierCipherFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifierCipherFailed")
    }
}

/// 組込み先が実装する口。既定の実装は置かない（`HOST-23`）。
/// - 前提: 鍵は組込み先が持つ（`AUDB-73`）。暗号文に平文を含めない。`flow` は関連データとして暗号文を流れに結び付けるために渡す（〔提案〕）。
/// - 戻り値: 値・暗号文をログに出さない（`SECR-23`・`HOST-13`）。失敗は `Err` で返す。
pub(crate) trait CodeVerifierCipherPort: Send + Sync {
    /// 平文の `code_verifier` を暗号化する。
    fn seal(
        &self,
        flow: &FlowId,
        verifier: &SecretString,
    ) -> Result<SealedCodeVerifier, VerifierCipherFailed>;
    /// 暗号文を復号する。交換のときだけ呼ぶ（`PLG-6`）。
    fn open(
        &self,
        flow: &FlowId,
        sealed: &SealedCodeVerifier,
    ) -> Result<SecretString, VerifierCipherFailed>;
}

impl CodeVerifier {
    /// 平文の値を秘密値として取り出す（暗号化の口へ渡す）。
    pub(crate) fn as_secret(&self) -> &SecretString {
        &self.value
    }

    /// 復号した値が生成の形（小文字の 16 進で `2 * CODE_VERIFIER_ENTROPY_BYTES` 文字）と完全に一致するときだけ作る。
    pub(crate) fn from_opened(value: SecretString) -> Option<Self> {
        let s = value.expose();
        let ok = s.len() == 2 * CODE_VERIFIER_ENTROPY_BYTES
            && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        ok.then_some(Self { value })
    }
}

/// `Rng` から `code_verifier` を作る（`HOST-2`）。失敗したら何も作らず `Err`。
pub(crate) fn generate_code_verifier(rng: &dyn Rng) -> Result<CodeVerifier, RngError> {
    Ok(CodeVerifier {
        value: random_hex(rng, CODE_VERIFIER_ENTROPY_BYTES)?,
    })
}

/// `code_challenge_method`。S256 だけで、`plain` の列挙子を置かない（`PLG-6`・`PLG-43`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChallengeMethod {
    /// `BASE64URL(SHA-256(code_verifier))`。
    S256,
}

impl ChallengeMethod {
    /// 認可の要求に載せる値。
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::S256 => "S256",
        }
    }
}

/// S256 の `code_challenge`。公開して送る値で秘密値ではない。
#[derive(Debug, Clone)]
pub(crate) struct CodeChallenge {
    value: String,
}

impl CodeChallenge {
    /// パディングなしの base64url（43 文字）。
    pub(crate) fn as_str(&self) -> &str {
        &self.value
    }

    /// 方式。常に S256。
    pub(crate) const fn method(&self) -> ChallengeMethod {
        ChallengeMethod::S256
    }
}

/// `code_verifier` の ASCII のバイト列を口の SHA-256 にかけ、パディングなしの base64url にする。方式は S256 固定。
pub(crate) fn code_challenge(verifier: &CodeVerifier, digest: &dyn Sha256Port) -> CodeChallenge {
    CodeChallenge {
        value: base64url::encode(&digest.digest(verifier.expose().as_bytes())),
    }
}

/// 方式が PKCE を扱えない（開始しない）。理由は 1 種類で、値を持たない。
#[derive(Debug, Clone, Copy)]
pub(crate) struct PkceMethodUnsupported;

/// 方式から PKCE の扱いを決める。OIDC・OAuth は必須（`Ok`）、SAML は開始しない。
///
/// 記述子の自己申告だけで必須の検査を省かない（`PLG-43`）。接続の方式との照合は `TASK-743` が受ける。
/// 方式が増えるとワイルドカードなしの match がコンパイルで落ちる。
pub(crate) const fn pkce_for_method(
    method: ExternalAuthMethod,
) -> Result<(), PkceMethodUnsupported> {
    match method {
        ExternalAuthMethod::Oidc | ExternalAuthMethod::OAuth => Ok(()),
        ExternalAuthMethod::Saml => Err(PkceMethodUnsupported),
    }
}

/// 認可の要求の PKCE の拒否の内部の分類。外向きの形は分類によらず同じ（`THRT-25`・`PLG-32` の考え方）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PkceRejectReason {
    ChallengeMissing,
    ChallengeDuplicated,
    ChallengeMismatch,
    MethodMissing,
    MethodDuplicated,
    MethodNotS256,
}

/// 認可の要求の PKCE の拒否。`Display`・`Debug` は分類によらず固定で、受け取った値を含めない。`PartialEq` は実装しない。
#[derive(Clone, Copy)]
pub(crate) struct PkceRequestRejected {
    reason: PkceRejectReason,
}

impl PkceRequestRejected {
    pub(crate) fn reason(&self) -> PkceRejectReason {
        self.reason
    }
}

impl fmt::Display for PkceRequestRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("authorization request rejected")
    }
}

impl fmt::Debug for PkceRequestRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PkceRequestRejected")
    }
}

impl std::error::Error for PkceRequestRejected {}

fn only_one<'a>(
    params: &[(&'a str, &'a str)],
    name: &str,
    missing: PkceRejectReason,
    dup: PkceRejectReason,
) -> Result<&'a str, PkceRequestRejected> {
    let mut it = params.iter().filter(|(k, _)| *k == name);
    let first = it.next().ok_or(PkceRequestRejected { reason: missing })?;
    if it.next().is_some() {
        return Err(PkceRequestRejected { reason: dup });
    }
    Ok(first.1)
}

/// Plugin が IdP へ送る認可の要求の引数（デコード済みの名前と値の組）が、期待の `code_challenge` と S256 を
/// それぞれちょうど 1 つ、バイト列で完全一致して持つときだけ `Ok`（`PLG-6`）。欠け・重複・`plain`・別の値は拒否する。
/// 接続・設定・方式で緩める引数は無い（`PLG-43`）。
pub(crate) fn check_authorization_pkce(
    params: &[(&str, &str)],
    expected: &CodeChallenge,
) -> Result<(), PkceRequestRejected> {
    let challenge = only_one(
        params,
        "code_challenge",
        PkceRejectReason::ChallengeMissing,
        PkceRejectReason::ChallengeDuplicated,
    )?;
    let method = only_one(
        params,
        "code_challenge_method",
        PkceRejectReason::MethodMissing,
        PkceRejectReason::MethodDuplicated,
    )?;
    if method.as_bytes() != ChallengeMethod::S256.as_str().as_bytes() {
        return Err(PkceRequestRejected {
            reason: PkceRejectReason::MethodNotS256,
        });
    }
    if challenge.as_bytes() != expected.as_str().as_bytes() {
        return Err(PkceRequestRejected {
            reason: PkceRejectReason::ChallengeMismatch,
        });
    }
    Ok(())
}
