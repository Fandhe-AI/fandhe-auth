//! 拒否の対外の種類への対応付け（AGCR-18）。名前は仮称で、人の確認待ち。
//!
//! 開始の要求（デバイスコードの開始）の対応付けは案で、人の判定待ち（ACPT-7）。PoC-9 の `N5-REPLAY-START` と `/token` の類推。
//! 本体の判定が返すのは種類まで。`/token` の `error` 値 `invalid_dpop_proof` や下流の 401 の出力の実行は組込み先で、
//! ここは HTTP の応答を作らない。`error` の値は応答の説明の固定の語（TASK-430）とは別物である。

use super::DpopError;

/// proof が提示された場所。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProofPlace {
    /// 開始の要求（`/device_authorization`。AGCR-8）。
    StartRequest,
    /// トークンエンドポイント。
    TokenEndpoint,
    /// 下流（資源）。
    Resource,
}

/// 本体の判定が返す対外の種類。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DpopRejection {
    /// `/token` の `error` が `invalid_dpop_proof`。
    InvalidDpopProof,
    /// 下流の 401。
    Unauthorized,
}

impl DpopRejection {
    /// `/token` の `error` の値。下流の 401 には無い。
    #[must_use]
    pub(crate) const fn oauth_error(self) -> Option<&'static str> {
        match self {
            DpopRejection::InvalidDpopProof => Some("invalid_dpop_proof"),
            DpopRejection::Unauthorized => None,
        }
    }
}

impl DpopError {
    /// 提示された場所での対外の種類。網羅の match で、検査を足すときに対応付けを決めさせる。
    #[must_use]
    pub(crate) const fn rejection_at(self, place: ProofPlace) -> DpopRejection {
        match self {
            DpopError::HeaderCount
            | DpopError::MalformedJwt
            | DpopError::RequiredClaims
            | DpopError::Typ
            | DpopError::Alg
            | DpopError::Jwk
            | DpopError::Signature
            | DpopError::Htm
            | DpopError::Htu
            | DpopError::Iat
            | DpopError::Ath
            // D12・D13 は下流の資源でだけ呼ぶ想定。`/token`・開始の要求の腕は網羅のため。
            | DpopError::CnfJkt
            | DpopError::Jti => match place {
                ProofPlace::StartRequest | ProofPlace::TokenEndpoint => DpopRejection::InvalidDpopProof,
                ProofPlace::Resource => DpopRejection::Unauthorized,
            },
        }
    }
}
