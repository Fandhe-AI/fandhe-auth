//! OIDC の根拠の照合と、照合済みの印（仮称 `EvidenceMatched`。`PLG-43`）。
//!
//! 役割: Plugin の観測値（`VerifiedEvidence`）を、登録の検査を通った接続（`PLG-42`）の値と本体が照らす。
//! 契約:
//! - 期待値は [`ValidConnection`] だけから取る。期待値・検査を省く旗を引数に置かない（`DPOL-30`）。
//! - [`EvidenceMatched`] を作るのは照合の成功だけで、複製できない。
//! - 比較はバイト単位の完全一致（`PLG-9`）。欠けた値同士を一致にしない。
//! - `nonce` は根拠の中の値を [`verify_id_token_nonce`] で照らす（`PLG-43`・`PLG-7`）。別の応答の照合の印は受けない。
//! - 同じプロセスの Plugin が偽の観測値を作ることは防げない（`PLG-22`）。
//!
//! I/O・時刻・乱数・ログは持たない（`DPOL-1`）。OAuth 2.0 と SAML の照合は無く、その根拠は通らない。
//! 状態: 名前は仮称で〔提案〕、人の確認待ち。この module があることは `PLG-43` を満たしたことを意味しない（`ACPT-7`）。

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "no caller yet (#7168); only tests call these")
)]

use core::fmt;

use super::FlowState;
use super::binding::BrowserBindingVerified;
use super::complete_error::{CompleteError, CompleteRejectReason as Reason};
use super::connection_validate::{MethodConfig, ValidConnection};
use super::nonce::{NonceDigestPort, verify_id_token_nonce};
use crate::external_assertion::verified_evidence::VerifiedEvidence;
use crate::external_assertion::{EvidenceKind, ExternalAssertion};

/// 本体の照合が通った印。照合した流れと結果を指す。
pub(crate) struct EvidenceMatched<'a, 'e> {
    flow_state: &'a FlowState,
    assertion: &'e ExternalAssertion,
}

impl<'a, 'e> EvidenceMatched<'a, 'e> {
    /// 照合した流れ。
    pub(crate) fn flow_state(&self) -> &'a FlowState {
        self.flow_state
    }

    /// 照合した結果。
    pub(crate) fn assertion(&self) -> &'e ExternalAssertion {
        self.assertion
    }
}

impl fmt::Debug for EvidenceMatched<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EvidenceMatched")
    }
}

/// OIDC の根拠を接続の値と照らす（`PLG-1`・`PLG-43`・`D-2026-12-17-5` の (3)(a)）。
///
/// - 前提: `connection` は流れが固定した接続のもの。違えば拒否する。
/// - 戻り値: 接続・方式・`nonce`・`alg`・`iss`・`aud`・`azp` が全て合うときだけ印。
/// - エラー: 最初の失敗の分類だけ。どの項目が違ったかと値は運ばない。
pub(crate) fn verify_oidc_evidence<'a, 'e>(
    bound: &BrowserBindingVerified<'a>,
    nonce_port: &dyn NonceDigestPort,
    connection: &ValidConnection,
    assertion: &'e ExternalAssertion,
) -> Result<EvidenceMatched<'a, 'e>, CompleteError> {
    let reject = |reason| Err(CompleteError::new(reason));
    let state = bound.flow_state();
    if state.connection_id() != connection.connection_id()
        || state.plugin_id() != connection.plugin_id()
        || assertion.connection_id() != state.connection_id()
    {
        return reject(Reason::ConnectionMismatch);
    }
    let MethodConfig::Oidc { config, .. } = connection.method_config() else {
        return reject(Reason::MethodConfused);
    };
    if assertion.evidence().kind() != EvidenceKind::Oidc {
        return reject(Reason::MethodConfused);
    }
    let evidence = match assertion.evidence().verified() {
        Some(VerifiedEvidence::Oidc(evidence)) => evidence,
        Some(VerifiedEvidence::OAuth(_) | VerifiedEvidence::Saml(_)) => {
            return reject(Reason::MethodConfused);
        }
        None => return reject(Reason::EvidenceMissing),
    };
    let nonce = verify_id_token_nonce(bound, evidence.nonce(), nonce_port)?;
    // 接続の側の値が無い場合も拒否する（`None` 同士を一致にしない）。
    let (Some(alg), Some(issuer), Some(client_id)) = (
        config.id_token_signing_alg.as_deref(),
        config.issuer.as_deref(),
        config.client_id.as_deref(),
    ) else {
        return reject(Reason::EvidenceMismatch);
    };
    match evidence.alg() {
        None => return reject(Reason::EvidenceMissing),
        Some(observed) if observed != alg => return reject(Reason::EvidenceMismatch),
        Some(_) => {}
    }
    // 外部 Identity の鍵は `assertion` の issuer を使うので、根拠の `iss` と両方を照らす。
    match evidence.iss() {
        None => return reject(Reason::EvidenceMissing),
        Some(observed) if observed != issuer || assertion.issuer().as_str() != issuer => {
            return reject(Reason::EvidenceMismatch);
        }
        Some(_) => {}
    }
    let aud = evidence.aud();
    if aud.is_empty() {
        return reject(Reason::EvidenceMissing);
    }
    if !aud.iter().any(|entry| entry == client_id) {
        return reject(Reason::EvidenceMismatch);
    }
    // `azp` が無いのは `aud` が 1 要素のときだけ通す（重複も数える）。
    let azp_accepted = match evidence.azp() {
        Some(azp) => azp == client_id,
        None => aud.len() == 1,
    };
    if !azp_accepted {
        return reject(Reason::EvidenceMismatch);
    }
    Ok(EvidenceMatched {
        flow_state: nonce.flow_state(),
        assertion,
    })
}
