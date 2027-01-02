//! 4 つの口を受ける検証の段（AGCR-56。名前は仮称・提案で、人の確認待ち）。
//!
//! 役割: D7 を通った [`SignedProof`] に、D8〜D13 と D14 の記録を、4 つの口
//! （`Clock`・`ReplayStore`・`NonceMacPort`・`PublicUrlResolver`）経由で順に掛ける。口は 4 つとも必須で、
//! 既定の実装・省略できる形を置かない（HOST-23）。依存を渡さずに呼ぶ経路は型で 0 件にする（AGCR-56）。
//! D10（proof の `nonce`。AGCR-25）は今はトークンエンドポイントにだけ掛ける。開始の要求は未結線（#1304）、資源は要否が人の判断待ち。
//! 作らないもの: D1〜D6 の接続（TASK-431・AGCR-29 の人の確認待ち）、長さの上限の結線（値は `limits` が宣言済み）、
//! 対外の種類への写し（TASK-430）。成功は受理ではなく、受理を返す経路は 0 件のまま（ACPT-7）。

use core::fmt;
use std::future::Future;

use fandhe_auth_secret::SecretString;

use super::DpopError;
use super::ath::check_ath;
use super::cnf::check_cnf_jkt;
use super::htu::check_htu;
use super::iat::check_iat;
use super::limits::DpopLimits;
use super::method::check_htm;
use super::nonce::{IssuedDpopNonce, NonceError, NonceRequest};
use super::nonce_mac::NonceMacPort;
use super::public_url::{PublicUrlResolver, RequestPath};
use super::replay::{JtiUse, ReplayStore, record_proof_jti};
use super::signature::SignedProof;
use super::thumbprint::Sha256Port;
use crate::ports::Clock;

/// proof が提示された場所。検査を飛ばす値は持たない（DPOL-30〜DPOL-32）。
pub(crate) enum ProofSite<'a> {
    /// トークンエンドポイント。`ath`・`cnf.jkt` は見ない。
    TokenEndpoint,
    /// 下流（資源）。`ath`・`cnf.jkt` を必ず見る（AGCR-21・AGCR-22）。
    Resource {
        access_token: &'a SecretString,
        cnf_jkt: Option<&'a str>,
    },
}

impl fmt::Debug for ProofSite<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProofSite(..)")
    }
}

/// 1 つの要求の文脈。
pub(crate) struct ProofRequest<'a> {
    pub(crate) method: &'a str,
    pub(crate) path: &'a RequestPath,
    /// 検証済みの登録の `client_id`。proof から取った値は渡さない（nonce の入力。AGCR-25）。
    pub(crate) client_id: &'a str,
    pub(crate) site: ProofSite<'a>,
}

impl fmt::Debug for ProofRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProofRequest(..)")
    }
}

/// 拒否の理由。入力の値を運ばない（AGCR-27・SECR-23）。対外の種類への写しは TASK-430。
pub(crate) enum PortCheckError {
    /// 既存の検査（D8・D9・D11〜D13）の拒否。
    Proof(DpopError),
    /// D10 の拒否（`nonce` が無い・合わない）。次に使う nonce を必ず組で持つ（RFC 9449 §8）。
    UseDpopNonce(IssuedDpopNonce),
    /// nonce を計算できない（口の失敗・不正な `client_id`）。安全側に拒否する。
    NonceUnavailable,
    /// `jti` が使用済み、または保存の失敗・成否不明。再試行しない（AGCR-23）。
    ReplayRefused,
}

impl PortCheckError {
    /// 属する検査の拒否。対外の種類が未決の 2 つ（nonce の計算不能・記録の拒否）は `None`。
    ///
    /// `UseDpopNonce` の次の nonce はここで落ちる。応答を作る側は、先に `UseDpopNonce(next)` を取り出し、
    /// `DPoP-Nonce` を 1 つ載せ、400 で返し、応答をキャッシュさせない（RFC 9449 §8。結線は後の段）。
    pub(crate) fn dpop_error(&self) -> Option<DpopError> {
        match self {
            PortCheckError::Proof(e) => Some(*e),
            PortCheckError::UseDpopNonce(_) => Some(DpopError::Nonce),
            PortCheckError::NonceUnavailable | PortCheckError::ReplayRefused => None,
        }
    }
}

impl fmt::Debug for PortCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PortCheckError(..)")
    }
}

/// 今ある検査と 4 つの口を通ったこと。受理ではない（D1・D2・設定の検査は通していない。資源では nonce も見ていない）。
#[must_use]
pub(crate) struct PortsChecked(());

impl fmt::Debug for PortsChecked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PortsChecked(..)")
    }
}

/// 4 つの口の束。作れるのは [`DpopPorts::new`] だけで、4 つとも必須（AGCR-56・HOST-21）。
pub(crate) struct DpopPorts<C, R, N, P> {
    clock: C,
    replay: R,
    nonce_mac: N,
    public_url: P,
}

impl<C, R, N, P> DpopPorts<C, R, N, P>
where
    C: Clock,
    R: ReplayStore,
    N: NonceMacPort,
    P: PublicUrlResolver,
{
    pub(crate) fn new(clock: C, replay: R, nonce_mac: N, public_url: P) -> Self {
        Self {
            clock,
            replay,
            nonce_mac,
            public_url,
        }
    }

    /// D8 → D9 → D11 → （資源のみ）D12・D13 → D10 → D14 の記録の順に掛ける。
    ///
    /// - 入力は D7 を通った `signed` だけ（AGCR-17）。時計は 1 回だけ読む（AUDB-16）。
    /// - D10 はトークンエンドポイントだけ。資源では nonce を作れることだけを確かめる。
    /// - D14 の記録は最後で、他の検査で落ちる proof の `jti` を消費しない。どの口の失敗も拒否で、再試行しない。
    /// - `limits` は窓と保持の関係を検査済みの組で、検査していない組は渡せない（AGCR-56 の (b)・AGCR-26）。既定値を持たない。
    pub(crate) fn check_with_ports<'a>(
        &'a self,
        signed: &'a SignedProof,
        request: &ProofRequest<'_>,
        limits: DpopLimits,
        sha: &dyn Sha256Port,
    ) -> impl Future<Output = Result<PortsChecked, PortCheckError>> + Send + use<'a, C, R, N, P> + 'a
    {
        let sync_part = self.sync_checks(signed, request, limits, sha);
        let nonce_mac = &self.nonce_mac;
        // 場所を足したときに素通りしないよう、`_` の腕を置かない。
        let nonce_required = match request.site {
            ProofSite::TokenEndpoint => true,
            ProofSite::Resource { .. } => false,
        };
        let presented = signed.claims().nonce();
        async move {
            let (nonce, record) = sync_part?;
            if nonce_required {
                // D10: 口が計算できなければ、次の nonce を返さずに拒否する。
                let matched = match presented {
                    None => false,
                    Some(value) => match nonce.verify_nonce(nonce_mac, value.expose()).await {
                        Ok(()) => true,
                        Err(NonceError::Mismatch) => false,
                        Err(NonceError::InvalidInput | NonceError::Unavailable) => {
                            return Err(PortCheckError::NonceUnavailable);
                        }
                    },
                };
                if !matched {
                    let next = nonce
                        .issue(nonce_mac)
                        .await
                        .map_err(|_| PortCheckError::NonceUnavailable)?;
                    return Err(PortCheckError::UseDpopNonce(next));
                }
            } else if nonce.issue(nonce_mac).await.is_err() {
                return Err(PortCheckError::NonceUnavailable);
            }
            match record.await {
                JtiUse::Fresh => Ok(PortsChecked(())),
                JtiUse::Refused => Err(PortCheckError::ReplayRefused),
            }
        }
    }

    /// 同期の検査と、記録の future の組み立て（`jti` はまだ消費しない）。`sha` が `Sync` でないため await の前に済ませる。
    fn sync_checks<'a>(
        &'a self,
        signed: &SignedProof,
        request: &ProofRequest<'_>,
        limits: DpopLimits,
        sha: &dyn Sha256Port,
    ) -> Result<
        (
            NonceRequest,
            impl Future<Output = JtiUse> + Send + use<'a, C, R, N, P> + 'a,
        ),
        PortCheckError,
    > {
        let now_ms = self.clock.now();
        check_htm(signed, request.method)?;
        let trusted = self
            .public_url
            .resolve(request.path)
            .map_err(|_| PortCheckError::Proof(DpopError::Htu))?;
        check_htu(signed, trusted.as_str())?;
        check_iat(signed, now_ms, limits.window())?;
        if let ProofSite::Resource {
            access_token,
            cnf_jkt,
        } = &request.site
        {
            check_ath(signed, access_token, sha)?;
            check_cnf_jkt(signed, *cnf_jkt, sha)?;
        }
        let nonce = NonceRequest::new(request.client_id, now_ms, limits.nonce_step())
            .map_err(|_| PortCheckError::NonceUnavailable)?;
        Ok((nonce, record_proof_jti(signed, sha, &self.replay, now_ms)))
    }
}

impl From<DpopError> for PortCheckError {
    fn from(e: DpopError) -> Self {
        PortCheckError::Proof(e)
    }
}

impl<C, R, N, P> fmt::Debug for DpopPorts<C, R, N, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DpopPorts(..)")
    }
}
