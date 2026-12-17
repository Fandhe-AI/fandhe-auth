//! 4 つの口を受ける検証の段（AGCR-56。名前は仮称・提案で、人の確認待ち）。
//!
//! 役割: D7 を通った [`SignedProof`] に、D8・D9・D11・D12・D13 と、nonce の鍵の取得、D14 の記録を、4 つの口
//! （`Clock`・`ReplayStore`・`NonceKeyProvider`・`PublicUrlResolver`）経由で順に掛ける。口は 4 つとも必須で、
//! 既定の実装・省略できる形を置かない（HOST-23）。依存を渡さずに呼ぶ経路は型で 0 件にする（AGCR-56）。
//! 作らないもの: D1〜D6 の接続（TASK-431・AGCR-29 の人の確認待ち）、nonce の検証（TASK-429）、長さの上限の結線（値は `limits` が宣言済み）、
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
use super::nonce_key::{NonceKeyError, NonceKeyProvider};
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
    pub(crate) site: ProofSite<'a>,
}

impl fmt::Debug for ProofRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProofRequest(..)")
    }
}

/// 拒否の理由。入力の値を運ばない（AGCR-27・SECR-23）。対外の種類への写しは TASK-430。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PortCheckError {
    /// 既存の検査（D8・D9・D11〜D13）の拒否。
    Proof(DpopError),
    /// nonce の鍵が取れない（欠け・使えない）。安全側に拒否する。
    NonceKeyUnavailable,
    /// `jti` が使用済み、または保存の失敗・成否不明。再試行しない（AGCR-23）。
    ReplayRefused,
}

impl fmt::Debug for PortCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PortCheckError(..)")
    }
}

/// 今ある検査と 4 つの口を通ったこと。受理ではない（D1・D2・nonce・設定の検査は通していない）。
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
    nonce_key: N,
    public_url: P,
}

impl<C, R, N, P> DpopPorts<C, R, N, P>
where
    C: Clock,
    R: ReplayStore,
    N: NonceKeyProvider,
    P: PublicUrlResolver,
{
    pub(crate) fn new(clock: C, replay: R, nonce_key: N, public_url: P) -> Self {
        Self {
            clock,
            replay,
            nonce_key,
            public_url,
        }
    }

    /// D8 → D9 → D11 → （資源のみ）D12・D13 → nonce の鍵の取得 → D14 の記録の順に掛ける。
    ///
    /// - 入力は D7 を通った `signed` だけ（AGCR-17）。時計は 1 回だけ読む（AUDB-16）。
    /// - D14 の記録は最後で、他の検査で落ちる proof の `jti` を消費しない。どの口の失敗も拒否で、再試行しない。
    /// - `limits` は窓と保持の関係を検査済みの組で、検査していない組は渡せない（AGCR-56 の (b)・AGCR-26）。既定値を持たない。
    pub(crate) fn check_with_ports<'a>(
        &'a self,
        signed: &SignedProof,
        request: &ProofRequest<'_>,
        limits: DpopLimits,
        sha: &dyn Sha256Port,
    ) -> impl Future<Output = Result<PortsChecked, PortCheckError>> + Send + use<'a, C, R, N, P> + 'a
    {
        let sync_part = self.sync_checks(signed, request, limits, sha);
        let nonce_key = &self.nonce_key;
        async move {
            let record = sync_part?;
            // 鍵はどちらの場所でも取り、取れなければ拒否する。
            // TODO(TASK-429): nonce の検証をここ（D14 の前）に入れる。鍵は出力しない（SECR-11）。
            match nonce_key.current_key().await {
                Ok(_key) => {}
                Err(NonceKeyError::Missing | NonceKeyError::Unavailable) => {
                    return Err(PortCheckError::NonceKeyUnavailable);
                }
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
    ) -> Result<impl Future<Output = JtiUse> + Send + use<'a, C, R, N, P> + 'a, PortCheckError>
    {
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
        Ok(record_proof_jti(signed, sha, &self.replay, now_ms))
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
