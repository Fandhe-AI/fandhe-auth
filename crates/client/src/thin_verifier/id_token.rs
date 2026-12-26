//! ID トークンの検証部（`OCL-54`・`OCL-55`・`OCL-59`）。薄い検証部の段と JWKS の取り直しをつなぐ。
//! 解析・署名・時計は口で受け、本番の実装はまだ無い。名前は仮称で、満たしたとは言わない（`ACPT-7`）。

use std::fmt;
use std::future::Future;
use std::time::Instant;

use super::jwks_refresh::JwksKeys;
use super::{
    AcceptedClaims, AllowedAlg, ExpectedAudience, ExpectedIssuer, IatFutureTolerance,
    JwsDecodePort, PolicyKind, PolicyRejected, PresentedToken, Rejection, ThinJwsVerifyPort,
    VerifierPolicy, check_claims, check_header, check_shape, verify_signature,
};
use crate::authorization_start::IdTokenVerifyPort;

/// 検証に使う時計。既定の実装は置かない（`HOST-23`）。
pub(crate) trait VerificationClock {
    /// 単調な時刻。JWKS の取り直しに渡す時計と同じものにする（`max_stale` の判定に使う）。
    fn instant(&self) -> Instant;
    /// UNIX 秒。分からなければ `None`（検証は拒否になる）。
    fn unix_seconds(&self) -> Option<i64>;
}

/// 検証部が使う口の組。
pub(crate) struct IdTokenPorts {
    pub(crate) decoder: Box<dyn JwsDecodePort + Send + Sync>,
    pub(crate) signature: Box<dyn ThinJwsVerifyPort + Send + Sync>,
    pub(crate) clock: Box<dyn VerificationClock + Send + Sync>,
}

/// 1 つの発行者・クライアント・署名方式に固定した ID トークンの検証部。
pub(crate) struct IdTokenVerifier {
    policy: VerifierPolicy,
    keys: JwksKeys,
    ports: IdTokenPorts,
}

impl IdTokenVerifier {
    /// - 前提: `keys` は `issuer` の JWKS から作ったもの（型では確かめられない）
    /// - `registered`: 登録の署名方式の 1 つ（`SIGN-5`）。署名の口の方式と一致しなければ作らない
    /// - `max_token_len`: バイト長の上限。値は呼び出し側が決める
    /// - `iat_future_tolerance`: 必須。発行側の T_skew を長くしたら、この値もそれ以上にする
    pub(crate) fn new(
        issuer: ExpectedIssuer,
        client_id: &str,
        registered: AllowedAlg,
        max_token_len: usize,
        iat_future_tolerance: IatFutureTolerance,
        keys: JwksKeys,
        ports: IdTokenPorts,
    ) -> Result<Self, PolicyRejected> {
        let policy = VerifierPolicy::new(
            issuer,
            ExpectedAudience::new(client_id)?,
            PolicyKind::Id(iat_future_tolerance),
            vec![registered],
            max_token_len,
        )?;
        if ports.signature.alg() != registered {
            return Err(PolicyRejected::SignaturePortAlgMismatch);
        }
        Ok(Self {
            policy,
            keys,
            ports,
        })
    }

    fn verify(
        &self,
        id_token: PresentedToken,
        issuer: &ExpectedIssuer,
        client_id: &str,
    ) -> Result<AcceptedClaims, Rejection> {
        // 別の発行者の鍵で検証しないよう、作成時と違う期待値は口を呼ぶ前に拒む。
        if *issuer != self.policy.issuer {
            return Err(Rejection::IssMismatch);
        }
        if client_id != self.policy.audience.0 {
            return Err(Rejection::AudMismatch);
        }
        let jws = check_shape(&self.policy, id_token)?.decode(&*self.ports.decoder)?;
        let header = check_header(&self.policy, jws)?;
        // 集合は保持しない（`max_stale` の拒否は `snapshot` の中だけで効く）。
        let snapshot = self.keys.snapshot(self.ports.clock.instant());
        let selected = self.keys.select(header, &snapshot)?;
        let accepted = verify_signature(selected, &*self.ports.signature)?;
        let now = self.ports.clock.unix_seconds().ok_or(Rejection::Expired)?;
        check_claims(accepted, now)
    }
}

impl IdTokenVerifyPort for IdTokenVerifier {
    fn verify_id_token(
        &self,
        id_token: PresentedToken,
        issuer: &ExpectedIssuer,
        client_id: &str,
    ) -> impl Future<Output = Result<AcceptedClaims, Rejection>> + Send {
        std::future::ready(self.verify(id_token, issuer, client_id))
    }
}

impl fmt::Debug for IdTokenVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdTokenVerifier(<redacted>)")
    }
}
