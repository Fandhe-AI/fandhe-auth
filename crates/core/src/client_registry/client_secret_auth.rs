//! `client_secret_basic` の登録を持つクライアントの認証（`OCL-18`・`HOST-26`・`SECR-8`。TASK-305 2/6）。
//!
//! 照合の計算は口 [`ClientSecretVerifyPort`] に頼み、core は argon2 に依存せず、秘密値を取り出さない。
//! 受けるのは復号済みの `client_id` と secret で、`Authorization` ヘッダは扱わない。本番の呼び出し元は無い。
//! 名前はすべて仮称。形と残る差は `docs/records/` の `TASK-305` の記録。

use fandhe_auth_secret::SecretString;

use super::client_secret::uses_client_secret;
use super::{ClientRegistration, LoadedRegistrations};
use crate::attempt_gate::{AttemptDecision, AttemptGate, AttemptKind};

/// 照合の答え。`Default`・`From<bool>` は持たない（通る側に倒れる暗黙の道を作らない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientSecretVerdict {
    /// 一致した。
    Match,
    /// 一致しない。
    Mismatch,
    /// 計算できない。
    Unavailable,
}

/// argon2id の照合の口。既定の実装は置かない（`HOST-23`）。
///
/// 実装が守ること:
/// - `stored`（PHC 文字列）の方式と強さで argon2id を計算して定数時間で比べる。暗号は監査済みの crate に任せる（`DPOL-47`・`LIB-21`）。
/// - 形が読めない・資源が足りないなど計算できないときは `Unavailable`。`Match` にも panic にもしない。
/// - 空や長すぎる `presented` は一致にしない。早く返して時間差を作らず、答えを使い回さない。
/// - 値もハッシュもログに出さない（`SECR-23`）。
pub(crate) trait ClientSecretVerifyPort: Send + Sync {
    /// 提示された secret が保存のハッシュに一致するかを返す。
    fn verify_client_secret(
        &self,
        stored: &SecretString,
        presented: &SecretString,
    ) -> ClientSecretVerdict;
}

/// 認証を通ったクライアント。[`authenticate_client_secret_basic`] だけが作る。
pub(crate) struct AuthenticatedClient<'r> {
    registration: &'r ClientRegistration,
}

impl<'r> AuthenticatedClient<'r> {
    /// 認証を通ったクライアントの登録。
    pub(crate) fn registration(&self) -> &'r ClientRegistration {
        self.registration
    }
}

impl std::fmt::Debug for AuthenticatedClient<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthenticatedClient(..)")
    }
}

/// 認証の失敗。外へ返す失敗はこの 1 種類で、理由も値も持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ClientAuthRejected;

/// `client_id` と secret でクライアントを認証する。
///
/// - 最初に前段の口へ 1 回だけ問い、拒否なら登録の検索も照合もしない（`HOST-26`）。
/// - 自社 RP（`first_party_rp` が真）の登録は secret で認証しない（`OCL-29`）。secret を使わない登録と同じに扱う。
/// - 未登録の `client_id` と secret を使わない登録でも、別の登録のハッシュで照合を 1 回呼び、答えは捨てる。
/// - secret で認証できる登録が 1 件も無ければ照合を呼ばない。
/// - 戻り値: secret で認証できる登録で照合が `Match` のときだけ `Ok`。
pub(crate) async fn authenticate_client_secret_basic<'r, G: AttemptGate + ?Sized>(
    gate: &G,
    port: &dyn ClientSecretVerifyPort,
    registrations: &'r LoadedRegistrations,
    client_id: &str,
    presented: &SecretString,
) -> Result<AuthenticatedClient<'r>, ClientAuthRejected> {
    match gate.admit(AttemptKind::ClientAuthentication, None).await {
        AttemptDecision::Allow => {}
        AttemptDecision::Deny => return Err(ClientAuthRejected),
    }
    let (target, stored) =
        verification_input(registrations, client_id).ok_or(ClientAuthRejected)?;
    match (target, port.verify_client_secret(stored, presented)) {
        (Some(registration), ClientSecretVerdict::Match) => {
            Ok(AuthenticatedClient { registration })
        }
        (Some(_), ClientSecretVerdict::Mismatch | ClientSecretVerdict::Unavailable)
        | (
            None,
            ClientSecretVerdict::Match
            | ClientSecretVerdict::Mismatch
            | ClientSecretVerdict::Unavailable,
        ) => Err(ClientAuthRejected),
    }
}

/// 照合の対象と、口に渡すハッシュ。
///
/// 対象が無いときのハッシュは別の登録のもので、対象を `None` にして組で返す
/// （登録とハッシュを別々に決めると、他のクライアントの secret で通りうる）。
fn verification_input<'r>(
    registrations: &'r LoadedRegistrations,
    client_id: &str,
) -> Option<(Option<&'r ClientRegistration>, &'r SecretString)> {
    fn with_hash(r: &ClientRegistration) -> Option<(&ClientRegistration, &SecretString)> {
        // 読み込みは自社 RP の secret の登録を受理するので、ここで除く（`OCL-29`。読み込み側は #3047）。
        if r.first_party_rp() || !uses_client_secret(r) {
            return None;
        }
        r.client_secret_hash().map(|hash| (r, hash))
    }
    match registrations.get(client_id).and_then(with_hash) {
        Some((registration, hash)) => Some((Some(registration), hash)),
        None => registrations
            .iter()
            .find_map(with_hash)
            .map(|(_, hash)| (None, hash)),
    }
}

#[cfg(test)]
mod exchange_tests;
#[cfg(test)]
mod tests;
