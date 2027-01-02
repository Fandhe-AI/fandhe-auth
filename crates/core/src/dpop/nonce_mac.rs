//! nonce の HMAC の計算を頼む口（AGCR-56・AGCR-25。名前は仮称・提案で、人の確認待ち）。
//!
//! 役割: DPoP の nonce の HMAC-SHA-256 の計算を組込み先に頼む口の契約を置く。鍵の材料は本体に入れない。
//! `SecretProvider`・`HostDeps` には足さず、鍵の材料の口の範囲（G6。TASK-722）を決めたことにならない。
//! 境界: 鍵は SECR-9 の保管先にあり、保管・配布・回転は組込み先が持つ。既定の実装は置かない（HOST-23）。
//! 口の契約テスト（鍵なしの計算と、ほかの用途の鍵との兼用の検知を含む）は `port_contract_tests` が持つ。
//! nonce の組み立てと検証は `nonce`。この口があることは AGCR-25・AGCR-56 を満たしたことを意味しない（ACPT-7）。

use core::fmt;
use std::future::Future;

/// 計算の失敗の種別。原因・値は運ばない（HOST-5・SECR-23）。
pub(crate) enum NonceMacError {
    /// 鍵が設定されていない。
    Missing,
    /// 保管先に届かない・期限内に終わらない（HOST-24）。
    Unavailable,
}

impl fmt::Debug for NonceMacError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NonceMacError(..)")
    }
}

/// nonce の HMAC を計算する口。組込み先が実装する。
///
/// - 実装: HMAC-SHA-256。全インスタンスで同じ鍵（AGCR-25）。鍵は AVLB-28 の 3 つの鍵と分ける。
/// - 鍵は認証 DB と同じ保存面（少なくとも DB・バックアップ・復元後の DB。範囲は仮の読み）に置かない（SECR-9・AGCR-25）。
///   仮の読み（利用者の確認待ち。task-509 の記録の 8.4）: KEK で包んだ形でも置かず、AVLB-28 の 3 つのほかの用途（確認コードなど）の鍵とも兼ねない。
/// - 鍵が無い（空の鍵を含む）ときは `Err` を返し、乱数・仮の鍵・鍵なしのハッシュで `Ok` を返さない。
/// - 入力・鍵・出力をログに出さず（SECR-23）、panic しない。
/// - 呼ぶ側: `Err` は拒否に倒し、nonce なしで受理しない。
pub(crate) trait NonceMacPort: Send + Sync {
    /// `input` の HMAC-SHA-256 を返す。
    fn mac_sha256(
        &self,
        input: &[u8],
    ) -> impl Future<Output = Result<[u8; 32], NonceMacError>> + Send;
}
