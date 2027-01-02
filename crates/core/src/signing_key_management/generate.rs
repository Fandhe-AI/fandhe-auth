//! 鍵の生成を外の実装に頼む口と、生成の指示（`SIGN-41`）。
//!
//! core は暗号の計算も秘密の材料も持たず、秘密鍵を返す口は置かない（`SECR-5`・`D-2026-12-19-6` の (3)(a)・`DPOL-47`）。
//! 本番の口の実装と置き場は未決（`LIB-15`・`DPOL-1`）。名前は仮称で、人の確認待ち。

use core::fmt;

use crate::db_contract::NewSigningKey;
use crate::dpop::thumbprint::Sha256Port;
use crate::signing_alg::SigningAlg;

use super::kid::derive_kid;
use super::public_key::SigningPublicKey;

/// 保管先が鍵を指すための不透明な参照。秘密ではないが、ログには出さない。
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct SigningKeyRef(String);

impl SigningKeyRef {
    /// 空なら `None`。
    pub(crate) fn new(reference: String) -> Option<Self> {
        (!reference.is_empty()).then_some(Self(reference))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SigningKeyRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKeyRef(..)")
    }
}

/// ES256 の鍵の生成で口が返すもの。
pub(crate) struct GeneratedEs256Parts {
    /// 非圧縮の点 `0x04‖x‖y`。
    pub(crate) point: [u8; 65],
    pub(crate) key_ref: SigningKeyRef,
}

/// RS256 の鍵の生成で口が返すもの。
pub(crate) struct GeneratedRs256Parts {
    /// big-endian・先頭 0 なし。3072 bit ちょうどの奇数だけを受ける。
    pub(crate) modulus: Vec<u8>,
    /// big-endian・先頭 0 なし。65537 以上 2^256 未満の奇数だけを受ける。
    /// RSA の鍵として正しい組であることは口の実装が保証する。
    pub(crate) exponent: Vec<u8>,
    pub(crate) key_ref: SigningKeyRef,
}

/// 口が応じられなかった。理由の細目を運ばない（`AGCR-27`）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct SigningKeyGeneratePortFailed;

impl fmt::Debug for SigningKeyGeneratePortFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKeyGeneratePortFailed")
    }
}

/// 署名鍵の生成だけを受ける口。既定の実装は置かない（`HOST-23`）。
///
/// 実装の契約（型では縛れない）:
/// - 暗号論的な乱数で、呼ばれるたびに新しい鍵を作る。ES256 は P-256、RS256 は 3072 bit。
/// - 返す公開鍵と参照は同じ鍵のもの。1 本の鍵を 2 つの方式に使わない（`SIGN-4`）。
/// - 秘密の材料を戻り値・誤り・ログに出さない。
/// - 失敗のとき、仮の鍵や前の鍵で `Ok` を返さない。
/// - 秘密鍵は KEK で包んだ形だけを保存する（`SECR-5`）。包む前の値を持つバッファは、使い終えたら消す（`SECR-22`）。
/// - `Ok` は、保存を終え、再起動の後も全インスタンスで参照から引けるようになってから返す（`SIGN-21`・`SIGN-22`）。
/// - 参照は鍵ごとに一意で、別の鍵に使い回さない。ES256 の点は曲線上の点であることを実装が保証する。
pub(crate) trait SigningKeyGeneratePort {
    fn generate_es256(&self) -> Result<GeneratedEs256Parts, SigningKeyGeneratePortFailed>;

    fn generate_rs256(&self) -> Result<GeneratedRs256Parts, SigningKeyGeneratePortFailed>;
}

/// 鍵を生成できなかった。理由の細目を運ばない（`AGCR-27`）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct SigningKeyGenerateFailed;

impl fmt::Debug for SigningKeyGenerateFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKeyGenerateFailed")
    }
}

/// 生成した鍵。欄は非公開で、作れるのは [`generate_signing_key`] の成功だけ。`kid` は持っている公開鍵から導いた値。
pub(crate) struct GeneratedSigningKey {
    registration: NewSigningKey,
    public_key: SigningPublicKey,
    key_ref: SigningKeyRef,
}

impl GeneratedSigningKey {
    /// 登録・切替・発行に渡す `kid` と方式。
    pub(crate) fn registration(&self) -> &NewSigningKey {
        &self.registration
    }

    pub(crate) fn public_key(&self) -> &SigningPublicKey {
        &self.public_key
    }

    pub(crate) fn key_ref(&self) -> &SigningKeyRef {
        &self.key_ref
    }
}

impl fmt::Debug for GeneratedSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GeneratedSigningKey(..)")
    }
}

/// `alg` の鍵を口に作らせ、公開鍵の形を検めて `kid` を振る。
///
/// 口の失敗・壊れた出力・`kid` を導けないときは、どれも [`SigningKeyGenerateFailed`]。再試行はしない。
pub(crate) fn generate_signing_key(
    alg: SigningAlg,
    port: &dyn SigningKeyGeneratePort,
    sha: &dyn Sha256Port,
) -> Result<GeneratedSigningKey, SigningKeyGenerateFailed> {
    let (public_key, key_ref) = match alg {
        SigningAlg::Es256 => {
            let parts = port
                .generate_es256()
                .map_err(|_| SigningKeyGenerateFailed)?;
            let key = SigningPublicKey::es256(parts.point).map_err(|_| SigningKeyGenerateFailed)?;
            (key, parts.key_ref)
        }
        SigningAlg::Rs256 => {
            let parts = port
                .generate_rs256()
                .map_err(|_| SigningKeyGenerateFailed)?;
            let key = SigningPublicKey::rs256(parts.modulus, parts.exponent)
                .map_err(|_| SigningKeyGenerateFailed)?;
            (key, parts.key_ref)
        }
    };
    let kid = derive_kid(&public_key, sha).ok_or(SigningKeyGenerateFailed)?;
    let registration = NewSigningKey::new(kid, public_key.alg());
    Ok(GeneratedSigningKey {
        registration,
        public_key,
        key_ref,
    })
}
