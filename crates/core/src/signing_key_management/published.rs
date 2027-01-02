//! 公開鍵の集合（JWKS の中身）の組み立て。文書の形と配信は持たない（`TASK-356`）。
//!
//! 外へ見せるのは `kid`・方式・公開鍵だけで、鍵の参照と秘密の成分は型に無い（`SIGN-18`・`SECR-5`）。

use crate::db_contract::SigningKeyId;
use crate::signing_alg::SigningAlg;

use super::lifecycle::SigningKeyRing;
use super::public_key::SigningPublicKey;

/// 公開する 1 本の鍵。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PublishedKey {
    kid: SigningKeyId,
    public_key: SigningPublicKey,
}

impl PublishedKey {
    pub(crate) fn kid(&self) -> &SigningKeyId {
        &self.kid
    }

    pub(crate) fn alg(&self) -> SigningAlg {
        self.public_key.alg()
    }

    pub(crate) fn public_key(&self) -> &SigningPublicKey {
        &self.public_key
    }
}

/// 公開する鍵の集合。作れるのは [`PublishedKeySet::from_ring`] だけ。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PublishedKeySet(Vec<PublishedKey>);

impl PublishedKeySet {
    /// 退役していない鍵を載せる（`SIGN-29`）。
    pub(crate) fn from_ring(ring: &SigningKeyRing) -> Self {
        let mut keys: Vec<_> = ring
            .entries()
            .iter()
            .filter(|e| e.phase().is_published())
            .map(|e| PublishedKey {
                kid: e.key().kid().clone(),
                public_key: e.public_key().clone(),
            })
            .collect();
        // 保存先の返す順で結果が変わらないようにそろえる。新旧は表さない（SIGN-26）。
        keys.sort_by(|a, b| a.kid.as_str().cmp(b.kid.as_str()));
        Self(keys)
    }

    pub(crate) fn keys(&self) -> &[PublishedKey] {
        &self.0
    }
}
