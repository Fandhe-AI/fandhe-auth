//! 署名鍵の状態遷移（事前公開 → 切替 → 猶予 → 退役。`SIGN-29`）の純粋な判定。
//!
//! 時刻は引数で受ける（`DPOL-3`。`Clock::now` と同じ UTC Unix ミリ秒）。保存はしない。
//! 保存の契約 `SigningKeyStore` の「退役」は切替と同時の [`SigningKeyPhase::Superseded`] にあたり、
//! `SIGN-29` の退役（公開の集合から外す）は [`SigningKeyPhase::Retired`] にあたる。
//!
//! 保存値から状態を組み立てる口は置かない（順序の検査を飛ばせるため。`HOST-23`）。
//! 複数インスタンスの同時の切替はここでは防げない。DB の条件と契約で守る（`AUDB-24`）が、
//! 待機の鍵を昇格する操作は契約にまだ無い（`AUDB-46`。TODO(TASK-607)）。

use core::fmt;

use crate::db_contract::{NewSigningKey, SigningKeyId};
use crate::signing_alg::SigningAlg;

use super::generate::GeneratedSigningKey;

/// 鍵の状態。公開するのは `Standby`・`Active`・`Superseded`、署名に使うのは `Active` だけ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SigningKeyPhase {
    /// 事前公開。
    Standby,
    /// 有効。
    Active,
    /// 切替済みで猶予中。
    Superseded,
    /// 退役。終端。
    Retired,
}

/// 理由の細目を運ばない（`AGCR-27`）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct SigningKeyTransitionRejected;

impl fmt::Debug for SigningKeyTransitionRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKeyTransitionRejected")
    }
}

/// 1 本の鍵の状態。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SigningKeyEntry {
    key: NewSigningKey,
    phase: SigningKeyPhase,
    since_ms: i64,
}

impl SigningKeyEntry {
    pub(crate) fn key(&self) -> &NewSigningKey {
        &self.key
    }

    pub(crate) fn phase(&self) -> SigningKeyPhase {
        self.phase
    }

    /// 今の状態になった時刻。
    pub(crate) fn since_ms(&self) -> i64 {
        self.since_ms
    }

    /// 状態を `from` から `to` へ進める。状態が違うか、時刻が起点より後でなければ拒否する
    /// （公開と同時刻の切替と、時計の巻き戻りを通さない）。
    fn advance(
        &self,
        from: SigningKeyPhase,
        to: SigningKeyPhase,
        now_ms: i64,
    ) -> Result<Self, SigningKeyTransitionRejected> {
        // TODO(TASK-361): 事前公開の期間が経ったかは見ていない（SIGN-30）。
        if self.phase != from || now_ms <= self.since_ms {
            return Err(SigningKeyTransitionRejected);
        }
        Ok(Self {
            key: self.key.clone(),
            phase: to,
            since_ms: now_ms,
        })
    }
}

/// 全方式の鍵の集まり。退役した鍵も残し、`kid` を再び使わせない（`SIGN-23`）。
///
/// 操作は次の集まりを返し、拒否しても元は変わらない。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SigningKeyRing {
    entries: Vec<SigningKeyEntry>,
}

impl SigningKeyRing {
    /// 生成した鍵を事前公開する。同じ `kid` が状態によらずあれば拒否する。
    pub(crate) fn publish(
        &self,
        key: &GeneratedSigningKey,
        now_ms: i64,
    ) -> Result<Self, SigningKeyTransitionRejected> {
        let key = key.registration();
        if self.entry(key.kid()).is_some() {
            return Err(SigningKeyTransitionRejected);
        }
        let mut next = self.clone();
        next.entries.push(SigningKeyEntry {
            key: key.clone(),
            phase: SigningKeyPhase::Standby,
            since_ms: now_ms,
        });
        Ok(next)
    }

    /// `Standby` の鍵へ署名を切り替える。同じ方式の `Active` は `Superseded` になる。
    /// 事前公開の期間が経ったかは見ない（呼び出し元が守る。TODO(TASK-361)・`SIGN-30`）。
    pub(crate) fn switch(
        &self,
        kid: &SigningKeyId,
        now_ms: i64,
    ) -> Result<Self, SigningKeyTransitionRejected> {
        let alg = self
            .entry(kid)
            .ok_or(SigningKeyTransitionRejected)?
            .key
            .alg();
        let mut next = self.clone();
        for entry in &mut next.entries {
            if entry.key.kid() == kid {
                *entry =
                    entry.advance(SigningKeyPhase::Standby, SigningKeyPhase::Active, now_ms)?;
            } else if entry.phase == SigningKeyPhase::Active && entry.key.alg() == alg {
                *entry =
                    entry.advance(SigningKeyPhase::Active, SigningKeyPhase::Superseded, now_ms)?;
            }
        }
        Ok(next)
    }

    /// `Superseded` の鍵を退役させる。猶予が経ったかは見ない（呼び出し元が守る。`SIGN-31`・`SIGN-33`）。
    /// TODO(TASK-360): 実際の検査を持つ段の候補は #2579（案。未定）。
    pub(crate) fn retire(
        &self,
        kid: &SigningKeyId,
        now_ms: i64,
    ) -> Result<Self, SigningKeyTransitionRejected> {
        let mut next = self.clone();
        let entry = next
            .entries
            .iter_mut()
            .find(|e| e.key.kid() == kid)
            .ok_or(SigningKeyTransitionRejected)?;
        *entry = entry.advance(
            SigningKeyPhase::Superseded,
            SigningKeyPhase::Retired,
            now_ms,
        )?;
        Ok(next)
    }

    pub(crate) fn entry(&self, kid: &SigningKeyId) -> Option<&SigningKeyEntry> {
        self.entries.iter().find(|e| e.key.kid() == kid)
    }

    /// `alg` の署名に使う鍵。
    pub(crate) fn active(&self, alg: SigningAlg) -> Option<&NewSigningKey> {
        self.entries
            .iter()
            .find(|e| e.phase == SigningKeyPhase::Active && e.key.alg() == alg)
            .map(SigningKeyEntry::key)
    }
}
