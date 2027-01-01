//! 署名鍵の状態遷移（事前公開 → 切替 → 猶予 → 退役。`SIGN-29`）の純粋な判定。
//!
//! 時刻は引数で受ける（`DPOL-3`。`Clock::now` と同じ UTC Unix ミリ秒）。保存の口は [`super::store`]。
//! 保存の契約 `SigningKeyStore` の「退役」は切替と同時の [`SigningKeyPhase::Superseded`] にあたり、
//! `SIGN-29` の退役（公開の集合から外す）は [`SigningKeyPhase::Retired`] にあたる。
//!
//! 保存値から状態を組み立てる入口は [`SigningKeyRing::restore`] の 1 つだけで、全件を検めてから受ける（`HOST-23`）。
//! 複数インスタンスの同時の切替はここでは防げない。DB の条件と契約で守る（`AUDB-24`）が、
//! 待機の鍵を昇格する操作は契約にまだ無い（`AUDB-46`。TODO(TASK-607)）。

use core::fmt;

use crate::db_contract::{NewSigningKey, SigningKeyId};
use crate::dpop::thumbprint::Sha256Port;
use crate::signing_alg::SigningAlg;

use super::generate::{GeneratedSigningKey, SigningKeyRef};
use super::kid::derive_kid;
use super::public_key::SigningPublicKey;
use super::store::SigningKeyRecord;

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

impl SigningKeyPhase {
    /// 公開鍵の集合に載せるか（`SIGN-29`）。
    pub(crate) fn is_published(self) -> bool {
        match self {
            Self::Standby | Self::Active | Self::Superseded => true,
            Self::Retired => false,
        }
    }

    /// 進む順。状態を戻す保存を拒むのに使う（`SIGN-29`）。
    pub(super) fn order(self) -> u8 {
        match self {
            Self::Standby => 0,
            Self::Active => 1,
            Self::Superseded => 2,
            Self::Retired => 3,
        }
    }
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
    public_key: SigningPublicKey,
    key_ref: SigningKeyRef,
    phase: SigningKeyPhase,
    since_ms: i64,
}

impl SigningKeyEntry {
    pub(crate) fn key(&self) -> &NewSigningKey {
        &self.key
    }

    pub(crate) fn public_key(&self) -> &SigningPublicKey {
        &self.public_key
    }

    /// 署名の口を引くための参照。公開鍵の集合には載せない。
    pub(crate) fn key_ref(&self) -> &SigningKeyRef {
        &self.key_ref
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
            phase: to,
            since_ms: now_ms,
            ..self.clone()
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
        let registration = key.registration();
        if self.entry(registration.kid()).is_some() {
            return Err(SigningKeyTransitionRejected);
        }
        let mut next = self.clone();
        next.entries.push(SigningKeyEntry {
            key: registration.clone(),
            public_key: key.public_key().clone(),
            key_ref: key.key_ref().clone(),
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

    /// 保存値を検めて集まりを組み立てる。1 件でも外れたら全体を拒否し、理由は返さない（`AGCR-27`）。
    ///
    /// - 検めること: `kid` が公開鍵から導いた値（`SIGN-24`）・`kid` の重複が無い（`SIGN-23`・`SIGN-25`）・
    ///   鍵の参照の重複が無い（生成の口の契約。`HOST-23`）・方式ごとの `Active` は 1 本以下（`AUDB-24`）。
    /// - 検めないこと: `since_ms` の未来・`Active` の欠け・署名の口と公開鍵の対応・
    ///   状態や時刻や参照（重複しない値へ）の書き換え・行の欠け。
    pub(super) fn restore(records: Vec<SigningKeyRecord>, sha: &dyn Sha256Port) -> Option<Self> {
        let mut ring = Self::default();
        for record in records {
            let alg = record.public_key.alg();
            let active_taken =
                record.phase == SigningKeyPhase::Active && ring.active(alg).is_some();
            if derive_kid(&record.public_key, sha).as_ref() != Some(&record.kid)
                || ring.entry(&record.kid).is_some()
                || ring.entries.iter().any(|e| e.key_ref == record.key_ref)
                || active_taken
            {
                return None;
            }
            ring.entries.push(SigningKeyEntry {
                key: NewSigningKey::new(record.kid, alg),
                public_key: record.public_key,
                key_ref: record.key_ref,
                phase: record.phase,
                since_ms: record.since_ms,
            });
        }
        Some(ring)
    }

    /// 保存する全件（退役を含む）。
    pub(super) fn records(&self) -> Vec<SigningKeyRecord> {
        self.entries
            .iter()
            .map(|e| SigningKeyRecord {
                kid: e.key.kid().clone(),
                public_key: e.public_key.clone(),
                key_ref: e.key_ref.clone(),
                phase: e.phase,
                since_ms: e.since_ms,
            })
            .collect()
    }

    /// 退役を含む全件。
    pub(crate) fn entries(&self) -> &[SigningKeyEntry] {
        &self.entries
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
