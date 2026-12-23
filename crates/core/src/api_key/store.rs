//! 自社 API Key／PAT の保存の契約（`AUDB-77`。`SessionStore` と同じ形）。名前・型・操作は全て仮称で人の確認待ち（`ACPT-7`）。
//!
//! 保存・引き当てはハッシュだけで行い、平文を受ける引数は持たない（`AMTH-17`・`SECR-34`）。
//! 発行と失効は `Recorded` で記録と同じ単位にする（`HOST-11`）。時刻は引数、乱数は `Rng` で受ける（`DPOL-1`・`DPOL-3`）。
//! 原子性・単調な失効・期限の境界は型では縛れず、契約テスト（`store_contract_tests`）に頼る。
//! 期限の上限は `expiry`、scope と付与者の権限は `scope`。台帳を先に書く失効は `TASK-767`。この契約を置いても `AUDB-77`・`AMTH-*` を満たしたことにはならない。

use core::fmt;
use std::collections::BTreeSet;
use std::future::Future;

use super::ApiKeyHash;
use super::IssuedApiKey;
use super::ct::ct_eq;
use super::expiry::ApiKeyExpiry;
use super::scope::GrantedScope;
use crate::db_contract::{ChangeKind, PrincipalId, Recorded, StoreError};
use crate::ports::{Rng, RngError};

pub(crate) const ID_BYTES: usize = 16;

/// 内部 ID。16 バイトの乱数で振り、再利用しない（`D-2026-12-12-16`）。`Display`・`Default` を持たない。
pub(crate) struct ApiKeyId([u8; ID_BYTES]);

impl ApiKeyId {
    /// 乱数で作る。`Rng` が失敗したら値を作らずそのまま返す（`HOST-2`）。
    ///
    /// # Errors
    ///
    /// `rng` の失敗。
    pub(crate) fn generate(rng: &dyn Rng) -> Result<Self, RngError> {
        let mut b = [0u8; ID_BYTES];
        rng.fill(&mut b)?;
        Ok(Self(b))
    }

    /// 保存済みの値から組み立て直す口。
    pub(crate) fn from_bytes(b: [u8; ID_BYTES]) -> Self {
        Self(b)
    }

    /// 保存用のバイト列。
    pub(crate) fn as_bytes(&self) -> &[u8; ID_BYTES] {
        &self.0
    }
}

// AAUD-42: 内部 ID を出さない固定の文字列。
impl fmt::Debug for ApiKeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKeyId(..)")
    }
}

/// キーの名前。空は作れない。長さ・文字種の上限は未決（決める人は利用者）。
pub(crate) struct ApiKeyName(String);

impl ApiKeyName {
    /// 空なら `None`。
    pub(crate) fn new(s: impl Into<String>) -> Option<Self> {
        let s = s.into();
        (!s.is_empty()).then_some(Self(s))
    }

    /// 名前の文字列。
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ApiKeyName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKeyName(..)")
    }
}

/// scope の集合。空の集合・空の要素は作れない。付与者の権限との照合は `scope`（`AMTH-19`）。
pub(crate) struct ApiKeyScope(BTreeSet<String>);

impl ApiKeyScope {
    /// 空の集合・空の要素があれば `None`。
    pub(crate) fn new(items: impl IntoIterator<Item = String>) -> Option<Self> {
        let set: BTreeSet<String> = items.into_iter().collect();
        (!set.is_empty() && set.iter().all(|s| !s.is_empty())).then_some(Self(set))
    }

    /// scope の要素。
    pub(crate) fn items(&self) -> &BTreeSet<String> {
        &self.0
    }
}

impl fmt::Debug for ApiKeyScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKeyScope(..)")
    }
}

/// 発行の保存の 1 件。ハッシュは `IssuedApiKey` からだけ取り、平文の欄を持たない（`AMTH-17`）。
pub(crate) struct NewApiKey<'a> {
    id: ApiKeyId,
    owner: PrincipalId,
    name: ApiKeyName,
    scope: ApiKeyScope,
    expiry: ApiKeyExpiry,
    hash: &'a ApiKeyHash,
}

impl<'a> NewApiKey<'a> {
    /// 検査済みの [`GrantedScope`] と [`ApiKeyExpiry`] だけを受ける（`AMTH-19`）。持ち主は scope の付与者。
    pub(crate) fn new(
        issued: &'a IssuedApiKey,
        id: ApiKeyId,
        granted: GrantedScope,
        name: ApiKeyName,
        expiry: ApiKeyExpiry,
    ) -> Self {
        let (owner, scope) = granted.into_parts();
        Self {
            id,
            owner,
            name,
            scope,
            expiry,
            hash: issued.hash(),
        }
    }

    /// 発行の記録（種別は `Issuance` に固定）。
    pub(crate) fn into_recorded(self) -> Recorded<Self> {
        Recorded::new(self, ChangeKind::Issuance)
    }

    pub(crate) fn id(&self) -> &ApiKeyId {
        &self.id
    }
    pub(crate) fn owner(&self) -> &PrincipalId {
        &self.owner
    }
    pub(crate) fn name(&self) -> &ApiKeyName {
        &self.name
    }
    pub(crate) fn scope(&self) -> &ApiKeyScope {
        &self.scope
    }
    pub(crate) fn issued_at_ms(&self) -> i64 {
        self.expiry.issued_at_ms()
    }
    pub(crate) fn expires_at_ms(&self) -> i64 {
        self.expiry.expires_at_ms()
    }
    /// 保存してよい唯一の形。
    pub(crate) fn hash(&self) -> &ApiKeyHash {
        self.hash
    }
}

impl fmt::Debug for NewApiKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NewApiKey(..)")
    }
}

/// 保存済みのハッシュ。比較専用で、バイト列を取り出す口・`Clone`・`PartialEq`・`Display` を持たない（`SECR-11`）。
///
/// 提示から導いた `ApiKeyHash` との照合は `matches` の 1 つだけで、定数時間で比べる（`AMTH-17`・7/10。人の確認待ち）。
pub(crate) struct StoredApiKeyHash([u8; 32]);

impl StoredApiKeyHash {
    /// 提示のハッシュと一致するか。
    pub(crate) fn matches(&self, presented: &ApiKeyHash) -> bool {
        ct_eq(&self.0, presented.as_bytes())
    }
}

// SECR-11: ハッシュを出さない固定の文字列。
impl fmt::Debug for StoredApiKeyHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoredApiKeyHash(..)")
    }
}

/// 引き当ての結果。保存済みのハッシュは比較専用の不透明な形で持つ（7/10）。
pub(crate) struct ApiKeyRecord {
    id: ApiKeyId,
    owner: PrincipalId,
    scope: ApiKeyScope,
    expires_at_ms: i64,
    revoked: bool,
    stored_hash: StoredApiKeyHash,
}

impl ApiKeyRecord {
    /// `stored_hash`・`revoked` は保存した値をそのまま渡す（提示のハッシュを写さず、失効の状態を偽らない）。
    pub(crate) fn new(
        id: ApiKeyId,
        owner: PrincipalId,
        scope: ApiKeyScope,
        expires_at_ms: i64,
        revoked: bool,
        stored_hash: [u8; 32],
    ) -> Self {
        Self {
            id,
            owner,
            scope,
            expires_at_ms,
            revoked,
            stored_hash: StoredApiKeyHash(stored_hash),
        }
    }

    /// 保存済みのハッシュが提示のハッシュと一致するか（定数時間）。
    pub(crate) fn matches(&self, presented: &ApiKeyHash) -> bool {
        self.stored_hash.matches(presented)
    }
    pub(crate) fn id(&self) -> &ApiKeyId {
        &self.id
    }
    pub(crate) fn owner(&self) -> &PrincipalId {
        &self.owner
    }
    pub(crate) fn scope(&self) -> &ApiKeyScope {
        &self.scope
    }
    pub(crate) fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }
    /// `now_ms` の時点で期限内か。期限の時刻ちょうどは期限切れ（`HOST-1`）。
    pub(crate) fn is_unexpired_at(&self, now_ms: i64) -> bool {
        now_ms < self.expires_at_ms
    }
    /// 保存された失効の状態（仮称。人の確認待ち）。
    pub(crate) fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// 認証結果の型（`principal`）を作る分解と、再判定の拒否を記録する内部 ID の取り出しだけに使う。
    pub(super) fn into_parts(self) -> (ApiKeyId, PrincipalId) {
        (self.id, self.owner)
    }
}

impl fmt::Debug for ApiKeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKeyRecord(..)")
    }
}

/// 一覧の 1 行（`AMTH-16`）。ハッシュ・平文・本人は持たない。
pub(crate) struct ApiKeySummary {
    id: ApiKeyId,
    name: ApiKeyName,
    scope: ApiKeyScope,
    expires_at_ms: i64,
    last_used_at_ms: Option<i64>,
}

impl ApiKeySummary {
    pub(crate) fn new(
        id: ApiKeyId,
        name: ApiKeyName,
        scope: ApiKeyScope,
        expires_at_ms: i64,
        last_used_at_ms: Option<i64>,
    ) -> Self {
        Self {
            id,
            name,
            scope,
            expires_at_ms,
            last_used_at_ms,
        }
    }
    pub(crate) fn id(&self) -> &ApiKeyId {
        &self.id
    }
    pub(crate) fn name(&self) -> &ApiKeyName {
        &self.name
    }
    pub(crate) fn scope(&self) -> &ApiKeyScope {
        &self.scope
    }
    pub(crate) fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }
    pub(crate) fn last_used_at_ms(&self) -> Option<i64> {
        self.last_used_at_ms
    }
}

impl fmt::Debug for ApiKeySummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKeySummary(..)")
    }
}

/// 失効の 1 件。失効の時刻は呼び出し側が渡す（`AUDB-16`）。
pub(crate) struct ApiKeyRevocation {
    owner: PrincipalId,
    id: ApiKeyId,
    revoked_at_ms: i64,
}

impl ApiKeyRevocation {
    pub(crate) fn new(owner: PrincipalId, id: ApiKeyId, revoked_at_ms: i64) -> Self {
        Self {
            owner,
            id,
            revoked_at_ms,
        }
    }

    /// 失効の記録（種別は `Revocation` に固定）。
    pub(crate) fn into_recorded(self) -> Recorded<Self> {
        Recorded::new(self, ChangeKind::Revocation)
    }

    pub(crate) fn owner(&self) -> &PrincipalId {
        &self.owner
    }
    pub(crate) fn id(&self) -> &ApiKeyId {
        &self.id
    }
    pub(crate) fn revoked_at_ms(&self) -> i64 {
        self.revoked_at_ms
    }
}

impl fmt::Debug for ApiKeyRevocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKeyRevocation(..)")
    }
}

/// API Key の永続化の契約（仮称。組込み先が実装する。既定の実装は置かない。`HOST-23`）。
///
/// - 汎用の読み書き・平文を受ける引数・ハッシュのバイト列を取り出せる戻り値・接続やロックの口は持たない（`AUDB-1`・`AUDB-3`）。
///   引き当ての結果が持つ保存済みのハッシュは比較専用の不透明な形（7/10。人の確認待ち）。
/// - 失効は単調で、再有効化と削除の操作は無い。
/// - 成否不明は `StoreError::Unknown` で返し、受理として扱わない（`AUDB-28`）。
pub(crate) trait ApiKeyStore: Send + Sync {
    /// 行と記録を 1 つの原子的な操作で書く（`HOST-11`・`HOST-12`）。保存するのはハッシュだけ。
    /// 同じ ID か同じハッシュが既にあれば `Rejected(AlreadyRegistered)` で、上書きしない（`D-2026-12-12-16`）。
    fn issue_api_key(
        &self,
        new: Recorded<NewApiKey<'_>>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// ハッシュで引く。読み取りだけで、行も最後の使用も変えない。返す行には保存したハッシュと失効の状態をそのまま持たせる（写し替えない）。
    /// 未失効で `now_ms < expires_at_ms` のときだけ `Some`。未知・失効済み・期限切れは区別せず `None`（`THRT-25`・`AMTH-18`）。
    fn lookup_api_key(
        &self,
        hash: &ApiKeyHash,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<ApiKeyRecord>, StoreError>> + Send;

    /// `owner` が一致し未失効の行にだけ失効を立てる 1 つの条件付き更新。行と記録を同じ単位で書く（`HOST-11`）。
    /// 未知の ID・他の本人・失効済みは区別せず `Rejected(AlreadyConsumed)`（仮置き。`SESS-29`）。
    /// 台帳を先に書く順序は `TASK-767`。
    fn revoke_api_key(
        &self,
        revocation: Recorded<ApiKeyRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 引数の本人のキーだけを返す。他の本人は 0 件（`SESS-29`）。失効済みは返さない（案。人の確認待ち）。
    fn list_api_keys(
        &self,
        owner: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<ApiKeySummary>, StoreError>> + Send;

    /// 未失効で `now_ms < expires_at_ms` の行にだけ `last_used = max(last_used, now_ms)` を書く条件付き更新。
    /// 対象外は `Rejected(Expired)`（仮置き）。更新の間引き（`AMTH-20`）の値は未決。
    fn record_api_key_use(
        &self,
        id: &ApiKeyId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audb77_stored_hash_debug_is_fixed() {
        let h = StoredApiKeyHash([0x77; 32]);
        let out = format!("{h:?}");
        assert_eq!(out, "StoredApiKeyHash(..)");
        assert!(!out.contains("119") && !out.contains("77"));
    }
}
