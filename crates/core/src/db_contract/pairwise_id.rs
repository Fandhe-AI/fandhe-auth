//! 領域「pairwise の `sub`・`sid` の保存」の契約（TASK-707 1/8。AUDB-72・`D-2026-10-23-5`・CLM-41）。
//!
//! 初回に導いた値を認証 DB に保存し、以後は保存した値を使う。鍵の回転・喪失は既存の組に効かない（CLM-41）。
//! 名前・型・操作の形はすべて仮称で人の確認待ち（ACPT-7）。型を置いただけで AUDB-72 を満たしたことにはならない。
//!
//! 置き場の予定は `crate-provider`（任意の別 crate。名前・判定は未決）。人が `LIB-15` の判定を記録するまで core に置く。
//! 範囲外: 表の設計（2/8）・PostgreSQL の書き込み（3/8）・契約テスト（5/8）・導出の部品との結線（TASK-708）。

use std::fmt;
use std::future::Future;

use super::{AgentRegistrationId, PrincipalId, SessionLineageId, StoreError};
use crate::access_claims::sid::SID_MAX_CHARS;

/// 可視 ASCII（0x21〜0x7E）だけで、空でない。
fn visible_ascii(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// sector の区分（導出側の区分に合わせ、鍵の上でも区別する。仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PairwiseSectorKind {
    /// 登録された sector。
    Registered,
    /// `client_id` を sector とみなす。
    ClientIdDeemed,
}

/// pairwise の `sub` の sector の鍵（仮称）。空は作れない。`Debug` は値を出さない（SECR-23）。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PairwiseSector {
    kind: PairwiseSectorKind,
    value: String,
}

impl PairwiseSector {
    /// 登録された sector。空なら `None`。
    pub fn registered(value: String) -> Option<Self> {
        Self::make(PairwiseSectorKind::Registered, value)
    }

    /// `client_id` を sector とみなす場合。空なら `None`。
    pub fn client_id_deemed(value: String) -> Option<Self> {
        Self::make(PairwiseSectorKind::ClientIdDeemed, value)
    }

    fn make(kind: PairwiseSectorKind, value: String) -> Option<Self> {
        if value.is_empty() {
            None
        } else {
            Some(Self { kind, value })
        }
    }

    /// 区分。
    pub fn kind(&self) -> PairwiseSectorKind {
        self.kind
    }

    /// 元の文字列。
    pub fn as_str(&self) -> &str {
        &self.value
    }
}

impl fmt::Debug for PairwiseSector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairwiseSector(..)")
    }
}

/// `sub` の組の鍵（本人 × sector。仮称）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairwiseSubKey {
    principal: PrincipalId,
    sector: PairwiseSector,
}

impl PairwiseSubKey {
    /// 本人と sector から作る。
    pub fn new(principal: PrincipalId, sector: PairwiseSector) -> Self {
        Self { principal, sector }
    }

    /// 本人。
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// sector。
    pub fn sector(&self) -> &PairwiseSector {
        &self.sector
    }
}

/// 保存する `sub`（仮称）。可視 ASCII だけで空でない。長さの上限は RP 側が正本で、複製しない（CLM-4）。
///
/// `Debug` は値を出さず、`Display` は無い（SECR-23）。
#[derive(Clone, PartialEq, Eq)]
pub struct PairwiseSub(String);

impl PairwiseSub {
    /// 空・可視 ASCII 以外を含むなら `None`。
    pub fn new(value: String) -> Option<Self> {
        visible_ascii(&value).then_some(Self(value))
    }

    /// 元の文字列。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for PairwiseSub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairwiseSub(..)")
    }
}

/// 系譜の区分（人の認証セッションとエージェントの登録を区別する。仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SidLineageKind {
    /// 認証セッションの系譜。
    Session,
    /// エージェントの登録の系譜。
    AgentRegistration,
}

/// `sid` の系譜の鍵（仮称）。`Debug` は値を出さず、`PartialEq`・`Clone`・`Display` は無い（AAUD-42）。
pub struct SidLineage {
    kind: SidLineageKind,
    bytes: Vec<u8>,
}

impl SidLineage {
    /// 認証セッションの系譜。
    pub fn session(id: SessionLineageId) -> Self {
        Self {
            kind: SidLineageKind::Session,
            bytes: id.as_bytes().to_vec(),
        }
    }

    /// エージェントの登録の系譜。
    pub fn agent_registration(id: AgentRegistrationId) -> Self {
        Self {
            kind: SidLineageKind::AgentRegistration,
            bytes: id.as_bytes().to_vec(),
        }
    }

    /// 区分。
    pub fn kind(&self) -> SidLineageKind {
        self.kind
    }

    /// 系譜の ID のバイト列。
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for SidLineage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SidLineage(..)")
    }
}

/// `sid` の組の鍵に使うクライアント ID（仮称）。空は作れない。`Debug` は値を出さない。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SidClientId(String);

impl SidClientId {
    /// 空なら `None`。
    pub fn new(value: String) -> Option<Self> {
        (!value.is_empty()).then_some(Self(value))
    }

    /// 元の文字列。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SidClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SidClientId(..)")
    }
}

/// `sid` の組の鍵（系譜 × `client_id`。仮称）。
#[derive(Debug)]
pub struct PairwiseSidKey {
    lineage: SidLineage,
    client: SidClientId,
}

impl PairwiseSidKey {
    /// 系譜とクライアント ID から作る。
    pub fn new(lineage: SidLineage, client: SidClientId) -> Self {
        Self { lineage, client }
    }

    /// 系譜。
    pub fn lineage(&self) -> &SidLineage {
        &self.lineage
    }

    /// クライアント ID。
    pub fn client(&self) -> &SidClientId {
        &self.client
    }
}

/// 保存する `sid`（仮称）。可視 ASCII だけで空でなく、`SID_MAX_CHARS` 以下。`Debug` は値を出さない。
#[derive(Clone, PartialEq, Eq)]
pub struct PairwiseSid(String);

impl PairwiseSid {
    /// 空・可視 ASCII 以外・上限超過なら `None`。
    pub fn new(value: String) -> Option<Self> {
        (visible_ascii(&value) && value.len() <= SID_MAX_CHARS).then_some(Self(value))
    }

    /// 元の文字列。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for PairwiseSid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairwiseSid(..)")
    }
}

/// 保存の取得の結果の種類（仮称）。
///
/// 列挙子を足しても破壊的変更にならない（`non_exhaustive`）ので、網羅の `match` は外から書けない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::ObtainOutcome;
/// fn f(o: ObtainOutcome) -> u8 {
///     match o {
///         ObtainOutcome::Inserted => 1,
///         ObtainOutcome::AlreadyStored => 2,
///     }
/// }
/// ```
///
/// `_` の腕があれば書ける。
///
/// ```
/// use fandhe_auth_core::db_contract::ObtainOutcome;
/// fn f(o: ObtainOutcome) -> u8 {
///     match o {
///         ObtainOutcome::Inserted => 1,
///         _ => 2,
///     }
/// }
/// assert_eq!(f(ObtainOutcome::Inserted), 1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ObtainOutcome {
    /// この呼び出しで候補を保存した。
    Inserted,
    /// 組が保存済み。保存済みの値を返し、候補は捨てた。
    AlreadyStored,
}

/// `sub` の取得の結果（保存されている値と種類。仮称）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObtainedSub {
    sub: PairwiseSub,
    outcome: ObtainOutcome,
}

impl ObtainedSub {
    /// 保存されている値と種類から作る（実装する側が使う）。
    pub fn new(sub: PairwiseSub, outcome: ObtainOutcome) -> Self {
        Self { sub, outcome }
    }

    /// 保存されている `sub`。
    pub fn sub(&self) -> &PairwiseSub {
        &self.sub
    }

    /// 保存されている `sub` を取り出す。
    pub fn into_sub(self) -> PairwiseSub {
        self.sub
    }

    /// 結果の種類。
    pub fn outcome(&self) -> ObtainOutcome {
        self.outcome
    }
}

/// `sid` の取得の結果（保存されている値と種類。仮称）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObtainedSid {
    sid: PairwiseSid,
    outcome: ObtainOutcome,
}

impl ObtainedSid {
    /// 保存されている値と種類から作る（実装する側が使う）。
    pub fn new(sid: PairwiseSid, outcome: ObtainOutcome) -> Self {
        Self { sid, outcome }
    }

    /// 保存されている `sid`。
    pub fn sid(&self) -> &PairwiseSid {
        &self.sid
    }

    /// 保存されている `sid` を取り出す。
    pub fn into_sid(self) -> PairwiseSid {
        self.sid
    }

    /// 結果の種類。
    pub fn outcome(&self) -> ObtainOutcome {
        self.outcome
    }
}

/// pairwise の `sub`・`sid` の保存の契約（仮称 `PairwiseIdStore`。人の確認待ち。AUDB-72）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。更新・削除の操作は置かない。
/// 保存した対応を外へ返す口・逆引き・一覧は作らない（AAUD-22・AAUD-42・CLM-41）。
/// 型は原子性を縛れない。原子性は実装（組込み先）の義務で、契約テスト（5/8）で確かめる。
///
/// ```
/// use fandhe_auth_core::db_contract::*;
/// use std::future::{ready, Future};
/// struct Unit;
/// impl PairwiseIdStore for Unit {
///     fn obtain_pairwise_sub(&self, _: &PairwiseSubKey, _: &PairwiseSub, _: i64) -> impl Future<Output = Result<ObtainedSub, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
///     fn find_pairwise_sub(&self, _: &PairwiseSubKey) -> impl Future<Output = Result<Option<PairwiseSub>, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
///     fn obtain_pairwise_sid(&self, _: &PairwiseSidKey, _: &PairwiseSid, _: i64) -> impl Future<Output = Result<ObtainedSid, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
///     fn find_pairwise_sid(&self, _: &PairwiseSidKey) -> impl Future<Output = Result<Option<PairwiseSid>, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
/// }
/// fn assert_store<T: PairwiseIdStore>() {}
/// assert_store::<Unit>();
/// ```
///
/// 操作は必須で、本体の無い実装は通らない（既定の実装で緩めない。HOST-23）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::PairwiseIdStore;
/// struct Unit;
/// impl PairwiseIdStore for Unit {}
/// ```
pub trait PairwiseIdStore: Send + Sync {
    /// 組に保存済みの `sub` があればそれを、無ければ候補を保存して返す。
    ///
    /// - 組に一意の制約を置き、無ければ入れる「重複なら何もしない」1 つの原子的な書き込みにする。
    ///   読んでから書く 2 往復にせず、トランザクション・接続・ロックを外に出さない（AUDB-2・AUDB-3・DPOL-37）。
    /// - 返すのは保存されている値。保存済みの組に別の候補を渡しても書き換えず `AlreadyStored` で返し、再試行しない（AUDB-30）。
    /// - 時刻は引数で受け、実装は時計を読まない（AUDB-16）。成否不明は `StoreError::Unknown`（AUDB-28）。
    ///   誤りは DB の誤りコード・問い合わせ文を運ばない（AUDB-5・LIB-3）。
    ///
    /// 呼び出し元の義務: 保存の commit を、その値を使う処理（発行・通知）より先にする。結線は TASK-708。
    /// 未決（決める人は利用者）: 「保存済み」を `Rejected(AlreadyRegistered)` に写すか（この段は `Ok(AlreadyStored)`）、`Recorded` で受けるか。
    fn obtain_pairwise_sub(
        &self,
        key: &PairwiseSubKey,
        candidate: &PairwiseSub,
        at_ms: i64,
    ) -> impl Future<Output = Result<ObtainedSub, StoreError>> + Send;

    /// 組に保存済みの `sub` を引く（読み取りだけ）。
    ///
    /// - 1 文の読み取りで、書き込まない。無ければ `Ok(None)`。
    /// - 失敗を `None` に倒さず `Err`（`Retryable` か `Unknown`）を返す（AUDB-28）。
    fn find_pairwise_sub(
        &self,
        key: &PairwiseSubKey,
    ) -> impl Future<Output = Result<Option<PairwiseSub>, StoreError>> + Send;

    /// 組に保存済みの `sid` があればそれを、無ければ候補を保存して返す。義務は [`PairwiseIdStore::obtain_pairwise_sub`] と同じ。
    fn obtain_pairwise_sid(
        &self,
        key: &PairwiseSidKey,
        candidate: &PairwiseSid,
        at_ms: i64,
    ) -> impl Future<Output = Result<ObtainedSid, StoreError>> + Send;

    /// 組に保存済みの `sid` を引く（読み取りだけ）。義務は [`PairwiseIdStore::find_pairwise_sub`] と同じ。
    fn find_pairwise_sid(
        &self,
        key: &PairwiseSidKey,
    ) -> impl Future<Output = Result<Option<PairwiseSid>, StoreError>> + Send;
}
