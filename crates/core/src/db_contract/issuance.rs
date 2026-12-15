//! 領域「冪等な発行」の契約（TASK-584 2/8・TASK-604 1/6・4/6。AUDB-1・AUDB-28）。
//!
//! 名前・型・操作の形はすべて仮称で人の確認待ち（ACPT-7）。型を置いただけで AUDB-28 を満たしたことにはならず、
//! 満たすかは DB ごとの実装（組込み先）と契約テストで確かめる。

use std::fmt;
use std::future::Future;

use super::{PrincipalId, StoreError};

/// 発行の要求 ID（冪等キー。不透明なバイト列。仮称）。比較はバイト列の完全一致。
///
/// 空は作れない。`Debug` は値を出さない（SECR-23）。生成元・長さ・推測されにくさの要件は未決（決める人は利用者）。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct IssuanceRequestId(Vec<u8>);

impl IssuanceRequestId {
    /// 空なら `None`。
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        if bytes.is_empty() {
            None
        } else {
            Some(Self(bytes))
        }
    }

    /// 元のバイト列。
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for IssuanceRequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuanceRequestId(..)")
    }
}

/// 記録の対象のクライアント ID（不透明なバイト列。仮称）。比較はバイト列の完全一致。
///
/// 空は作れない。`Debug` は値を出さない（SECR-23）。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct IssuedClientId(Vec<u8>);

impl IssuedClientId {
    /// 空なら `None`。
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        if bytes.is_empty() {
            None
        } else {
            Some(Self(bytes))
        }
    }

    /// 元のバイト列。
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for IssuedClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuedClientId(..)")
    }
}

/// 本人とクライアントの組への発行の記録（AUDB-67。仮称）。欄は private。
///
/// 組 `(本人, クライアント)` に一意な 1 行で、発行と同じ原子的な操作で書く。時刻は引数で受け、実装は時計を読まない（AUDB-16）。
/// 外へ返す口は作らない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalClientIssuance {
    principal: PrincipalId,
    client: IssuedClientId,
    at_ms: i64,
}

impl PrincipalClientIssuance {
    /// 本人・クライアント・時刻（UTC ミリ秒）から作る。
    pub fn new(principal: PrincipalId, client: IssuedClientId, at_ms: i64) -> Self {
        Self {
            principal,
            client,
            at_ms,
        }
    }

    /// 本人。
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// クライアント。
    pub fn client(&self) -> &IssuedClientId {
        &self.client
    }

    /// 発行の時刻（UTC ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
}

/// 発行する 1 件（仮称）。欄は private。
///
/// 持つのは要求 ID と本人・クライアントの記録（AUDB-67）。ほかの欄の追加は後の TASK が行う（欄の追加は破壊的変更）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewIssuance {
    request_id: IssuanceRequestId,
    record: PrincipalClientIssuance,
}

impl NewIssuance {
    /// 要求 ID と記録から作る。
    pub fn new(request_id: IssuanceRequestId, record: PrincipalClientIssuance) -> Self {
        Self { request_id, record }
    }

    /// 要求 ID。
    pub fn request_id(&self) -> &IssuanceRequestId {
        &self.request_id
    }

    /// 本人とクライアントの記録。
    pub fn record(&self) -> &PrincipalClientIssuance {
        &self.record
    }
}

/// 発行の操作が成功したときの結果（仮称）。
///
/// 成否不明は結果の列挙子にせず、[`StoreError::Unknown`] で返す（AUDB-28）。
///
/// 列挙子を足しても破壊的変更にならない（`non_exhaustive`）ので、網羅の `match` は外から書けない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::IssuanceOutcome;
/// fn f(o: IssuanceOutcome) -> u8 {
///     match o {
///         IssuanceOutcome::Issued => 1,
///         IssuanceOutcome::AlreadyIssued => 2,
///     }
/// }
/// ```
///
/// `_` の腕があれば書ける。
///
/// ```
/// use fandhe_auth_core::db_contract::IssuanceOutcome;
/// fn f(o: IssuanceOutcome) -> u8 {
///     match o {
///         IssuanceOutcome::Issued => 1,
///         _ => 2,
///     }
/// }
/// assert_eq!(f(IssuanceOutcome::Issued), 1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IssuanceOutcome {
    /// この呼び出しで新しく発行した。
    Issued,
    /// 同じ要求 ID の発行が既に反映済み。新しい発行は 0 件で、二重の発行ではない。
    AlreadyIssued,
}

/// 冪等な発行の永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// 原子的な単位: 発行は要求 ID（冪等キー）つきの 1 操作（AUDB-28）。
///
/// ```
/// use fandhe_auth_core::db_contract::{IssuanceOutcome, IssuanceStore, NewIssuance, StoreError};
/// struct Unit;
/// impl IssuanceStore for Unit {
///     fn issue_with_request_id(
///         &self,
///         _issuance: &NewIssuance,
///     ) -> impl std::future::Future<Output = Result<IssuanceOutcome, StoreError>> + Send {
///         std::future::ready(Ok(IssuanceOutcome::Issued))
///     }
///     fn issuance_exists(
///         &self,
///         _request_id: &fandhe_auth_core::db_contract::IssuanceRequestId,
///     ) -> impl std::future::Future<Output = Result<bool, StoreError>> + Send {
///         std::future::ready(Ok(false))
///     }
/// }
/// ```
///
/// 操作は必須で、本体の無い実装は通らない（既定の実装で緩めない。HOST-23）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::IssuanceStore;
/// struct Unit;
/// impl IssuanceStore for Unit {}
/// ```
pub trait IssuanceStore: Send + Sync {
    /// 要求 ID つきで 1 件を発行する。
    ///
    /// - 要求 ID に一意の条件（DB の一意制約）を置き、1 つの原子的な操作で行う。読んでから書く 2 往復に分けず、
    ///   トランザクション・接続・ロックを外に出さず、台帳（`operation_id`）を使わない（AUDB-2・AUDB-3・AUDB-28・DPOL-37）。
    /// - 同じ要求 ID が既にあれば書かずに `Ok(AlreadyIssued)` を返す。上書きせず、要求 ID ごとの行数は 1 のまま。
    /// - commit の応答が得られない等で成否が分からないときは `Err(StoreError::Unknown)` を返す。成功と読まず、
    ///   そのまま繰り返さず、再試行の前に [`IssuanceStore::issuance_exists`] で要求 ID を照会する。
    ///   照会の後に同じ要求 ID で出し直して `AlreadyIssued` になっても二重の発行ではない（AUDB-28）。
    /// - 分類できない失敗は `Unknown` に倒す。誤りは DB の誤りコード・問い合わせ文・ロックの名前を運ばない（AUDB-5・LIB-3）。
    ///   結果の種類を利用者への応答にそのまま出さない（THRT-25）。
    ///
    /// - 同じ操作で、`(本人, クライアント)` に一意な記録を「既にあれば何もしない」形で書く（AUDB-67）。同じ組の 2 回目以降の
    ///   発行も成功し、行は 1 行のまま。記録の重複を `Rejected`・`AlreadyIssued`・`Unknown` に写さない。
    ///   記録が書けないときは発行ごと失敗にする（記録の無い発行を作らない）。`AlreadyIssued` のときは記録も足さない。
    /// - 記録は内部のもので、外へ返す口を作らない。
    ///
    /// 型は原子性を縛れない。原子性は実装（組込み先）の義務で、契約テストで確かめる。
    ///
    /// 未決（決める人は利用者）: 同じ要求 ID で記録の中身が違う発行（今は `AlreadyIssued` で記録を足さない）、
    /// 同じ組・別の時刻の発行（今は先に書いた行を残す）、「既に発行済み」を `Rejected(AlreadyRegistered)`（AUDB-30）に写すか（この段は `Ok(AlreadyIssued)`）。
    fn issue_with_request_id(
        &self,
        issuance: &NewIssuance,
    ) -> impl Future<Output = Result<IssuanceOutcome, StoreError>> + Send;

    /// 要求 ID の発行が反映済みかを照会する（読み取りだけ。仮称）。
    ///
    /// - `Ok(true)` は反映済み、`Ok(false)` は確かめた未反映。比較はバイト列の完全一致で、前方一致にしない。
    /// - 書き込まない。要求 ID ごとの行数を変えない。1 文の読み取りで、トランザクション・接続・ロックを外に出さない
    ///   （AUDB-2・AUDB-3・DPOL-37）。
    /// - 照会が失敗したら `Ok(false)` にも `Ok(true)` にも倒さず `Err`（`Retryable` か `Unknown`）を返す。
    /// - 結果を利用者への応答にそのまま出さない（THRT-25）。
    ///
    /// 二重の発行の防止は一意制約が担い、照会はそれに代わらない。再試行のループは組込み先の担当。
    ///
    /// 未決（決める人は利用者）: 名前と、戻り値を `bool` にするか結果型にするか。
    fn issuance_exists(
        &self,
        request_id: &IssuanceRequestId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;
}
