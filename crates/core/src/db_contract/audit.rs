//! 領域「監査」の契約 trait と追記の入力の型（TASK-584 2/8・TASK-611 1/4。AUDB-1・AUDB-50・CSRF-46）。
//! 失敗の監査を業務の単位の後に書く口は [`append_failure_audit_after`](super::append_failure_audit_after)（TASK-601 1/4。AUDB-26）。
//!
//! 名前・型・操作の形はすべて仮称で人の確認待ち（ACPT-7）。型を置いただけで AUDB-50 を満たしたことにはならず、
//! 満たすかは DB ごとの実装（組込み先）と契約テスト（`fandhe-auth-db-tests` の `audit::append_cases`）で確かめる。
//! 欄に任意の文字列・JSON・秘密値を持たせない（HOST-10・HOST-13・SECR-23・AAUD-30）。

use std::fmt;
use std::future::Future;
use std::net::IpAddr;

use super::{
    AuditCanonicalBytes, AuditRecordFields, CredentialId, DeviceRequestId, PrincipalId,
    SigningKeyId, StoreError,
};

/// コードの文字種の検査（先頭 `[a-z]`、残り `[a-z0-9_:]`、長さ 1〜64）。種別と詳細で共有する。
const fn valid_code(code: &str) -> bool {
    let b = code.as_bytes();
    if b.is_empty() || b.len() > 64 || !b[0].is_ascii_lowercase() {
        return false;
    }
    let mut i = 1;
    while i < b.len() {
        let c = b[i];
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b':') {
            return false;
        }
        i += 1;
    }
    true
}

/// 監査の種別（短い静的なコード。仮称）。
///
/// 値は `&'static str` に限り、実行時の入力・秘密値が入る経路を型で塞ぐ（HOST-10）。
/// 種別の集合は決めない（AAUD-1〜AAUD-8・TASK-477 の群が決める。人の確認待ち）。
/// `Box::leak` で実行時の文字列を渡す抜け道と、文字種に収まる値の中身は型では防げず、人のレビュー（TASK-83）と AAUD-30 の走査に委ねる。
///
/// ```
/// use fandhe_auth_core::db_contract::AuditKind;
/// assert!(AuditKind::new("login_failed").is_some());
/// assert!(AuditKind::new("Login").is_none());
/// assert!(AuditKind::new("a b").is_none());
/// assert!(AuditKind::new("").is_none());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuditKind(&'static str);

impl AuditKind {
    /// 文字種（先頭 `[a-z]`、残り `[a-z0-9_:]`）と長さ（1〜64）の外なら `None`。
    pub const fn new(code: &'static str) -> Option<Self> {
        if valid_code(code) {
            Some(Self(code))
        } else {
            None
        }
    }

    /// コード。
    pub const fn as_str(&self) -> &'static str {
        self.0
    }
}

/// 監査の詳細（理由コード。仮称）。
///
/// [`AuditKind`] と同じ規則の静的なコードだけを持ち、文字列・JSON・数値の自由な欄は持たない（HOST-10・AAUD-30）。
/// 中身の拡張（理由コードの列挙など）は TASK-477 の群が決める（人の確認待ち）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuditDetail(&'static str);

impl AuditDetail {
    /// 文字種と長さの規則は [`AuditKind::new`] と同じ。外なら `None`。
    pub const fn new(code: &'static str) -> Option<Self> {
        if valid_code(code) {
            Some(Self(code))
        } else {
            None
        }
    }

    /// コード。
    pub const fn as_str(&self) -> &'static str {
        self.0
    }
}

/// 監査の対象（内部 ID だけ。仮称）。メールアドレス・表示名は載せない（HOST-13）。
///
/// 列挙子の追加は互換を保つ追加（`non_exhaustive`）。範囲は TASK-477 の群と人の確認待ち。
/// 中の ID 型の `Debug` は値を出さない。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuditTarget {
    /// 本人。
    Principal(PrincipalId),
    /// credential。
    Credential(CredentialId),
    /// 署名鍵。
    SigningKey(SigningKeyId),
    /// デバイス要求。
    DeviceRequest(DeviceRequestId),
}

/// 監査の actor（行為の主体。仮称）。
///
/// 運用者・エージェントなどの種類は TASK-477 の群と人の確認待ち。ログイン前の失敗など
/// 本人を持てない事象は、[`NewAuditEntry`] の actor を省いて表す（AAUD-3）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuditActor {
    /// 本人。
    Principal(PrincipalId),
}

/// 接続元（実の接続元とクライアントのアドレス。AUDB-50・CSRF-46。仮称）。欄は crate の外へ公開しない。
///
/// 転送ヘッダからクライアントのアドレスを求める実行は組込み先の担当で（CSRF-40・CSRF-41。移管済み）、
/// 本体は受け取った値を運ぶだけ。個人に結び付きうるので `Debug` はアドレスを出さない。
#[derive(Clone, PartialEq, Eq)]
pub struct AuditSource {
    pub(super) peer: IpAddr,
    pub(super) client: Option<IpAddr>,
}

impl AuditSource {
    /// 実の接続元 `peer` と、求められたときのクライアントのアドレス `client` から作る。
    pub fn new(peer: IpAddr, client: Option<IpAddr>) -> Self {
        Self { peer, client }
    }

    /// 実の接続元。
    pub fn peer(&self) -> IpAddr {
        self.peer
    }

    /// クライアントのアドレス。
    pub fn client(&self) -> Option<IpAddr> {
        self.client
    }
}

impl fmt::Debug for AuditSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuditSource(..)")
    }
}

/// 記録の識別子（不透明なバイト列。仮称。AAUD-2・AAUD-4・AAUD-42）。
///
/// 空は作れない。`Debug` は値を出さない（SECR-23）。自由な文字列・JSON は持たない（HOST-10）。
macro_rules! audit_bytes_id {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Clone, PartialEq, Eq, Hash)]
        pub struct $name(Vec<u8>);

        impl $name {
            /// 空なら `None`。
            pub fn new(bytes: Vec<u8>) -> Option<Self> {
                if bytes.is_empty() {
                    None
                } else {
                    Some(Self(bytes))
                }
            }

            /// 元のバイト列。
            ///
            /// 保存の実装（組込み先のアダプター。別 crate）が列へ書くためだけの口で、`pub(crate)` にできない。
            /// 秘密値の型ではなく（`expose()` の対象外。SECR-16・SECR-10）、`Debug` は値を出さず（SECR-23）、
            /// 外へ返す応答・ログに使わない（AAUD-42・AAUD-30）。値の範囲は未定（TASK-478 で決める）。
            pub fn as_bytes(&self) -> &[u8] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    };
}

audit_bytes_id!(
    /// 登録済みクライアントの識別子（トークン発行の記録の欄。仮称）。
    AuditClientId
);
audit_bytes_id!(
    /// クライアントごとのセッションの識別子（OIDC の `sid`。仮称）。
    ///
    /// セッション値そのもの・`SessionId` の値を入れない（SESS-2・SECR-23・AAUD-30）。
    /// 型では塞げない（非空のバイト列を受ける）。長さの上限・値の範囲は未定（TASK-478 で決める）。
    AuditSid
);
audit_bytes_id!(
    /// 内部の認証イベント ID（発行ごと。仮称）。外へ出さない（AAUD-42）。
    ///
    /// sector ごとの値は [`AuditSectorAuthnEventId`] に持ち、対は [`AuditAuthnEventPair`]（AAUD-4・TASK-478）。
    /// 単位は AAUD-2 の根拠の構成による「発行ごと」で、CLM-31 の単位とは並べて読む。この型は単位を縛らない。
    AuditAuthnEventId
);
audit_bytes_id!(
    /// 発行した sector ごとの認証イベントの値（仮称。AAUD-4・CLM-31）。
    ///
    /// sector に属さないクライアントにも、そのクライアント単位の値がある。導出は持たない
    /// （導出は CLM-31 を実装する側の担当。暗号は core に書かない。DPOL-47・LIB-21）。
    /// 外へ返す応答に何を出すかは AAUD-42・TASK-493 が決める。
    AuditSectorAuthnEventId
);

/// 内部の認証イベント ID と sector ごとの値の対（仮称。AAUD-4）。
///
/// 両方を必須の引数で作り、片方だけの値は作れない。欄・口の名前はクレーム名から取らない（TASK-14）。
/// 発行の記録（[`AuditIssuance`]）の第 3 項として組み込み済み（TASK-478 2/4）。〔モック〕での確認で、AAUD-4 を確定にしない（ACPT-7）。
///
/// ```
/// use fandhe_auth_core::db_contract::{AuditAuthnEventId, AuditAuthnEventPair, AuditSectorAuthnEventId};
/// let p = AuditAuthnEventPair::new(
///     AuditAuthnEventId::new(vec![1]).unwrap(),
///     AuditSectorAuthnEventId::new(vec![2]).unwrap(),
/// );
/// assert_eq!(p.internal().as_bytes(), [1]);
/// assert_eq!(p.sector().as_bytes(), [2]);
/// ```
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{AuditAuthnEventId, AuditAuthnEventPair};
/// let _ = AuditAuthnEventPair::new(AuditAuthnEventId::new(vec![1]).unwrap());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditAuthnEventPair {
    pub(super) internal: AuditAuthnEventId,
    pub(super) sector: AuditSectorAuthnEventId,
}

impl AuditAuthnEventPair {
    /// 内部の値と sector ごとの値から作る。
    pub fn new(internal: AuditAuthnEventId, sector: AuditSectorAuthnEventId) -> Self {
        Self { internal, sector }
    }

    /// 内部の認証イベント ID。
    pub fn internal(&self) -> &AuditAuthnEventId {
        &self.internal
    }

    /// sector ごとの値。
    pub fn sector(&self) -> &AuditSectorAuthnEventId {
        &self.sector
    }
}

/// トークンの発行・更新の記録が持つ 3 項目の組（クライアント ID・`sid`・認証イベント ID の対。仮称。AAUD-2・AAUD-4）。
///
/// 3 つとも必須の引数で作り、第 3 項は内部の値と sector ごとの値の対。一部だけを持つ値は作れない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{AuditAuthnEventId, AuditClientId, AuditIssuance, AuditSid};
/// let _ = AuditIssuance::new(
///     AuditClientId::new(vec![1]).unwrap(),
///     AuditSid::new(vec![2]).unwrap(),
///     AuditAuthnEventId::new(vec![3]).unwrap(),
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditIssuance {
    pub(super) client: AuditClientId,
    pub(super) sid: AuditSid,
    pub(super) auth_event: AuditAuthnEventPair,
}

impl AuditIssuance {
    /// 3 項目から作る。
    pub fn new(client: AuditClientId, sid: AuditSid, auth_event: AuditAuthnEventPair) -> Self {
        Self {
            client,
            sid,
            auth_event,
        }
    }

    /// クライアント ID。
    pub fn client(&self) -> &AuditClientId {
        &self.client
    }

    /// `sid`。
    pub fn sid(&self) -> &AuditSid {
        &self.sid
    }

    /// 認証イベント ID の対（内部の値と sector ごとの値）。
    pub fn auth_event(&self) -> &AuditAuthnEventPair {
        &self.auth_event
    }
}

/// 確認の方法（再招待の「人による確認」の注記。仮称。HAPR-10・AAUD-19）。
///
/// 「その他」・文字列からの変換・`Default` は置かない。列挙子の追加は互換を保つ（`non_exhaustive`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AuditConfirmationMethod {
    /// 対面。
    InPerson,
    /// 電話。
    Phone,
    /// ビデオ通話。
    VideoCall,
}

/// 確認の ID の検査（ASCII の英数字・`-`・`_` の 1〜64 文字）。注記の ID と共有する（HAPR-10）。
pub(crate) fn valid_confirmation_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// 確認の ID（仮称。HAPR-10・AAUD-19）。構造に合わなければ作れない。
///
/// `Debug` は値を出さない（SECR-23）。ID に秘密値・個人情報を入れない前提は文字の検査では守れない。
///
/// ```
/// use fandhe_auth_core::db_contract::AuditConfirmationId;
/// assert!(AuditConfirmationId::new("ab-1_Z").is_some());
/// assert!(AuditConfirmationId::new("").is_none());
/// assert!(AuditConfirmationId::new("a b").is_none());
/// ```
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AuditConfirmationId(String);

impl AuditConfirmationId {
    /// 構造に合わなければ `None`。書き換え・切り詰めはしない。
    pub fn new(value: &str) -> Option<Self> {
        valid_confirmation_id(value).then(|| Self(value.to_owned()))
    }

    /// 元の文字列。保存の実装（組込み先のアダプター。別 crate）が列へ書くためだけの口で、
    /// 外へ返す応答・ログに使わない（SECR-23・AAUD-30）。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AuditConfirmationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuditConfirmationId(..)")
    }
}

/// 人による確認の記録の 3 項目（確認の明示・方法・ID。仮称。AAUD-19）。
///
/// 3 つとも必須の引数で作り、一部だけを持つ値は作れない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{AuditConfirmation, AuditConfirmationMethod};
/// let _ = AuditConfirmation::new(true, AuditConfirmationMethod::Phone);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditConfirmation {
    pub(super) confirmed: bool,
    pub(super) method: AuditConfirmationMethod,
    pub(super) id: AuditConfirmationId,
}

impl AuditConfirmation {
    /// 3 項目から作る。
    pub fn new(confirmed: bool, method: AuditConfirmationMethod, id: AuditConfirmationId) -> Self {
        Self {
            confirmed,
            method,
            id,
        }
    }

    /// 確認の明示。
    pub fn confirmed(&self) -> bool {
        self.confirmed
    }

    /// 確認の方法。
    pub fn method(&self) -> AuditConfirmationMethod {
        self.method
    }

    /// 確認の ID。
    pub fn id(&self) -> &AuditConfirmationId {
        &self.id
    }
}

/// 追記する監査の 1 件（仮称）。欄は crate の外へ公開しない。
///
/// 種別と時刻は必須。actor・対象・詳細・接続元は省ける（運用コマンドなど接続の無い事象がある）。
/// どの種別でどの欄を必須にするかは AAUD-2・AAUD-3・TASK-477 の側で決める（未決）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::NewAuditEntry;
/// let _ = NewAuditEntry { at_ms: 0 };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAuditEntry {
    pub(super) kind: AuditKind,
    pub(super) actor: Option<AuditActor>,
    pub(super) target: Option<AuditTarget>,
    pub(super) detail: Option<AuditDetail>,
    pub(super) source: Option<AuditSource>,
    pub(super) issuance: Option<AuditIssuance>,
    pub(super) confirmation: Option<AuditConfirmation>,
    pub(super) at_ms: i64,
}

impl NewAuditEntry {
    /// 種別と事象の時刻（UTC Unix ミリ秒。引数で受け、DB の時計を読まない。AUDB-16）から作る。
    pub fn new(kind: AuditKind, at_ms: i64) -> Self {
        Self {
            kind,
            actor: None,
            target: None,
            detail: None,
            source: None,
            issuance: None,
            confirmation: None,
            at_ms,
        }
    }

    /// actor を付ける。
    #[must_use]
    pub fn with_actor(mut self, actor: AuditActor) -> Self {
        self.actor = Some(actor);
        self
    }

    /// 対象を付ける。
    #[must_use]
    pub fn with_target(mut self, target: AuditTarget) -> Self {
        self.target = Some(target);
        self
    }

    /// 詳細を付ける。
    #[must_use]
    pub fn with_detail(mut self, detail: AuditDetail) -> Self {
        self.detail = Some(detail);
        self
    }

    /// 接続元を付ける。
    #[must_use]
    pub fn with_source(mut self, source: AuditSource) -> Self {
        self.source = Some(source);
        self
    }

    /// 発行の 3 項目（クライアント ID・`sid`・認証イベント ID）を付ける（AAUD-2）。
    #[must_use]
    pub fn with_issuance(mut self, issuance: AuditIssuance) -> Self {
        self.issuance = Some(issuance);
        self
    }

    /// 人による確認の 3 項目（確認の明示・方法・ID）を付ける（AAUD-19）。
    #[must_use]
    pub fn with_confirmation(mut self, confirmation: AuditConfirmation) -> Self {
        self.confirmation = Some(confirmation);
        self
    }

    /// 種別。
    pub fn kind(&self) -> AuditKind {
        self.kind
    }

    /// actor。
    pub fn actor(&self) -> Option<&AuditActor> {
        self.actor.as_ref()
    }

    /// 対象。
    pub fn target(&self) -> Option<&AuditTarget> {
        self.target.as_ref()
    }

    /// 詳細。
    pub fn detail(&self) -> Option<AuditDetail> {
        self.detail
    }

    /// 接続元。
    pub fn source(&self) -> Option<&AuditSource> {
        self.source.as_ref()
    }

    /// 発行の 3 項目。
    pub fn issuance(&self) -> Option<&AuditIssuance> {
        self.issuance.as_ref()
    }

    /// 人による確認の 3 項目。
    pub fn confirmation(&self) -> Option<&AuditConfirmation> {
        self.confirmation.as_ref()
    }

    /// 事象の時刻（UTC Unix ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }

    /// 写しの保存先へ渡す正規のバイト列（[`AuditRecordFields`](super::AuditRecordFields) と同じ作り）。
    pub fn canonical_bytes(&self) -> AuditCanonicalBytes {
        AuditRecordFields::from(self).canonical_bytes()
    }
}

/// 監査の永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// 原子的な単位: 追記は 1 操作。失敗の監査は業務の巻き戻しの後に書く（AUDB-26）。
///
/// 追記は、それだけで完結する別の単位である。ほかの操作の単位に相乗りせず、その単位の終わりまで遅らせず、その巻き戻しで一緒に消えない。
/// 本体の側の順序は [`append_failure_audit_after`](super::append_failure_audit_after) で表す。成功の監査・状態を変える操作の記録は、この口でなく操作と同じ単位で書く（AUDB-52・HOST-11）。
/// 型は単位の独立を縛れず、満たすかは実装（組込み先）と契約テストで確かめる。口を置いただけで AUDB-26 を満たしたことにはならない（ACPT-7）。
///
/// ```
/// use fandhe_auth_core::db_contract::{AuditStore, NewAuditEntry, StoreError};
/// struct Unit;
/// impl AuditStore for Unit {
///     fn append_audit_entry(
///         &self,
///         _entry: &NewAuditEntry,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Ok(()))
///     }
/// }
/// ```
///
/// 操作は必須で、本体の無い実装は通らない（既定の実装で緩めない。HOST-23）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::AuditStore;
/// struct Unit;
/// impl AuditStore for Unit {}
/// ```
pub trait AuditStore: Send + Sync {
    /// 監査を 1 件追記する（AUDB-50）。
    ///
    /// 契約:
    /// - 1 件の追記は 1 操作で完結する（AUDB-2）。既存の行を変えず、更新・削除の口は無い。
    ///   追記だけの DB 権限による拒否の実行は組込み先の主体の分離で、契約ケース `fandhe_auth_db_tests::contract::audit::append_only_cases` と `docs/records/task-611-append-only.md` が結び付ける。
    /// - 時刻は引数の `at_ms` だけを使い、DB の時計を読まない（AUDB-16・DPOL-3）。
    /// - 成否不明は [`StoreError::Unknown`]。要求 ID が無いので、そのまま繰り返さない（AUDB-28）。
    /// - トランザクション・接続・ロック・DB の誤りコード・問い合わせ文を引数・戻り値・誤りに出さない（AUDB-3・AUDB-5・DPOL-37）。
    ///
    /// - 失敗の監査では、業務の単位が終わった後の別の単位として書く（AUDB-26）。
    ///
    /// 型は原子性・権限を縛れない。実装（組込み先）の義務で、契約テストで確かめる。
    fn append_audit_entry(
        &self,
        entry: &NewAuditEntry,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_boundaries() {
        let ok64 = "a".repeat(64);
        // 'static が要るのでリークして渡す（試験のみ）。
        let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
        assert!(AuditKind::new("a").is_some());
        assert!(AuditKind::new(leak(ok64)).is_some());
        assert!(AuditKind::new(leak("a".repeat(65))).is_none());
        assert!(AuditKind::new("").is_none());
        assert!(AuditKind::new("A").is_none());
        assert!(AuditKind::new("1a").is_none());
        assert!(AuditKind::new("a b").is_none());
        assert!(AuditKind::new("a:b_c9").is_some());
        assert!(AuditKind::new("a-b").is_none());
        assert!(AuditDetail::new("bad_code").is_some());
        assert!(AuditDetail::new("Bad").is_none());
    }

    #[test]
    fn sector_event_rejects_empty() {
        assert!(AuditSectorAuthnEventId::new(Vec::new()).is_none());
    }

    #[test]
    fn pair_holds_both_values() {
        let p = AuditAuthnEventPair::new(
            AuditAuthnEventId::new(vec![1, 2]).unwrap(),
            AuditSectorAuthnEventId::new(vec![3]).unwrap(),
        );
        assert_eq!(p.internal().as_bytes(), [1, 2]);
        assert_eq!(p.sector().as_bytes(), [3]);
    }

    #[test]
    fn pair_debug_hides_values_and_fixes_item_names() {
        let p = AuditAuthnEventPair::new(
            AuditAuthnEventId::new(vec![0xAB, 0xCD]).unwrap(),
            AuditSectorAuthnEventId::new(vec![0xEF]).unwrap(),
        );
        assert_eq!(
            format!("{p:?}"),
            "AuditAuthnEventPair { internal: AuditAuthnEventId(..), sector: AuditSectorAuthnEventId(..) }"
        );
    }

    #[test]
    fn debug_hides_values() {
        let v4 = AuditSource::new(
            "192.0.2.7".parse().unwrap(),
            Some("198.51.100.9".parse().unwrap()),
        );
        let v6 = AuditSource::new("2001:db8::1".parse().unwrap(), None);
        for s in [format!("{v4:?}"), format!("{v6:?}")] {
            assert_eq!(s, "AuditSource(..)");
        }
        let id = PrincipalId::new(vec![0xAB, 0xCD]).unwrap();
        let e = NewAuditEntry::new(AuditKind::new("k").unwrap(), 1)
            .with_actor(AuditActor::Principal(id.clone()))
            .with_target(AuditTarget::Principal(id))
            .with_source(v4);
        let s = format!("{e:?}");
        // ID・接続元は値を出さず `(..)` に正規化される（全体の形で固定する）。
        let want = [
            "NewAuditEntry { kind: AuditKind(\"k\"),",
            " actor: Some(Principal(PrincipalId(..))),",
            " target: Some(Principal(PrincipalId(..))),",
            " detail: None, source: Some(AuditSource(..)), issuance: None, confirmation: None, at_ms: 1 }",
        ]
        .concat();
        assert_eq!(s, want);
    }

    #[test]
    fn builder_roundtrip() {
        let kind = AuditKind::new("k").unwrap();
        let bare = NewAuditEntry::new(kind, 5);
        assert_eq!(bare.kind(), kind);
        assert_eq!(bare.at_ms(), 5);
        assert!(bare.actor().is_none() && bare.target().is_none());
        assert!(bare.detail().is_none() && bare.source().is_none());
        let src = AuditSource::new("192.0.2.1".parse().unwrap(), None);
        let full = bare
            .with_detail(AuditDetail::new("d").unwrap())
            .with_source(src.clone());
        assert_eq!(full.detail().unwrap().as_str(), "d");
        assert_eq!(full.source(), Some(&src));
        assert_eq!(src.peer().to_string(), "192.0.2.1");
        assert!(src.client().is_none());
        assert!(full.issuance().is_none());
        let iss = issuance();
        let with = full.with_issuance(iss.clone());
        assert_eq!(with.issuance(), Some(&iss));
        assert_eq!(iss.client().as_bytes(), [9, 8, 7]);
        assert_eq!(iss.sid().as_bytes(), [6]);
        assert_eq!(iss.auth_event().internal().as_bytes(), [5, 4]);
        assert_eq!(iss.auth_event().sector().as_bytes(), [0x5E, 1]);
    }

    #[test]
    fn issuance_keeps_internal_and_sector_apart() {
        // AAUD-4・CLM-31 (4): 両方の値を別々に読み返せる。
        let a = issuance().auth_event().clone();
        assert_ne!(a.internal().as_bytes(), a.sector().as_bytes());
    }

    fn issuance() -> AuditIssuance {
        AuditIssuance::new(
            AuditClientId::new(vec![9, 8, 7]).unwrap(),
            AuditSid::new(vec![6]).unwrap(),
            AuditAuthnEventPair::new(
                AuditAuthnEventId::new(vec![5, 4]).unwrap(),
                AuditSectorAuthnEventId::new(vec![0x5E, 1]).unwrap(),
            ),
        )
    }

    #[test]
    fn issuance_ids_reject_empty() {
        assert!(AuditClientId::new(Vec::new()).is_none());
        assert!(AuditSid::new(Vec::new()).is_none());
        assert!(AuditAuthnEventId::new(Vec::new()).is_none());
    }

    #[test]
    fn issuance_debug_hides_values() {
        let e = NewAuditEntry::new(AuditKind::new("k").unwrap(), 1).with_issuance(issuance());
        let s = format!("{e:?}");
        for w in [
            "AuditClientId(..)",
            "AuditSid(..)",
            "AuditAuthnEventId(..)",
            "AuditSectorAuthnEventId(..)",
        ] {
            assert!(s.contains(w), "{w}");
        }
        assert!(!s.contains("[9, 8, 7]") && !s.contains("[5, 4]") && !s.contains("[94, 1]"));
    }

    #[test]
    fn confirmation_id_bounds() {
        assert!(AuditConfirmationId::new("").is_none());
        assert!(AuditConfirmationId::new("a").is_some());
        assert!(AuditConfirmationId::new(&"a".repeat(64)).is_some());
        assert!(AuditConfirmationId::new(&"a".repeat(65)).is_none());
        for bad in ["a b", "a\nb", "é", "a/b", "ＡＢ"] {
            assert!(AuditConfirmationId::new(bad).is_none(), "{bad:?}");
        }
        let n = (0u8..=0x7f)
            .filter(|b| AuditConfirmationId::new(&char::from(*b).to_string()).is_some())
            .count();
        assert_eq!(n, 64);
    }

    #[test]
    fn confirmation_roundtrip_and_debug_hides_id() {
        let c = AuditConfirmation::new(
            true,
            AuditConfirmationMethod::Phone,
            AuditConfirmationId::new("SeCrEt-42").unwrap(),
        );
        assert!(c.confirmed());
        assert_eq!(c.method(), AuditConfirmationMethod::Phone);
        assert_eq!(c.id().as_str(), "SeCrEt-42");
        let e = NewAuditEntry::new(AuditKind::new("k").unwrap(), 1).with_confirmation(c.clone());
        assert_eq!(e.confirmation(), Some(&c));
        for s in [format!("{e:?}"), format!("{e:#?}")] {
            assert!(
                !s.contains("SeCrEt") && s.contains("AuditConfirmationId(..)"),
                "{s}"
            );
        }
    }
}
