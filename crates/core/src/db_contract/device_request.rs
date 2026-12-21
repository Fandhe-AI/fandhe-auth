//! 領域「デバイスコード」の契約 trait（TASK-584 2/8。AUDB-1）。
//!
//! 名前・型・操作の形はすべて仮称で人の確認待ち（ACPT-7）。型を置いただけで AUDB-13 を満たしたことにはならず、
//! 原子性は DB ごとの実装（組込み先）の義務で、契約テスト（TASK-591 3/4・4/4）で確かめる。
//! 任意の別 crate へ移る予定（B-store）。`LIB-15` の判定の記録までは今の置き場で扱う。

use std::fmt;
use std::future::Future;

use fandhe_auth_secret::SecretString;

use super::StoreError;

/// デバイスコードの要求の状態（AUDB-13。名前は仮称で人の確認待ち）。
///
/// 集合は 5 つで閉じている。契約テストで網羅の `match` を使うため `non_exhaustive` にしない。
/// 秘密値を持たないので `Debug` は派生でよい。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceRequestState {
    /// 待機。
    Pending,
    /// 承認。
    Approved,
    /// 拒否。
    Denied,
    /// 交換済み。
    Exchanged,
    /// 期限切れ。
    Expired,
}

/// 状態を進める種類（AUDB-13）。`Expire` は渡した時刻で期限に達したことを表す（AUDB-16）。
///
/// 集合は 4 つで閉じている。契約テストで網羅の `match` を使うため `non_exhaustive` にしない。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceRequestStep {
    /// 承認する。
    Approve,
    /// 拒否する。
    Deny,
    /// 交換する。
    Exchange,
    /// 期限に達した。
    Expire,
}

impl DeviceRequestStep {
    /// 全ての種類。
    pub const ALL: [Self; 4] = [Self::Approve, Self::Deny, Self::Exchange, Self::Expire];
}

impl DeviceRequestState {
    /// 全ての状態。
    pub const ALL: [Self; 5] = [
        Self::Pending,
        Self::Approved,
        Self::Denied,
        Self::Exchanged,
        Self::Expired,
    ];

    /// 作られた直後の状態。
    pub const INITIAL: Self = Self::Pending;

    /// 遷移表。許さない組は `None`。
    ///
    /// | 今の状態 | Approve | Deny | Exchange | Expire |
    /// | --- | --- | --- | --- | --- |
    /// | Pending | Approved | Denied | - | Expired |
    /// | Approved | - | - | Exchanged | Expired |
    /// | Denied・Exchanged・Expired | - | - | - | - |
    ///
    /// 根拠は AUDB-13・DGRT-10。承認後に未交換のまま期限を過ぎた要求を期限切れとするのは
    /// DGRT-34 による。DGRT-10 の字句との緊張は Claude の読みで、決定ではない（決める人は利用者）。
    /// 期限切れを保存する状態にするか、時刻から導くかは未決（決める人は利用者）。契約は観測できる形だけで縛る
    /// （期限に達した `Pending`・`Approved` はどの遷移も成功せず、読む口では `Expired` と見える。TASK-591 2/4）。
    /// 型と表だけでは AUDB-13 を満たしたことにならず、原子性も縛らない（AUDB-2・AUDB-15）。
    ///
    /// ```
    /// use fandhe_auth_core::db_contract::{DeviceRequestState as S, DeviceRequestStep as T};
    /// assert_eq!(S::Pending.after(T::Approve), Some(S::Approved));
    /// assert_eq!(S::Denied.after(T::Exchange), None);
    /// ```
    #[must_use]
    pub const fn after(self, step: DeviceRequestStep) -> Option<Self> {
        use DeviceRequestStep as T;
        match (self, step) {
            (Self::Pending, T::Approve) => Some(Self::Approved),
            (Self::Pending, T::Deny) => Some(Self::Denied),
            (Self::Pending, T::Expire) => Some(Self::Expired),
            (Self::Approved, T::Exchange) => Some(Self::Exchanged),
            (Self::Approved, T::Expire) => Some(Self::Expired),
            (Self::Pending, T::Exchange)
            | (Self::Approved, T::Approve | T::Deny)
            | (Self::Denied | Self::Exchanged | Self::Expired, _) => None,
        }
    }

    /// 出ていく遷移を持たない状態か。
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Denied | Self::Exchanged | Self::Expired)
    }
}

/// 要求の内部 ID（不透明なバイト列。仮称。PoC-9 の `request_id` に当たる）。比較はバイト列の完全一致。
///
/// 空は作れない。`Debug` は値・長さを出さない（SECR-23）。デバイスコード・ユーザーコードそのものは鍵にしない
/// （3 つの鍵の結び付けは `AUDB-51`。この段では扱わない）。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct DeviceRequestId(Vec<u8>);

impl DeviceRequestId {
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

impl fmt::Debug for DeviceRequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceRequestId(..)")
    }
}

/// 待機で作る要求（仮称）。期限は UTC の Unix ミリ秒。`now_ms < expires_at_ms` の間だけ有効（AUDB-16）。
#[derive(Debug, Clone)]
pub struct NewDeviceRequest {
    id: DeviceRequestId,
    expires_at_ms: i64,
}

impl NewDeviceRequest {
    /// ID と期限から作る。
    pub fn new(id: DeviceRequestId, expires_at_ms: i64) -> Self {
        Self { id, expires_at_ms }
    }

    /// 要求の ID。
    pub fn id(&self) -> &DeviceRequestId {
        &self.id
    }

    /// 期限（UTC の Unix ミリ秒）。
    pub fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }
}

/// ユーザーコードの HMAC（32 バイト。`DGRT-23`・`SECR-34`。名前は仮称で人の確認待ち）。
///
/// HMAC の出力だけを運び、鍵も平文も持たない。値は `fandhe-auth-secret` の `SecretString`（16 進）で持ち、
/// 取り出しは [`UserCodeHmac::expose`] だけ（`SECR-10`・`SECR-16`・`SECR-30`。秘密値扱いは安全側の暫定で、
/// 一覧に含めるかは人の確認待ち。`SECR-15`・`SECR-31`・`ACPT-7`）。
/// `Debug` は固定の文字列で、`Display`・`Serialize`・`PartialEq` は無い。比較は実装側が `expose()` の値で行う。
/// 3/8 の `LowEntropyHmac` との置き換えは `TASK-508`（`docs/records/task-504-storage-forms.md` の 4/8 の節）。
///
/// `Display`・`PartialEq`・`AsRef`・`Deref` が無いこと（暗黙の取り出しを許さない。`SECR-13`・`SECR-32`）:
///
/// ```compile_fail
/// let h = fandhe_auth_core::db_contract::UserCodeHmac::new([0; 32]);
/// let _ = format!("{h}");
/// ```
///
/// ```compile_fail
/// let a = fandhe_auth_core::db_contract::UserCodeHmac::new([0; 32]);
/// let b = a.clone();
/// let _ = a == b;
/// ```
///
/// ```compile_fail
/// let h = fandhe_auth_core::db_contract::UserCodeHmac::new([0; 32]);
/// let _: &[u8] = h.as_ref();
/// ```
#[derive(Clone)]
pub struct UserCodeHmac(SecretString);

impl UserCodeHmac {
    /// HMAC の出力から作る。
    pub fn new(bytes: [u8; 32]) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut hex = String::with_capacity(64);
        for b in bytes {
            hex.push(char::from(HEX[usize::from(b >> 4)]));
            hex.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
        Self(SecretString::new(hex))
    }

    /// 値を明示的に取り出す唯一の経路（`SECR-16`）。保存の列に入れる直前・比較の直前だけで呼び、戻り値をログ・誤り・記録に渡さない。
    pub fn expose(&self) -> [u8; 32] {
        let h = self.0.expose().as_bytes();
        let mut out = [0u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = (nibble(h[2 * i]) << 4) | nibble(h[2 * i + 1]);
        }
        out
    }
}

fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        _ => c - b'a' + 10,
    }
}

impl fmt::Debug for UserCodeHmac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserCodeHmac(..)")
    }
}

/// デバイスコードの永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// 原子的な単位: 承認・拒否・交換は一方向の遷移で、それぞれ 1 つの条件付きの更新（AUDB-13）。
/// 判定と書き込みを分けず、トランザクション・接続・ロックを外に出さない（AUDB-2・AUDB-3・AUDB-15）。
///
/// 遷移の操作の共通の契約:
/// - 成功: 保存された状態が [`DeviceRequestState::after`] の許す元の状態で、かつ `now_ms < expires_at_ms` のときだけ `Ok(())`。
///   同時に出しても成功はちょうど 1 件で、成功しなかった操作は状態を変えない。
/// - 期限: 引数の `now_ms` だけで判定し、DB・プロセスの時計を読まない。`now_ms == expires_at_ms` は期限切れ（AUDB-16）。
///   期限に達した `Pending`・`Approved` は [`Rejection::Expired`](super::Rejection::Expired)（DGRT-34）。状態は変えない。
/// - それ以外の拒否（終端・許さない元の状態・保存されていない ID）は区別せず
///   [`Rejection::AlreadyConsumed`](super::Rejection::AlreadyConsumed)。どの行も変えない（THRT-25）。
///   この種類の流用と、HOST-11 の同じ単位の記録を取るかは未決（決める人は利用者）。契約の結果なので再試行しない（AUDB-30）。
/// - 成否不明は [`StoreError::Unknown`]。成功と読まない（AUDB-28）。誤りは DB の誤りコード・文・ロックの名前を運ばない（AUDB-5・LIB-3）。
/// - 発行してよいかは [`exchange_device_request`](Self::exchange_device_request) の成功だけで決め、
///   [`device_request_state`](Self::device_request_state) の値では決めない。
///
/// ```
/// use fandhe_auth_core::db_contract::{
///     DeviceRequestId, DeviceRequestState, DeviceRequestStore, NewDeviceRequest, StoreError, UserCodeHmac,
/// };
/// struct Unit;
/// impl DeviceRequestStore for Unit {
///     fn start_device_request(&self, _: &NewDeviceRequest) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Ok(()))
///     }
///     fn insert_unique_user_code(&self, _: &NewDeviceRequest, _: &UserCodeHmac, _: i64) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Ok(()))
///     }
///     fn approve_device_request(&self, _: &DeviceRequestId, _: i64) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Ok(()))
///     }
///     fn deny_device_request(&self, _: &DeviceRequestId, _: i64) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Ok(()))
///     }
///     fn exchange_device_request(&self, _: &DeviceRequestId, _: i64) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Ok(()))
///     }
///     fn device_request_state(&self, _: &DeviceRequestId, _: i64) -> impl std::future::Future<Output = Result<Option<DeviceRequestState>, StoreError>> + Send {
///         std::future::ready(Ok(None))
///     }
/// }
/// ```
///
/// 操作は必須で、本体の無い実装は通らない（既定の実装で緩めない。HOST-23）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::DeviceRequestStore;
/// struct Unit;
/// impl DeviceRequestStore for Unit {}
/// ```
pub trait DeviceRequestStore: Send + Sync {
    /// 待機で保存する（AUDB-13）。
    ///
    /// 同じ ID が既にあれば保存せず上書きしない。結果は
    /// [`Rejection::AlreadyRegistered`](super::Rejection::AlreadyRegistered)（AUDB-30）。
    ///
    /// ユーザーコードの HMAC を持たない行を保存する口で、HMAC の一意性は検査しない。
    /// ユーザーコードを伴う開始は [`insert_unique_user_code`](Self::insert_unique_user_code)
    /// で保存し、この口で代えない（DGRT-23・SECR-34）。
    fn start_device_request(
        &self,
        request: &NewDeviceRequest,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// ユーザーコードの HMAC と一緒に待機で保存する（`DGRT-23`・`SECR-34`・`AUDB-44`。名前は仮称）。
    ///
    /// - 成功: 同じ ID の行も、同じ HMAC を持つ有効な要求も無いときだけ `Ok(())`。1 つの原子的な単位で保存する。
    ///   有効とは `Pending`・`Approved` で、かつ `now_ms < expires_at_ms`（AUDB-16）。
    /// - 同じ ID が既にある: `AlreadyRegistered`。上書きしない。
    /// - 同じ HMAC の有効な要求がある: [`Rejection::Collision`](super::Rejection::Collision)。保存せず、保持側も変えない。
    /// - 同時: 同じ HMAC の開始を同時に出しても成功は高々 1 件。DB の一意性の制約で防ぎ、読んでから書く判定にしない（AUDB-2・AUDB-15）。
    /// - 終端・期限切れの要求が持つ HMAC を再び使えるようにするかは実装に任せ、契約は縛らない（未決。決める人は利用者）。
    /// - 誤りは DB の誤りコード・制約の名前・値を運ばない（AUDB-5・SECR-23）。成否不明は [`StoreError::Unknown`]（AUDB-28）。
    /// - 必須のメソッド（破壊的変更。HOST-23。`docs/records/task-504-storage-forms.md` の 4/8 の節）。
    fn insert_unique_user_code(
        &self,
        request: &NewDeviceRequest,
        user_code: &UserCodeHmac,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// `Pending` → `Approved`（共通の契約は trait の doc）。
    fn approve_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// `Pending` → `Denied`（共通の契約は trait の doc）。
    fn deny_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// `Approved` → `Exchanged`。一度だけの消費（DGRT-9・DGRT-10。共通の契約は trait の doc）。
    fn exchange_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 今の状態を読む。保存されていなければ `None`。
    ///
    /// 期限に達した `Pending`・`Approved` は `Some(Expired)` と見える。書き込みは持たない。
    fn device_request_state(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<DeviceRequestState>, StoreError>> + Send;
}
