//! 領域「WebAuthn の state」の契約 trait（TASK-584 2/8・TASK-588 1/4。AUDB-1・AUDB-9）。
//!
//! 名前・型・操作の形はすべて仮称で人の確認待ち（ACPT-7）。型を置いただけで AUDB-9 を満たしたことにはならず、
//! 満たすかは DB ごとの実装（組込み先）と契約テスト（#720・#721）で確かめる。
//! state の種類と作った本人の照合は TASK-190（`PKEY-14`）で足す。この段の payload は不透明なバイト列。
//! passkey の一部は任意の別 crate へ移る予定（B-store、`D-2026-12-03-20`）。`LIB-15` の判定の記録までは今の置き場で扱う。

use std::fmt;
use std::future::Future;

use fandhe_auth_secret::SecretString;

use super::StoreError;

/// state の ID（不透明なバイト列。仮称。`PKEY-9` の `state_id`）。比較はバイト列の完全一致。
///
/// 空は作れない。`Debug` は値・長さを出さない（SECR-23）。UUID などの形は前提にしない。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct WebauthnStateId(Vec<u8>);

impl WebauthnStateId {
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

impl fmt::Debug for WebauthnStateId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WebauthnStateId(..)")
    }
}

/// state の本体（challenge を含みうる不透明なバイト列。仮称）。秘密値として扱う（暫定。人の判断待ち）。
///
/// 空は作れない。値は `fandhe-auth-secret` の秘密値の型（`SecretString`）に 16 進で包んで持ち、生の `Vec<u8>` を欄に持たない
/// （SECR-30・SECR-33）。取り出しは [`WebauthnStatePayload::expose`] だけ（SECR-16）。
/// `Debug` は固定の文字列で値・長さを出す経路を持たず、`Display`・`Serialize`・`PartialEq` は実装しない（SECR-11・SECR-12・SECR-17）。
/// 中身の形（種類・本人・webauthn-rs の state）は TASK-190 が決める。
/// 未決（決める人は利用者。ACPT-7）: challenge を秘密値の一覧（SECR-10・SECR-29）に入れるか。
/// ここでは安全側で秘密値扱いにしており、暫定である。比較が要るなら定数時間の比較を secret 側に置く（この段では足さない）。
#[derive(Clone)]
pub struct WebauthnStatePayload(SecretString);

const HEX: &[u8; 16] = b"0123456789abcdef";

impl WebauthnStatePayload {
    /// 空なら `None`。
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        if bytes.is_empty() {
            return None;
        }
        let mut hex = String::with_capacity(bytes.len() * 2);
        for b in &bytes {
            hex.push(char::from(HEX[usize::from(b >> 4)]));
            hex.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
        Some(Self(SecretString::new(hex)))
    }

    /// 値を明示的に取り出す唯一の経路（SECR-16）。保存の直前だけで呼び、戻り値をログ・誤り・記録に渡さない。
    pub fn expose(&self) -> Vec<u8> {
        let h = self.0.expose().as_bytes();
        (0..h.len())
            .step_by(2)
            .map(|i| (nibble(h[i]) << 4) | nibble(h[i + 1]))
            .collect()
    }
}

fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        _ => c - b'a' + 10,
    }
}

impl fmt::Debug for WebauthnStatePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WebauthnStatePayload(..)")
    }
}

/// 保存する state（仮称）。欄は private。
///
/// 本体が秘密値扱いのため `PartialEq` は実装しない。期限は UTC の Unix ミリ秒。`now_ms < expires_at_ms` のときだけ有効（AUDB-9）。
#[derive(Debug, Clone)]
pub struct WebauthnState {
    id: WebauthnStateId,
    expires_at_ms: i64,
    payload: WebauthnStatePayload,
}

impl WebauthnState {
    /// ID・期限・本体から作る。
    pub fn new(id: WebauthnStateId, expires_at_ms: i64, payload: WebauthnStatePayload) -> Self {
        Self {
            id,
            expires_at_ms,
            payload,
        }
    }

    /// state の ID。
    pub fn id(&self) -> &WebauthnStateId {
        &self.id
    }

    /// 期限（UTC の Unix ミリ秒）。
    pub fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }

    /// 本体。
    pub fn payload(&self) -> &WebauthnStatePayload {
        &self.payload
    }
}

/// WebAuthn の stateの永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// 原子的な単位: 消費は期限の判定を含む 1 つの条件付きの更新で、成功はちょうど 1 件（AUDB-9・AUDB-16）。
///
/// ```
/// use fandhe_auth_core::db_contract::{
///     StoreError, WebauthnState, WebauthnStateId, WebauthnStateStore,
/// };
/// struct Unit;
/// impl WebauthnStateStore for Unit {
///     fn issue_webauthn_state(
///         &self,
///         _state: &WebauthnState,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Ok(()))
///     }
///     fn consume_webauthn_state(
///         &self,
///         _id: &WebauthnStateId,
///         _now_ms: i64,
///     ) -> impl std::future::Future<Output = Result<Option<WebauthnState>, StoreError>> + Send {
///         std::future::ready(Ok(None))
///     }
/// }
/// ```
///
/// 操作は必須で、本体の無い実装は通らない（既定の実装で緩めない。HOST-23）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::WebauthnStateStore;
/// struct Unit;
/// impl WebauthnStateStore for Unit {}
/// ```
pub trait WebauthnStateStore: Send + Sync {
    /// state を保存する（AUDB-9）。
    ///
    /// 契約:
    /// - 1 つの原子的な操作で、同じ ID の state が既にあれば（消費済みを含む）保存しない。上書きしない（消費済みを未消費に戻さないため）。
    ///   結果は [`StoreError::Rejected`]（[`Rejection::AlreadyRegistered`](super::Rejection::AlreadyRegistered)）で、再試行しない（AUDB-5・AUDB-30）。
    /// - 成否不明は [`StoreError::Unknown`] で返す。成功と読まない（AUDB-28）。
    /// - 誤りは DB の誤りコード・問い合わせ文・ロックの名前を運ばない（AUDB-5・LIB-3）。
    fn issue_webauthn_state(
        &self,
        state: &WebauthnState,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// state を一度だけ消費する（AUDB-9。`PKEY-10`）。
    ///
    /// 契約:
    /// - 未消費で `now_ms < expires_at_ms` のときだけ `Ok(Some(state))` を返し、同じ 1 つの条件付きの更新で消費済みにする。
    ///   読んでから書く 2 往復に分けない。トランザクション・接続・ロックを外に出さない（AUDB-2・AUDB-3・AUDB-15・DPOL-37）。
    /// - 期限は引数の `now_ms` だけで判定し、DB・プロセスの時計を読まない（AUDB-16）。`now_ms == expires_at_ms` は期限切れ。
    /// - 消費済みは時刻によらず `Rejected(AlreadyConsumed)`。未消費で期限切れは `Rejected(Expired)` で、状態を変えない。
    /// - 保存されていない ID は `Ok(None)`。成功と読まない（`Rejection` に該当の種類を足すかは未決で、決める人は利用者）。
    /// - 同時に出しても成功はちょうど 1 件。消費の後の再提示の成功は 0 件（契約テストは `fandhe-auth-db-tests` の `contract::webauthn_state`。ADB-2）。
    /// - 成否不明は `Unknown`。成功と読まない（AUDB-28）。拒否の種類は利用者への応答にそのまま出さない（THRT-25）。
    ///
    /// 型は原子性を縛れない。実装（組込み先）の義務で、契約テストで確かめる。
    /// 呼び出し側（TASK-190）も `expires_at_ms` を確かめ直す想定（申し送り。決定ではない）。
    fn consume_webauthn_state(
        &self,
        id: &WebauthnStateId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<WebauthnState>, StoreError>> + Send;
}
