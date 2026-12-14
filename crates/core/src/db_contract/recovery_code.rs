//! 領域「復旧コード」の契約 trait（TASK-584 2/8・TASK-590 1/4。AUDB-1・AUDB-12）。
//!
//! 名前・型・操作の形はすべて仮称で人の確認待ち（ACPT-7）。型を置いただけで AUDB-12 を満たしたことにはならず、
//! 満たすかは DB ごとの実装（組込み先）と契約テスト（#734・#735）で確かめる。

use std::fmt;
use std::future::Future;

use fandhe_auth_secret::SecretString;

use super::{PrincipalId, StoreError};

/// 復旧コードの識別部（不透明なバイト列。仮称）。比較はバイト列の完全一致。
///
/// 空は作れない。本人に結び付きうるので、`Debug` は値を出さない（SECR-23）。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct RecoveryCodeId(Vec<u8>);

impl RecoveryCodeId {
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

impl fmt::Debug for RecoveryCodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryCodeId(..)")
    }
}

/// 提示された復旧コード 1 本（仮称）。欄は private。
///
/// 本人・識別部・秘密部を持つ。秘密部は平文の [`SecretString`] で受け、ハッシュ化と比較は実装（組込み先）が行う
/// （core に暗号の依存を足さない。DPOL-47・LIB-2）。`Debug` は固定の文字列で、`Display`・`PartialEq`・`Clone` は実装しない（SECR-11・SECR-30）。
pub struct PresentedRecoveryCode {
    principal: PrincipalId,
    id: RecoveryCodeId,
    secret: SecretString,
}

impl PresentedRecoveryCode {
    /// 秘密部が空なら `None`。
    pub fn new(principal: PrincipalId, id: RecoveryCodeId, secret: SecretString) -> Option<Self> {
        if secret.expose().is_empty() {
            None
        } else {
            Some(Self {
                principal,
                id,
                secret,
            })
        }
    }

    /// 本人。
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// 識別部。
    pub fn id(&self) -> &RecoveryCodeId {
        &self.id
    }

    /// 秘密部。`expose` はハッシュ化の直前だけで呼ぶ（SECR-16）。
    pub fn secret(&self) -> &SecretString {
        &self.secret
    }
}

impl fmt::Debug for PresentedRecoveryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PresentedRecoveryCode(<redacted>)")
    }
}

/// 復旧コードの永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// 原子的な単位: 消費は 1 操作で、成功はちょうど 1 件（AUDB-12）。
///
/// ```
/// use fandhe_auth_core::db_contract::{PresentedRecoveryCode, RecoveryCodeStore, StoreError};
/// struct Unit;
/// impl RecoveryCodeStore for Unit {
///     fn consume_recovery_code(
///         &self,
///         _code: &PresentedRecoveryCode,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Ok(()))
///     }
/// }
/// ```
///
/// 操作は必須で、本体の無い実装は通らない（既定の実装で緩めない。HOST-23）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::RecoveryCodeStore;
/// struct Unit;
/// impl RecoveryCodeStore for Unit {}
/// ```
// TODO(TASK-621): 復旧の開始の 1 操作（消費と復旧セッションの発行）を足す。開始の経路では消費の操作だけを呼ばない。
pub trait RecoveryCodeStore: Send + Sync {
    /// 提示された復旧コードを消費する（AUDB-12）。
    ///
    /// 契約:
    /// - 1 コード 1 行（SECR-3）。識別部で行を引き、本人の一致と秘密部のハッシュの一致を確かめ、未消費のときだけ
    ///   条件付き更新で消費済みにする。1 つの原子的な操作で、読んでから書く 2 往復に分けない（AUDB-2・AUDB-15）。
    ///   秘密部は鍵なしの SHA-256 だけで保存し、平文・可逆な形で保存しない（SECR-4・SECR-2）。
    /// - 成功は `Ok(())`。同じコードを同時に出しても成功はちょうど 1 件で、照合と消費の間の遅延の長さによらない
    ///   （契約テストは #734・#735）。
    /// - 識別部が無い・別の本人のコード・秘密部の不一致・消費済みは、区別せず同じ
    ///   [`StoreError::Rejected`]（[`Rejection::AlreadyConsumed`](super::Rejection::AlreadyConsumed)）を返し、どの行も変えない
    ///   （THRT-25。別の本人が出しても持ち主のコードは使えるまま。LIFE-24）。契約の結果なので再試行しない（AUDB-30）。
    /// - 実装は、この条件付き更新を、復旧の開始の 1 操作（TASK-621）の中で同じトランザクション・同じ条件で行えるように書く
    ///   （`D-2026-12-12-14`）。トランザクション・接続・ロック・DB の誤りコード・問い合わせ文を引数・戻り値・誤りに出さない
    ///   （AUDB-3・AUDB-5・DPOL-37）。時刻は受けない。
    /// - 誤りと `Debug` に秘密部を出さない（SECR-23・SECR-24）。
    ///
    /// 型は原子性を縛れない。実装（組込み先）の義務で、契約テストで確かめる。
    ///
    /// 未決（決める人は利用者）: 消費を HOST-11 の同じ単位の記録の対象にするか（TASK-621 で扱う）、
    /// 一様の拒否に `AlreadyConsumed` を使うこと。
    fn consume_recovery_code(
        &self,
        code: &PresentedRecoveryCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}
