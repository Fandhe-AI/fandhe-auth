//! 領域「credential」の契約 trait（TASK-584 2/8・TASK-587 1/4。AUDB-1・AUDB-8）。
//!
//! 名前・型・操作の形はすべて仮称で人の確認待ち（ACPT-7）。型を置いただけで AUDB-8 を満たしたことにはならず、
//! 満たすかは DB ごとの実装（組込み先）と契約テスト（#715）で確かめる。
//! passkey 等の一部は任意の別 crate へ移る予定（B-store、`D-2026-12-03-20`）。`LIB-15` の判定の記録までは今の置き場で扱う。
//! 一覧・署名カウンタ・名前の変更などの操作は TASK-606 で足す。

use std::fmt;
use std::future::Future;

use super::{PrincipalId, StoreError};

/// credential ID（不透明なバイト列。仮称）。比較はバイト列の完全一致。
///
/// 空は作れない。本人に結び付きうる識別子なので、`Debug` は値を出さない（SECR-23）。
/// 長さの上限・表現・列の型は DB ごとの実装の事柄で、ここでは決めない（AUDB-39。移管済みで、実行は組込み先）。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CredentialId(Vec<u8>);

impl CredentialId {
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

impl fmt::Debug for CredentialId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CredentialId(..)")
    }
}

/// 登録する credential（仮称）。欄は private。
///
/// 持つのは AUDB-8 が要る 2 つだけ。公開鍵などの属性は、それを使う TASK が足す（欄の追加は破壊的変更）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCredential {
    principal: PrincipalId,
    credential_id: CredentialId,
}

impl NewCredential {
    /// 本人と credential ID から作る。
    pub fn new(principal: PrincipalId, credential_id: CredentialId) -> Self {
        Self {
            principal,
            credential_id,
        }
    }

    /// 属する本人。
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// credential ID。
    pub fn credential_id(&self) -> &CredentialId {
        &self.credential_id
    }
}

/// credentialの永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// 原子的な単位: 登録は 1 操作で、全体で一意・1 本人だけに属することを守る（AUDB-8）。
///
/// ```
/// use fandhe_auth_core::db_contract::{CredentialStore, NewCredential, StoreError};
/// struct Unit;
/// impl CredentialStore for Unit {
///     fn register_credential(
///         &self,
///         _credential: &NewCredential,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Ok(()))
///     }
/// }
/// ```
///
/// 操作は必須で、本体の無い実装は通らない（既定の実装で緩めない。HOST-23）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::CredentialStore;
/// struct Unit;
/// impl CredentialStore for Unit {}
/// ```
pub trait CredentialStore: Send + Sync {
    /// credential を登録する（AUDB-8）。
    ///
    /// 契約:
    /// - credential ID は全ての本人をまたいで一意で、1 つの credential は 1 本人だけに属する。
    /// - 1 つの原子的な操作で、一意性は DB の条件（一意制約）で守る。読んでから書く 2 往復に分けない（AUDB-2・AUDB-15）。
    ///   トランザクション・接続・ロックを外に出さない（AUDB-3・DPOL-37）。
    /// - 同じ credential ID が既にあれば、どの本人からの要求でも登録しない。上書きも本人の付け替えもしない。
    ///   結果は [`StoreError::Rejected`]（[`Rejection::AlreadyRegistered`](super::Rejection::AlreadyRegistered)）で、契約の結果なので再試行しない（AUDB-5・AUDB-30）。
    /// - 成否不明は [`StoreError::Unknown`] で返す。成功と読まない。登録は要求 ID を持たないので、そのまま繰り返さない（AUDB-28）。
    /// - 同時に出しても成功はちょうど 1 件（契約テストは #715）。
    /// - 誤りは DB の誤りコード・問い合わせ文・ロックの名前を運ばない（AUDB-5・LIB-3）。
    ///   拒否の種類は内部の分類で、利用者への応答にそのまま出さない（THRT-25）。
    ///
    /// 型は原子性を縛れない。実装（組込み先）の義務で、契約テストで確かめる。
    ///
    /// 未決（決める人は利用者）: 登録を HOST-11 の同じ単位の記録の対象にするか、AUDB-79 (b) の許可の消費との同一トランザクションの関係。
    fn register_credential(
        &self,
        credential: &NewCredential,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}
