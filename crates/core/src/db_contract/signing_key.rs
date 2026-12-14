//! 領域「署名鍵」の契約 trait（TASK-584 2/8・TASK-600 1/6。AUDB-1・AUDB-24）。
//!
//! 名前・型・操作の形はすべて仮称で人の確認待ち（ACPT-7）。型を置いただけで AUDB-24 を満たしたことにはならず、
//! 満たすかは DB ごとの実装（組込み先）と契約テスト（#795・#797・#798）で確かめる。
//! 04 には `KeyStore` の仮称もある。任意の別 crate へ移る予定（B-store）。`LIB-15` の判定の記録までは今の置き場で扱う。

use std::fmt;
use std::future::Future;

use super::StoreError;
use crate::signing_alg::SigningAlg;

/// 署名鍵の識別子 kid（不透明な非空の文字列。仮称）。比較は完全一致。
///
/// 採番の形式（SIGN-27）と長さの上限はこの層では決めない（鍵管理部と DB ごとの実装の事柄）。
/// JWKS に出る公開の値だが、他の ID 型にそろえて `Debug` は値を出さない。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SigningKeyId(String);

impl SigningKeyId {
    /// 空なら `None`。
    pub fn new(kid: String) -> Option<Self> {
        if kid.is_empty() {
            None
        } else {
            Some(Self(kid))
        }
    }

    /// 元の文字列。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SigningKeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKeyId(..)")
    }
}

/// 登録・切替で渡す鍵（仮称）。欄は private。
///
/// kid と方式だけを持つ。鍵の材料は AUDB-24 に要らないので持たず、使う TASK が足す
/// （欄の追加は破壊的変更）。方式は文字列でなく [`SigningAlg`] で受ける（SIGN-6・SIGN-8）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSigningKey {
    kid: SigningKeyId,
    alg: SigningAlg,
}

impl NewSigningKey {
    /// kid と方式から作る。
    pub fn new(kid: SigningKeyId, alg: SigningAlg) -> Self {
        Self { kid, alg }
    }

    /// kid。
    pub fn kid(&self) -> &SigningKeyId {
        &self.kid
    }

    /// 方式。
    pub fn alg(&self) -> SigningAlg {
        self.alg
    }
}

/// 署名鍵の永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// 原子的な単位: 登録と切替はそれぞれ 1 操作。方式ごとの署名に使う鍵はちょうど 1 つ（AUDB-24）。
///
/// ```
/// use fandhe_auth_core::db_contract::{NewSigningKey, SigningKeyId, SigningKeyStore, StoreError};
/// use fandhe_auth_core::signing_alg::SigningAlg;
/// struct Unit;
/// impl SigningKeyStore for Unit {
///     fn register_signing_key(
///         &self,
///         _key: &NewSigningKey,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Ok(()))
///     }
///     fn switch_active_signing_key(
///         &self,
///         _key: &NewSigningKey,
///         _now_ms: i64,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Ok(()))
///     }
///     fn active_signing_keys(
///         &self,
///         _alg: SigningAlg,
///     ) -> impl std::future::Future<Output = Result<Vec<SigningKeyId>, StoreError>> + Send {
///         std::future::ready(Ok(Vec::new()))
///     }
/// }
/// ```
///
/// 操作は必須で、本体の無い実装は通らない（既定の実装で緩めない。HOST-23）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::SigningKeyStore;
/// struct Unit;
/// impl SigningKeyStore for Unit {}
/// ```
pub trait SigningKeyStore: Send + Sync {
    /// 鍵を署名に使わない状態（待機。事前公開の用途）で登録する（AUDB-24）。
    ///
    /// 契約:
    /// - kid は退役した行を含む全ての行をまたいで一意で、DB の一意の条件で守る。同じ kid の行があれば
    ///   状態によらず登録せず上書きもしない。結果は [`StoreError::Rejected`]
    ///   （[`Rejection::AlreadyRegistered`](super::Rejection::AlreadyRegistered)）で、契約の結果なので再試行しない（AUDB-5・AUDB-30）。
    /// - 退役した行は物理削除せず残るので、退役した kid の再登録は必ず失敗する（AUDB-24・SIGN-23）。
    /// - 成否不明は [`StoreError::Unknown`]。要求 ID が無いので、そのまま繰り返さない（AUDB-28）。
    /// - トランザクション・接続・ロック・DB の誤りコード・問い合わせ文を引数・戻り値・誤りに出さない（AUDB-3・AUDB-5・DPOL-37）。
    ///
    /// 型は原子性を縛れない。実装（組込み先）の義務で、契約テストで確かめる。
    fn register_signing_key(
        &self,
        key: &NewSigningKey,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 方式 `key.alg()` の署名に使う鍵を、新しい kid の鍵に切り替える（AUDB-24）。
    ///
    /// 契約:
    /// - 1 つの原子的な操作（1 トランザクション）で、今の有効な鍵を退役にして `now_ms`（UTC Unix ミリ秒）を
    ///   退役の時刻として記録し（行は物理削除しない）、新しい鍵を有効として入れる。
    ///   有効な鍵が無い方式の最初の切替も成功する。読んでから書く 2 往復に分けない（AUDB-2・AUDB-15）。
    /// - 方式ごとの有効な鍵がちょうど 1 つであることは DB の条件で守る（例: `(alg)` の有効な行だけの部分一意索引）。
    ///   同時に出した切替が複数成功してよいのは直列に成功した並びとして読める場合だけで、有効な鍵が 2 つになる時点を作らない。
    ///   競合に負けた切替と、既にある kid（待機・退役を含む）での切替は、どの行も変えず
    ///   [`Rejection::AlreadyRegistered`](super::Rejection::AlreadyRegistered) を返す。待機の鍵の昇格は AUDB-46（TASK-607）が足す。
    /// - 時刻は引数で受け、DB・プロセスの時計を読まない（AUDB-16・DPOL-3）。
    /// - 成否不明は [`StoreError::Unknown`]。そのまま繰り返さない（AUDB-28）。
    /// - トランザクション・接続・ロック・DB の誤りコード・問い合わせ文を出さない（AUDB-3・AUDB-5・DPOL-37）。
    fn switch_active_signing_key(
        &self,
        key: &NewSigningKey,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 方式 `alg` の有効な鍵の kid を全て返す（読み取りだけ）。
    ///
    /// 契約上は 0 件か 1 件。1 件に絞らず全て返すのは、2 件以上の契約違反を契約テストが返り値から検知するため。
    /// 署名側が今の有効な鍵を引く口も兼ねる。状態ごとの一覧は TASK-607 の範囲で、ここでは足さない。
    fn active_signing_keys(
        &self,
        alg: SigningAlg,
    ) -> impl Future<Output = Result<Vec<SigningKeyId>, StoreError>> + Send;
}
