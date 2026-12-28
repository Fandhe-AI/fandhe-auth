//! 領域「復旧コード」の契約 trait（TASK-584 2/8・TASK-590 1/4。AUDB-1・AUDB-12）。
//!
//! 名前・型・操作の形はすべて仮称で人の確認待ち（ACPT-7）。型を置いただけで AUDB-12 を満たしたことにはならず、
//! 満たすかは DB ごとの実装（組込み先）と契約テスト（#734・#735）で確かめる。

use std::fmt;
use std::future::Future;

use fandhe_auth_secret::SecretString;

use super::{ActingSessionCondition, PrincipalId, Recorded, StoreError};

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

/// 新しく保存する復旧コード 1 本（仮称）。欄は private。
///
/// 識別部と秘密部（平文の [`SecretString`]。ハッシュ化は実装が行う。DPOL-47・LIB-2）を持つ。
/// `Debug` は固定の文字列で、`Display`・`PartialEq`・`Clone` は実装しない（SECR-11・SECR-30）。
///
/// ```
/// use fandhe_auth_core::db_contract::{NewRecoveryCode, RecoveryCodeId};
/// use fandhe_auth_secret::SecretString;
/// let id = RecoveryCodeId::new(vec![1]).unwrap();
/// assert!(NewRecoveryCode::new(id, SecretString::new("")).is_none());
/// ```
pub struct NewRecoveryCode {
    id: RecoveryCodeId,
    secret: SecretString,
}

impl NewRecoveryCode {
    /// 秘密部が空なら `None`。
    pub fn new(id: RecoveryCodeId, secret: SecretString) -> Option<Self> {
        if secret.expose().is_empty() {
            None
        } else {
            Some(Self { id, secret })
        }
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

impl fmt::Debug for NewRecoveryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NewRecoveryCode(<redacted>)")
    }
}

/// 復旧コードの再発行 1 回分（仮称）。欄は private。
///
/// 操作中のセッションの条件（本人と時刻はここから取る）と新しいコードの組を持つ。条件なしでは作れない。
/// 本数（`LIFE-24`・`LIFE-27`）は契約の型では固定せず、本数の検査は発行の側（TASK-164 など）が持つ（未決。決める人は利用者）。
/// `Debug` は固定の文字列で、`Display`・`PartialEq`・`Clone` は実装しない（SECR-11・SECR-30）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{NewRecoveryCode, PrincipalId, RecoveryCodeReissue};
/// fn f(principal: PrincipalId, codes: Vec<NewRecoveryCode>) {
///     let _ = RecoveryCodeReissue::new(principal, codes, 1);
/// }
/// ```
pub struct RecoveryCodeReissue {
    acting: ActingSessionCondition,
    codes: Vec<NewRecoveryCode>,
}

impl RecoveryCodeReissue {
    /// 組が空のとき、または識別部が重複するときは `None`。
    pub fn new(acting: ActingSessionCondition, codes: Vec<NewRecoveryCode>) -> Option<Self> {
        if codes.is_empty() {
            return None;
        }
        for (i, c) in codes.iter().enumerate() {
            if codes[..i].iter().any(|d| d.id() == c.id()) {
                return None;
            }
        }
        Some(Self { acting, codes })
    }

    /// 書き込みの条件にする操作中のセッション。
    pub fn acting_session(&self) -> &ActingSessionCondition {
        &self.acting
    }

    /// 本人（条件の本人）。
    pub fn principal(&self) -> &PrincipalId {
        self.acting.principal()
    }

    /// 新しいコードの組。
    pub fn codes(&self) -> &[NewRecoveryCode] {
        &self.codes
    }

    /// 再発行の時刻（UTC ミリ秒。条件の判定の時刻）。
    pub fn at_ms(&self) -> i64 {
        self.acting.at_ms()
    }
}

impl fmt::Debug for RecoveryCodeReissue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryCodeReissue(<redacted>)")
    }
}

/// 本人の未使用の復旧コードの失効 1 回分（仮称）。
///
/// `Debug` は固定の文字列（本人に結び付きうる値を出さない。SECR-23）。
pub struct RecoveryCodeRevocation {
    principal: PrincipalId,
    at_ms: i64,
}

impl RecoveryCodeRevocation {
    /// 本人と時刻（UTC ミリ秒）から作る。
    pub fn new(principal: PrincipalId, at_ms: i64) -> Self {
        Self { principal, at_ms }
    }

    /// 本人。
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// 失効の時刻（UTC ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
}

impl fmt::Debug for RecoveryCodeRevocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryCodeRevocation(<redacted>)")
    }
}

/// 復旧コードの永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// 破壊的変更（TASK-610 1/8）: `find_recovery_code_owner`・`revoke_unused_recovery_codes`・`reissue_recovery_codes` は
/// 既定の実装の無い必須メソッドで、既存の実装者は足さないとコンパイルできない（HOST-23）。
/// `AUDB-49` は検討中で、宣言だけで充足・確定にしない（ACPT-7）。PG の実装は #839、契約テストは #840・#841。
///
/// 原子的な単位: 消費は 1 操作で、成功はちょうど 1 件（AUDB-12）。再発行は失効・保存・記録を 1 操作で行う（AUDB-49・AUDB-2）。
///
/// ```
/// use fandhe_auth_core::db_contract::{
///     PresentedRecoveryCode, PrincipalId, Recorded, RecoveryCodeId, RecoveryCodeReissue,
///     RecoveryCodeRevocation, RecoveryCodeStore, StoreError,
/// };
/// use fandhe_auth_secret::SecretString;
/// struct Unit;
/// impl RecoveryCodeStore for Unit {
///     fn consume_recovery_code(
///         &self,
///         _code: &PresentedRecoveryCode,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Ok(()))
///     }
///     fn find_recovery_code_owner(
///         &self,
///         _id: &RecoveryCodeId,
///         _secret: &SecretString,
///     ) -> impl std::future::Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
///         std::future::ready(Ok(None))
///     }
///     fn revoke_unused_recovery_codes(
///         &self,
///         _revocation: Recorded<RecoveryCodeRevocation>,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Ok(()))
///     }
///     fn reissue_recovery_codes(
///         &self,
///         _reissue: Recorded<RecoveryCodeReissue>,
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
// 復旧の開始の 1 操作（消費と復旧セッションの発行）は `RecoveryFlowStore::start_recovery`（TASK-621 2/6）。開始の経路では消費の操作だけを呼ばない。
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
    /// - 実装は、この条件付き更新を、復旧の開始の 1 操作（`RecoveryFlowStore::start_recovery`。TASK-621）の中で同じトランザクション・同じ条件で行えるように書く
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

    /// 識別部と秘密部の組から、未使用の復旧コードの所有者を引く（AUDB-49）。
    ///
    /// 契約:
    /// - 識別部で行を引き、秘密部の SHA-256 が一致し、未使用（未消費かつ未失効）のときだけ `Ok(Some(所有者))`。
    ///   識別部が無い・秘密部の不一致・消費済み・失効済みは区別せず `Ok(None)`（存在の手掛かりを出さない。THRT-25・LIFE-24 の (3)）。
    /// - 状態は変えない。結果で受理を決めない（受理は [`consume_recovery_code`](Self::consume_recovery_code) の条件付き更新が決める。
    ///   本人の一致の検査を緩めたり consume を省いたりしない。AUDB-2・AUDB-15）。
    /// - 誤りと `Debug` に秘密部を出さない（SECR-23・SECR-24）。成否不明は `Unknown`（AUDB-28）。
    ///
    /// 未決（決める人は利用者）: 入力を識別部だけにするか（本契約は手掛かりを出さない厳しい側で、組にした）、
    /// 消費済みの所有者も返すか。
    fn find_recovery_code_owner(
        &self,
        id: &RecoveryCodeId,
        secret: &SecretString,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send;

    /// 本人の未使用の復旧コードを全て失効済みにする（AUDB-49・LIFE-26）。
    ///
    /// 契約:
    /// - 対象は引数の本人の未使用のコード全部で、1 つの原子的な操作。消費済みの行は消費済みのまま、別の本人の行は変えない。
    /// - 状態の変更と記録を同じ単位で書き、記録を書けないときは操作ごと失敗にして状態を残さない（HOST-11・HOST-12）。
    ///   呼び出し側は種別に [`ChangeKind::Revocation`](super::ChangeKind::Revocation) を含める（型では縛れない）。
    /// - 同じ原子的な操作で、本人の有効な復旧セッション（復旧のスコープが保存済みのもの）を全て失効させる。成功の後、それらは
    ///   [`SessionStore::session_authentication`](super::SessionStore::session_authentication) で読めず、
    ///   [`RecoveryFlowStore::complete_recovery`](super::RecoveryFlowStore::complete_recovery) で受理されない。
    ///   同時に走った `start_recovery` が作る復旧セッションも、成功の後に有効なまま残さない
    ///   （開始を拒否か `Retryable` にするか、この操作がそれも失効させる）。失効の表し方（印・削除）は問わない。
    /// - 別の操作に分けない。失敗（巻き戻し）では、復旧セッションもコードも変えない。本人の通常のセッションと、別の本人の行は変えない。
    ///   復旧セッションの失効は `Revocation` の記録で扱い、セッションごとの記録と通知は求めない（未決。決める人は利用者）。
    /// - 未使用のコードが 0 件でも、有効な復旧セッションがあれば失効させて記録を書く。どちらも 0 件のときだけ `Ok(())` で、
    ///   行も記録も変えない（未決。決める人は利用者）。期限の切れた復旧セッションだけが残るときの記録は問わない。
    /// - 失効した行は consume でも [`find_recovery_code_owner`](Self::find_recovery_code_owner) でも受理されない。
    /// - 時刻は引数だけで受ける（AUDB-16）。トランザクション・接続・DB の誤りコード・問い合わせ文を出さない（AUDB-3・AUDB-5・DPOL-37）。
    fn revoke_unused_recovery_codes(
        &self,
        revocation: Recorded<RecoveryCodeRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 復旧コードを再発行する（AUDB-49。LIFE-26・LIFE-27・LIFE-28）。
    ///
    /// 契約:
    /// - 1 つの原子的な操作で、(0) [`RecoveryCodeReissue::acting_session`] の条件（定義は
    ///   [`ActingSessionCondition`]）を確かめ、(a) 本人の未使用の旧いコードを全て失効済みにし、(b) 新しいコードを 1 コード 1 行の
    ///   未使用で保存し（SECR-3。秘密部は鍵なしの SHA-256 だけ。SECR-4・SECR-2）、(c) 記録を書く。先に読んでから書く 2 往復にしない（AUDB-2）。
    /// - 条件の不成立は理由を区別せず [`StoreError::Rejected`]（[`Rejection::AlreadyConsumed`](super::Rejection::AlreadyConsumed)）で、
    ///   旧いコード・新しいコード・記録を変えない（THRT-25）。識別部の衝突より先に判定し、無効なセッションに識別部の有無を知らせない。
    /// - 最初の発行も同じ操作。セッションの無い発行はこの操作で行わない（復旧の完了は `RecoveryFlowStore::complete_recovery`）。
    /// - 新しい識別部が既存のどの行とも衝突したら、操作全体を
    ///   [`StoreError::Rejected`]（[`Rejection::AlreadyRegistered`](super::Rejection::AlreadyRegistered)）にし、どの行も記録も変えない
    ///   （旧いコードは失効しない）。再試行しない（AUDB-30）。成否不明は `Unknown`（AUDB-28）。
    /// - 別の本人の行・消費済みの行は変えない（使用済みを生き返らせない）。
    /// - 同じ原子的な操作で、本人の有効な復旧セッション（復旧のスコープが保存済みのもの）を全て失効させる（`LIFE-28` より厳しい向き）。
    ///   成功の後、それらは [`SessionStore::session_authentication`](super::SessionStore::session_authentication) で読めず、
    ///   [`RecoveryFlowStore::complete_recovery`](super::RecoveryFlowStore::complete_recovery) で受理されない。
    ///   同時に走った `start_recovery` が旧いコードから作る復旧セッションも、再発行の成功の後に有効なまま残さない
    ///   （開始を拒否か `Retryable` にするか、再発行がそれも失効させる）。失効の表し方（印・削除）は問わない。
    /// - 別の操作に分けない。拒否と失敗（巻き戻し）では、復旧セッションも旧いコードも変えない。
    ///   本人の通常のセッション（操作中のものを含む）と、別の本人の復旧セッションは変えない。
    ///   再発行で通常のセッションを失効させないことは未決の点（`D-2026-12-28-1` の (5)(g)）への Claude の案で、決める人は利用者。
    /// - 呼び出し側は種別に `Revocation` と `Issuance` を含める。復旧セッションの失効はこの `Revocation` の記録で扱い、
    ///   セッションごとの記録と通知は求めない（未決。決める人は利用者）。記録を書けないときは操作ごと失敗にする（HOST-11・HOST-12）。
    /// - 再認証の鮮度（SESS-38・SESS-39）は見直さない。呼び出し側の関門の担当で、この操作だけで LIFE-28 を満たしたと読まない。
    ///   セッションの有効性とスコープ（復旧スコープの拒否。LIFE-29）は上の条件に含む。
    /// - 時刻は引数だけで受ける（AUDB-16）。誤りに秘密部を出さない（SECR-23・SECR-24）。
    ///
    /// 未決（決める人は利用者）: 本数の検査を契約に入れるか、衝突の拒否に `AlreadyRegistered`、条件の拒否に `AlreadyConsumed` を
    /// 使うこと、条件を衝突より先に判定する順序。
    fn reissue_recovery_codes(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}
