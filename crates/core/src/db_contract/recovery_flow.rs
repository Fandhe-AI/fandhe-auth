//! 領域「復旧の開始と完了」の契約 trait（TASK-621 2/6。AUDB-54）。
//!
//! 名前・型・操作の形はすべて仮置きで、未決。決める人は利用者（ACPT-7）。型を置いただけで AUDB-54 を満たしたことにはならず、
//! AUDB-54・LIFE-30〜LIFE-33 は検討中のまま。満たすかは DB ごとの実装（組込み先）と契約テストで確かめる。
//!
//! 読みの二重書き（`D-2026-12-13-1` の (3)(a)・(4)(a)）: 字句の AUDB-54 は復旧コードの消費を完了の 1 操作に含める。
//! 読み替え（`D-2026-12-12-13` の (3)(b)・`D-2026-12-12-14` の (3)(a)）は、消費を開始の 1 操作へ移し、
//! 完了では復旧セッションを条件付きで 1 回だけ使用済みにする。ここは読み替えの形で、どちらも決定ではなく利用者に伺う。

use std::fmt;
use std::future::Future;

use super::{
    LedgerEntryKind, LedgerRecord, LedgerTarget, NewCredential, NewRecoveryCode,
    PresentedRecoveryCode, Recorded, SessionId, StoreError,
};

/// 復旧の開始 1 回分（仮置き）。欄は private。
///
/// 提示された復旧コード・新しい復旧セッションの ID・その期限・時刻（UTC ミリ秒。AUDB-16）を持つ。
/// 期限が時刻以前なら作れない。`Debug` は固定の文字列で、`Display`・`PartialEq`・`Clone` は実装しない（SECR-11・SECR-23・SECR-30）。
///
/// 復旧セッションの ID と期限の持ち方は、セッション発行の契約（TASK-257）との境界を含めて未決（決める人は利用者）。
pub struct RecoveryStart {
    code: PresentedRecoveryCode,
    session: SessionId,
    expires_at_ms: i64,
    at_ms: i64,
}

impl RecoveryStart {
    /// `expires_at_ms <= at_ms` なら `None`。
    pub fn new(
        code: PresentedRecoveryCode,
        session: SessionId,
        expires_at_ms: i64,
        at_ms: i64,
    ) -> Option<Self> {
        if expires_at_ms <= at_ms {
            return None;
        }
        Some(Self {
            code,
            session,
            expires_at_ms,
            at_ms,
        })
    }

    /// 提示された復旧コード。
    pub fn code(&self) -> &PresentedRecoveryCode {
        &self.code
    }

    /// 新しい復旧セッションの ID。
    pub fn session(&self) -> &SessionId {
        &self.session
    }

    /// 復旧セッションの期限（UTC ミリ秒）。
    pub fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }

    /// 開始の時刻（UTC ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
}

impl fmt::Debug for RecoveryStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryStart(<redacted>)")
    }
}

/// 復旧の完了 1 回分（仮置き）。欄は private。
///
/// 復旧セッションの ID・新しい passkey・新しい復旧コードの組・時刻（UTC ミリ秒）を持つ。本人は新しい passkey の本人だけで持ち、
/// 別に受けない（本人の食い違いを型で作れなくする。条件には必ず本人を含める）。組が空、または識別部が重複するときは作れない。
/// 本数は契約の型では固定せず、発行の側が検査する（`RecoveryCodeReissue` と同じ）。
/// `Debug` は固定の文字列で、`Display`・`PartialEq`・`Clone` は実装しない（SECR-11・SECR-23・SECR-30）。
pub struct RecoveryCompletion {
    session: SessionId,
    credential: NewCredential,
    codes: Vec<NewRecoveryCode>,
    at_ms: i64,
    ledger_records: Option<Vec<LedgerRecord>>,
}

impl RecoveryCompletion {
    /// 組が空、または識別部が重複するときは `None`。
    pub fn new(
        session: SessionId,
        credential: NewCredential,
        codes: Vec<NewRecoveryCode>,
        at_ms: i64,
    ) -> Option<Self> {
        if codes.is_empty() {
            return None;
        }
        for (i, c) in codes.iter().enumerate() {
            if codes[..i].iter().any(|d| d.id() == c.id()) {
                return None;
            }
        }
        Some(Self {
            session,
            credential,
            codes,
            at_ms,
            ledger_records: None,
        })
    }

    /// 台帳に先に書いた、旧い passkey ごとの記録（仮称）を添える。空は「旧い passkey が 0 件」を表す。
    ///
    /// 次のどれかは `None`: 種類が復旧の削除でない、[`LedgerEntryKind::accepts_actor`] を満たさない、
    /// 番号が狭義の昇順でない、対象が重複する・新しい passkey を含む、台帳の ID が混ざる。
    pub fn with_ledger_records(mut self, records: Vec<LedgerRecord>) -> Option<Self> {
        for (i, r) in records.iter().enumerate() {
            let LedgerTarget::Credential(id) = r.target() else {
                return None;
            };
            if r.kind() != LedgerEntryKind::RecoveryCredentialRemoval
                || !r.kind().accepts_actor(r.actor())
                || id == self.credential.credential_id()
                || records[..i].iter().any(|p| {
                    p.seq() >= r.seq() || p.target() == r.target() || p.ledger() != r.ledger()
                })
            {
                return None;
            }
        }
        self.ledger_records = Some(records);
        Some(self)
    }

    /// 添えた台帳の記録。付けていなければ `None`（空の並びとは別）。
    pub fn ledger_records(&self) -> Option<&[LedgerRecord]> {
        self.ledger_records.as_deref()
    }

    /// 使用済みにする復旧セッションの ID。
    pub fn session(&self) -> &SessionId {
        &self.session
    }

    /// 新しい passkey。本人はここから導く。
    pub fn credential(&self) -> &NewCredential {
        &self.credential
    }

    /// 新しい復旧コードの組。
    pub fn codes(&self) -> &[NewRecoveryCode] {
        &self.codes
    }

    /// 完了の時刻（UTC ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
}

impl fmt::Debug for RecoveryCompletion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryCompletion(<redacted>)")
    }
}

/// 復旧の開始と完了の契約（仮置き。人の確認待ち）。
///
/// 複数の表にまたがる 2 操作を、既存の trait を壊さない新しい trait に置く（互換を保つ追加）。
/// 既定の実装は置かない（HOST-23）。共有して使う前提を `Send + Sync` で表す。
///
/// 契約（どちらにも共通）:
/// - 1 つの原子的な操作で、途中で失敗したら使用済みの印を含む全部が元に戻る。成否不明は `Unknown` で、成功と読まない（AUDB-28）。
/// - 条件には必ず本人を含める。コード・復旧セッションの不一致、期限切れ、スコープ違い、使用済み、別の本人は区別せず、
///   同じ [`StoreError::Rejected`]（[`Rejection::AlreadyConsumed`](super::Rejection::AlreadyConsumed)。仮置き）を返し、
///   どの行も記録も変えない（THRT-25・LIFE-24）。契約の結果なので再試行しない（AUDB-30）。
/// - 時刻は引数だけで受ける（AUDB-16）。トランザクション・接続・ロック・DB の誤りコード・問い合わせ文を引数・戻り値・誤りに出さない
///   （AUDB-3・AUDB-5・DPOL-37）。誤りと `Debug` に秘密部・本人・セッション値を出さない（SECR-23・SECR-24）。
/// - 記録の種別は呼び出し側が [`Recorded`] に含める。記録を書けない形は DB に触れず失敗にする（HOST-11・HOST-12）。
///
/// 型は原子性を縛れない。実装（組込み先）の義務で、契約テストで確かめる。
///
/// 復旧セッションの行の無操作の期限の長さは [`RecoveryStart`] が持たない。実装は上限（1 時間）を超える長さを書かない
/// （`SESS-19`）。参照実装とメモリの代替は「絶対期限 − 作成時刻」（最小 1）と上限の小さい方を書く。
/// 設定の長さを使うかは未決（決める人は利用者。`SESS-24`）。
///
/// 決定（`D-2026-12-31-3` の (3)(y)）: 復旧専用の契約に置く。旧い passkey は消さず失効の印を付け、復旧セッションの
/// 使用済みも同じ印にする。認証の時刻は復旧を始めた時刻で、直前の本人確認の証拠には使わない。記録の種別と通知の数え方は
/// 今あるもの・今の失効と同じにする。管理者の再招待で戻せれば `LIFE-30` の締め出し 0 件を満たすと読む。
///
/// 未決（決める人は利用者）: 組込み先側の確認。
///
/// ```
/// use fandhe_auth_core::db_contract::{
///     Recorded, RecoveryCompletion, RecoveryFlowStore, RecoveryStart, StoreError,
/// };
/// struct Unit;
/// impl RecoveryFlowStore for Unit {
///     fn start_recovery(
///         &self,
///         _start: Recorded<RecoveryStart>,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
///     fn complete_recovery(
///         &self,
///         _completion: Recorded<RecoveryCompletion>,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
/// }
/// ```
///
/// 操作は必須で、本体の無い実装は通らない（既定の実装で緩めない。HOST-23）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::RecoveryFlowStore;
/// struct Unit;
/// impl RecoveryFlowStore for Unit {}
/// ```
pub trait RecoveryFlowStore: Send + Sync {
    /// 復旧コードの条件付き消費と復旧セッションの発行を、同じ単位で行う（AUDB-54。`D-2026-12-12-14` の (3)(a)）。
    ///
    /// 同じコードを同時に出しても、成功と発行される復旧セッションはちょうど 1 件（AUDB-12）。
    /// 片方だけが起きる状態を残さない。コードの確認と消費は同じ原子的な操作で行う（AUDB-2）。
    /// 再発行で失効したコードも、ほかの使えないコードと同じ拒否にする（LIFE-28・THRT-25）。
    /// 再発行と同時に走っても、再発行の成功の後に旧いコードから始まった復旧セッションを有効なまま残さない
    /// （[`RecoveryCodeStore::reissue_recovery_codes`](super::RecoveryCodeStore::reissue_recovery_codes)）。
    /// コードの失効だけの操作（[`RecoveryCodeStore::revoke_unused_recovery_codes`](super::RecoveryCodeStore::revoke_unused_recovery_codes)）も同じ。
    ///
    /// 作るセッションは、`SessionStore` からは復旧のスコープが保存済みのセッションとして読める
    /// （`session_authentication` が復旧のスコープを返し、`assign_session_scope` は `AlreadyRegistered` になる。
    /// IDLK-16・AUDB-49）。保存の形は問わない。
    fn start_recovery(
        &self,
        start: Recorded<RecoveryStart>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 復旧を完了する（AUDB-54。`D-2026-12-12-13` の (3)(b)）。
    ///
    /// 復旧セッションの条件付き使用済み化・残りの旧いコードの失効・旧い passkey の全削除・新しい passkey の登録・
    /// 新しいコードの保存・セッション等の失効と通知の記録を 1 つの原子的な操作で行う。
    /// 復旧セッションは、本人の一致・復旧のスコープ・未使用・期限内のときだけ使え、同じセッションまたは同じ本人の
    /// 別のセッションから同時に出しても成功はちょうど 1 件。失敗したら使用済みの印も戻り、同じ復旧セッションでやり直せる。
    /// 復旧コードの再発行・失効で失効した復旧セッションは、ほかの使えないセッションと同じ拒否にする。
    /// 完了の成功の後は、同じ本人の旧いコードをどれも受理せず、完了と同時に走った開始の復旧セッションも有効なまま残さない。
    /// 登録状態の保存（`IDLK-21`・`AUDB-79`）: credential の保存と同じ原子的な単位で、登録状態を未登録のときだけ登録済みへ進める条件付き更新を行う。確定した拒否・ロールバックでは登録状態を変えない。`Unknown` は credential と登録状態が一体で反映済みかもしれない（`AUDB-28`）。
    /// 登録状態の保存（`IDLK-21`・`IDLK-25`）: credential を取り除いても登録状態は変えない（登録済みのまま。件数から導かない）。
    /// 系列: 本人のセッションと登録（どちらも失効済みを含む）に属する未失効の系列も同じ単位で失効させ、
    /// `jti` の全件を記録する（LIFE-32・AUDB-18）。系列の通知は新しく失効した系列ごとに 1 件（`D-2026-12-31-3` の (3)(s)）。
    /// 失効済みの持ち主を含むのは推奨で進めた扱い（利用者の最後の確認の前で、spec の決定ではない）。
    ///
    /// [`RecoveryCompletion::ledger_records`] が `Some` のときの実装の義務:
    /// - 状態の更新・番号の 1 件ずつの記録・適用済みの番号の前進を同じトランザクションにし、失敗したら全部戻す。
    /// - 番号は続けて済んでいる所までしか進めず、番号の行は最後にロックする（`D-2026-12-12-17`）。
    /// - 失効させた passkey に記録の無いものが 1 件でもある、または記録の対象が本人のものでなければ、
    ///   全体を戻して拒否する（`ORST-16`）。
    /// - 記録が 1 件以上あれば、記録の台帳の ID（[`LedgerRecord::ledger`]）を DB に登録した ID と、同じ
    ///   トランザクションで、何も書く前に、本人・セッションの確かめより先に照らす（済んだ番号でも照らす）。違えば
    ///   [`Rejection::DifferentLedger`](super::Rejection::DifferentLedger)、未登録なら
    ///   [`Rejection::UnregisteredLedger`](super::Rejection::UnregisteredLedger) の [`StoreError::Rejected`]。
    ///   登録した ID を読めなければ [`StoreError::Rejected`] にせず、ほかの保存の失敗と同じに返す。
    ///   記録が 0 件なら照らさない。
    /// - 番号を記録できない実装は、何も変えずに [`StoreError::Unknown`] を返す。
    /// - 欠番と記録した番号の記録が 1 つでもあれば、`Err` にし何も変えない
    ///   （[`LedgerApplicationStore::settle_ledger_gaps`](super::LedgerApplicationStore::settle_ledger_gaps)）。
    ///
    /// [`RecoveryCompletion::ledger_records`] が `None`（記録を示さない）ときの実装の義務（`D-2026-12-31-2` の (3)(a)）:
    /// - 台帳の ID を登録した DB では
    ///   [`Rejection::LedgerRecordRequired`](super::Rejection::LedgerRecordRequired) の [`StoreError::Rejected`]。
    ///   同じトランザクションで、何も書く前に、本人・セッションの確かめより先に拒む。
    /// - 旧い passkey が 0 件なら、空の並び（`Some`。0 件と示した）の呼び出しは拒まない。旧い passkey が残るのに
    ///   0 件と示した呼び出しは、上の「記録の無いもの」として全体を戻して拒否する（`ORST-16`）。
    /// - 登録した ID を読めなければ [`StoreError::Rejected`] にせず、ほかの保存の失敗と同じに返す。
    /// - 未登録の DB では上の結果のまま。
    ///
    /// 記録を付けない呼び出しは台帳先行（`AUDB-68`・`ORST-12`）を満たさないので、本番の復旧の完了に使わない。
    /// 限界: 未登録の DB では防げない。
    fn complete_recovery(
        &self,
        completion: Recorded<RecoveryCompletion>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}
