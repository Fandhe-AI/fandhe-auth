//! ログインの開始の値を保存する口と暗号の口。組込み先が実装する（`OCL-49`・`D-2026-12-30-10`）。
//!
//! 本番の実装は置かない。原子性も暗号の強さも型では縛れず、実装の義務になる。名前は仮称。
//! 開始と完了を呼ぶ公開の口はまだ無い（`TASK-320`）。今はこの口を実装し、直接呼んで確かめられるだけ。
//!
//! 保存先に渡るのは、本体が全部を 1 つにまとめた中身の見えない値（[`SealedPending`]）と、鍵と期限だけ
//! （`D-2026-12-30-2` の (3)(a)）。暗号の口（[`PendingSealPort`]）には、まとめる前の平文が渡る。
//!
//! このファイルの本番の行は、試験が丸ごと固定している。値の取り出し口を足すと試験が落ちる。

use std::fmt;
use std::future::Future;

use fandhe_auth_secret::SecretString;

/// 保存の鍵。本体は `state` の SHA-256 から導き、`state` そのものは持たせない。
pub struct PendingStartKey(SecretString);

impl PendingStartKey {
    /// 保存の実装を試験するために作る。本体は、ここで作った鍵を受け取らない。
    pub fn new(hashed: SecretString) -> Self {
        Self(hashed)
    }

    /// 保存の鍵として読む。記録しない。
    pub fn as_secret(&self) -> &SecretString {
        &self.0
    }
}

impl fmt::Debug for PendingStartKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingStartKey(<redacted>)")
    }
}

/// 保存先に渡す、中身の見えない値。作るのは [`PendingSealPort::seal`] と、保存した値を読み戻す保存の実装。
#[derive(Clone)]
pub struct SealedPending(SecretString);

impl SealedPending {
    /// 暗号文から作る。
    pub fn new(sealed: SecretString) -> Self {
        Self(sealed)
    }

    /// 保存と復号のために読む。
    pub fn as_secret(&self) -> &SecretString {
        &self.0
    }
}

impl fmt::Debug for SealedPending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealedPending(<redacted>)")
    }
}

/// [`PendingStartStore::put`] の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PendingPut {
    /// 保存した。
    Stored,
    /// 同じ鍵が既にある（消費済みの印を含む）。
    AlreadyExists,
}

/// [`PendingStartStore::peek`] の結果。持つのは中身の見えない値だけ。
#[non_exhaustive]
pub enum PendingPeek {
    /// 未消費。期限が過ぎていても返し、期限は本体が復号した中の値で判定する（`D-2026-12-30-7` の (3)(h)）。
    /// 代償として、期限切れの暗号文が片付けまで読める。
    Pending(SealedPending),
    /// 消費済み。
    Consumed,
    /// その鍵の行が無い。
    NotFound,
}

impl fmt::Debug for PendingPeek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingPeek(<redacted>)")
    }
}

/// [`PendingStartStore::consume_once`] の結果。持つのは中身の見えない値だけ。
#[non_exhaustive]
pub enum PendingConsume {
    /// この呼び出しが消費し、変更が確定した。
    Consumed(SealedPending),
    /// 前の呼び出しで消費済み。
    AlreadyConsumed,
    /// 期限が過ぎていた。値は返さず、この呼び出しで使用済みにした。
    Expired,
    /// その鍵の行が無い。
    NotFound,
}

impl fmt::Debug for PendingConsume {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingConsume(<redacted>)")
    }
}

/// 保存の口の失敗。成否が分からない場合を含む。値も原因も運ばない。
///
/// non_exhaustive を付けない理由: 組込み先の実装がこの値を作る。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingStoreFailed;

/// 開始した値の保存の口。既定の実装は置かない（`HOST-23`）。実装の義務（型では保証できない）:
/// - 1 回だけの消費は、保存を共有する全プロセス・全台で成り立つ。プロセス内のロックや、遅れた複製からの読み出しでは満たさない。
/// - 期限は、渡された時刻だけで判定する。`now < expires_at` の間だけ有効で、ちょうどは期限切れ。実装の側の時計
///   （DB の `now()` を含む）や TTL で代えず、時計のずれの余裕も足さない。台の時計を合わせるのは利用側の義務。
/// - 期限の過ぎた行は残し続けない。[`Self::purge_expired`] を利用側のジョブから呼ぶか、下の条件で自動で消す。
/// - 受けた値と鍵を記録しない。
///
/// コードで確かめる項目（契約テストだけでは見つからない。`D-2026-12-30-11` の (3)(b)）:
/// - 使用済みの記録が確定したと確かめてから、値を返す。
/// - 確定したか分からないときは失敗（`Err`）を返し、値を返さない。
/// - 自動でやり直す場合も、2 回目に値を返さない。
/// - 接続の失敗を、「まだ使われていない」や「見つからない」に置き換えない。
///
/// 期限の判定を、保存先の自動削除だけに任せない（同 (3)(c)）。上の「TTL で代えない」は判定の話で、
/// 行を消すことは次の条件で認める（`D-2026-12-30-12` の (3)(c)(e)(f)）:
/// - 自動で消す時刻は、期限に、保存先と本体の時計のずれとして見込む分を足した後にする。見込む分は組込み先が決める。
///   足さないと、保存先の時計が進んでいるときに期限内の行が消えて、ログインのやり直しになる（`AUDB-16` と重なる
///   点だが、この口は同行の範囲に入れない。`D-2026-12-30-13` の (3)(g)）。見込む分が足りているかは、
///   契約テストでは分からない。
/// - 使用済みの印も、同じ時刻より前には消さない。
/// - 消えた後の `peek` は `NotFound` になり、本体は Cookie の消去を返せない（Cookie は自分の有効時間で消える）。
///   `consume_once` も `NotFound` になる（契約テストは、宣言した保存先の、期限の過ぎた行に限って認める。同 (3)(h)）。
/// - 行が残っている間は、期限が過ぎていても `peek` は暗号文を返す。
/// - 自動削除を使う保存先は、契約テスト（`fandhe-auth-db-tests` の `suite::pending_start_store`）でそう宣言する。
///
/// 限界: 保存先に書ける者や復元が、行や使用済みの印を巻き戻すと、同じ値がもう一度通る。
pub trait PendingStartStore: Send + Sync {
    /// `expires_at_unix_secs` は期限。既存の鍵を上書きしない（消費済みの印がある鍵も同じ）。
    /// 値の長さは暗号の実装で決まる。少なくとも 4,096 文字を切り詰めずに保存する（契約テストが見る長さ。
    /// 仮の値で、Claude の案）。
    fn put(
        &self,
        key: PendingStartKey,
        sealed: SealedPending,
        expires_at_unix_secs: i64,
    ) -> impl Future<Output = Result<PendingPut, PendingStoreFailed>> + Send;

    /// 状態を変えない。消費の前に、本体が開始したブラウザかを確かめるために読む。
    fn peek(
        &self,
        key: &PendingStartKey,
    ) -> impl Future<Output = Result<PendingPeek, PendingStoreFailed>> + Send;

    /// 未消費の判定と消費済みへの変更を、1 つの条件付きの更新で行う（`AUDB-2`）。消費後は中身を残さず印だけにする。
    /// `now_unix_secs >= expires_at` なら値を返さず、同じ更新で中身を消して消費済みにし、`Expired` を返す
    /// （`D-2026-12-30-2` の (3)(b)）。本体は時刻が分からないとき `i64::MAX` を渡す。
    /// `i64::MAX` でも失敗させず、期限切れとして使用済みにする（時刻の型への変換や足し算であふれさせない）。
    /// この `now` をほかの行の片付けに使わない。
    /// `Consumed` は変更が確定した後だけ返す。成否が分からなければ `Err` にする（`AUDB-28`）。
    fn consume_once(
        &self,
        key: &PendingStartKey,
        now_unix_secs: i64,
    ) -> impl Future<Output = Result<PendingConsume, PendingStoreFailed>> + Send;

    /// `expires_at <= now_unix_secs` の行を、未消費の値も消費済みの印も消し、消した件数を返す。
    /// 1 回の件数は制限しない（返った時点で対象を残さない。中で分けて消してよい）。期限より前の行と印は消さない。
    /// 渡すのは実際の時刻だけにする。`i64::MAX` を渡すと、期限内の行も全部消える。
    fn purge_expired(
        &self,
        now_unix_secs: i64,
    ) -> impl Future<Output = Result<u64, PendingStoreFailed>> + Send;
}

/// 暗号の関連データ。本体は、用途の語・発行者・`client_id`・保存の鍵を、長さを前置して連結して作る。
///
/// 別の `state` の行との差し替えと、鍵と保存先を共有する別の設定の値の持ち込みは、復号の失敗になる。
pub struct PendingContext(SecretString);

impl PendingContext {
    /// 暗号の実装を試験するために作る。本体は、ここで作った値を受け取らない。
    pub fn from_secret(context: SecretString) -> Self {
        Self(context)
    }

    /// 暗号の関連データとして読む。記録しない。
    pub fn as_secret(&self) -> &SecretString {
        &self.0
    }
}

impl fmt::Debug for PendingContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingContext(<redacted>)")
    }
}

/// 暗号の口の失敗。理由も値も運ばない。
///
/// non_exhaustive を付けない理由: 組込み先の実装がこの値を作る。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingSealFailed;

/// 開始した値の暗号の口。既定の実装は置かない（`HOST-23`）。
///
/// `seal` の `plaintext` と `open` の戻り値は、コールバックの照合に使う値（`state`・`nonce`・
/// `code_verifier`・開始したブラウザに結び付ける値を含む）を含む平文。
///
/// 実装の義務（型では保証できない）:
/// - 認証つきの暗号を使い、`context` を関連データにする。暗号文か `context` の変更・切り詰め・追加と、
///   別の鍵で作った値は、必ず `open` の失敗にする（改ざんを見逃さない。`D-2026-12-30-3` の (3)(c)）。
/// - 同じ鍵で nonce（IV）を 2 度使わない。`seal` のたびに、暗号の方式が求める形で新しく作り、複数の台でも
///   重ねない。使い回すと、中身が読め、改ざんも見つけられなくなる。
/// - 鍵は暗号論的な乱数から作った 128 ビット以上の値にし、この用途だけに使う。保存先と同じ DB・
///   同じバックアップには置かない。
/// - 暗号文から、鍵なしに平文を読めないようにする。
/// - 鍵を替えるときは、古い鍵でも復号できる期間を、10 分と台の時計のずれの分より長く残す。残さないと、
///   途中のログインは開始からやり直しになる。複数の台に配るときは、復号の鍵を先に配る。
/// - 古い鍵は復号だけに使い、上の期間が過ぎたら捨てる。漏れた疑いのある鍵は、期間を待たずに外す。
/// - 平文・関連データ・鍵を保持も記録もしない。
///
/// 呼び出しは同期で、鍵を手元に持つ実装を想定する。
///
/// 契約テストは `fandhe-auth-db-tests` の `suite::pending_seal_port`（合格しても分からないことは同所に書く）。
pub trait PendingSealPort: Send + Sync {
    /// 平文を暗号にする。
    fn seal(
        &self,
        context: &PendingContext,
        plaintext: &SecretString,
    ) -> Result<SealedPending, PendingSealFailed>;

    /// 暗号文を平文に戻す。
    fn open(
        &self,
        context: &PendingContext,
        sealed: &SealedPending,
    ) -> Result<SecretString, PendingSealFailed>;
}
