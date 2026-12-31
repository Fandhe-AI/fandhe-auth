//! `client` の保存の口（`SessionTokenStore`・`SessionLock`）の契約ケース（TASK-325。OCL-56・AUDB-20）。
//! 流す入口は [`crate::suite::session_token_store`]。組込み先は [`SessionTokenStoreEnvironment`]・
//! future を進める関数・応答 1 回の上限の時間を渡す。型の名前は仮称。
//!
//! 口が `SessionLogoutStore` も実装するなら、[`SessionLogoutStoreEnvironment`] も実装して
//! [`crate::suite::session_logout_store`] も流す（別の入口。#8248）。
//!
//! 保存の失敗と遅れを起こせる組込み先は、[`SessionLateCommitEnvironment`] も実装して
//! [`crate::suite::session_late_commit_store`] を流せる（任意の入口。#8240）。
//!
//! 合否は口の戻り値と環境の読み戻しだけで決め、不合格の理由は固定の文にする。refresh と
//! アクセストークンは実行ごとに作る合成値で、実の資格情報を使わない（SECR-23〜SECR-27）。合格は確定の根拠にしない（ACPT-7）。

mod cases;
mod harness;
mod held;
mod interleave;
mod late;
mod logout;
#[cfg(test)]
mod mocks;
mod model;

use std::future::Future;
use std::pin::Pin;

use fandhe_auth_client::refresh_coalesce::session_refresh::{RenewedTokens, SessionTokenStore};
use fandhe_auth_secret::SecretString;

pub(crate) use cases::{interleaved_cases, store_cases};
pub(crate) use harness::{Case, Cx, Drive, POLL_BOUND, Unpaused, poll_advance, run};
pub(crate) use late::late_cases;
pub use late::{LateCommit, LateOperation, SessionLateCommitEnvironment};
pub use logout::SessionLogoutStoreEnvironment;
pub(crate) use logout::logout_cases;

/// 進める対象の future。進める関数は、完了するか上限の時間が過ぎたら戻る。完了したかは戻り値で
/// 受けず、本体が結果を見て決める。`Send` を求めない。
pub type Task<'a> = Pin<&'a mut (dyn Future<Output = ()> + 'a)>;

/// ケースが使う key の役。
/// non_exhaustive を付けない理由: 組込み先が全ての役に key を対応させる（増えたら対応が要る）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySlot {
    /// 主に操作する記録。
    First,
    /// `First` の操作の影響を受けないことを見る、別の記録。
    Second,
    /// 一度も記録を書いていない key。
    Absent,
}

/// [`SessionTokenStoreEnvironment::pass_time`] の結果。
/// non_exhaustive を付けない理由: 組込み先が作る値で、本体は 2 つを取り違えずに扱う。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimePassage {
    /// 記録が持ちうるどの期限よりも長く時間を進めた。
    Passed,
    /// この保存先では時間を進められない。
    Unsupported,
}

/// 環境の操作が失敗した。内容を持たない（接続の情報を出さない）。
/// non_exhaustive を付けない理由: 欄の無い印で、組込み先が作る。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvironmentFailed;

/// 読み戻した記録。`Debug` は固定の文字列で、値を出さない。
#[derive(Clone)]
pub struct StoredRecord {
    generation: u64,
    refresh: Option<SecretString>,
    access_token: Option<SecretString>,
    present: bool,
}

impl StoredRecord {
    /// 世代・保存中の refresh・保存中のアクセストークン・有効な記録かから作る。
    ///
    /// 値の欄は、無ければ `None`。失効で値を消す作りは、空文字や伏せ字に置き換える場合も `None` を
    /// 返す。ケースが書いていない値は、失効した記録でも不合格になる。一度も書いていない key は、値の
    /// 欄がどちらも `None` の、有効でない記録として返す（世代は問わない）。
    pub fn new(
        generation: u64,
        refresh: Option<SecretString>,
        access_token: Option<SecretString>,
        present: bool,
    ) -> Self {
        StoredRecord {
            generation,
            refresh,
            access_token,
            present,
        }
    }
}

impl std::fmt::Debug for StoredRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoredRecord([REDACTED])")
    }
}

/// 保存の口を試験で組むための、組込み先の環境。試験の依存でだけ実装し、本番の型に実装しない
/// （失効・再ログイン・読み戻しの口を持つため）。
///
/// 守る条件（型では保証できない）:
/// - [`open`](Self::open) の 2 つの口は、接続の束・プロセス内の写し・lock の表を共有しない。`clone` を
///   返さない。共有するのは保存先だけ。
/// - 口の [`SessionLock::acquire`](fandhe_auth_client::refresh_coalesce::shared::SessionLock::acquire)・開始・保存・`generation` と、環境の失効・読み戻しに待ちの時間切れが
///   あるなら、応答の上限の 4 倍より長くする（短いと、排他のケースや保持中に別の口から呼ぶケースが、
///   待ちが誤りで終わって落ちる）。待たずにすぐ `Err` を返す取得は対象外。
/// - [`revoke`](Self::revoke) と [`login_again`](Self::login_again) は、口の操作と重ねて呼ばれる。
///   重なった操作との競合（直列化の失敗など）は、環境の側で送り直してから返す（`Err` は不合格）。
/// - ケースは、開始と、印が合う解放がアクセストークンを変えないこと、失効した記録の値を変えられるのが
///   失効の操作（[`revoke`](Self::revoke)）と再ログイン（[`login_again`](Self::login_again)）だけで
///   あることも見る。
/// - 非同期の操作にも応答の上限が掛かり、超えると不合格になる（`held revoke` の
///   [`revoke`](Self::revoke) は 4 倍まで待ち、超えると「確かめられない」）。実時間で待って時間を進める
///   [`pass_time`](Self::pass_time) は、上限を超えれば不合格。
/// - [`new_records`](Self::new_records) は、呼ぶたびに別の新しい記録を作る。
/// - `Guard` の drop がランタイムの文脈を要る実装は、入口をその文脈の中で呼ぶ。
pub trait SessionTokenStoreEnvironment {
    /// 保存の口の key。
    type Key;
    /// 1 組の記録を指すもの。
    type Records;
    /// 保存の口。
    type Store: SessionTokenStore<Self::Key>;

    /// 有効で印の無い新しい記録 2 件（[`KeySlot::First`]・[`KeySlot::Second`]）を、渡した組で作る。
    fn new_records(
        &self,
        first: &RenewedTokens,
        second: &RenewedTokens,
    ) -> impl Future<Output = Result<Self::Records, EnvironmentFailed>>;

    /// `slot` の key。
    fn key(&self, records: &Self::Records, slot: KeySlot) -> Self::Key;

    /// 同じ記録を指す、別のインスタンスの口を開く。
    fn open(
        &self,
        records: &Self::Records,
    ) -> impl Future<Output = Result<Self::Store, EnvironmentFailed>>;

    /// `store` の口から `key` の記録を失効させる。失効済みの記録でも `Ok` を返す。
    /// 重ねがけで保存中の refresh を消すなら、世代も進める（世代を進めずに消すと不合格）。
    fn revoke(
        &self,
        store: &Self::Store,
        key: &Self::Key,
    ) -> impl Future<Output = Result<(), EnvironmentFailed>>;

    /// `store` の口から、`tokens` の組で再ログインする（記録を有効にし、世代を進め、印を消す）。
    fn login_again(
        &self,
        store: &Self::Store,
        key: &Self::Key,
        tokens: &RenewedTokens,
    ) -> impl Future<Output = Result<(), EnvironmentFailed>>;

    /// `key` の記録を読み戻す。排他を取らずに読む。保持者自身の口からも呼ばれる。
    fn read_back(
        &self,
        store: &Self::Store,
        key: &Self::Key,
    ) -> impl Future<Output = Result<StoredRecord, EnvironmentFailed>>;

    /// 時間を進める。何もせずに [`TimePassage::Passed`] を返すと、時間のケースは何も見ない。
    fn pass_time(
        &self,
        store: &Self::Store,
    ) -> impl Future<Output = Result<TimePassage, EnvironmentFailed>>;
}

/// 確かめられなかった理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnconfirmedReason {
    /// 排他を持っている間、別の口の操作が待たされた。
    HolderWaited,
    /// 環境が時間を進められない。
    TimeNotPassed,
    /// 遅れた確定の入口で、環境の口が保存を `Err` にできなかった。
    FailureNotInduced,
    /// 遅れた確定の入口で、環境の口が書き込みを止めて後から送ることができなかった。
    LateCommitNotHeld,
    /// 開始した値の保存の口の入口で、宣言した見込みの秒数が短く、保存先の時計の影響を分けられない。
    SkewMarginTooShort,
}

/// 1 つのケースの結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verdict {
    /// 合格。
    Passed,
    /// 不合格。理由は固定の文。
    Failed(&'static str),
    /// 確かめられなかった。合格に数えない。
    Unconfirmed(UnconfirmedReason),
}
