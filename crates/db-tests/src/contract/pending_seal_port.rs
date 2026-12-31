//! `client` の開始した値の暗号の口（`PendingSealPort`）の契約ケース（`OCL-49`・#8097・`D-2026-12-30-11` の (3)(c)・
//! `D-2026-12-30-3` の (3)(c)）。流す入口は [`crate::suite::pending_seal_port`]。組込み先は
//! [`PendingSealEnvironment`] を渡す。名前は仮称。
//!
//! 合否は口の戻り値だけで決め、不合格の理由は固定の文にする。鍵の材料は組込み先の環境が持ち、平文と
//! 関連データは実行ごとに作る合成値で、実の資格情報を使わない（SECR-23〜SECR-27）。
//! 合格は確定の根拠にしない（ACPT-7）。

mod cases;
mod harness;
#[cfg(test)]
mod mocks;

use fandhe_auth_client::pending_port::PendingSealPort;

pub(crate) use cases::seal_cases;

pub use crate::contract::session_token_store::EnvironmentFailed;

/// 暗号の口を試験で組むための、組込み先の環境。試験の依存でだけ実装する。
///
/// 守る条件（型では保証できない）:
/// - [`open_port`](Self::open_port) は、呼ぶたびに同じ鍵の別のインスタンスを作る。同じインスタンスや `clone` を
///   返さず、プロセス内の表や写しを共有しない（台をまたいで復号できることの代わりに見る）。共有するのは鍵だけ。
///   破っても、この試験では見つからない。
/// - [`open_other_key`](Self::open_other_key) は、同じ設定で鍵だけが違う口を作る。同じ鍵を返すと
///   `other key` が不合格になる。
/// - 本番と同じ暗号の実装を使う。本番の鍵は使わない。
pub trait PendingSealEnvironment {
    /// 暗号の口。
    type Port: PendingSealPort;

    /// 同じ鍵の口を、新しいインスタンスで開く。
    fn open_port(&self) -> Result<Self::Port, EnvironmentFailed>;

    /// 別の鍵の口を開く。
    fn open_other_key(&self) -> Result<Self::Port, EnvironmentFailed>;
}
