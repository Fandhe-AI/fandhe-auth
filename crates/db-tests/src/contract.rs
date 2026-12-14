//! 契約テストの本体（AUDB-1・AUDB-3・DPOL-37）。領域ごとの契約 trait を境界にしたケース表を置く。
//!
//! - 契約の操作を呼び、戻り値だけで合否を決める。ケースの id は `ADB-N`。
//! - 表への登録は各領域の TASK が行う（今あるのは credential と device_request だけ）。0 件の表は実測なしで、契約の充足の根拠にしない（AUDB-6）。
//! - 試験の道具（[`crate::runner`]）とは別に置く。`#[cfg(test)]` の項目を本体から参照しない（AUDB-81）。

pub mod audit;
pub mod auth_code;
pub mod credential;
pub mod device_request;
pub mod invitation;
pub mod issuance;
pub mod principal;
pub mod rate_limit;
pub mod recovery_code;
pub mod revocation;
pub mod session;
pub mod signing_key;
pub mod token;
pub mod webauthn_state;
