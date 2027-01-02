//! 署名鍵の管理の部品（`SIGN-41`）: 生成の指示・`kid` の採番・事前公開と切替と退役・保存と読み戻し・公開鍵の集合。
//!
//! 公開面: 全て crate の中だけ。入口は [`generate::generate_signing_key`]・[`lifecycle::SigningKeyRing`]・[`store::load_ring`]・
//! [`store::save_ring`]・[`published::PublishedKeySet`]。
//! 部品の外の実装が満たす口は [`generate::SigningKeyGeneratePort`]・[`store::SigningKeyRingPort`]（今は crate の外から実装できない）。
//! core の module とするのは `D-2026-12-31-3` の (3)(d)。別の crate にするかは `LIB-15` の判定のときに決める。名前は仮称。
//!
//! 秘密値: 秘密の材料を受け渡す型も口も無い（試験専用の `test_support` を除く。`SECR-5`・`SIGN-18`）。`Debug` は公開鍵・`kid`・鍵の参照の値を出さない（`SECR-23`）。
//! 鍵の参照は秘密ではないが、ログと公開鍵の集合に出さない。
//! 持たないもの: HTTP・DB の接続・暗号の計算・時計と乱数の直接の読み取り（`DPOL-1`・`DPOL-3`・`DPOL-47`）。
//! 呼び出し元の契約（`SIGN-42`・`SIGN-62`）: HTTP の枠組みの拡張点の中の処理が DB・ネットワークに触れる箇所は 0 件が行の要求（`SIGN-42` は任意の接続部品の経路）。
//! 鍵の読み込みと状態の変更は、この部品だけが拡張点の外（ハンドラの側）で行う。保存の口は直接呼ばず、検めを持つ `load_ring`・`save_ring` を通す。
//! 要求の外の処理で呼ぶ形と、生成・署名の口も拡張点から呼ばないことは案（下の記録の 11 節）。どちらも型では防げない。
//! この module があっても `SIGN-41`・`SIGN-42`・`SIGN-62` を満たしたことにはならない（`ACPT-7`）。
//! 境界と未決の詳細: `docs/records/task-348-key-management.md`。

pub(crate) mod generate;
pub(crate) mod kid;
pub(crate) mod lifecycle;
pub(crate) mod public_key;
pub(crate) mod published;
pub(crate) mod store;

#[cfg(test)]
mod generate_contract_tests;
#[cfg(test)]
mod generate_tests;
#[cfg(test)]
mod kid_tests;
#[cfg(test)]
mod lifecycle_tests;
#[cfg(test)]
mod public_key_tests;
#[cfg(test)]
mod published_tests;
#[cfg(test)]
mod store_tests;
#[cfg(test)]
pub(crate) mod test_support;
