//! RP 向けクライアントの crate。各サービス（RP）が自社の Provider を使うための部品を置く。
//!
//! 自社 Provider へ戻る OIDC のコールバックは、発行者ではなく、この crate を組み込んだ
//! 各サービスが受ける（`D-2026-10-17-44` の (3)、LIB-16）。
//!
//! 担わないもの: 本人の作成・passkey の検証・トークンの発行。外部 IdP のコールバック
//! （外部ログイン Plugin の経路。PLG-28）も担わない。発行者の Provider・外部ログイン Plugin とは
//! 別の役割・別の型にする（LIB-19）。
//!
//! 依存の向き: 依存は秘密値の型と共有型に限り、本体のサーバー側（Provider 層・ストレージ契約・
//! DB 層）への依存は置かない（LIB-16・LIB-2・DPOL-7）。置き場所は未決（`Q-2026-10-30-7`）。
//!
//! `state` の結び付けと一度だけの使用はこの crate の規則とし、Cookie の発行と属性は
//! 組込み先が受け持つ（OCL-49）。

//! セッション単位の更新の束ねは [`refresh_coalesce`] が持つ（OCL-56 の (b)）。複数インスタンスの
//! 排他は、契約（trait）と束ねへの結び付けを [`refresh_coalesce::shared`] が持ち、排他の実装は
//! 組込み先のストレージが満たす（AUDB-20）。

#![forbid(unsafe_code)]

pub mod refresh_coalesce;

// TODO(TASK-320): コールバックの照合（state・nonce・PKCE・iss・at_hash）を実装する。
// TODO(TASK-538): state に結び付ける Cookie の扱いを決めて置く。
// TODO(TASK-714): 本体のサーバー側へ依存しないことの検査を置く（LIB-16）。
