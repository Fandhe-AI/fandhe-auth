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
//! `state` の結び付けと一度だけの使用はこの crate の規則とする。Cookie の属性を含む値はこの crate が作り、
//! 応答に付ける実行は利用側が行う（OCL-49・CSRF-49）。値を作る置き場（`crate-web` か `crate-client` か）は
//! 未決（`D-2026-12-05-5` の (5)(b)）。
//! 認可の開始の入口は、GET か CSRF の検査を通した POST に限る。組み込む側の義務で（`D-2026-12-31-1` の (3)(b)）、
//! この crate は HTTP を受けないので違反を検出できない（開始の公開の口はまだ無い）。

//! セッション単位の更新の束ねは [`refresh_coalesce`] が持つ（OCL-56 の (b)）。複数インスタンスの
//! 排他は、契約（trait）と束ねへの結び付けを [`refresh_coalesce::shared`] が持ち、排他の実装は
//! 組込み先のストレージが満たす（AUDB-20）。
//! セッションの key で更新を求める入口は [`refresh_coalesce::session_refresh`] が持つ。
//! ログアウトの口は [`refresh_coalesce::session_logout`] が持つ。
//! ログインの開始の値を保存する口と暗号の口は [`pending_port`] が持つ（実装は組込み先）。

#![forbid(unsafe_code)]

pub mod pending_port;
pub mod refresh_coalesce;
mod url_syntax;

// REQ-16 のポリシーへ渡す値の型と、薄い検証部への受け渡し（TASK-324。OCL-54・SIGN-50）。呼び出し元が付くまでは未使用。
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired by the public API and the production ports (TASK-320, TASK-685, TASK-672)"
    )
)]
mod policy_values;

// 薄い検証部の骨格（TASK-672 2/6。DPOL-21・OCL-54・OCL-55）。呼び出し元が付くまでは未使用。
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired by the JWS parser and the production port (TASK-685, TASK-672)"
    )
)]
mod thin_verifier;

// 認可コードフローの開始とコールバックの照合（TASK-320。OCL-47）。呼び出し元が付くまでは未使用。
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired by the public API and the production ports (TASK-320, TASK-685)"
    )
)]
mod authorization_start;

// TODO(TASK-538): state の Cookie の `SameSite` の比較と、開始した値の保存を決めて置く。
// TODO(TASK-714): 本体のサーバー側へ依存しないことの検査を置く（LIB-16）。
// TODO(TASK-685): compact JWS の base64url・JSON の読み取りの置き場を決めて置く。
// TODO(TASK-672): 署名の口の本番の実装・暗号 crate の採否・RSA の鍵長の下限（人の記録待ち）。
