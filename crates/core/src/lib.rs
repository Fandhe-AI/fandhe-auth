//! 認証コア。I/O を持たないドメインの判定だけを担う crate。
//!
//! 担うもの: 本人・credential・認証セッション・グラントの状態遷移とポリシー（DPOL-1）。
//!
//! 依存しないもの: 非同期ランタイム・DB ドライバ・HTTP サーバー・`fandhe-backend`・
//! `fandhe-frontend`・`web-sys`。現在時刻・乱数・ファイル・ネットワークを直接読まない（DPOL-1）。
//!
//! 時刻・乱数・ID は呼び出し元（server・試験）から引数で受け、同じ入力で同じ出力にする（DPOL-3）。
//! 時刻・乱数の口は [`ports`]（名前・置き場は提案で、人の確認待ち）。ID の受け渡しは未決で、ここでは定義しない。
//!
//! 本人確認・復旧・権限付与・管理者承認の判定はプログラムが行い、LLM・検索を経由する経路を置かない
//! （HAPR-1・SECR-28）。
//!
//! 外部ログインの検証結果の型は [`external_assertion`] に置く（置き場と名前は提案で、人の確認待ち。`PLG-11`）。
//! 設定の型と既定値は [`auth_config`] に置く（置き場と名前は提案で、人の確認待ち。`HOST-17`）。
//! 外部ログインの開始の入口は [`external_login`] に置く（置き場と module 名は提案で、人の確認待ち）。
//! Plugin の登録簿の入口は [`plugin_registry`] に置く（置き場と module 名は提案で、人の確認待ち）。
//! 認証 DB の契約 trait の置き場は [`db_contract`]（置き場は core の module とする案で、2026-12-01 に利用者から委任を受けた主エージェントの案。決定ではなく spec に記録なし。DPOL-38 は〔提案〕として許す〔検討中〕。module 名は仮称で人の確認待ち）。
//! 組込み先の認可のポート `HostAuthorizer` の契約と誤りの型は [`host_authorizer`] に置く（置き場と module 名は提案で、人の確認待ち）。
//! 外向き通信の口 `OutboundHttp` の契約と誤りの型は [`outbound_http`] に置く（置き場と module 名は提案で、人の確認待ち）。
//! RP の設定の環境区分の型は [`rp_config`]。プロファイルの設定値（`PKEY-17`）と、拒否したときに起動しない実行（`PKEY-17`〜`PKEY-19`）は Hub の `ARUN-9`。
//! 不明な値の扱い（設定の文字列の読み込みを組込み先に任せる）は 2026-12-01 の利用者の決定で、spec に記録なし。
//!
//! イベント・監査の送出のポートの入口は [`auth_event_sink`] に置く（置き場と module 名は提案で、人の確認待ち）。
//! 登録済みクライアントの登録の項目の型と項目名の一覧は `client_registry`（置き場と名前は提案で、人の確認待ち。crate 内にとどめる）。
//!
//! 署名方式（ES256 既定・RS256 互換）の型と登録の指定からの選択は [`signing_alg`] に置く（置き場と module 名は提案で、人の確認待ち）。
//!
//! 画面が守る安全条件の型（区分「画面」）は [`ui_safety`] に置く（置き場と module 名は提案で、人の確認待ち）。描画そのものは持たない（LIB-1）。

//! ログイン・ログアウトの戻り先 `return_to` の検査は [`return_to`] に置く（置き場は core の module とする案で、2026-12-02 に利用者が選んだ主エージェントの案。決定ではなく spec に記録なし。`D-2026-11-20-3` で未決。CSRF-33〜35）。

//! DPoP proof の検証部の前半（D1〜D6）の枠は `dpop` に置く（置き場と module 名は提案で、人の確認待ち）。
//! 決まるまで crate の外に出さない（TODO(TASK-777)）。

#![forbid(unsafe_code)]

pub mod approval_summary;
pub mod auth_config;
pub mod auth_event_sink;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until the loader and validators land (#419, #420, #421)"
    )
)]
mod client_registry;
pub mod db_contract;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the module name and placement are decided by a human; the entry point lands in TASK-777"
    )
)]
mod dpop;
pub mod external_assertion;
pub mod external_login;
pub mod host_authorizer;
pub mod invitation;
pub mod outbound_http;
pub mod plugin_registry;
pub mod ports;
pub mod recovery_notice;
pub mod return_to;
pub mod rp_config;
pub mod screen_access;
pub mod secret_provider;
pub mod security_headers;
pub mod signing_alg;
pub mod ui_safety;
pub mod uniform_failure;

// 招待の値の検査と登録の開始の判定は [`invitation`] に置く（仮称。`LIFE-4`）。

// TODO(TASK-659): 状態遷移とポリシーの実装、ID の受け渡しの型を決めて置く。
