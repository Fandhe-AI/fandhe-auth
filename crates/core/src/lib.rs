//! 認証コア。I/O を持たないドメインの判定だけを担う crate。
//!
//! 担うもの: 本人・credential・認証セッション・グラントの状態遷移とポリシー（DPOL-1）。
//! 依存しないもの: 非同期ランタイム・DB ドライバ・HTTP サーバー・`fandhe-backend`・`fandhe-frontend`・`web-sys`。
//! 現在時刻・乱数・ファイル・ネットワークを直接読まない（DPOL-1）。
//!
//! 時刻・乱数・ID は呼び出し元（server・試験）から引数で受け、同じ入力で同じ出力にする（DPOL-3）。
//! 時刻・乱数の口は [`ports`]。ID の受け渡しは未決で、ここでは定義しない。
//! 本人確認・復旧・権限付与・管理者承認の判定はプログラムが行い、LLM・検索を経由する経路を置かない（HAPR-1・SECR-28）。
//!
//! 次の module のうち `rp_config` 以外は、置き場と名前が提案で、人の確認待ち（`db_contract` の特記は下のとおり）。
//! - [`ports`]（時刻・乱数の口）・[`external_assertion`]（外部ログインの検証結果の型。`PLG-11`）・[`auth_config`]（設定の型と既定値。`HOST-17`）・
//!   [`external_login`]（外部ログインの開始の入口）・[`plugin_registry`]（Plugin の登録簿の入口）・[`host_authorizer`]（組込み先の認可のポートの契約と誤りの型）・
//!   [`outbound_http`]（外向き通信の口の契約・誤りの型と接続ごとの宛先の許可リスト・接続に絞った口）・[`auth_event_sink`]（イベント・監査の送出のポート）・[`signing_alg`]（署名方式
//!   〔ES256 既定・RS256 互換〕の型と登録の指定からの選択）・[`ui_safety`]（画面が守る安全条件の型。描画そのものは持たない。LIB-1）。
//!   検証部の設定の型は crate 内の `jws_verify` に置く（仮称・人の確認待ち。TASK-353 1/8）。
//! - [`attempt_gate`]: 組込み先の前段の試行の制限を問う口（trait 名以外は仮称・人の確認待ち。`HOST-26`。TASK-815 1/8）。
//! - [`db_contract`]: 認証 DB の契約 trait の置き場。core の module とする案は 2026-12-01 に利用者から委任を受けた主エージェントの案で、
//!   決定ではなく spec に記録なし（DPOL-38 は〔提案〕として許す〔検討中〕）。module 名は仮称。
//! - `issuer`: 自社の Provider の発行者の識別子の型と形の検査（仮称・crate 内・人の確認待ち。`DPOL-48`。TASK-780 1/6）。
//! - [`rp_config`]: RP の設定の環境区分の型（`RpProfile`。公開）と、開発の区分の検査・本番の区分の受理の条件（`RpConfig`・`validate`・`RpConfigRejected`。crate 内。公開の範囲は未決で TASK-781。`PKEY-17`・`PKEY-40`）。プロファイルの設定値（`PKEY-17`）と、拒否したときに起動しない実行（`PKEY-17`〜`PKEY-19`）は組込み先。
//!   不明な値の扱い（設定の文字列の読み込みを組込み先に任せる）は 2026-12-01 の利用者の決定で、spec に記録なし。
//! - 静的な設定からの登録の読み込みは [`client_registry`] に置く（`OCL-7`・`OCL-63`・`SESS-25`）。公開するのは入口と引数・戻り値の型だけ。
//! - `provider_profile`: 開発プロファイルの選択と localhost の判定（`OPRV-73`・`DPOL-32`）。crate 内にとどめる。
//! - `csrf_gate`: CSRF の Gate の判定（`CSRF-1`）の入出力の型・判定（パス除外の完全一致を含む）・判定表。置き場が core であることは `D-2026-12-19-4` の (3)(a) で決まった。module 名は仮称で、名前の確定は人が行う（TASK-523）。2026-12-21 の追記: 公開に変えた（`TASK-524` 3/8。#627 のコメントの決定で、spec に記録なし）。
//! - `unicode_text`: 表示名の検査に使う Unicode 18.0.0 の判定（拒否する符号位置・前後の空白・NFC）。crate 内にとどめる。
//! - `logout_token`: Logout Token のクレームの組み立てと署名への接続（`RVPG-7`・`RVPG-9`・`RVPG-10`。TASK-379 1/8・5/8・6/8・7/8。置き場は core で、本体で先に作り送出の実行は組込み先とする `D-2026-12-19-4`）。crate 内にとどめ、`LIB-15` の判定は未記録。
//!

//! ログイン・ログアウトの戻り先 `return_to` の検査は [`return_to`] に置く（置き場は core の module とする案で、2026-12-02 に利用者が選んだ主エージェントの案。決定ではなく spec に記録なし。`D-2026-11-20-3` で未決。CSRF-33〜35）。

//! 保留した認可要求の表示の判定は [`pending_authz_display`] に置く（仮称・人の確認待ち。`UISF-5` の本体の部分を参照。TASK-774）。
//! DPoP proof の検証部（D1〜D9・D11〜D14）の枠は `dpop` に置く（置き場と module 名は提案で、人の確認待ち）。
//! 決まるまで crate の外に出さない（TODO(#7173)）。
//! 認証が要る操作が引数で受ける主体の型と、資格情報の種別による拒否は `authenticated_principal` に置く（仮称・crate 内・人の確認待ち。`PKEY-41`・TASK-781 6/8）。
//! 本人が passkey を削除する操作の入口は `passkey_delete` に置く。再認証の鮮度を確かめてから `ledger_append` の台帳先行の削除を通し、操作中のセッションは残す（名前・置き場は仮称で人の確認待ち。crate 内。`SESS-33`・`SESS-34`・`SESS-38`・`AUDB-68`・TASK-234 1/6・4/6・TASK-616 6/8）。
//! passkey の操作を始めてよいかの判定は `passkey_start` に置く（仮称・crate 内・人の確認待ち。`UISF-7` の本体の部分。TASK-774 4/8）。
//! passkey の state の種類と本人を持つ型は `passkey_state` に置く（仮称・crate 内・人の確認待ち。TASK-190 1/8・2/8 で state の保存と `state_id` だけを返す処理、3/8 で一度だけの消費と期限の判定、追記 1/2 で login/finish の種類の照合を追加）。
//! 未使用の招待の取り消しと一覧の入口は `invitation_revoke` に置く（仮称・crate 内・人の確認待ち）。
//! 管理者の再招待の発行の入口は `reinvite_issue` に置く（仮称・crate 内・人の確認待ち。TASK-263）。
//! `SESS-38` の 5 操作の残りの入口は `passkey_add`・`recovery_code_reissue`・`contact_change`・`invitation_issue` に置き、共通の関門を通す（仮称・crate 内・人の確認待ち。TASK-236 4/8）。
//! 復旧コード 8 本の生成は `recovery_code_issue` に置く（名前・置き場は仮称で人の確認待ち。crate 内。TASK-256 2/6）。
//! 復旧コードの検証と消費は `recovery_code_redeem` に置く（名前・置き場は仮称で人の確認待ち。crate 内。TASK-256 3/6）。
//! 監査の種類の列挙と `AuditStore` の上の書き手は `audit_writer` に置く（仮称・crate 内・人の確認待ち。TASK-477 2/8）。
//! 状態の観測の型と `observe` の trait（`RVPG-62`・`AVLB-39`）は `status_observer` に置く（名前・置き場は仮称で人の確認待ち。crate 内。TASK-786）。
//! インスタンスと DB の時計の差の記録は `clock_offset` に置く。閾値の判定と組込み先へ知らせる口はその子 module（名前・置き場は仮称で人の確認待ち。crate 内。`AVLB-31`・TASK-554 1/6〜3/6）。
//! 登録済みの本人に最初の登録のモードを使わせない規則は `first_enrollment` に置く（仮称・crate 内・人の確認待ち。TASK-758 4/6。結線は TASK-782）。
//! 署名鍵の管理の部品は `signing_key_management` に置く（仮称・crate 内。生成の口・`kid` の採番・状態遷移・保存の口・公開鍵の集合まで。`D-2026-12-31-3` の (3)(d)・`SIGN-41`・TASK-348 1/8〜4/8）。
//! 本人トークンの 9 クレームの型は `access_claims` に置く（仮称・crate 内・人の確認待ち。TASK-327 1/8）。
//! 重要な操作の再認証の鮮度の共通の関門は `reauth_gate` に置く（仮称・crate 内・人の確認待ち。`SESS-38`。TASK-236 2/8）。
//! 自社 API Key／PAT の値の形式（接頭辞・乱数部・チェックサムの生成と解析。`AMTH-15`）と、平文を発行の戻り値で 1 回だけ返す形（`AMTH-16`）・保存用の鍵なし SHA-256 のハッシュ（`AMTH-17`）・保存の契約（`AUDB-77`）・ハッシュで引く定数時間の照合（`AMTH-17`・`AMTH-18`）・拒否の外向きの 1 種類化（`AMTH-18`）は `api_key` に置く（名前・置き場は仮称で人の確認待ち。crate 内。TASK-766）。発行時の期限の既定と上限の検査（`AMTH-19`）もここに置く（TASK-767 1/8）。
//! メール・SMS で届けるコードの生成部は `delivered_code` に置く（名前・置き場は仮称で人の確認待ち。crate 内。TASK-764 1/10）。
//! 認証 Cookie の属性を組み立てる部品は `session_cookie` に置く（名前・置き場は仮称で人の確認待ち。crate 内。`SESS-1`・TASK-214 1/8）。Cookie の読み取りと同名重複の拒否も同じ module（`SESS-4`。TASK-214 3/8）。
//! 接続の無効化に伴う失効の入口は `connection_revocation` に置く（名前・置き場は仮称で人の確認待ち。crate 内。`IDLK-10`・TASK-754 3/6）。
//! 本人の停止に伴う失効の入口は `principal_revocation` に置く（名前・置き場は仮称で人の確認待ち。crate 内。`IDLK-11`・TASK-754 4/6）。
//! 本人の状態・遷移の表・停止と再開と削除の保存の契約は `db_contract` に置き、管理者の停止・再開・削除と本人の削除の入口は `principal_state_change` に置く（名前・置き場は仮称で人の確認待ち。入口は crate 内。`LIFE-49`・`LIFE-50`・TASK-266・#1870）。
//! セッションの一覧と個別失効で対象を指す不透明な識別子の生成は `session_handle` に置く（型は `db_contract::SessionHandle`。名前・置き場は仮称で人の確認待ち。生成は crate 内。`SESS-29`・`SESS-37`・TASK-231 2/8・5/8）。
//! 本人のセッションの一覧に出してよい値の判定は `session_list_display` に置く（名前・置き場は仮称で人の確認待ち。crate 内。`UISF-9`・TASK-774）。
//! 本人のログアウト・他の全セッションの失効・1 件の失効の判定の入口は `session_logout` に置く（名前・置き場は仮称で人の確認待ち。crate 内。`SESS-27`〜`SESS-29`・TASK-230 1/8・4/8・TASK-231 5/8）。
//! 認証セッションの値の生成と保存用ハッシュは `session_value` に置く（名前・置き場は仮称で人の確認待ち。crate 内。TASK-213 2/8）。
//! 高エントロピーの値を鍵なしの SHA-256 で保存する形は `keyless_hash` に置く（名前・置き場は仮称で人の確認待ち。crate 内。TASK-504 2/8）。
//! 復旧の手段を 3 つに限る分類は `recovery_means` に置く（名前・置き場は仮称で人の確認待ち。crate 内。`IDLK-16`・TASK-753 3/6）。
//! 低エントロピーの値を HMAC-SHA-256 で保存する形は `low_entropy_hmac` に置く（名前・置き場は仮称で人の確認待ち。crate 内。TASK-504 3/8）。
//! 墓標の台帳へ先に書く 1 つの入口は `ledger_append` に置く（名前・置き場は仮称で人の確認待ち。crate 内。`AUDB-68`・`ORST-12`・TASK-616 3/8・6/8）。
//! 台帳と DB の番号の比較と停止の判定は `ledger_compare` に置く（名前・置き場は仮称で人の確認待ち。crate 内。`AUDB-70`・`ORST-21`・TASK-618 5/8）。

#![forbid(unsafe_code)]

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15 / crate-provider) and publicity are decided by a human; issuance callers land in later TASK-327 steps"
    )
)]
mod access_claims;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15 / crate-amth) and publicity are decided by a human; plaintext return landed in TASK-766 3/10; hash storage form landed in 4/10; store contract landed in 5/10; memory impl and contract tests landed in 6/10; constant-time verification landed in 7/10; uniform outward rejection landed in 8/10; session gate for issue and revoke landed in TASK-768 4/6; host authorization for issue and revoke landed in TASK-768 5/6; issuance expiry default and limit landed in TASK-767 1/8; scope check against the grantor landed in TASK-767 2/8; expiry check with the Clock port landed in TASK-767 3/8"
    )
)]
mod api_key;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until the module name and placement are decided by a human; the caller lands in TASK-177"
    )
)]
mod approval_confirmation;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until the module name and placement are decided by a human; the caller lands in TASK-416"
    )
)]
mod approval_exchange;
pub mod approval_summary;
pub mod attempt_gate;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until the module name, placement and publicity are decided by a human; no caller flow exists yet; kind-specific constructors land in TASK-477 3/8-5/8"
    )
)]
mod audit_writer;
pub mod auth_config;
pub mod auth_event_sink;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) and publicity are decided by a human; the operations that take it have no production caller yet"
    )
)]
mod authenticated_principal;
pub mod client_registry;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement and publicity are decided by a human; no caller yet"
    )
)]
mod clock_offset;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) and publicity are decided by a human; no caller yet (publicity and wiring are undecided; see the TASK-754 record in docs/records)"
    )
)]
mod connection_revocation;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) and publicity are decided by a human; no production caller yet"
    )
)]
mod contact_change;
pub mod csrf_gate;
pub mod db_contract;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15 / crate-amth) and publicity are decided by a human; callers land in TASK-764 3/10 onward"
    )
)]
mod delivered_code;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15 / crate-provider) and publicity are decided by a human; the remaining start steps land in TASK-411 2/8-8/8"
    )
)]
mod device_authorization;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the module name and placement are decided by a human; the entry point lands in #7173"
    )
)]
mod dpop;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until the production port and its placement are decided (TASK-347)"
    )
)]
mod es256_sign;
pub mod external_assertion;
pub mod external_login;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until start_first and finish_first call the rule (TASK-782); placement and publicity are decided by a human"
    )
)]
mod first_enrollment;
pub mod host_authorizer;
pub mod invitation;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) and publicity are decided by a human; no production caller yet"
    )
)]
mod invitation_issue;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) and publicity are decided by a human; no production caller yet"
    )
)]
mod invitation_revoke;
mod issuer;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until the production port and its placement are decided (TASK-347)"
    )
)]
mod jws_issue;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) is decided by a human; callers land in later TASK-353 steps and TASK-354"
    )
)]
mod jws_verify;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) and publicity are decided by a human; callers land in later TASK-504 steps and the owning TASKs"
    )
)]
mod keyless_hash;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement and publicity are decided by a human; outer callers land in #2120-#2122"
    )
)]
mod ledger_append;
#[cfg(test)]
mod ledger_append_tests;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement and publicity are decided by a human; callers land in TASK-549 and TASK-565"
    )
)]
mod ledger_compare;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) is decided by a human; callers land in later TASK-379 steps"
    )
)]
mod logout_token;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) and publicity are decided by a human; callers land in later TASK-504 steps and the owning TASKs"
    )
)]
mod low_entropy_hmac;
pub mod outbound_http;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) and publicity are decided by a human; no production caller yet"
    )
)]
mod passkey_add;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) and publicity are decided by a human; no production caller until the last-passkey guard exists (TASK-614)"
    )
)]
mod passkey_delete;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15 / crate-passkey) and publicity are decided by a human; no production caller yet"
    )
)]
mod passkey_start;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until callers land in later TASK-190 steps and TASK-191 onward; placement and publicity are decided by a human"
    )
)]
mod passkey_state;
#[cfg(test)]
mod passkey_state_tests;
pub mod pending_authz_display;
pub mod plugin_registry;
pub mod ports;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) and publicity are decided by a human; no caller yet (publicity and wiring are undecided; wiring candidate, not decided: TASK-267 #2328 #2330; see the TASK-754 record in docs/records)"
    )
)]
mod principal_revocation;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) and publicity are decided by a human; no production caller until revocation and login refusal exist (TASK-267)"
    )
)]
mod principal_state_change;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until the development profile is wired to the validated config (#3570)"
    )
)]
mod provider_profile;
#[cfg(test)]
pub(crate) mod purity_frame;
#[cfg(test)]
mod purity_tests;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) and publicity are decided by a human; no production caller yet"
    )
)]
mod reauth_gate;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) and publicity are decided by a human; no production caller yet"
    )
)]
mod recovery_code_issue;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) and publicity are decided by a human; no production caller yet"
    )
)]
mod recovery_code_redeem;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) and publicity are decided by a human; no production caller yet"
    )
)]
mod recovery_code_reissue;
pub mod recovery_input;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) and publicity are decided by a human; no production caller yet"
    )
)]
mod recovery_means;
pub mod recovery_notice;
pub mod recovery_screen;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) and publicity are decided by a human; no production caller yet"
    )
)]
mod reinvite_issue;
pub mod return_to;
pub mod rp_config;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until the production port and its placement are decided (TASK-347)"
    )
)]
mod rs256_sign;
pub mod screen_access;
pub mod secret_provider;
pub mod security_headers;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) and publicity are decided by a human; no production caller yet"
    )
)]
mod session_cookie;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) and publicity are decided by a human; callers arrive in later TASK-231 steps"
    )
)]
mod session_handle;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) and publicity are decided by a human; no production caller yet"
    )
)]
mod session_list_display;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) and publicity are decided by a human; no production caller yet"
    )
)]
mod session_logout;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) and publicity are decided by a human; callers land in TASK-194 and TASK-219"
    )
)]
mod session_value;
pub mod signing_alg;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement (LIB-15) is decided and the production generation port exists; the storage contract wiring lands in TASK-349"
    )
)]
mod signing_key_management;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until placement and publicity are decided by a human (TASK-786 1/10 section 5); probe skeleton and halt events are in; callers land after placement is decided"
    )
)]
mod status_observer;
pub mod ui_safety;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until the client registration validator lands (#420, #3871)"
    )
)]
mod unicode_text;
pub mod uniform_failure;
mod url_syntax;

// 招待の値の検査と登録の開始の判定は [`invitation`] に置く（仮称。`LIFE-4`）。

// TODO(TASK-659): 状態遷移とポリシーの実装、ID の受け渡しの型を決めて置く。
