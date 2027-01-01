//! 契約テストの本体（AUDB-1・AUDB-3・DPOL-37）。領域ごとの契約 trait を境界にしたケース表を置く。
//!
//! - 契約の操作を呼び、戻り値だけで合否を決める。ケースの id は `ADB-N`、または根拠の行を引く `AUDB-N/<名前>`。
//! - 表を足したら [`crate::suite`] の入口にも結線する（`tests/suite_entries.rs` が照合する）。
//! - 表への登録は各領域の TASK が行う（今あるのは auth_code（`auth_code::cases`・`auth_code::session_validity_cases`・`auth_code::binding_mismatch_cases`〔TASK-609 5/8〕・`auth_code::grant_reflection_cases`〔TASK-609 6/8〕・途中失敗の注入の `auth_code::injection::injection_cases`〔TASK-619 3/4〕と持ち主のスコープの `auth_code::session_scope_cases`〔#8059〕）・credential（`credential::lifecycle::lifecycle_cases` の一連と `credential::counter_race::counter_race_cases` の競合と、セッションのある追加の `credential::additional::additional_cases`〔TASK-236。SESS-38。確認の後に失効・値の入れ替えを挟むケースを含む。`grant_suite` には結線しない〕を含む）・device_request（`device_request::user_code_cases` の一意性を含む）・invitation（重複の巻き戻しを含む `invitation::cases` と発行の `invitation::issue::issue_cases`〔TASK-245 1/8〕と発行の連絡先の重複の `invitation::issue::issue_contact_cases`〔TASK-245 2/8〕と発行の role の `invitation::issue::issue_role_cases`〔TASK-245 3/8〕と発行した本人の失格の `invitation::issuer::issuer_cases` と取り消し・一覧の `invitation::revoke::revoke_cases`〔#8169〕と再招待の `invitation::reinvitation_cases` と再招待の発行・発行者の失格の `invitation::reinvite::reinvite_cases`〔TASK-263。`grant_suite` には結線しない〕）・recovery_code（`recovery_code::cases` と再発行・失効の `recovery_code::reissue_cases` と書き込みの条件の `recovery_code::reissue_condition_cases`〔確認の後に失効・値の入れ替えを挟むケースを含む〕）・audit の追記（`audit::append_cases`・`audit::sector_kinds_cases`）・audit の失敗の監査（`audit::failure_cases`）・audit の写しの照合（`audit::copy::copy_cases`。TASK-499 5/6）・revocation の outbox の貸出（`outbox_lease_cases`）・revocation の失効と通知の原子性（`revocation::notice::notice_cases`）・session の接続 ID の失効（`session::connection_revocation_cases`・`session::lineage_revocation_cases`・呼び直しの記録の `session::connection_revocation_record_cases`）と再認証・スコープ（`session::reauthentication_cases`）と失効後の値の認証（`session::revoked_authentication_cases`）と作成時刻と絶対期限の範囲（`session::session_lifetime_cases`。TASK-223。`grant_suite` には結線しない）と 4 つの時刻（`session::session_times_cases`。TASK-213 6/8）と無操作の期限（`session::session_idle_cases`。TASK-224 1/8）と延長の有効の判定と間引き（`session::session_touch_cases`。TASK-224 3/8。`grant_suite` には結線しない）と入れ替え（`session::session_rotation_cases`。TASK-218。`grant_suite` には結線しない）と引き継ぐ再認証の値の入れ替え（`session::session_renewal_cases`。TASK-219 2/8。`grant_suite` には結線しない）と値の入れ替えが失効の通知を出さない表（`session::session_renewal_notice_cases`。TASK-219 4/8。`grant_suite` には結線しない）と値の入れ替えの完了の記録の表（`session::session_renewal_record_cases`。TASK-219 5/8。`grant_suite` には結線しない）と値の入れ替えの前後の行・通知・監査の件数の表（`session::session_renewal_count_cases`。TASK-219 7/8。`grant_suite` には結線しない）と本人の有効なセッションだけを一覧する表（`session::session_list_cases`。TASK-231 1/8。`grant_suite` には結線しない）と本人が識別子で指す個別失効の表（`session::own_session_revocation_cases`。TASK-231 5/8。確認の後に失効・値の入れ替えを挟むケースを含む。`grant_suite` には結線しない）と個別失効が書くものの件数の表（`session::own_session_revocation_effect_cases`。TASK-231。`grant_suite` には結線しない）と入れ替えの後の refresh・発行済みトークン（`token::session_renewal::session_renewal_token_cases`。TASK-219 3/8。`grant_suite` には結線しない）とセッションの失効の前後で発行物を比べる表（`token::session_revoked_tokens::session_revoked_token_cases`。TASK-232 1/4・2/4・3/4。`grant_suite` には結線しない）・issuance の停止の競合（`issuance::stop_race_cases`）・signing_key・token の回転（`token::rotation_cases`）と失敗の注入・連鎖（`token::injection_cases`）と再利用の検知（`token::reuse_cases`）と再利用で登録も失効する単位（`token::agent_reuse::agent_reuse_cases`）と失効・期限切れのセッションの回転の拒否（`token::session_validity::session_validity_cases`〔TASK-609 7/8〕）と再利用の全段の失敗の注入（`token::agent_reuse::injection::agent_reuse_injection_cases`。TASK-622 4/6）・webauthn_state・pending_authz〔TASK-609 3/8〕・recovery_flow の完了の失敗の注入〔`recovery_flow::cases`。TASK-621 3/6〕と完了に使うセッションの条件〔`recovery_flow::session_condition_cases`。TASK-718〕・session の保存の記録〔`session::session_write_record_cases`。TASK-718。`grant_suite` には結線しない〕）。0 件の表は実測なしで、契約の充足の根拠にしない（AUDB-6）。
//! - 復旧の開始と再発行・別の開始との競合の表は [`recovery_flow::start_race_cases`]（`LIFE-24`・`LIFE-28`。`SUITE`・`grant_suite` には結線しない）。
//! - スコープが未保存のセッションで復旧を完了できないことの表は [`recovery_flow::unscoped_session_cases`]（TASK-753 6/6。IDLK-16。`SUITE`・`grant_suite` には結線しない）。
//! - 招待の登録の再送の照合の表は [`invitation::replay::replay_cases`]（TASK-718。LIFE-11・THRT-25。`grant_suite` には結線しない）。
//! - 招待の照会 `find_invitation` の表は [`invitation::lookup::lookup_cases`]（#7982。`LIFE-4`・`IDLK-26`。`grant_suite` には結線しない）。
//! - 持ち主が通常のスコープでない系列の回転の拒否の表は [`token::session_scope::session_scope_cases`]（TASK-232 残り。LIFE-29。`grant_suite` には結線しない）。
//! - 回転と系列の失効が発行先のクライアントだけに通る表は [`token::client_binding::client_binding_cases`]・[`token::client_binding::client_binding_agent_cases`]・[`token::exchange_lineage::client_binding_exchange_cases`]（#8117。TASK-286。OPRV-53。`grant_suite` には結線しない）。
//! - 失効の操作の後の消費済みの値の再利用の判定の表は [`token::revoked_reuse::revoked_reuse_cases`]・[`token::revoked_reuse::revoked_reuse_connection_cases`]（TASK-617。AUDB-18・OPRV-44。`grant_suite` には結線しない）。
//! - 系列の失効の通知の数の表は `revoked_lineage_notice_cases`・`code_lineage_notice_cases`（TASK-617。AUDB-18・AUDB-47。`grant_suite` には結線しない）。
//! - 1 件のセッションと登録 1 件の失効を途中で止めた後に、系列の失効・通知・`jti` の記録が残らないことの表は `revoked_lineage_interrupted_cases`（TASK-617。AUDB-18。`grant_suite` には結線しない）。
//! - 回転と無操作の期限の表は [`token::session_idle::session_idle_rotation_cases`] と、認可コードの交換で始まる系列の [`token::session_idle::session_idle_exchange_cases`]（TASK-224。SESS-19。`grant_suite` には結線しない）。
//! - 提示の不一致と同じ値・ID の再保存の拒否の表は [`recovery_code::rejection_cases`]・[`auth_code::rejection_cases`]・[`webauthn_state::rejection_cases`]（TASK-718。`grant_suite` には結線しない）。
//! - 削除した credential がログインの引く口で引けないことの表は [`credential::deleted_login::deleted_login_cases`]（TASK-234 5/6。PKEY-26。`grant_suite` には結線しない）。
//! - 一覧の表（`session::session_list_cases`）は、各項目の作成時刻・最後の操作の時刻・操作中の印も見る（TASK-231 3/8。SESS-37）。識別子を保存した行でその値が返り、その値で失効できることも見る（SESS-29）。
//! - 外部 Identity の連結の一意性の表は [`identity_link::cases`]（TASK-751 7/8。AUDB-74。`grant_suite` には結線しない）。一覧の要約の表は [`identity_link::summary::summary_cases`]（TASK-757 5/6。IDLK-18。同じく結線しない）。
//! - 連結のトランザクション境界の表は [`identity_link::boundary::boundary_cases`]（TASK-794 3/6。AUDB-74・IDLK-7。結線しない）。
//! - 解除の表は [`identity_link::unlink::unlink_cases`]、解除の境界の表は [`identity_link::boundary::unlink_boundary_cases`]（TASK-794 5/6。AUDB-74・IDLK-8。結線しない）。同時の解除で有効な手段が残ることのケースは解除の表に含む（TASK-753 2/6）。失効した passkey を数えない表は [`identity_link::unlink::unlink_revoked_passkey_cases`]（TASK-753 1/6。同じく結線しない）。
//! - 本人の登録状態の表は [`enrollment::cases`]（TASK-758 5/6。IDLK-21・IDLK-25。`grant_suite` には結線しない）。
//! - 最初の passkey の登録の許可の表は [`enrollment::grant::grant_cases`]・途中失敗の注入の [`enrollment::grant::injection::grant_injection_cases`]（TASK-796 5/6。AUDB-79・ORST-23。結線しない）。
//! - 本人の連絡先の一意の表は [`principal::cases`]、拒否・上書き・記録・role の表は [`principal::profile::profile_cases`]（TASK-718。`LIFE-5`・`AUDB-49`・`HOST-11`）。
//! - 一度だけの消費の同時呼び出しの枠は [`consume_once`]（AUDB-15。判定は `judge_exactly_one`、M7-1 の検知は adapter-pg の複数プロセスの試験と `tests/mutation/consume_once_m7_1.rs`）。
//! - 渡す時刻で期限を判定する契約の試験の枠は [`expiry_boundary`]（AUDB-16。境界の判定は 5/8、変異 M8-1 は 6/8）。
//! - 同じ refresh を同時に出す枠は [`token::concurrent`]（AUDB-19。判定は 5/8）。
//! - 2 つのタブが同時に再認証を完了する場合の枠は [`session::race_tabs_all`]（SESS-16。TASK-221 1/4。有効な値と行が 1 つのままの判定は [`session::race_tabs_keep_one_value`]〔2/4〕。`auth_time` も見る判定は [`session::race_tabs_keep_confirmed_auth_time`]〔3/4〕。遷移先も見る判定は [`session::race_tabs_send_invalid_to_sign_in`]〔4/4〕。`grant_suite` には結線しない）。
//! - DB の型の往復の枠と表は [`type_roundtrip`]（AUDB-36。表は `type_roundtrip::cases`、M21-2 の検知は `tests/mutation/type_roundtrip_m21_2.rs` と adapter-pg の `type_roundtrip_pg`）。
//! - 契約テストを一式で流す対応表と照合は [`grant_suite`]（TASK-609 8/8。仮の対応づけで、充足の根拠にしない）。
//! - `sub`・`sid` の保存の表は [`pairwise_id::cases`]・[`pairwise_id::use_order::use_order_cases`]・[`pairwise_id::tamper::tamper_cases`]、複数プロセスの枠は [`pairwise_id::race`]（TASK-707 5/8。AUDB-72。結線しない）。
//! - 墓標の台帳の表は [`tombstone_ledger::cases`]（追記・採番・拒否）と [`ledger_application::cases`]（再適用）（TASK-616 7/8。AUDB-68。結線しない）。別々の台帳の ID の表は [`tombstone_ledger::distinct::cases`]（#8234）。
//! - 記録を添えた passkey の削除・復旧の完了と台帳の 2 つの番号の表は [`ledger_backed::cases`]（`AUDB-68`・`AUDB-70`。境界が違うので `ledger_application` と分ける）。
//! - 同じ操作の失効の効果と途中の失敗の表は [`ledger_backed::effects::effect_cases`]（`AUDB-68`・`ORST-16`。読み戻しと注入の口が要る）。
//! - 依存ポート（`HOST-24`）の表は [`auth_event_sink::cases`]・[`clock::cases`]・[`rng::cases`]・[`secret_provider::cases`]・[`host_authorizer::cases`]・[`outbound_http::cases`]（DB の契約ではない。共通の部品は [`port`]）。
//! - 本人の停止・再開・削除の表は [`principal_state::cases`]（`LIFE-49`・`LIFE-55`・`AUDB-68`。結線しない）。
//! - 再適用の後の本人・資格情報・鍵の状態の表は [`ledger_effects::cases`]、未消費の招待の表は [`ledger_invitations::cases`]
//!   （TASK-617。AUDB-68・ORST-5・LIFE-10。どちらも [`ledger_raw_records::cases`] より先に流す）。
//! - 追記の操作を通さずに足された台帳の記録の表は [`ledger_raw_records::cases`]（TASK-617 7/8。AUDB-68・ORST-13）。
//! - 欠番を済みにする操作の監査の記録の表は [`ledger_settlement::cases`]（#8145。記録の読み返しと失敗の注入の口が要る）。
//! - 適用の DB が台帳の ID を照らすことの表は [`ledger_identity::cases`]（#8234。未登録の新しい保存先を要る）。
//! - 台帳の保存先を候補ごとに差し替える組は [`ledger_pair`]（TASK-617 1/8。AUDB-68）。
//! - 台帳への同時の追記の駆動と判定は [`tombstone_ledger::race`]（TASK-617 2/8。AUDB-68。結線しない）。
//! - 発行の記録を保存先へ届けてから成功を返す構成の表は [`issuance_transfer::cases`]（TASK-483 2/6。AAUD-11。`grant_suite` には結線しない）。
//! - 試験の道具（[`crate::runner`]）とは別に置く。`#[cfg(test)]` の項目を本体から参照しない（AUDB-81）。

pub mod acting_change;
pub(crate) mod acting_idle;
pub mod attempt_limit;
pub mod audit;
pub mod auth_code;
pub mod auth_event_sink;
pub mod client_port;
pub mod clock;
pub mod consume_once;
pub mod credential;
pub mod device_request;
pub mod enrollment;
pub mod expiry_boundary;
pub mod external;
pub mod grant_suite;
pub mod host_authorizer;
pub mod identity_link;
pub mod invitation;
pub mod issuance;
pub mod issuance_transfer;
pub mod jwks_fetch;
pub mod ledger_application;
pub mod ledger_backed;
pub mod ledger_effects;
pub mod ledger_identity;
pub mod ledger_invitations;
pub mod ledger_pair;
pub mod ledger_raw_records;
pub mod ledger_settlement;
pub mod outbound_http;
pub mod pairwise_id;
mod pause;
pub mod pending_authz;
pub mod pending_seal_port;
pub mod pending_start_store;
/// 外部ログイン Plugin の契約テスト（DB の契約ではない。`PLG-36`・`PLG-44`）。
pub mod plugin;
pub mod port;
pub mod principal;
pub mod principal_state;
pub mod rate_limit;
pub mod recovery_code;
pub mod recovery_flow;
pub mod refresh_request;
pub mod refresh_revocation;
pub mod revocation;
pub mod rng;
pub mod secret_provider;
pub mod session;
pub mod session_token_store;
pub mod signing_key;
pub mod token;
pub mod tombstone_ledger;
pub mod type_roundtrip;
pub mod webauthn_state;

use fandhe_auth_core::db_contract::StoreError;
use std::future::Future;
use std::pin::Pin;
use std::task::Poll;

/// 試験の行に渡す無操作の期限（上限の値）。各表は、認証を通すことを期待する照会を最後の操作からこの中に置く（`SESS-19`）。
pub(crate) const SEED_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// 契約の操作の future（戻り値だけで合否を決めるケースが共有する）。
pub(crate) type StoreFuture<'a> = Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + 'a>>;
type Slot<'a, T> = (Pin<Box<dyn Future<Output = T> + Send + 'a>>, Option<T>);

/// 同時の保存の競争者 1 本分で `Retryable` をやり直す回数の上限（試験の値で、要件の値ではない）。
const SAVE_RETRIES: usize = 20;

/// 保存を 1 回分出し、`Retryable` だけを上限つきでやり直す。間で順番を譲る。
///
/// ほかの結果（`Unknown` を含む）はそのまま返し、上限を超えたら `Retryable` を返す。呼び出し側はどちらも不合格にする
/// （AUDB-28・AUDB-30）。
pub(crate) async fn save_retrying<F, Fut>(save: F) -> Result<(), StoreError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<(), StoreError>>,
{
    save_retrying_up_to(SAVE_RETRIES, save).await
}

/// [`save_retrying`] と同じで、やり直しの上限を呼び出し側が決める（競争者が多いケース用）。
pub(crate) async fn save_retrying_up_to<F, Fut>(limit: usize, mut save: F) -> Result<(), StoreError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<(), StoreError>>,
{
    for _ in 0..limit {
        match save().await {
            Err(StoreError::Retryable) => yield_once().await,
            other => return other,
        }
    }
    save().await
}

/// ランタイムを持たない join。表の順に poll し、全部終わったら結果を順に返す。
pub(crate) fn join_all<'a, T: Send + 'a>(
    futs: Vec<Pin<Box<dyn Future<Output = T> + Send + 'a>>>,
) -> impl Future<Output = Vec<T>> + Send + 'a {
    let mut slots: Vec<Slot<'a, T>> = futs.into_iter().map(|f| (f, None)).collect();
    std::future::poll_fn(move |cx| {
        let mut pending = false;
        for (fut, out) in slots.iter_mut() {
            if out.is_none() {
                match fut.as_mut().poll(cx) {
                    Poll::Ready(v) => *out = Some(v),
                    Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(slots.iter_mut().filter_map(|(_, o)| o.take()).collect())
        }
    })
}

/// 1 回だけ Pending を返して、同時に流しているほかの処理へ制御を渡す（AUDB-22 の送信者、AUDB-15 のやり直し）。
pub(crate) async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(|cx| {
        if yielded {
            std::task::Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    })
    .await;
}
