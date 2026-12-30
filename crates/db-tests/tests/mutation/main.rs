//! TASK-585 1/4: 契約を壊した実装を差し込み、契約テストが不合格になることを確かめる枠（AUDB-2・AUDB-4）。
//!
//! 枠と壊した実装は `tests/` の中だけに置き、公開 API・feature・環境変数を足さない（DPOL-31）。
//! 公開の提供形は TASK-718 で人が決める。2 形のうち `split_read_write` は #702、`separate_autocommit` は #703 で足した。
//! credential の M1-1 は `credential_m1_1`（TASK-587 4/4）。
//! credential のカウンタ更新と state の消費の競合は `credential_counter_race`（TASK-606 5/6。spec の変異 ID は無い）。
//! device_request の M5-1 は `device_request_m5_1`（TASK-591 4/4）。
//! recovery_code の M4-1 は `recovery_code_m4_1`（TASK-590 4/4）。
//! webauthn_state の M2-1・M2-2 は `webauthn_state_m2`（TASK-588 4/4）。
//! outbox の M14-1・M14-2 は `outbox_lease_m14`（TASK-599 6/8）。
//! issuance の M15-1 は `issuance_m15_1`（TASK-604 6/6）。
//! session の M12-1 は `session_m12_1`（TASK-598 4/4）。
//! session の A-C1 は `session_a_c1`（TASK-795 5/6）。
//! セッションの入れ替えの変異は `session_rotate`（TASK-218。spec の変異 ID は無い）。
//! invitation の M6-1 は `invitation_m6_1`（TASK-592 4/4）。
//! external の変異は `external_m83`（TASK-800 5/6）。
//! 外部 Identity の連結の変異は `identity_link_m74`（TASK-751 7/8）。
//! 外部 Identity の鍵の表記を同一視する変異は `identity_link_form_m74`（spec の変異 ID は無い）。
//! 外部 Identity の解除の変異は `identity_link_unlink_m74`（TASK-794 5/6）。
//! 外部 Identity の一覧（要約）の変異は `identity_link_idlk18`（TASK-757 5/6）。
//! 本人の登録状態の変異は `enrollment_idlk21`（TASK-758 5/6）。
//! 最初の passkey の登録の許可の変異は `enrollment_grant`（TASK-796 5/6）。
//! revocation notice の M13-1 は `revocation_notice_m13_1`（TASK-602 4/6）。
//! audit の M23-1 は `audit_failure_m23_1`（TASK-601 4/4）。
//! auth_code の M3-1〜M3-3 は `auth_code_m3`（TASK-589 7/8）。
//! signing_key の M17-1・M17-2 は `signing_key_m17`（TASK-600 6/6）。
//! refresh の M9-1・M10-1 は `token_m9_m10`（TASK-594 6/6）。
//! 登録つきの系列の再利用の変異は `agent_reuse_audb55`（TASK-718 6/10。spec の変異 ID は無い）。
//! consume_once の M7-1 のモデルは `consume_once_m7_1`（TASK-593 3/8。本命は adapter-pg の複数プロセスの試験）。
//! 期限判定の M8-1 のモデルは `expiry_m8_1`（TASK-593 6/8。本命は adapter-pg の `expiry_boundary_pg`）。
//! refresh の同時提示の M11-1 のモデルは `refresh_concurrent_m11_1`（TASK-595 6/8。本命は adapter-pg の `refresh_concurrent_m11_1_pg`）。
//! pairwise の `sub`・`sid` の保存の変異は `pairwise_id_audb72`（TASK-707 7/8。spec の変異 ID は無い。本命は adapter-pg の試験）。
//! 墓標の台帳の変異は `ledger_audb68`（TASK-617 8/8。spec の変異 ID は無い。偽の実装は `ledger_store` を共有）。
//! 型の往復の M21-2 のモデルは `type_roundtrip_m21_2`（TASK-593 8/8。本命は adapter-pg の `type_roundtrip_pg`）。

mod agent_reuse_audb55;
mod audit_failure_m23_1;
mod auth_code_m3;
mod consume_once_m7_1;
mod credential_counter_race;
mod credential_m1_1;
mod device_request_m5_1;
mod enrollment_grant;
mod enrollment_idlk21;
mod expiry_m8_1;
mod external_m83;
mod frame;
mod frame_tests;
mod identity_link_form_m74;
mod identity_link_idlk18;
mod identity_link_m74;
mod identity_link_unlink_m74;
mod invitation_m6_1;
mod issuance_m15_1;
mod ledger_audb68;
mod ledger_lineages;
#[path = "../ledger_store/mod.rs"]
#[expect(dead_code, reason = "変異の表に載せない壊した形は ledger_fake が使う")]
mod ledger_store;
mod outbox_lease_m14;
mod pairwise_id_audb72;
mod recovery_code_m4_1;
mod refresh_concurrent_m11_1;
mod revocation_notice_m13_1;
mod separate_autocommit;
mod session_a_c1;
mod session_m12_1;
mod session_rotate;
mod signing_key_m17;
mod split_read_write;
mod token_m9_m10;
mod type_roundtrip_m21_2;
mod webauthn_state_m2;

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// DB への 1 往復の待ちを表す。最初の poll で 1 回だけ順を譲る。
fn yield_once() -> impl Future<Output = ()> + Send {
    let mut yielded = false;
    std::future::poll_fn(move |cx| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
}

type Slot<'a, T> = (Pin<Box<dyn Future<Output = T> + Send + 'a>>, Option<T>);

/// 未完了の future を表の順に 1 回ずつ poll して回し、全部終わったら結果を表の順で返す。
///
/// 回す順が固定なので結果は毎回同じになる。本物の DB の並行性（複数の接続・プロセス）の代わりではなく、
/// 64 並列などの試行は各領域の TASK が持つ（AUDB-15）。
fn join_all<'a, T: Send + 'a>(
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
