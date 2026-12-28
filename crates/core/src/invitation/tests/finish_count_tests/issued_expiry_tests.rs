//! 発行した招待の期限の境界の試験（`TASK-245` の 6/8・7/8。`LIFE-8`・`AUDB-16`・`THRT-25`・`AUDB-6`・`SECR-23`）。
//! 役割: 発行の入口が返した値で、招待の期限の 1 ms 前の開始と完了が全件成立し、
//! 期限ちょうどと 1 ms 後の成功が 0 件かを数える。
//! state は招待の期限より後まで有効にし、拒否が招待の期限によることを見る。
//! 保存先・認可・検証の口は〔モック〕で、充足や確定の根拠にしない（`ACPT-7`）。
//! 完了の期限の判定は保存先が持ち、実際の保存先の境界は契約テストが受け持つ（`AUDB-16`）。

use super::issued_reuse_tests::{ISSUED_AT, issue_values};
use super::*;

/// 招待の期限。既定の長さ（24 時間。`LIFE-17`）は、設定から計算せずここに書く。
const EXP: i64 = ISSUED_AT + 24 * 60 * 60 * 1_000;
/// 開始する時刻。期限の前。
const OPENED_AT: i64 = EXP - 1_000;
/// state の長さ。招待の期限の 1 ms 後でも state は有効。
const STATE_TTL: i64 = 5 * 60 * 1_000;
/// 招待が有効な最後の時刻。
const LAST_VALID_AT: i64 = EXP - 1;
const _: () = assert!(OPENED_AT < LAST_VALID_AT && OPENED_AT + STATE_TTL > EXP + 1);
/// 拒否を確かめる時刻。期限ちょうどと 1 ms 後。
const EXPIRED_AT: [i64; 2] = [EXP, EXP + 1];

/// 発行した 100 件を期限の前に開く。保存した招待の期限が全て `EXP` であることも確かめる。
fn open_before_expiry(world: &World) -> Vec<Started> {
    let starts: Vec<_> = issue_values(world)
        .into_iter()
        .map(|value| world.open_at(OpenedStart::with_invitation(value), OPENED_AT, STATE_TTL))
        .collect();
    let rows = world.store.rows.lock().unwrap();
    assert_eq!(rows.invitations.len(), 100);
    assert!(rows.invitations.iter().all(|i| i.expires_at_ms == EXP));
    starts
}

/// `now_ms` で全件の開始の判定を流し、結果を返す。
fn invite_starts_at(
    world: &World,
    starts: &[Started],
    now_ms: i64,
) -> Vec<Result<(), InvitationVerifyError>> {
    starts
        .iter()
        .map(|s| world.invite_start_at(&s.start, now_ms))
        .collect()
}

/// 陽性対照。期限の 1 ms 前は 100 件とも開始が成立し、何も増えない。
fn assert_all_start_before_expiry(world: &World, starts: &[Started]) {
    let results = invite_starts_at(world, starts, LAST_VALID_AT);
    assert_eq!(results.len(), 100);
    assert!(results.iter().all(|r| *r == Ok(())), "exp-1");
    assert_eq!(world.store.tally(), Tally::each(0), "exp-1");
}

// LIFE-8・AUDB-16・THRT-25: 開始は期限の 1 ms 前まで全件成立し、ちょうどと 1 ms 後は 1 種類の拒否。
#[test]
fn an_issued_invitation_starts_only_until_one_ms_before_expiry() {
    let world = World::new(false);
    let starts = open_before_expiry(&world);
    assert_all_start_before_expiry(&world, &starts);

    for now in EXPIRED_AT {
        let results = invite_starts_at(&world, &starts, now);
        assert_eq!(results.len(), 100, "exp+{}", now - EXP);
        assert!(
            results
                .iter()
                .all(|r| *r == Err(InvitationVerifyError::Invalid)),
            "exp+{}",
            now - EXP
        );
        assert_eq!(world.store.tally(), Tally::each(0), "exp+{}", now - EXP);
    }

    // 拒否の後も同じ保存先で成立する。拒否の理由は渡した時刻だけ。
    assert_all_start_before_expiry(&world, &starts);
}

// LIFE-8・AUDB-16: 期限の前に開いた state は、期限の 1 ms 前なら 100 件とも完了する。
#[test]
fn a_state_opened_before_expiry_completes_one_ms_before_expiry() {
    let world = World::new(false);
    let starts = open_before_expiry(&world);

    let results = world.finish_all_at(&starts, 0, LAST_VALID_AT);
    assert_eq!(results.len(), 100, "exp-1");
    assert!(results.iter().all(|r| r.is_ok()), "exp-1");
    assert_eq!(world.store.tally(), Tally::each(100), "exp-1");
    assert_eq!(world.states.counts(), (100, 100), "exp-1");
}

// LIFE-8・AUDB-16: 期限の前に開いた state でも、期限ちょうどと 1 ms 後の完了は 100 件とも拒否する。
#[test]
fn a_state_opened_before_expiry_cannot_complete_after_expiry() {
    let expired = RegisterFinishError::Rejected(RegisterFinishRejection::InvitationExpired);
    // 完了は state を消費するので、時刻ごとに作り直す。
    for now in EXPIRED_AT {
        let world = World::new(false);
        let starts = open_before_expiry(&world);
        assert_eq!(world.count_accepted_starts_at(&starts, OPENED_AT), 100);

        let results = world.finish_all_at(&starts, 0, now);
        assert_eq!(results.len(), 100, "exp+{}", now - EXP);
        assert!(
            results.iter().all(|r| r.as_ref().err() == Some(&expired)),
            "exp+{}",
            now - EXP
        );
        assert_eq!(world.store.tally(), Tally::each(0), "exp+{}", now - EXP);
        // state の照合と消費を通り、保存先の期限の判定まで届いている。
        assert_eq!(world.states.counts(), (100, 100), "exp+{}", now - EXP);
        let rows = world.store.rows.lock().unwrap();
        assert_eq!(rows.attempts.len(), 0, "exp+{}", now - EXP);
        assert_eq!(rows.kinds.len(), 100, "exp+{}", now - EXP);
        assert!(
            rows.kinds.iter().all(|k| *k == ChangeKind::Issuance),
            "exp+{}",
            now - EXP
        );
    }
}

// AUDB-6: 陰性対照。招待の期限を見ない保存先では、同じ手順の完了が 100 件とも成立する。
#[test]
fn a_store_that_ignores_expiry_lets_a_late_completion_through() {
    for now in EXPIRED_AT {
        let mut world = World::new(false);
        world.store.ignores_expiry = true;
        let starts = open_before_expiry(&world);

        let results = world.finish_all_at(&starts, 0, now);
        assert_eq!(
            results.iter().filter(|r| r.is_ok()).count(),
            100,
            "exp+{}",
            now - EXP
        );
        assert_eq!(world.store.tally(), Tally::each(100), "exp+{}", now - EXP);
    }
}
