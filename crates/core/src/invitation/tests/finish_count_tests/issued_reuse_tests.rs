//! 発行した招待の再使用の負の試験（`TASK-245` の 5/8。`LIFE-7`・`THRT-25`・`AUDB-6`・`SECR-23`）。
//! 役割: 発行の入口が返した値で「発行 → 開始 → 完了 → 再使用」を 1 つの保存先で通し、再使用の成功が 0 件かを数える。
//! 保存先・認可・検証の口は〔モック〕で、充足や確定の根拠にしない（`ACPT-7`）。
//! 同時の消費は契約テストが受け持つ（`AUDB-15`。`db-tests` の `contract::invitation` と `contract::consume_once`）。
//! ここは逐次の再使用だけを見る。期限の境界は `issued_expiry_tests` が持つ。

use super::*;
use crate::auth_config::AuthConfig;
use crate::auth_event_sink::fake::{FakeAuthEventSink, Injected as SinkInjected};
use crate::db_contract::{Contact, PrincipalRole};
use crate::host_authorizer::audit::AdminAuditDeps;
use crate::host_authorizer::fake::{FakeHostAuthorizer, Injected};
use crate::host_authorizer::{Decision, ResourceId};
use crate::invitation_issue::lifetime::InvitationLifetime;
use crate::invitation_issue::{InvitationIssueRequest, NewInvitation, issue_and_store_invitation};
use crate::ports::fixed::FixedClock;
use crate::reauth_gate::fake_tests::{FakeSessions, WINDOW, presented};

/// 発行の時刻。開始・完了の時刻より前。
pub(super) const ISSUED_AT: i64 = 50;

/// 発行の入口で招待を 100 件作り、返った値で 1 つ目の開始を開く。
fn issue_all(world: &World) -> Vec<Started> {
    issue_values(world)
        .into_iter()
        .map(|value| world.open(OpenedStart::with_invitation(value)))
        .collect()
}

/// 発行の入口で招待を 100 件作り、返った平文の値を返す。
pub(super) fn issue_values(world: &World) -> Vec<SecretString> {
    let config = AuthConfig::new();
    let lifetime = InvitationLifetime::from_config(&config).expect("lifetime");
    let sessions = FakeSessions::ok(1, 0);
    let host = FakeHostAuthorizer::always(Injected::Respond(Decision::Allow));
    let sink = FakeAuthEventSink::always(SinkInjected::Accept);
    let clock = FixedClock::new(ISSUED_AT);
    let deps = AdminAuditDeps {
        host: &host,
        sink: &sink,
        clock: &clock,
    };
    let presented = presented();
    let resource = ResourceId::new("tst-resource").expect("resource");
    (0..INVITATIONS)
        .map(|i| {
            let request = InvitationIssueRequest {
                presented: &presented,
                resource: &resource,
                role: PrincipalRole::Member,
                human_confirmed: true,
                now_ms: ISSUED_AT,
                window: WINDOW,
            };
            let invitation = NewInvitation {
                contact: Contact::new(format!("user{i}@example.invalid")),
                lifetime,
                phone_only: config.phone_only_invitation(),
            };
            let issued = block_on(issue_and_store_invitation(
                &sessions,
                &deps,
                request,
                invitation,
                &world.store,
                &world.rng,
            ))
            .expect("issued");
            issued.into_plaintext()
        })
        .collect()
}

/// 同じ招待で、招待ごとに別の state の開始を開く。
fn open_second(world: &World, first: &[Started]) -> Vec<Started> {
    first
        .iter()
        .map(|s| world.open(s.start.another_with_same_invitation()))
        .collect()
}

// LIFE-7 (1)・THRT-25: 使用した後の新しい開始は 100 件とも 1 種類の拒否で、何も増えない。
#[test]
fn an_issued_invitation_never_starts_again_after_use() {
    let world = World::new(false);
    let first = issue_all(&world);
    {
        let rows = world.store.rows.lock().unwrap();
        assert_eq!(rows.invitations.len(), 100);
        let issuances = rows.kinds.iter().filter(|k| **k == ChangeKind::Issuance);
        assert_eq!(issuances.count(), 100);
    }
    // 陽性対照: 使用前は、同じ値・書式・時刻で全件成立する。
    assert_eq!(world.count_accepted_starts(&first), 100);
    let created = world.finish_all(&first, 0);
    assert_eq!(created.iter().filter(|r| r.is_ok()).count(), 100);
    let before = world.store.tally();
    assert_eq!(before, Tally::each(100));

    let results: Vec<_> = first.iter().map(|s| world.invite_start(&s.start)).collect();
    assert_eq!(results.len(), 100);
    assert!(
        results
            .iter()
            .all(|r| *r == Err(InvitationVerifyError::Invalid))
    );
    assert_eq!(world.store.tally(), before);
}

// LIFE-7 (2): 使用前に開いた別の state からの完了は 100 件とも拒否し、本人は 1 つ目の 100 人のまま。
#[test]
fn a_state_opened_before_use_cannot_complete_an_issued_invitation() {
    let world = World::new(false);
    let first = issue_all(&world);
    let second = open_second(&world, &first);
    assert!(
        first
            .iter()
            .zip(&second)
            .all(|(a, b)| a.start.state != b.start.state)
    );
    // 陽性対照: 2 つ目も使用前は全件成立する。
    assert_eq!(world.count_accepted_starts(&second), 100);

    let created: Vec<_> = world
        .finish_all(&first, 0)
        .into_iter()
        .filter_map(Result::ok)
        .collect();
    assert_eq!(created.len(), 100);
    let late = world.finish_all(&second, INVITATIONS);
    let consumed = RegisterFinishError::Rejected(RegisterFinishRejection::InvitationConsumed);
    assert_eq!(late.len(), 100);
    assert!(late.iter().all(|r| r.as_ref().err() == Some(&consumed)));

    assert_eq!(world.store.tally(), Tally::each(100));
    assert!(world.store.rows.lock().unwrap().principals == created);
}

// AUDB-6: 陰性対照。消費を記録しない保存先では、同じ手順の再開始と別の state の完了が成立する。
#[test]
fn a_store_that_forgets_consumption_lets_an_issued_invitation_be_reused() {
    let world = World::new(true);
    let first = issue_all(&world);
    let second = open_second(&world, &first);
    let created = world.finish_all(&first, 0);
    assert_eq!(created.iter().filter(|r| r.is_ok()).count(), 100);

    assert_eq!(world.count_accepted_starts(&first), 100);
    let late = world.finish_all(&second, INVITATIONS);
    assert_eq!(late.iter().filter(|r| r.is_ok()).count(), 100);
    assert_eq!(world.store.tally().distinct_principals, 200);
}
