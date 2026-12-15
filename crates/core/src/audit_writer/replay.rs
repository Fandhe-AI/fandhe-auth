//! 利用者 100 人の操作の再現（TASK-477 6/8。AAUD-1・AAUD-2・AAUD-3・AAUD-5）。試験専用で名前は仮称。
//!
//! 操作ごとに `AuditWriter::record` を 1 回呼び、操作の回数を記録の列と別に数える。
//! 件数の比較と、表に無い種類の検査は `tally`（7/8）に置く。〔モック〕で、AAUD-1 の充足や確定の根拠にしない（ACPT-7・CG-2）。
//! 流すのは AAUD-1 の前提の一部だけで、passkey の追加・削除（TASK-484）、エージェントの登録・失効
//! （TASK-484）、クライアント認証の失敗（TASK-479）、`failed_attempt:*`（TASK-601）は流さない。
//! 回数と配り方は試験の値で、要件の値ではない。登録とログインの 100 は PoC-10 の手順 8 の値を使う。

use std::collections::HashMap;

use super::test_support::{Mock, block_on};
use super::{AuditEvent, AuditEventKind, AuditWriter};
use crate::db_contract::{
    AuditAuthnEventId, AuditAuthnEventPair, AuditClientId, AuditIssuance, AuditSectorAuthnEventId,
    AuditSid, NewAuditEntry, PrincipalId,
};

pub(super) const USERS: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Op {
    Register,
    Login,
    IssueToken,
    RefreshToken,
    Logout,
    OpsRevokeSession,
    LoginUnknownHandle,
    SignWithOthersPasskey,
}

impl Op {
    /// 操作の表。ログアウトと運用の失効は同じ種類に寄る。
    pub(super) const fn kind(self) -> AuditEventKind {
        match self {
            Self::Register => AuditEventKind::RegisterOk,
            Self::Login => AuditEventKind::LoginOk,
            Self::IssueToken => AuditEventKind::TokenIssued,
            Self::RefreshToken => AuditEventKind::TokenRefreshed,
            Self::Logout | Self::OpsRevokeSession => AuditEventKind::SessionRevoked,
            Self::LoginUnknownHandle => AuditEventKind::LoginStartUnknownHandle,
            Self::SignWithOthersPasskey => AuditEventKind::AuthPrincipalMismatch,
        }
    }
}

/// 操作ごとの回数（出典の ID を添える）。
pub(super) const PLAN: [(Op, usize); 8] = [
    (Op::Register, USERS),           // AAUD-1・PoC-10 手順 8
    (Op::Login, USERS),              // 同上
    (Op::IssueToken, 130),           // AAUD-1・AAUD-2（更新と合わせて 150）
    (Op::RefreshToken, 20),          // 同上
    (Op::Logout, 20),                // AAUD-1
    (Op::OpsRevokeSession, 10),      // AAUD-1
    (Op::LoginUnknownHandle, 20),    // AAUD-5
    (Op::SignWithOthersPasskey, 20), // AAUD-5
];

pub(super) struct Replay {
    /// 操作を実行した時点で、種類ごとに数えた回数（記録の列から導かない）。
    pub(super) ops: HashMap<AuditEventKind, usize>,
    pub(super) ops_by_op: HashMap<Op, usize>,
    pub(super) records: Vec<NewAuditEntry>,
}

fn principal(i: usize) -> PrincipalId {
    PrincipalId::new(vec![0xA0, u8::try_from(i).unwrap()]).unwrap()
}

/// クライアントは 0（A）か 1（B）。`sid` は（本人, クライアント）ごと、認証イベント ID は発行ごとに別の値。
fn issuance(user: usize, client: u8, seq: usize) -> AuditIssuance {
    let u = u8::try_from(user).unwrap();
    let s = u16::try_from(seq).unwrap().to_be_bytes();
    AuditIssuance::new(
        AuditClientId::new(vec![0xC0, client]).unwrap(),
        AuditSid::new(vec![0x50, u, client]).unwrap(),
        AuditAuthnEventPair::new(
            AuditAuthnEventId::new(vec![0xE0, s[0], s[1]]).unwrap(),
            // 試験の値。導出ではない（CLM-31 の導出は本体に書かない）。
            AuditSectorAuthnEventId::new(vec![0x5E, client, s[0], s[1]]).unwrap(),
        ),
    )
}

/// 決定的に流す。0〜99 番が登録・ログイン・発行（A）、0〜29 番が発行（B）、0〜19 番が更新、
/// 20〜39 番がログアウト、40〜49 番が運用の失効、50〜69 番が別の人の passkey での署名（本人 ID は渡さない）。
pub(super) fn run() -> Replay {
    let mock = Mock::new(Ok(()));
    let w = AuditWriter::new(mock.clone());
    let mut r = Replay {
        ops: HashMap::new(),
        ops_by_op: HashMap::new(),
        records: Vec::new(),
    };
    let mut at: i64 = 0;
    let mut seq: usize = 0;
    let emit = |r: &mut Replay, op: Op, ev: AuditEvent| {
        assert_eq!(ev.kind(), op.kind());
        block_on(w.record(&ev)).unwrap();
        *r.ops.entry(op.kind()).or_default() += 1;
        *r.ops_by_op.entry(op).or_default() += 1;
    };
    let mut tick = || {
        at += 1;
        at
    };
    for i in 0..USERS {
        emit(
            &mut r,
            Op::Register,
            AuditEvent::register_ok(principal(i), tick()),
        );
        emit(
            &mut r,
            Op::Login,
            AuditEvent::login_ok(principal(i), tick()),
        );
        seq += 1;
        emit(
            &mut r,
            Op::IssueToken,
            AuditEvent::token_issued(principal(i), issuance(i, 0, seq), tick()),
        );
        if i < 30 {
            seq += 1;
            emit(
                &mut r,
                Op::IssueToken,
                AuditEvent::token_issued(principal(i), issuance(i, 1, seq), tick()),
            );
        }
        if i < 20 {
            seq += 1;
            emit(
                &mut r,
                Op::RefreshToken,
                AuditEvent::token_refreshed(principal(i), issuance(i, 0, seq), tick()),
            );
        }
        if (20..40).contains(&i) {
            emit(
                &mut r,
                Op::Logout,
                AuditEvent::session_revoked(principal(i), tick()),
            );
        }
        if (40..50).contains(&i) {
            emit(
                &mut r,
                Op::OpsRevokeSession,
                AuditEvent::session_revoked(principal(i), tick()),
            );
        }
        if (50..70).contains(&i) {
            emit(
                &mut r,
                Op::SignWithOthersPasskey,
                AuditEvent::auth_principal_mismatch(tick()),
            );
        }
    }
    for _ in 0..20 {
        emit(
            &mut r,
            Op::LoginUnknownHandle,
            AuditEvent::login_start_unknown_handle(tick()),
        );
    }
    r.records = mock.seen.lock().unwrap().clone();
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db_contract::AuditActor;
    use std::collections::HashSet;

    #[test]
    fn replays_one_hundred_users() {
        // 本人 ID の値は出さず、集合の大きさだけを比べる。
        let r = run();
        let users: HashSet<_> = r
            .records
            .iter()
            .filter(|e| e.kind() == AuditEventKind::RegisterOk.code())
            .filter_map(|e| match e.actor() {
                Some(AuditActor::Principal(p)) => Some(p.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(users.len(), USERS);
    }

    #[test]
    fn op_counts_per_kind_follow_plan() {
        let r = run();
        let want = [
            (AuditEventKind::RegisterOk, 100),
            (AuditEventKind::LoginOk, 100),
            (AuditEventKind::TokenIssued, 130),
            (AuditEventKind::TokenRefreshed, 20),
            (AuditEventKind::SessionRevoked, 30),
            (AuditEventKind::LoginStartUnknownHandle, 20),
            (AuditEventKind::AuthPrincipalMismatch, 20),
        ];
        assert_eq!(r.ops.len(), want.len());
        for (k, n) in want {
            assert_eq!(r.ops.get(&k), Some(&n), "{k:?}");
        }
        assert_eq!(r.ops_by_op.len(), PLAN.len());
        for (op, n) in PLAN {
            assert_eq!(r.ops_by_op.get(&op), Some(&n), "{op:?}");
        }
    }

    #[test]
    fn op_table_maps_to_defined_kinds() {
        for (op, _) in PLAN {
            assert!(AuditEventKind::ALL.contains(&op.kind()));
        }
        assert_eq!(Op::Logout.kind(), AuditEventKind::SessionRevoked);
        assert_eq!(Op::OpsRevokeSession.kind(), AuditEventKind::SessionRevoked);
    }

    #[test]
    fn each_op_writes_once() {
        // 種類ごとの差と、表に無い種類の検査は `tally`（7/8）。
        let r = run();
        assert_eq!(r.records.len(), PLAN.iter().map(|(_, n)| n).sum::<usize>());
        assert_eq!(r.records.len(), 420);
    }

    #[test]
    fn replay_is_deterministic() {
        assert_eq!(run().records, run().records);
    }

    #[test]
    fn issuance_ids_are_per_issue() {
        // AAUD-2: `sid` は（本人, クライアント）ごと、認証イベント ID は発行ごと（試験の値）。
        let r = run();
        let issues: Vec<_> = r
            .records
            .iter()
            .filter(|e| e.kind() == AuditEventKind::TokenIssued.code())
            .map(|e| e.issuance().unwrap().clone())
            .collect();
        assert_eq!(issues.len(), 130);
        let authn: HashSet<_> = issues
            .iter()
            .map(|i| i.auth_event().internal().clone())
            .collect();
        assert_eq!(authn.len(), 130);
        // AAUD-4: 全ての発行が両方の値を持ち、同じバイト列の組は 0 件。
        let same = issues
            .iter()
            .filter(|i| i.auth_event().internal().as_bytes() == i.auth_event().sector().as_bytes())
            .count();
        assert_eq!(same, 0);
        let sids: HashSet<_> = issues.iter().map(|i| i.sid().clone()).collect();
        // 本人 100 人 + 発行（B）の 30 人分。
        assert_eq!(sids.len(), 130);
    }
}
