//! 自社 RP 用の sector のクライアントと sector 外のクライアントの発行の記録（TASK-478 3/4。AAUD-4・CLM-31）。試験専用で名前は仮称。
//!
//! C1・C2 は自社 RP 用の sector のラベルで sector ごとの値を共有し、C3 は sector 外で自分の値を持つ（ラベルで、`client_registry` とは結ばない）。
//! 書き込み側が渡した値を潰さず・混ぜずに運ぶことの確認で、CLM-31 の (1)(2)（導出・単位）の確認ではない。内部の値の単位は縛らない。
//! 値はすべて試験の値で導出ではない（CLM-31 の導出は本体に書かない）。〔モック〕で、AAUD-4 を確定にしない（ACPT-7）。

use std::collections::HashSet;

use super::test_support::{Mock, block_on, pid};
use super::{AuditEvent, AuditEventKind, AuditWriter};
use crate::db_contract::{
    AuditAuthnEventId, AuditAuthnEventPair, AuditClientId, AuditIssuance, AuditSectorAuthnEventId,
    AuditSid, NewAuditEntry,
};

/// クライアントの種類（ラベル）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    SectorRp,
    Outside,
}

/// (クライアントの番号, 種類)。C1・C2 は sector の内、C3 は外。
const CLIENTS: [(u8, Kind); 3] = [(1, Kind::SectorRp), (2, Kind::SectorRp), (3, Kind::Outside)];
const AUTHNS: u8 = 2;
const ISSUES_PER_CLIENT: u8 = 2;

/// 期待の記録の 1 行。
struct Want {
    client: u8,
    kind: Kind,
    authn: u8,
    issuance: AuditIssuance,
}

/// sector ごとの値。（認証, 単位）で引く固定の表で、単位は sector の内と外の 2 つ。
fn sector_value(authn: u8, kind: Kind) -> Vec<u8> {
    let unit = if kind == Kind::SectorRp { 1 } else { 2 };
    vec![0x5E, authn, unit]
}

fn wants() -> Vec<Want> {
    let mut out = Vec::new();
    let mut seq: u8 = 0;
    for authn in 1..=AUTHNS {
        for (client, kind) in CLIENTS {
            for _ in 0..ISSUES_PER_CLIENT {
                seq += 1;
                let issuance = AuditIssuance::new(
                    AuditClientId::new(vec![0xC0, client]).unwrap(),
                    AuditSid::new(vec![0x50, client]).unwrap(),
                    AuditAuthnEventPair::new(
                        // 内部の値は発行ごと（単位は縛らない）。先頭を分けて sector ごとの値と別にする。
                        AuditAuthnEventId::new(vec![0xE0, seq]).unwrap(),
                        AuditSectorAuthnEventId::new(sector_value(authn, kind)).unwrap(),
                    ),
                );
                out.push(Want {
                    client,
                    kind,
                    authn,
                    issuance,
                });
            }
        }
    }
    out
}

fn run() -> (Vec<Want>, Vec<NewAuditEntry>) {
    let mock = Mock::new(Ok(()));
    let w = AuditWriter::new(mock.clone());
    let wants = wants();
    for (i, want) in wants.iter().enumerate() {
        let ev = AuditEvent::token_issued(pid(), want.issuance.clone(), i64::try_from(i).unwrap());
        block_on(w.record(&ev)).unwrap();
    }
    let seen = mock.seen.lock().unwrap().clone();
    (wants, seen)
}

#[test]
fn every_issue_is_recorded_with_its_issuance() {
    // AAUD-4: 12 件の全てが発行の項目を持つ（欠け 0 件）。
    let (_, seen) = run();
    assert_eq!(seen.len(), 12);
    assert!(
        seen.iter()
            .all(|e| e.kind() == AuditEventKind::TokenIssued.code())
    );
    assert_eq!(seen.iter().filter(|e| e.issuance().is_none()).count(), 0);
    for (client, _) in CLIENTS {
        let n = seen
            .iter()
            .filter(|e| e.issuance().unwrap().client().as_bytes() == [0xC0, client])
            .count();
        assert_eq!(n, 4, "client {client}");
    }
}

#[test]
fn records_match_expected_and_never_swap_values() {
    let (wants, seen) = run();
    let mismatched = wants
        .iter()
        .zip(&seen)
        .filter(|(w, e)| e.issuance() != Some(&w.issuance))
        .count();
    assert_eq!(mismatched, 0, "records differing from the expected");
    // 内部の値と sector ごとの値が同じバイト列の記録は 0 件（入れ違い・複写の検知）。
    let same = seen
        .iter()
        .map(|e| e.issuance().unwrap().auth_event())
        .filter(|p| p.internal().as_bytes() == p.sector().as_bytes())
        .count();
    assert_eq!(same, 0);
}

#[test]
fn sector_values_are_shared_inside_and_separate_outside() {
    let (wants, seen) = run();
    // sector 外の記録も全て sector ごとの値を持ち、sector 内の値と一致する件数は 0。
    let sector_of = |e: &NewAuditEntry| e.issuance().unwrap().auth_event().sector().clone();
    let inside: HashSet<_> = wants
        .iter()
        .zip(&seen)
        .filter(|(w, _)| w.kind == Kind::SectorRp)
        .map(|(_, e)| sector_of(e))
        .collect();
    let outside: Vec<_> = wants
        .iter()
        .zip(&seen)
        .filter(|(w, _)| w.kind == Kind::Outside)
        .map(|(_, e)| sector_of(e))
        .collect();
    assert_eq!(outside.len(), 4);
    assert_eq!(outside.iter().filter(|s| inside.contains(*s)).count(), 0);
    // 同じ認証の C1・C2 は同じ値のまま残る。認証ごとに共有の値を持つ記録は 4 件。
    for authn in 1..=AUTHNS {
        let shared: Vec<_> = wants
            .iter()
            .zip(&seen)
            .filter(|(w, _)| w.authn == authn && w.kind == Kind::SectorRp)
            .map(|(w, e)| (w.client, sector_of(e)))
            .collect();
        assert_eq!(shared.len(), 4);
        assert_eq!(
            shared.iter().map(|(_, s)| s).collect::<HashSet<_>>().len(),
            1,
            "authn {authn}"
        );
        assert_eq!(
            shared.iter().map(|(c, _)| c).collect::<HashSet<_>>().len(),
            2
        );
    }
    // 値の種類は 4 つ（認証 2 × 単位 2）。
    let all: HashSet<_> = seen.iter().map(sector_of).collect();
    assert_eq!(all.len(), 4);
}
