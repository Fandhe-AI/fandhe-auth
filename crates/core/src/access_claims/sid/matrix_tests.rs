//! sid の 20 x 3（CLM-12。TASK-335 3/6。#489）と 250 x 4（CLM-13 の導出の段。4/6。#490）の試験。
//!
//! 〔モック〕の口の上で導出部品を呼ぶ試験で、合格しても CLM-12・CLM-13 を満たしたことにはならない（ACPT-7）。
//! 「行」は試験の中の表で、保存は TASK-707（#1080）・TASK-708（#4478）が持つ。通知との一致は RVPG-7（TASK-379）。
//! 値（sid・鍵）は assert のメッセージに出さず、件数だけで比べる（SECR-23）。

use super::constancy_tests::{KeyMaterial, RingSidMac};
use super::*;
use std::collections::{HashMap, HashSet};

type Row = (Vec<u8>, String, DerivedSid);

/// `sessions` 個の系譜 ID × `clients` を `rounds` ラウンド導き、全ての三つ組を集める。
/// ラウンドごとに走査の順を変え、系譜 ID は毎回作り直す。
fn derive_grid(
    port: &dyn SidMacPort,
    sessions: usize,
    clients: &[&str],
    rounds: usize,
) -> Vec<Row> {
    let mut rows = Vec::new();
    for r in 0..rounds {
        let mut pairs: Vec<(usize, &str)> = (0..sessions)
            .flat_map(|i| clients.iter().map(move |c| (i, *c)))
            .collect();
        match r % 4 {
            1 => pairs.reverse(),
            2 => pairs.sort_by(|a, b| a.1.cmp(b.1).then(a.0.cmp(&b.0))),
            3 => pairs.sort_by(|a, b| b.1.cmp(a.1).then(b.0.cmp(&a.0))),
            _ => {}
        }
        for (i, c) in pairs {
            let id = format!("lineage-{i:03}").into_bytes();
            let sid = derive_sid(&SidLineageId::new(id.clone()).unwrap(), c, port).unwrap();
            assert_eq!(sid.as_str().len(), SID_CHARS);
            assert!(sid.as_str().len() <= SID_MAX_CHARS);
            rows.push((id, c.to_string(), sid));
        }
    }
    rows
}

const CLIENTS: [&str; 3] = ["rp-one", "rp-two", "rp-three"];

/// 鍵を持たず、常に同じ値を返す口。数え方が衝突を検出できることの対照に使う。
struct ConstMac;

impl SidMacPort for ConstMac {
    fn mac_sha256(&self, _input: &[u8]) -> Result<[u8; 32], SidMacPortFailed> {
        Ok([7u8; 32])
    }
}

#[test]
fn clm12_twenty_sessions_by_three_clients_give_sixty_rows() {
    // 前提: 乱数鍵の口 / 操作: 20 セッション x 3 クライアントを順を変えて 5 ラウンド導く
    // 期待: 組が 60・組ごとの値が 1 つ・異なる値が 60・セッションごとに 3・クライアントごとに 20
    let port = RingSidMac::new(&KeyMaterial::random());
    let rows = derive_grid(&port, 20, &CLIENTS, 5);
    assert_eq!(rows.len(), 300);

    let distinct: HashSet<&Row> = rows.iter().collect();
    assert_eq!(distinct.len(), 60);

    let mut table: HashMap<(&[u8], &str), &DerivedSid> = HashMap::new();
    let mut mismatch = 0usize;
    for (l, c, s) in &rows {
        match table.get(&(l.as_slice(), c.as_str())) {
            Some(prev) if *prev != s => mismatch += 1,
            Some(_) => {}
            None => {
                table.insert((l.as_slice(), c.as_str()), s);
            }
        }
    }
    assert_eq!(table.len(), 60);
    assert_eq!(mismatch, 0);

    let sids: HashSet<&DerivedSid> = table.values().copied().collect();
    assert_eq!(sids.len(), 60);

    let mut per_session: HashMap<&[u8], HashSet<&DerivedSid>> = HashMap::new();
    let mut per_client: HashMap<&str, HashSet<&DerivedSid>> = HashMap::new();
    for ((l, c), s) in &table {
        per_session.entry(l).or_default().insert(s);
        per_client.entry(c).or_default().insert(s);
    }
    assert_eq!(per_session.len(), 20);
    assert!(per_session.values().all(|v| v.len() == 3));
    assert_eq!(per_client.len(), 3);
    assert!(per_client.values().all(|v| v.len() == 20));
}

#[test]
fn clm12_sixty_row_count_detects_constant_port() {
    // 前提: 常に同じ値を返す口 / 操作: 同じ表を作る / 期待: 異なる値が 1 つで、60 にならない
    let rows = derive_grid(&ConstMac, 20, &CLIENTS, 2);
    let sids: HashSet<&DerivedSid> = rows.iter().map(|(_, _, s)| s).collect();
    assert_eq!(sids.len(), 1);
    assert_ne!(sids.len(), 60);
}

const CLIENTS_4: [&str; 4] = ["rp-one", "rp-two", "rp-three", "rp-four"];

/// 行から（セッション数, 組の数, 組ごとの不一致の件数, 4 通りに分かれなかったセッション数）を数える。
fn unsplit_sessions(rows: &[Row], clients: usize) -> (usize, usize, usize, usize) {
    let mut table: HashMap<(&[u8], &str), &DerivedSid> = HashMap::new();
    let mut mismatch = 0usize;
    for (l, c, s) in rows {
        match table.get(&(l.as_slice(), c.as_str())) {
            Some(prev) if *prev != s => mismatch += 1,
            Some(_) => {}
            None => {
                table.insert((l.as_slice(), c.as_str()), s);
            }
        }
    }
    let mut per_session: HashMap<&[u8], HashSet<&DerivedSid>> = HashMap::new();
    for ((l, _), s) in &table {
        per_session.entry(l).or_default().insert(s);
    }
    let unsplit = per_session.values().filter(|v| v.len() != clients).count();
    (per_session.len(), table.len(), mismatch, unsplit)
}

#[test]
fn clm13_250_sessions_by_4_clients_no_unsplit_session() {
    // 前提: 乱数鍵の口 / 操作: 250 セッション x 4 クライアントを順を変えて 2 ラウンド導く
    // 期待: 組が 1000・不一致 0・4 通りに分かれなかったセッション 0・異なる値が 1000・クライアントごとに 250
    let port = RingSidMac::new(&KeyMaterial::random());
    let rows = derive_grid(&port, 250, &CLIENTS_4, 2);
    assert_eq!(rows.len(), 2000);
    let lineages: HashSet<&Vec<u8>> = rows.iter().map(|(l, _, _)| l).collect();
    assert_eq!(lineages.len(), 250);

    assert_eq!(unsplit_sessions(&rows, 4), (250, 1000, 0, 0));

    let sids: HashSet<&DerivedSid> = rows.iter().map(|(_, _, s)| s).collect();
    assert_eq!(sids.len(), 1000);
    let mut per_client: HashMap<&str, HashSet<&DerivedSid>> = HashMap::new();
    for (_, c, s) in &rows {
        per_client.entry(c).or_default().insert(s);
    }
    assert_eq!(per_client.len(), 4);
    assert!(per_client.values().all(|v| v.len() == 250));
}

#[test]
fn clm13_unsplit_count_detects_constant_port() {
    // 前提: 常に同じ値を返す口 / 操作: 同じ表を作る / 期待: 4 通りに分かれなかったセッションが 250 で、0 にならない
    let rows = derive_grid(&ConstMac, 250, &CLIENTS_4, 1);
    let (sessions, _, _, unsplit) = unsplit_sessions(&rows, 4);
    assert_eq!(sessions, 250);
    assert_eq!(unsplit, 250);
}
