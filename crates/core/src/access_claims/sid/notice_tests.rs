//! 通知の側が発行の側と同じ導出部品で sid を引く試験（CLM-13 の通知の側の段。TASK-335 5/6。#491）。
//!
//! 〔モック〕の口の上で `derive_sid` を呼ぶだけで、合格しても CLM-12・CLM-13・RVPG-7 を満たしたことにはならない（ACPT-7）。
//! 通知の `sid`・`sub` とトークンの値の一致を数えるのは TASK-379（RVPG-7）。
//! 保存した値を使う形は TASK-708（#4478）が持つ。
//! 値（sid・鍵）は assert のメッセージに出さず、件数だけで比べる（SECR-23）。

use super::constancy_tests::{KeyMaterial, RingSidMac};
use super::*;
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};

const CLIENTS: [&str; 4] = ["rp-a", "rp-b", "rp-c", "rp-d"];
const SESSIONS: usize = 250;

fn lineage(i: usize) -> SidLineageId {
    SidLineageId::new(format!("lineage-{i:03}").into_bytes()).unwrap()
}

/// 通知の宛先ごとに `derive_sid` を呼ぶだけの補助。独自の入力・用途の語を持たず、1 件でも失敗したら全体を `Err` にする。
fn notice_side_sids(
    lineage: &SidLineageId,
    clients: &[&str],
    port: &dyn SidMacPort,
) -> Result<Vec<(String, DerivedSid)>, SidDeriveError> {
    clients
        .iter()
        .map(|c| derive_sid(lineage, c, port).map(|s| ((*c).to_string(), s)))
        .collect()
}

/// 通知の側の (client_id, sid) とトークンの側の値の不一致・欠けの件数と、照合した組の数。
fn count_mismatch(issue: &dyn SidMacPort, notice: &dyn SidMacPort) -> (usize, usize, usize) {
    let (mut bad, mut missing, mut total) = (0, 0, 0);
    for i in 0..SESSIONS {
        let l = lineage(i);
        let mut rev = CLIENTS;
        rev.reverse();
        let got = notice_side_sids(&l, &rev, notice).unwrap();
        let mut distinct = HashSet::new();
        for c in CLIENTS {
            let token_side = derive_sid(&l, c, issue).unwrap();
            match got.iter().find(|(gc, _)| gc == c) {
                Some((_, s)) => {
                    total += 1;
                    if *s != token_side {
                        bad += 1;
                    }
                    distinct.insert(s.as_str().to_string());
                }
                None => missing += 1,
            }
        }
        assert_eq!(distinct.len(), CLIENTS.len());
    }
    (bad, missing, total)
}

#[test]
fn clm13_notice_side_reads_same_sid_as_token_side() {
    // 前提: 鍵を共有する 2 つの口 / 操作: 250 x 4 を発行の側と通知の側（逆順）で導く
    // 期待: 不一致 0・欠け 0・組 1,000
    let key = KeyMaterial::random();
    let (a, b) = (RingSidMac::new(&key), RingSidMac::new(&key));
    let (bad, missing, total) = count_mismatch(&a, &b);
    assert_eq!(bad, 0);
    assert_eq!(missing, 0);
    assert_eq!(total, 1000);
}

#[test]
fn notice_side_with_other_key_does_not_match() {
    // 検出力の対照: 通知の側だけ別の鍵なら全件が不一致になる
    let a = RingSidMac::new(&KeyMaterial::random());
    let b = RingSidMac::new(&KeyMaterial::random());
    let (bad, missing, total) = count_mismatch(&a, &b);
    assert_eq!(bad, 1000);
    assert_eq!(missing, 0);
    assert_eq!(total, 1000);
}

/// `ok` 回成功したあと失敗する口。
struct FailAfter {
    inner: RingSidMac,
    ok: usize,
    calls: AtomicUsize,
}

impl SidMacPort for FailAfter {
    fn mac_sha256(&self, input: &[u8]) -> Result<[u8; 32], SidMacPortFailed> {
        if self.calls.fetch_add(1, Ordering::SeqCst) >= self.ok {
            return Err(SidMacPortFailed);
        }
        self.inner.mac_sha256(input)
    }
}

#[test]
fn notice_side_fails_closed_when_port_fails() {
    // CLM-11: 3 件目で口が失敗したら、部分的な一覧を返さず Unavailable で終わる
    let port = FailAfter {
        inner: RingSidMac::new(&KeyMaterial::random()),
        ok: 2,
        calls: AtomicUsize::new(0),
    };
    let r = notice_side_sids(&lineage(0), &CLIENTS, &port);
    assert!(matches!(r, Err(SidDeriveError::Unavailable)));
}
