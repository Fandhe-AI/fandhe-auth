//! sid の一定性と衝突 0 の試験（CLM-12。TASK-335 2/6。#488）。
//!
//! 〔モック〕の口の上で流す試験で、合格しても CLM-12・CLM-15 を満たしたことにはならない（ACPT-7）。
//! `ring` は試験専用で、本番の依存の木に入れない（DPOL-10・K7）。鍵は実行時の乱数で作る。
//! 見るのは導出の部品の段だけ。保存した値を使う形は TASK-708（#492）が持つ。
//! 60 行の試験は `matrix_tests`（#489）、250 x 4 の試験は #490 が持つ。

use super::*;
use std::collections::HashSet;

use fandhe_auth_secret::SecretString;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};

/// 鍵の材料。`SecretString`（16 進）で持ち、取り出しは HMAC の初期化の直前だけ（SECR-30・SECR-33）。
/// `Debug` は固定の文字列で、値を出さない（SECR-23）。
#[derive(Clone)]
pub(crate) struct KeyMaterial(SecretString);

impl KeyMaterial {
    pub(crate) fn random() -> Self {
        let mut k = [0u8; 32];
        SystemRandom::new().fill(&mut k).expect("rng");
        let hex: String = k.iter().map(|b| format!("{b:02x}")).collect();
        Self(SecretString::new(hex))
    }
}

impl std::fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyMaterial(<redacted>)")
    }
}

/// 本物の HMAC-SHA-256 を持つ試験専用の口。同じ材料から作った口どうしは鍵を共有する。
/// `Debug` は固定の文字列で、鍵を出さない（SECR-30・SECR-32）。
pub(crate) struct RingSidMac(hmac::Key);

impl RingSidMac {
    pub(crate) fn new(material: &KeyMaterial) -> Self {
        Self(hmac::Key::new(
            hmac::HMAC_SHA256,
            material.0.expose().as_bytes(),
        ))
    }
}

impl std::fmt::Debug for RingSidMac {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RingSidMac(<redacted>)")
    }
}

impl SidMacPort for RingSidMac {
    fn mac_sha256(&self, input: &[u8]) -> Result<[u8; 32], SidMacPortFailed> {
        let tag = hmac::sign(&self.0, input);
        tag.as_ref().try_into().map_err(|_| SidMacPortFailed)
    }
}

fn lin(b: &[u8]) -> SidLineageId {
    SidLineageId::new(b.to_vec()).unwrap()
}

fn derive(port: &RingSidMac, l: &[u8], c: &str) -> DerivedSid {
    let sid = derive_sid(&lin(l), c, port).unwrap();
    assert_eq!(sid.as_str().len(), SID_CHARS);
    assert!(sid.as_str().len() <= SID_MAX_CHARS);
    sid
}

#[test]
fn clm12_same_pair_is_constant_over_repeats() {
    // 前提: 1 つの口 / 操作: 同じ組を 100 回導く（系譜 ID は毎回作り直す） / 期待: 異なる値は 1 つ
    let port = RingSidMac::new(&KeyMaterial::random());
    let set: HashSet<DerivedSid> = (0..100)
        .map(|_| derive(&port, b"lineage-1", "rp-one"))
        .collect();
    assert_eq!(set.len(), 1);
}

#[test]
fn clm12_same_pair_is_constant_across_instances_sharing_key() {
    // 前提: 同じ鍵の材料から作った口 A・B（CLM-15 の補助の確かめで、根拠にはしない）
    // 操作: 交互に 20 回ずつ導く / 期待: 不一致 0 件
    let m = KeyMaterial::random();
    let (a, b) = (RingSidMac::new(&m), RingSidMac::new(&m));
    let mismatches = (0..20)
        .filter(|_| derive(&a, b"lineage-1", "rp-one") != derive(&b, b"lineage-1", "rp-one"))
        .count();
    assert_eq!(mismatches, 0);
}

#[test]
fn clm12_value_does_not_depend_on_derivation_order() {
    // 前提: 鍵を共有する口 A・B / 操作: A は対象だけ、B は他の組を挟んで導く / 期待: 一致
    let m = KeyMaterial::random();
    let (a, b) = (RingSidMac::new(&m), RingSidMac::new(&m));
    let alone = derive(&a, b"lineage-1", "rp-one");
    derive(&b, b"other-1", "rp-one");
    derive(&b, b"lineage-1", "rp-two");
    let between = derive(&b, b"lineage-1", "rp-one");
    derive(&b, b"other-2", "rp-three");
    assert!(alone == between);
}

#[test]
fn clm12_different_key_gives_different_value() {
    // 前提: 別の鍵の口 / 操作: 同じ組を導く / 期待: 値が異なる（鍵が導出に効いている）
    let a = RingSidMac::new(&KeyMaterial::random());
    let b = RingSidMac::new(&KeyMaterial::random());
    assert!(derive(&a, b"lineage-1", "rp-one") != derive(&b, b"lineage-1", "rp-one"));
}

#[test]
fn clm12_no_collision_across_clients_in_same_session() {
    // 前提: 1 つの系譜 ID / 操作: 大文字小文字・前方一致・後方一致の client_id で導く / 期待: 値の数 = client_id の数
    let port = RingSidMac::new(&KeyMaterial::random());
    let clients = [
        "rp", "RP", "Rp", "rp-1", "rp-10", "xrp", "rp-", "-rp", "rp1", "a", "aa", "aaa",
    ];
    let set: HashSet<DerivedSid> = clients
        .iter()
        .map(|c| derive(&port, b"lineage-1", c))
        .collect();
    assert_eq!(set.len(), clients.len());
}

#[test]
fn clm12_no_collision_across_sessions_for_same_client() {
    // 前提: 1 つの client_id / 操作: 1 バイト違い・長さ違いの系譜 ID で導く / 期待: 値の数 = 系譜 ID の数
    let port = RingSidMac::new(&KeyMaterial::random());
    let lineages: [&[u8]; 10] = [
        b"l", b"m", b"ll", b"lll", b"l\0", b"\0l", b"L", b"l1", b"1l", b"\0",
    ];
    let set: HashSet<DerivedSid> = lineages
        .iter()
        .map(|l| derive(&port, l, "rp-one"))
        .collect();
    assert_eq!(set.len(), lineages.len());
}

#[test]
fn clm12_no_collision_on_boundary_pairs() {
    // 前提: 区切りのずれ・同じ文字列・入れ替えの組 / 操作: 導く / 期待: 衝突 0 件
    let port = RingSidMac::new(&KeyMaterial::random());
    let pairs: [(&[u8], &str); 12] = [
        (b"ab", "c"),
        (b"a", "bc"),
        (b"abc", "d"),
        (b"ab", "cd"),
        (b"a", "bcd"),
        (b"x", "x"),
        (b"xx", "x"),
        (b"x", "xx"),
        (b"rp", "lineage"),
        (b"lineage", "rp"),
        (b"ab", "ab"),
        (b"ba", "ba"),
    ];
    let set: HashSet<DerivedSid> = pairs.iter().map(|(l, c)| derive(&port, l, c)).collect();
    assert_eq!(set.len(), pairs.len());
}

#[test]
fn secr_30_key_material_and_mac_port_do_not_leak_in_debug() {
    // 前提: 実行時の乱数で作った鍵の材料と口 / 操作: Debug で整形 / 期待: 固定の文字列で、鍵の値を含まない
    let m = KeyMaterial::random();
    let port = RingSidMac::new(&m);
    let (dm, dp) = (format!("{m:?}"), format!("{port:?}"));
    assert_eq!(dm, "KeyMaterial(<redacted>)");
    assert_eq!(dp, "RingSidMac(<redacted>)");
    assert!(!dm.contains(m.0.expose()) && !dp.contains(m.0.expose()));
}
