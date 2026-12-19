use super::*;
use std::collections::HashMap;
use std::sync::Mutex;

/// 入力ごとに異なる 32 バイトを決定的に返す（暗号ではない試験用）。
struct InjectiveMac(Mutex<HashMap<Vec<u8>, u64>>);

impl InjectiveMac {
    fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }
}

impl SidMacPort for InjectiveMac {
    fn mac_sha256(&self, input: &[u8]) -> Result<[u8; 32], SidMacPortFailed> {
        let mut m = self.0.lock().unwrap();
        let n = m.len() as u64 + 1;
        let id = *m.entry(input.to_vec()).or_insert(n);
        let mut out = [0u8; 32];
        out[..8].copy_from_slice(&id.to_be_bytes());
        Ok(out)
    }
}

/// 先頭 16 バイトは固定、後ろ 16 バイトは `tail`。
struct TailMac(u8);

impl SidMacPort for TailMac {
    fn mac_sha256(&self, _: &[u8]) -> Result<[u8; 32], SidMacPortFailed> {
        let mut out = [7u8; 32];
        out[16..].fill(self.0);
        Ok(out)
    }
}

struct FailingMac;

impl SidMacPort for FailingMac {
    fn mac_sha256(&self, _: &[u8]) -> Result<[u8; 32], SidMacPortFailed> {
        Err(SidMacPortFailed)
    }
}

fn lin(b: &[u8]) -> SidLineageId {
    SidLineageId::new(b.to_vec()).unwrap()
}

#[test]
fn clm12_sid_is_22_char_canonical_base64url() {
    // 前提: 任意の口 / 操作: 導出 / 期待: 22 文字・使える文字だけ・16 バイトに戻る・上限以下
    let sid = derive_sid(&lin(b"lineage-1"), "rp-one", &InjectiveMac::new()).unwrap();
    let s = sid.as_str();
    assert_eq!(s.len(), SID_CHARS);
    assert!(s.len() <= SID_MAX_CHARS);
    assert!(
        s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    );
    assert_eq!(
        base64url::decode(s.as_bytes()).unwrap().len(),
        SID_DERIVED_BYTES
    );
}

#[test]
fn clm12_same_pair_same_port_is_deterministic() {
    let port = InjectiveMac::new();
    let a = derive_sid(&lin(b"l"), "c", &port).unwrap();
    let b = derive_sid(&lin(b"l"), "c", &port).unwrap();
    assert_eq!(a, b);
}

#[test]
fn clm12_distinct_lineage_or_client_gives_distinct_sid() {
    let port = InjectiveMac::new();
    let pairs: [(&[u8], &str); 5] = [
        (b"a", "x"),
        (b"a", "y"),
        (b"b", "x"),
        (b"b", "y"),
        (b"ab", "x"),
    ];
    let sids: std::collections::HashSet<_> = pairs
        .iter()
        .map(|(l, c)| derive_sid(&lin(l), c, &port).unwrap())
        .collect();
    assert_eq!(sids.len(), pairs.len());
}

#[test]
fn sid_mac_input_is_unambiguous() {
    // 区切りのずれた組でバイト列が分かれ、用途の語が先頭にある。
    let a = sid_mac_input(&lin(b"ab"), "c").unwrap();
    let b = sid_mac_input(&lin(b"a"), "bc").unwrap();
    assert_ne!(a, b);
    assert_eq!(&a[..4], &(SID_PURPOSE.len() as u32).to_be_bytes());
    assert_eq!(&a[4..4 + SID_PURPOSE.len()], SID_PURPOSE);
}

#[test]
fn sid_mac_input_uses_first_16_bytes() {
    let a = derive_sid(&lin(b"l"), "c", &TailMac(1)).unwrap();
    let b = derive_sid(&lin(b"l"), "c", &TailMac(2)).unwrap();
    assert_eq!(a, b);
}

#[test]
fn derive_sid_fails_closed_when_port_fails() {
    assert_eq!(
        derive_sid(&lin(b"l"), "c", &FailingMac).unwrap_err(),
        SidDeriveError::Unavailable
    );
}

#[test]
fn derive_sid_rejects_empty_client_id() {
    assert_eq!(
        derive_sid(&lin(b"l"), "", &InjectiveMac::new()).unwrap_err(),
        SidDeriveError::InvalidInput
    );
}

#[test]
fn lineage_id_rejects_empty() {
    assert!(SidLineageId::new(vec![]).is_none());
}

#[test]
fn debug_does_not_print_values() {
    let l = lin(b"secret-lineage");
    let sid = derive_sid(&l, "c", &InjectiveMac::new()).unwrap();
    let all = format!(
        "{:?}{:?}{:?}{:?}",
        l,
        sid,
        SidMacPortFailed,
        SidDeriveError::Unavailable
    );
    assert!(!all.contains("secret-lineage"));
    assert!(!all.contains(sid.as_str()));
}
