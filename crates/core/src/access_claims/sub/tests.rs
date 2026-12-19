//! `sub` の導出の試験（〔モック〕。偽の口は暗号ではない）。TASK-330 2/8。

use std::collections::HashSet;
use std::sync::Mutex;

use super::*;

/// 入力ごとに通し番号を振って 32 バイトに入れる単射の偽の口。呼ばれた入力を記録する。
#[derive(Default)]
struct InjectivePort {
    seen: Mutex<Vec<Vec<u8>>>,
}

impl InjectivePort {
    fn inputs(&self) -> Vec<Vec<u8>> {
        self.seen.lock().unwrap().clone()
    }
}

impl SubMacPort for InjectivePort {
    fn mac_sha256(&self, input: &[u8]) -> Result<[u8; 32], SubMacPortFailed> {
        let mut seen = self.seen.lock().unwrap();
        let idx = match seen.iter().position(|s| s == input) {
            Some(i) => i,
            None => {
                seen.push(input.to_vec());
                seen.len() - 1
            }
        };
        let mut out = [0u8; 32];
        out[..8].copy_from_slice(&(idx as u64 + 1).to_be_bytes());
        Ok(out)
    }
}

struct FailingPort;

impl SubMacPort for FailingPort {
    fn mac_sha256(&self, _input: &[u8]) -> Result<[u8; 32], SubMacPortFailed> {
        Err(SubMacPortFailed)
    }
}

fn pid(b: &[u8]) -> PrincipalId {
    PrincipalId::new(b.to_vec()).unwrap()
}

fn derive(p: &[u8], s: SubjectSector<'_>, port: &InjectivePort) -> DerivedSub {
    derive_sub(&pid(p), &s, port).expect("derivation succeeds")
}

#[test]
fn clm4_sub_is_present_nonempty_ascii_43_char_base64url() {
    let port = InjectivePort::default();
    let sub = derive(
        b"principal-1",
        SubjectSector::ClientIdDeemed("svc-a"),
        &port,
    );
    let s = sub.as_str();
    assert!(!s.is_empty());
    assert!(s.is_ascii());
    assert_eq!(s.len(), 43);
    assert!(
        s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    );
    assert_eq!(base64url::decode(s.as_bytes()).map(|v| v.len()), Some(32));
}

#[test]
fn clm6_same_principal_same_sector_is_deterministic() {
    let port = InjectivePort::default();
    let subs: HashSet<DerivedSub> = (0..20)
        .map(|_| {
            derive(
                b"principal-1",
                SubjectSector::Registered("sector.example"),
                &port,
            )
        })
        .collect();
    assert_eq!(subs.len(), 1);
    assert_eq!(port.inputs().len(), 1);
}

#[test]
fn clm7_three_deemed_clients_get_distinct_subs() {
    let port = InjectivePort::default();
    let subs: Vec<DerivedSub> = ["svc-a", "svc-b", "svc-c"]
        .into_iter()
        .map(|c| derive(b"principal-1", SubjectSector::ClientIdDeemed(c), &port))
        .collect();
    let same = [(0, 1), (0, 2), (1, 2)]
        .iter()
        .filter(|(i, j)| subs[*i] == subs[*j])
        .count();
    assert_eq!(same, 0);
}

/// 〔提案〕みなしと登録の sector は別の名前空間。最終は人が決める。
#[test]
fn deemed_client_id_and_registered_sector_with_same_string_differ() {
    let port = InjectivePort::default();
    let a = derive(b"principal-1", SubjectSector::Registered("shared"), &port);
    let b = derive(
        b"principal-1",
        SubjectSector::ClientIdDeemed("shared"),
        &port,
    );
    assert_ne!(a, b);
}

#[test]
fn different_principals_differ_in_same_sector() {
    let port = InjectivePort::default();
    let s = SubjectSector::Registered("sector.example");
    assert_ne!(derive(b"p1", s, &port), derive(b"p2", s, &port));
}

#[test]
fn length_prefix_keeps_parts_unambiguous() {
    let port = InjectivePort::default();
    derive(b"ab", SubjectSector::Registered("c"), &port);
    derive(b"a", SubjectSector::Registered("bc"), &port);
    let inputs = port.inputs();
    assert_eq!(inputs.len(), 2);
    assert_ne!(inputs[0], inputs[1]);
}

#[test]
fn purpose_word_leads_the_mac_input() {
    let port = InjectivePort::default();
    derive(b"p1", SubjectSector::Registered("s"), &port);
    let input = &port.inputs()[0];
    let mut expect = vec![0, 0, 0, 18];
    expect.extend_from_slice(b"fandhe-auth/sub/v1");
    assert!(input.starts_with(&expect));
}

#[test]
fn port_failure_is_unavailable_and_yields_no_value() {
    let r = derive_sub(&pid(b"p1"), &SubjectSector::Registered("s"), &FailingPort);
    assert_eq!(r.err(), Some(SubDeriveError::Unavailable));
}

#[test]
fn empty_sector_is_rejected_without_calling_port() {
    let port = InjectivePort::default();
    for s in [
        SubjectSector::Registered(""),
        SubjectSector::ClientIdDeemed(""),
    ] {
        let r = derive_sub(&pid(b"p1"), &s, &port);
        assert_eq!(r.err(), Some(SubDeriveError::InvalidInput));
    }
    assert!(port.inputs().is_empty());
}

#[test]
fn debug_does_not_show_values() {
    let port = InjectivePort::default();
    let sector = SubjectSector::Registered("secret-sector-text");
    let sub = derive(b"principal-bytes", sector, &port);
    for out in [
        format!("{sub:?}"),
        format!("{sub:#?}"),
        format!("{sector:?}"),
        format!("{sector:#?}"),
        format!("{:?}", SubMacPortFailed),
        format!("{:?}", SubDeriveError::Unavailable),
        format!("{:#?}", SubDeriveError::InvalidInput),
    ] {
        assert!(!out.contains(sub.as_str()), "debug shows the sub");
        assert!(
            !out.contains("secret-sector-text"),
            "debug shows the sector"
        );
        assert!(
            !out.contains("principal-bytes"),
            "debug shows the principal"
        );
    }
}
