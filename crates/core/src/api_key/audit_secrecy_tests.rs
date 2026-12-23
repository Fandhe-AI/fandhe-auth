//! 監査・イベントが秘密値を含まないことの走査（`AMTH-22`・`HOST-13`・`SECR-23`・`AUDB-6`）。
//! 完全な鍵の形の固定の文字列は書かず、実行時に発行する。失敗の文言は種別だけを出す。
//! 針は平文の 7 形と、ハッシュの 4 形・生バイト 2 種。〔モック〕の合格で `AMTH-22` を確定にしない（`ACPT-7`・`CG-2`）。
//! 限界と残り（TOTP・コードは `TASK-762`〜`764` 待ち。`AUDB-26` は主張しない）は `docs/records/task-768-api-key-audit.md`。

use std::collections::BTreeSet;
use std::fmt;

use fandhe_auth_secret::SecretString;

use super::audit::{
    ApiKeyEventDetail, IssueFailure, issue_failure_event, revoke_failure_event, revoke_gate_event,
    verify_api_key_recorded,
};
use super::expiry_tests::expiry;
use super::format_tests::Recording;
use super::memory_store::MemoryApiKeyStore;
use super::plaintext_scan::{Form, MIN_NEEDLE, contains, hex, needles, random_bytes, std_b64};
use super::session_gate::GateRefusal;
use super::store::*;
use super::store_contract_tests::run;
use super::verify_tests::{EXP, Failing, mint, prefix};
use crate::auth_event_sink::AuthEvent;
use crate::auth_event_sink::fake::{FakeAuthEventSink, Injected};
use crate::db_contract::{ChangeKind, PrincipalId, Rejection, StoreError};
use crate::dpop::base64url;
use crate::host_authorizer::AdminDenyReason;
use crate::ports::RngError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Plain(Form),
    HashRaw,
    HashHex,
    HashBase64,
    HashBase64Url,
    RandomRaw,
    HashHead16,
}

/// バイト列の針。`Debug` は種別だけを出す（SECR-23）。
struct ByteNeedle {
    kind: Kind,
    bytes: Vec<u8>,
}

impl fmt::Debug for ByteNeedle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ByteNeedle({:?})", self.kind)
    }
}

/// 発行した 1 件の平文とハッシュ（試験の中だけ）。
struct KeyMat {
    plain: String,
    hash: [u8; 32],
}

/// 針を作る。8 バイトに満たなければ黙って減らさず失敗にする（AUDB-6）。
fn byte_needles(plain: &str, hash: Option<&[u8; 32]>) -> Vec<ByteNeedle> {
    let sec = SecretString::new(plain);
    let mut out: Vec<ByteNeedle> = match needles(&sec) {
        Ok(n) => n
            .iter()
            .map(|x| ByteNeedle {
                kind: Kind::Plain(x.form),
                bytes: x.text.expose().as_bytes().to_vec(),
            })
            .collect(),
        // 形の崩れた提示値は外さず、提示した文字列そのものを針にする。
        Err(_) => vec![ByteNeedle {
            kind: Kind::Plain(Form::Raw),
            bytes: plain.as_bytes().to_vec(),
        }],
    };
    if let Ok(r) = random_bytes(&sec) {
        out.push(ByteNeedle {
            kind: Kind::RandomRaw,
            bytes: r,
        });
    }
    if let Some(h) = hash {
        out.extend(
            [
                (Kind::HashRaw, h.to_vec()),
                (Kind::HashHex, hex(h).into_bytes()),
                (Kind::HashBase64, std_b64(h).into_bytes()),
                (Kind::HashBase64Url, base64url::encode(h).into_bytes()),
                (Kind::HashHead16, h[..16].to_vec()),
            ]
            .map(|(kind, bytes)| ByteNeedle { kind, bytes }),
        );
    }
    assert!(
        out.iter().all(|n| n.bytes.len() >= MIN_NEEDLE),
        "a needle is shorter than the minimum"
    );
    out
}

fn detect(hay: &[Vec<u8>], needles: &[ByteNeedle]) -> BTreeSet<Kind> {
    needles
        .iter()
        .filter(|n| hay.iter().any(|h| contains(h, &n.bytes)))
        .map(|n| n.kind)
        .collect()
}

fn detail_of(ev: &AuthEvent) -> &ApiKeyEventDetail {
    match ev {
        AuthEvent::ApiKeyAccepted { detail } | AuthEvent::ApiKeyRejected { detail } => detail,
        other => panic!("unexpected event {other:?}"),
    }
}

fn push_event(surface: &mut Vec<Vec<u8>>, ev: &AuthEvent) {
    surface.push(format!("{ev:?}").into_bytes());
    surface.push(format!("{ev:#?}").into_bytes());
    let d = detail_of(ev);
    surface.push(format!("{d:?}").into_bytes());
    surface.extend(d.field_bytes());
}

fn owner() -> PrincipalId {
    PrincipalId::new(vec![1]).unwrap()
}

/// 発行して保存し、契約の中の記録を面に入れる。
fn put_key(
    store: &MemoryApiKeyStore,
    surface: &mut Vec<Vec<u8>>,
    seed: u64,
    id: Option<u8>,
) -> KeyMat {
    let mut k = mint(seed);
    let hash = *k.hash().as_bytes();
    if let Some(id) = id {
        let new = NewApiKey::new(
            &k,
            ApiKeyId::from_bytes([id; 16]),
            owner(),
            ApiKeyName::new("ci").unwrap(),
            ApiKeyScope::new(["read".to_owned()]).unwrap(),
            expiry(0, EXP),
        );
        let rec = new.into_recorded();
        for r in rec.records() {
            surface.push(format!("{r:?}").into_bytes());
            surface.push(format!("{:?}", r.kind()).into_bytes());
        }
        run(store.issue_api_key(rec)).unwrap();
    }
    let plain = k.take_plaintext().unwrap().expose().to_owned();
    KeyMat { plain, hash }
}

struct Flow {
    surface: Vec<Vec<u8>>,
    needles: Vec<ByteNeedle>,
    verify_calls: usize,
    received: usize,
    sink_calls: usize,
    kinds: Vec<ChangeKind>,
    expected_changes: usize,
}

fn flow() -> Flow {
    let store = MemoryApiKeyStore::new();
    let mut surface = Vec::new();
    let ok = put_key(&store, &mut surface, 11, Some(1));
    let expired = put_key(&store, &mut surface, 12, Some(2));
    let revoked = put_key(&store, &mut surface, 13, Some(3));
    let unknown = put_key(&store, &mut surface, 14, None);

    let mut all_needles = Vec::new();
    for m in [&ok, &expired, &revoked, &unknown] {
        all_needles.extend(byte_needles(&m.plain, Some(&m.hash)));
    }

    // 失効（成功 1 件と失敗 3 件。失敗の誤りを事象にする）。
    let rv = |who: &PrincipalId, id: u8, at| {
        ApiKeyRevocation::new(who.clone(), ApiKeyId::from_bytes([id; 16]), at).into_recorded()
    };
    let other = PrincipalId::new(vec![2]).unwrap();
    for (who, id, at) in [
        (&owner(), 3, 3),
        (&owner(), 77, 4),
        (&other, 1, 5),
        (&owner(), 3, 6),
    ] {
        let rec = rv(who, id, at);
        for r in rec.records() {
            surface.push(format!("{r:?}").into_bytes());
            surface.push(format!("{:?}", r.kind()).into_bytes());
        }
        if let Err(e) = run(store.revoke_api_key(rec)) {
            push_event(
                &mut surface,
                &revoke_failure_event(e, &ApiKeyId::from_bytes([id; 16]), 9),
            );
        }
    }

    // 発行の失敗（キー ID の有無の両方）。
    let failures = [
        IssueFailure::Rng(RngError::Unavailable),
        IssueFailure::Rng(RngError::Timeout),
        IssueFailure::Store(StoreError::Rejected(Rejection::AlreadyRegistered)),
        IssueFailure::Store(StoreError::Unknown),
        IssueFailure::Store(StoreError::Retryable),
    ];
    for f in failures {
        for id in [None, Some(ApiKeyId::from_bytes([5; 16]))] {
            push_event(&mut surface, &issue_failure_event(f, id.as_ref(), 7));
        }
    }

    // 門の拒否と不正な期限（発行・失効の両方）。
    let gates = [
        GateRefusal::SessionInvalid,
        GateRefusal::SessionStore(StoreError::Unknown),
        GateRefusal::ReauthRequired,
        GateRefusal::WindowInvalid,
        GateRefusal::HostDenied(AdminDenyReason::Denied),
        GateRefusal::HostDenied(AdminDenyReason::Unavailable),
        GateRefusal::HostDenied(AdminDenyReason::Timeout),
        GateRefusal::HostDenied(AdminDenyReason::Failed),
    ];
    for g in gates {
        push_event(
            &mut surface,
            &issue_failure_event(IssueFailure::Gate(g), None, 7),
        );
        push_event(
            &mut surface,
            &revoke_gate_event(g, &ApiKeyId::from_bytes([5; 16]), 7),
        );
    }
    push_event(
        &mut surface,
        &issue_failure_event(IssueFailure::InvalidExpiry, None, 7),
    );

    // 形の崩れた提示値。
    let mut bad_sum = ok.plain.clone();
    let tail = bad_sum.pop().unwrap();
    let c = bad_sum.pop().unwrap();
    bad_sum.push(if c == 'A' { 'B' } else { 'A' });
    bad_sum.push(tail);
    let truncated = ok.plain[..ok.plain.len() - 3].to_owned();
    all_needles.extend(byte_needles(&bad_sum, None));
    all_needles.extend(byte_needles(&truncated, None));
    // 形が全く違う提示値（byte_needles の Err 経路）。
    all_needles.extend(byte_needles("not-a-key", None));

    // 照合。
    let sink = FakeAuthEventSink::always(Injected::Accept);
    let sha = Recording::new();
    let cases: [(&str, i64); 7] = [
        (&ok.plain, 5),
        (&unknown.plain, 5),
        (&expired.plain, EXP),
        (&revoked.plain, 5),
        (&bad_sum, 5),
        (&truncated, 5),
        ("not-a-key", 5),
    ];
    for (raw, now) in cases {
        let (res, rec) = run(verify_api_key_recorded(
            &store,
            &sink,
            raw,
            &prefix(),
            &sha,
            now,
        ));
        rec.unwrap();
        surface.push(format!("{res:?}").into_bytes());
        if let Err(e) = &res {
            surface.push(format!("{e:?}").into_bytes());
            surface.push(format!("{e}").into_bytes());
        }
    }
    // ストア失敗と送出の失敗。
    let sink_f =
        FakeAuthEventSink::always(Injected::Fail(crate::auth_event_sink::SinkError::Unknown));
    let (res, rec) = run(verify_api_key_recorded(
        &Failing,
        &sink_f,
        &ok.plain,
        &prefix(),
        &sha,
        5,
    ));
    surface.push(format!("{res:?}").into_bytes());
    surface.push(format!("{:?}", rec.unwrap_err()).into_bytes());
    for ev in sink.received().iter().chain(sink_f.received().iter()) {
        push_event(&mut surface, ev);
    }

    Flow {
        surface,
        needles: all_needles,
        verify_calls: cases.len() + 1,
        received: sink.received().len() + sink_f.received().len(),
        sink_calls: sink.calls() + sink_f.calls(),
        kinds: store.change_kinds(),
        expected_changes: 4,
    }
}

#[test]
fn amth22_host13_audit_has_no_plaintext_or_hash_in_any_form() {
    let f = flow();
    let found = detect(&f.surface, &f.needles);
    assert!(found.is_empty(), "detected kinds: {found:?}");
}

/// 陽性対照 1: 面は空でなく、欄のバイト列（キーの内部 ID）が実際に走査の対象に入っている（AUDB-6）。
#[test]
fn positive_control_surface_carries_field_bytes() {
    let f = flow();
    assert!(f.surface.len() > 50);
    assert!(f.surface.iter().any(|h| contains(h, &[1u8; 16])));
    assert!(f.surface.iter().any(|h| contains(h, b"verify")));
}

/// 陽性対照 2: 針を 1 件ずつ面へ混ぜると、その種別が検知される。
#[test]
fn positive_control_each_mutant_is_detected() {
    let f = flow();
    let key = mint(21);
    let hash = *key.hash().as_bytes();
    let mut key = key;
    let plain = key.take_plaintext().unwrap().expose().to_owned();
    let set = byte_needles(&plain, Some(&hash));
    assert_eq!(set.len(), 7 + 1 + 5);
    let mut mutants = 0;
    for n in &set {
        let mut hay = f.surface.clone();
        // key_id の欄を模す断片と、前後に文字のある断片の両方。
        hay.push(n.bytes.clone());
        let found = detect(&hay, &set);
        assert!(found.contains(&n.kind), "{:?}", n.kind);
        // 前後にバイト列のある断片でも検知される。
        let mut hay = f.surface.clone();
        let mut frag = b"xx".to_vec();
        frag.extend_from_slice(&n.bytes);
        frag.extend_from_slice(b"yy");
        hay.push(frag);
        assert!(detect(&hay, &set).contains(&n.kind), "{:?}", n.kind);
        mutants += 1;
    }
    assert_eq!(mutants, 13);
    // 乱数部の生 16 バイトとハッシュの先頭 16 バイトを key_id に入れた変異。
    for n in set
        .iter()
        .filter(|n| matches!(n.kind, Kind::RandomRaw | Kind::HashHead16))
    {
        assert_eq!(n.bytes.len(), 16);
        let mut id = [0u8; 16];
        id.copy_from_slice(&n.bytes);
        let mut hay = f.surface.clone();
        hay.push(id.to_vec());
        assert!(detect(&hay, &set).contains(&n.kind), "{:?}", n.kind);
    }
}

/// 陽性対照 3: 別のキーの針だけを含む面は、このキーの針を検知しない。
#[test]
fn positive_control_other_key_is_not_detected() {
    let (mut a, mut b) = (mint(31), mint(32));
    let (ha, hb) = (*a.hash().as_bytes(), *b.hash().as_bytes());
    let pa = a.take_plaintext().unwrap().expose().to_owned();
    let pb = b.take_plaintext().unwrap().expose().to_owned();
    let na = byte_needles(&pa, Some(&ha));
    let nb = byte_needles(&pb, Some(&hb));
    let hay: Vec<Vec<u8>> = nb.iter().map(|n| n.bytes.clone()).collect();
    assert!(detect(&hay, &na).is_empty());
    assert!(!detect(&hay, &nb).is_empty());
}

#[test]
fn amth22_operation_count_matches_record_count() {
    let f = flow();
    assert_eq!(f.verify_calls, f.received);
    assert_eq!(f.verify_calls, f.sink_calls);
    assert_eq!(f.kinds.len(), f.expected_changes);
    let issues = f
        .kinds
        .iter()
        .filter(|k| **k == ChangeKind::Issuance)
        .count();
    let revokes = f
        .kinds
        .iter()
        .filter(|k| **k == ChangeKind::Revocation)
        .count();
    assert_eq!((issues, revokes), (3, 1));
}

#[test]
fn secr23_byte_needle_debug_does_not_show_bytes() {
    let n = ByteNeedle {
        kind: Kind::HashRaw,
        bytes: b"abcdefghijkl".to_vec(),
    };
    let s = format!("{n:?}");
    assert_eq!(s, "ByteNeedle(HashRaw)");
}
