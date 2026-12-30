//! PKCE と `nonce` の負の試験のまとめ（TASK-730 7/8）。
//! 根拠: PLG-6・PLG-7・PLG-42・PLG-43・PLG-32・THRT-25・AUDB-73・HOST-13・SECR-11・SECR-23・DPOL-47。
//! 代替の口は試験ファイルの中だけに置く（DPOL-28〜32）。SHA-256 も暗号も計算しない。値は実行時に作り、直書きしない。
//! 100 は PLG-7 の操作の件数。PLG-6 側は同じ数に揃えた試験の量で、要件の値ではない。
//! 合格は〔モック〕で、PLG-6・PLG-7 を満たした証拠ではない（CG-2・ACPT-7）。

use std::collections::BTreeSet;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use fandhe_auth_secret::SecretString;

use super::binding::verify_browser_binding;
use super::binding_tests::MapPort;
use super::complete_error::CompleteRejectReason as R;
use super::flow_store::consume_flow_state;
use super::flow_store_tests::{EXP, KeyMap, one, presented, run, store_checked};
use super::memory_flow_store::MemoryFlowStateStore;
use super::nonce::{NonceDigestPort, verify_id_token_nonce};
use super::nonce_tests::{MapNoncePort, oauth_registry};
use super::pkce::{PkceRejectReason, check_authorization_pkce};
use super::pkce_exchange_tests::{MapDigest, MockIdp, exchange_once};
use super::pkce_tests::{MapCipher, NullDigest};
use super::plugin_check_tests::registry_of;
use super::secrecy_scan::error_surface;
use super::{
    BeginOutcome, BeginPorts, BrowserBinding, CompleteError, ConnectionId, FlowPurpose,
    pin_begin_flow,
};
use crate::external_login::BeginRequest;
use crate::plugin_registry::PluginRegistry;
use crate::ports::{Rng, RngError};

const ROUNDS: usize = 100;

/// 呼ぶたびに違う値を返す代替。先頭 8 バイトに呼び出し回数を書き、残りは固定で埋める。
/// 流れどうしで `state`・verifier・`nonce` が重ならない（周期が無い）。
struct Counter(AtomicU64);

impl Counter {
    fn new() -> Self {
        Self(AtomicU64::new(1))
    }
}

impl Rng for Counter {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        let n = self.0.fetch_add(1, Ordering::Relaxed).to_le_bytes();
        for (k, b) in buf.iter_mut().enumerate() {
            *b = n.get(k).copied().unwrap_or(0xa5);
        }
        Ok(())
    }
}

/// 結び付けの値は試験の開始時に注入した `Rng`（`Counter`）から作り（直書きしない。現在時刻・ID も読まない。DPOL-1・DPOL-3）、
/// 開始と照合で同じ値を使う。
fn binding_value() -> &'static SecretString {
    static VALUE: OnceLock<SecretString> = OnceLock::new();
    VALUE.get_or_init(|| {
        let mut buf = [0u8; 16];
        Counter::new().fill(&mut buf).expect("Counter never fails");
        SecretString::new(buf.iter().map(|b| format!("{b:02x}")).collect::<String>())
    })
}

fn bind() -> BrowserBinding {
    BrowserBinding::new(binding_value().clone())
}

fn begin_flows(ports: BeginPorts<'_>, plugins: &PluginRegistry, n: usize) -> Vec<BeginOutcome> {
    (0..n)
        .map(|_| {
            let req = BeginRequest::new(
                ConnectionId::new("corp-idp").unwrap(),
                FlowPurpose::Login,
                bind(),
            );
            pin_begin_flow(
                &req,
                &one(),
                plugins,
                super::flow_ttl_tests::expiry_at(EXP),
                ports,
            )
            .unwrap()
        })
        .collect()
}

fn assert_value_free(e: &CompleteError, needles: &[&str]) {
    for text in error_surface(e) {
        for n in needles {
            assert!(!text.contains(n), "error surface leaked a value");
        }
    }
}

fn nonce_of(out: &BeginOutcome) -> SecretString {
    SecretString::new(
        out.nonce()
            .expect("OIDC issues a nonce")
            .expose()
            .to_string(),
    )
}

fn forged_nonce(i: usize) -> SecretString {
    // 発行していない、形だけ正しい値。
    SecretString::new(format!(
        "{:032x}",
        (1u128 << 100) + u128::try_from(i).unwrap()
    ))
}

/// 結び付けの照合を通してから `nonce` を照らす。値を出さずに、拒否の分類だけを返す。
fn check_nonce(
    out: &BeginOutcome,
    presented: Option<&SecretString>,
    bind_port: &MapPort,
    nonce_port: &dyn NonceDigestPort,
) -> Result<(), CompleteError> {
    let b = bind();
    let verified = verify_browser_binding(
        super::pkce_tests::restored(out.flow_state()),
        Some(&b),
        bind_port,
    )
    .unwrap();
    verify_id_token_nonce(&verified, presented, nonce_port).map(|_| ())
}

/// 開始した ROUNDS 件の流れで `presented_for(i)` を提示し、(受理の件数, 拒否の分類) を返す。
fn run_nonce(
    plugins: &PluginRegistry,
    presented_for: impl Fn(&[BeginOutcome], usize) -> Option<SecretString>,
) -> (usize, Vec<R>, usize, Vec<CompleteError>) {
    let (rng, bind_port, nonce_port) = (Counter::new(), MapPort::new(), MapNoncePort::new());
    let (cipher, digest) = (MapCipher::new(), NullDigest);
    let ports = BeginPorts {
        rng: &rng,
        binding: &bind_port,
        digest: &digest,
        cipher: &cipher,
        nonce: &nonce_port,
    };
    let outs = begin_flows(ports, plugins, ROUNDS);
    let (mut accepted, mut reasons, mut errors) = (0, vec![], vec![]);
    for (i, out) in outs.iter().enumerate() {
        let p = presented_for(&outs, i);
        match check_nonce(out, p.as_ref(), &bind_port, &nonce_port) {
            Ok(()) => accepted += 1,
            Err(e) => {
                reasons.push(e.reason());
                // SECR-23・HOST-13: 提示側と、発行済みの期待値側の両方を検査する。
                let mut needles: Vec<&str> = vec![];
                if let Some(p) = p.as_ref().filter(|p| !p.expose().is_empty()) {
                    needles.push(p.expose());
                }
                if let Some(expected) = out.nonce().filter(|n| !n.expose().is_empty()) {
                    needles.push(expected.expose());
                }
                assert_value_free(&e, &needles);
                errors.push(e);
            }
        }
    }
    let calls = nonce_port.match_calls.load(Ordering::Relaxed);
    (accepted, reasons, calls, errors)
}

#[test]
fn plg7_flows_have_distinct_nonces_and_challenges() {
    // 前提の検査: 周期のある代替だと「別の流れの値」が同じ値になり、試験が成り立たない。
    let (rng, bind_port, nonce_port) = (Counter::new(), MapPort::new(), MapNoncePort::new());
    let (cipher, digest) = (MapCipher::new(), MapDigest(Default::default()));
    let ports = BeginPorts {
        rng: &rng,
        binding: &bind_port,
        digest: &digest,
        cipher: &cipher,
        nonce: &nonce_port,
    };
    let outs = begin_flows(ports, &registry_of(&["plugin-a"]), ROUNDS);
    // SECR-10・SECR-29: 値は SecretString で保持し、一意性の確認の直前だけ借用する。
    let held: Vec<SecretString> = outs.iter().map(nonce_of).collect();
    let nonces: BTreeSet<&str> = held.iter().map(SecretString::expose).collect();
    let challenges: BTreeSet<String> = outs
        .iter()
        .map(|o| o.code_challenge().as_str().to_string())
        .collect();
    assert_eq!(nonces.len(), ROUNDS);
    assert_eq!(challenges.len(), ROUNDS);
}

#[test]
fn plg7_matching_nonce_passes_100() {
    let (ok, reasons, calls, _) = run_nonce(&registry_of(&["plugin-a"]), |outs, i| {
        Some(nonce_of(&outs[i]))
    });
    assert_eq!((ok, reasons.len(), calls), (ROUNDS, 0, ROUNDS));
}

#[test]
fn plg7_mismatched_nonce_rejected_100() {
    let (ok, reasons, calls, _) =
        run_nonce(&registry_of(&["plugin-a"]), |_, i| Some(forged_nonce(i)));
    assert_eq!(ok, 0);
    assert_eq!(reasons, vec![R::PluginRejected; ROUNDS]);
    assert_eq!(calls, ROUNDS);
}

#[test]
fn plg7_missing_nonce_rejected_100() {
    let (ok, reasons, calls, _) = run_nonce(&registry_of(&["plugin-a"]), |_, i| {
        (i % 2 == 0).then(|| SecretString::new(String::new()))
    });
    assert_eq!(ok, 0);
    assert_eq!(reasons, vec![R::PluginRejected; ROUNDS]);
    assert_eq!(calls, 0, "port must not be called without a nonce");
}

#[test]
fn plg7_other_flow_nonce_rejected_100() {
    let (ok, reasons, calls, _) = run_nonce(&registry_of(&["plugin-a"]), |outs, i| {
        Some(nonce_of(&outs[(i + 1) % ROUNDS]))
    });
    assert_eq!(ok, 0);
    assert_eq!(reasons, vec![R::PluginRejected; ROUNDS]);
    assert_eq!(calls, ROUNDS);
}

#[test]
fn plg42_oauth_flow_rejects_any_nonce_100() {
    let (ok, reasons, calls, _) = run_nonce(&oauth_registry(), |_, i| {
        (i % 2 == 0).then(|| forged_nonce(i))
    });
    assert_eq!(ok, 0);
    assert_eq!(reasons, vec![R::MethodConfused; ROUNDS]);
    assert_eq!(calls, 0);
}

#[derive(Clone)]
enum Mode {
    Matching,
    OtherChallenge,
    TamperedVerifier,
    FailOpen,
    Malformed(String),
}

/// ROUNDS 件の流れを開始・保存し、本番の順（消費 → 結び付け → 交換）で完了する。
/// 戻りは (受理の件数, 拒否, 模擬の IdP が呼ばれた回数)。
/// `MapDigest` は 256 個目の入力で止まる。入力は流れごとの verifier と改ざんの値で 200 件に収まる。
fn run_exchanges(mode: &Mode) -> (usize, Vec<CompleteError>, usize) {
    let (rng, bind_port, keys) = (Counter::new(), MapPort::new(), KeyMap::default());
    let (store, cipher) = (MemoryFlowStateStore::default(), MapCipher::new());
    let (digest, nonce_port) = (MapDigest(Default::default()), MapNoncePort::new());
    let ports = BeginPorts {
        rng: &rng,
        binding: &bind_port,
        digest: &digest,
        cipher: &cipher,
        nonce: &nonce_port,
    };
    let outs = begin_flows(ports, &registry_of(&["plugin-a"]), ROUNDS);
    for out in &outs {
        run(store_checked(out, &keys, &store)).unwrap();
    }
    let planted: Vec<SecretString> = (0..ROUNDS)
        .map(|i| SecretString::new(format!("{:02x}", i % 100).repeat(32)))
        .collect();
    let (mut accepted, mut errors, mut idp_calls) = (0, vec![], 0);
    for (i, out) in outs.iter().enumerate() {
        let idp = MockIdp::new(&digest);
        match mode {
            Mode::OtherChallenge => idp.expect_challenge_of(&outs[(i + 1) % ROUNDS]),
            _ => idp.expect_challenge_of(out),
        }
        match mode {
            Mode::TamperedVerifier => {
                *cipher.tamper_open.lock().unwrap() = Some(planted[i].clone());
            }
            Mode::Malformed(v) => {
                *cipher.tamper_open.lock().unwrap() = Some(SecretString::new(v.clone()));
            }
            Mode::FailOpen => cipher.fail_open.store(true, Ordering::Relaxed),
            _ => {}
        }
        let flow = run(consume_flow_state(
            &presented(out),
            EXP - 1,
            &keys,
            &super::pkce_tests::MapCipher::new(),
            &store,
        ))
        .unwrap();
        let b = bind();
        let verified = verify_browser_binding(&flow, Some(&b), &bind_port).unwrap();
        match exchange_once(&verified, &cipher, &idp) {
            Ok(_) => accepted += 1,
            Err(e) => {
                let sealed = cipher.sealed_plaintexts();
                let needles: Vec<&str> = sealed.iter().map(|s| s.expose()).collect();
                assert_value_free(&e, &needles);
                errors.push(e);
            }
        }
        idp_calls += idp.calls.load(Ordering::Relaxed);
    }
    (accepted, errors, idp_calls)
}

fn reasons(errors: &[CompleteError]) -> Vec<R> {
    errors.iter().map(CompleteError::reason).collect()
}

#[test]
fn plg6_matching_verifier_exchange_accepted_100() {
    let (ok, errors, idp_calls) = run_exchanges(&Mode::Matching);
    assert_eq!((ok, errors.len(), idp_calls), (ROUNDS, 0, ROUNDS));
}

#[test]
fn plg6_mismatched_verifier_exchange_never_accepted_100() {
    // (a) IdP が別の流れの challenge を覚えている。(b) 口が別の（形は正しい）verifier を返す。
    // 拒否するのは IdP 側で、本体はそれを成功にしない。
    for mode in [Mode::OtherChallenge, Mode::TamperedVerifier] {
        let (ok, errors, idp_calls) = run_exchanges(&mode);
        assert_eq!(ok, 0);
        assert_eq!(reasons(&errors), vec![R::PluginRejected; ROUNDS]);
        assert_eq!(idp_calls, ROUNDS, "the IdP must have judged each exchange");
    }
}

#[test]
fn plg6_unopenable_or_malformed_verifier_fails_closed() {
    let bad = [
        String::new(),
        "ab".repeat(31),
        "ab".repeat(33),
        "AB".repeat(32),
        "g".repeat(64),
        "x".repeat(64),
    ];
    let modes = std::iter::once(Mode::FailOpen).chain(bad.into_iter().map(Mode::Malformed));
    for mode in modes {
        let (ok, errors, idp_calls) = run_exchanges(&mode);
        assert_eq!(ok, 0);
        assert_eq!(reasons(&errors), vec![R::DependencyUnavailable; ROUNDS]);
        assert_eq!(idp_calls, 0, "exchange must not run");
    }
}

#[test]
fn plg6_authorization_request_without_valid_s256_rejected_100() {
    let (rng, bind_port, nonce_port) = (Counter::new(), MapPort::new(), MapNoncePort::new());
    let (cipher, digest) = (MapCipher::new(), MapDigest(Default::default()));
    let ports = BeginPorts {
        rng: &rng,
        binding: &bind_port,
        digest: &digest,
        cipher: &cipher,
        nonce: &nonce_port,
    };
    let outs = begin_flows(ports, &registry_of(&["plugin-a"]), ROUNDS);
    let (cc, ccm, s256) = ("code_challenge", "code_challenge_method", "S256");
    let (mut accepted, mut rejected) = (0, 0);
    let mut surfaces: BTreeSet<Vec<String>> = BTreeSet::new();
    for (i, out) in outs.iter().enumerate() {
        let c = out.code_challenge();
        let expected = c.as_str();
        let other = outs[(i + 1) % ROUNDS].code_challenge().as_str();
        let truncated = &expected[..expected.len() - 1];
        let padded = format!("{expected}=");
        let flipped: String = expected
            .chars()
            .map(|ch| {
                if ch.is_ascii_uppercase() {
                    ch.to_ascii_lowercase()
                } else {
                    ch.to_ascii_uppercase()
                }
            })
            .collect();
        assert_ne!(flipped, expected);
        assert_ne!(other, expected);
        let spaced = format!(" {s256}");
        let bad: Vec<Vec<(&str, &str)>> = vec![
            vec![(cc, expected), (ccm, "plain")],
            vec![(cc, expected), (ccm, "s256")],
            vec![(cc, expected), (ccm, "S256 ")],
            vec![(cc, expected), (ccm, &spaced)],
            vec![(cc, expected), (ccm, "")],
            vec![(cc, expected), (ccm, "S512")],
            vec![(cc, expected)],
            vec![(ccm, s256)],
            vec![(cc, expected), (cc, expected), (ccm, s256)],
            vec![(cc, expected), (ccm, s256), (ccm, s256)],
            vec![(cc, other), (ccm, s256)],
            vec![(cc, truncated), (ccm, s256)],
            vec![(cc, &padded), (ccm, s256)],
            vec![(cc, &flipped), (ccm, s256)],
            vec![(cc, ""), (ccm, s256)],
            vec![("Code_Challenge", expected), (ccm, s256)],
            vec![(cc, expected), ("code_challenge_method_", s256)],
        ];
        for params in &bad {
            let e = check_authorization_pkce(params, c).expect_err("must be rejected");
            let _: PkceRejectReason = e.reason();
            rejected += 1;
            let surface = error_surface(&e);
            for text in &surface {
                assert!(!text.contains(expected) && !text.contains(other));
            }
            surfaces.insert(surface);
        }
        let good = [(cc, expected), (ccm, s256), ("state", "x")];
        if check_authorization_pkce(&good, c).is_ok() {
            accepted += 1;
        }
    }
    // 対照: 正しい組は全件通り、不正な組は 1 件も通らない。外向きの形は分類によらず 1 種類（PLG-32・THRT-25）。
    assert_eq!(accepted, ROUNDS);
    assert_eq!(rejected, ROUNDS * 17);
    assert_eq!(surfaces.len(), 1);
}

#[test]
fn plg32_rejection_surface_is_uniform_across_reasons() {
    // 区分（不一致・欠落・別の流れ・方式の混同・口の失敗）によらず、外向きの表示が同じ。
    let (_, _, _, nonce_errors) =
        run_nonce(&registry_of(&["plugin-a"]), |_, i| Some(forged_nonce(i)));
    let (_, _, _, missing) = run_nonce(&registry_of(&["plugin-a"]), |_, _| None);
    let (_, _, _, confused) = run_nonce(&oauth_registry(), |_, _| None);
    let (_, exchange_errors, _) = run_exchanges(&Mode::FailOpen);
    let all = [nonce_errors, missing, confused, exchange_errors].concat();
    let kinds: BTreeSet<String> = all.iter().map(|e| format!("{:?}", e.reason())).collect();
    assert!(kinds.len() >= 3, "the sample must span several reasons");
    let surfaces: BTreeSet<Vec<String>> = all.iter().map(error_surface).collect();
    assert_eq!(surfaces.len(), 1);
}
