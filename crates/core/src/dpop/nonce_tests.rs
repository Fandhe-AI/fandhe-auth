//! nonce の作成と検証の試験（AGCR-25・AGCR-27）。代替の口の合格は〔モック〕の範囲で、AGCR-25 を満たした証拠ではない（ACPT-7）。

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::limits::{INITIAL_NONCE_STEP_MS, LimitsError, NonceStep};
use super::nonce::{NonceError, NonceRequest};
use super::nonce_mac::{NonceMacError, NonceMacPort};
use super::port_fakes::{ConfiguredNonceMac, calls, fresh_material};
use super::test_support::run;

const STEP_MS: i64 = INITIAL_NONCE_STEP_MS;
/// 区切りの始まりの時刻。
const START: i64 = 28_333_334 * STEP_MS;
const CLIENT: &str = "client-a";

fn port() -> ConfiguredNonceMac {
    ConfiguredNonceMac::present(fresh_material())
}

fn issue<N: NonceMacPort>(p: &N, client: &str, now: i64) -> String {
    let req = NonceRequest::new(client, now, NonceStep::initial()).expect("input");
    run(req.issue(p))
        .expect("issue")
        .value()
        .expose()
        .to_string()
}

fn verify<N: NonceMacPort>(
    p: &N,
    client: &str,
    now: i64,
    presented: &str,
) -> Result<(), NonceError> {
    let req = NonceRequest::new(client, now, NonceStep::initial()).expect("input");
    run(req.verify_nonce(p, presented))
}

/// 成功は `ok` 回だけで、その後は失敗する口。
struct FailsAfter {
    ok: usize,
    seen: AtomicUsize,
}

impl NonceMacPort for FailsAfter {
    async fn mac_sha256(&self, _: &[u8]) -> Result<[u8; 32], NonceMacError> {
        if self.seen.fetch_add(1, Ordering::SeqCst) >= self.ok {
            return Err(NonceMacError::Unavailable);
        }
        Ok([0; 32])
    }
}

#[derive(Default)]
struct Recording(Mutex<Vec<Vec<u8>>>);

impl NonceMacPort for Recording {
    async fn mac_sha256(&self, input: &[u8]) -> Result<[u8; 32], NonceMacError> {
        self.0.lock().unwrap().push(input.to_vec());
        Ok([0; 32])
    }
}

fn recorded_input(client: &str, now: i64) -> Vec<u8> {
    let p = Recording::default();
    issue(&p, client, now);
    let inputs = p.0.lock().unwrap();
    inputs[0].clone()
}

#[test]
fn agcr_25_accepts_current_and_previous_step() {
    let p = port();
    let nonce = issue(&p, CLIENT, START);
    assert_eq!(nonce.len(), 43);
    for dt in [0, STEP_MS - 1, STEP_MS, 2 * STEP_MS - 1] {
        assert_eq!(verify(&p, CLIENT, START + dt, &nonce), Ok(()), "{dt}");
    }
    // 区切りの終わりに発行した値も次の区切りの終わりまで通る。
    let late = issue(&p, CLIENT, START + STEP_MS - 1);
    assert!(late == nonce, "late nonce differs");
}

#[test]
fn agcr_25_rejects_other_steps() {
    let p = port();
    let nonce = issue(&p, CLIENT, START);
    for now in [START + 2 * STEP_MS, START - 1] {
        assert_eq!(
            verify(&p, CLIENT, now, &nonce),
            Err(NonceError::Mismatch),
            "{now}"
        );
    }
}

#[test]
fn agcr_25_rejects_other_client_key_and_altered_value() {
    let p = port();
    let nonce = issue(&p, CLIENT, START);
    let rejected = Err(NonceError::Mismatch);
    assert_eq!(verify(&p, "client-b", START, &nonce), rejected);
    assert_eq!(verify(&port(), CLIENT, START, &nonce), rejected);
    let first = if nonce.starts_with('A') { "B" } else { "A" };
    let cases = [
        String::new(),
        format!("{first}{}", &nonce[1..]),
        nonce[..42].to_string(),
        format!("{nonce}A"),
        format!("{nonce}="),
    ];
    // 失敗の文言には値を出さず、番号だけを出す（SECR-23）。
    for (n, altered) in cases.iter().enumerate() {
        assert_eq!(verify(&p, CLIENT, START, altered), rejected, "case {n}");
    }
    // どの位置の 1 文字の違いも拒否する（一部だけを比べる実装を通さない）。
    for i in 0..nonce.len() {
        let mut altered = nonce.clone().into_bytes();
        altered[i] = if altered[i] == b'A' { b'B' } else { b'A' };
        let altered = String::from_utf8(altered).expect("ascii");
        assert_eq!(verify(&p, CLIENT, START, &altered), rejected, "{i}");
    }
}

#[test]
fn agcr_25_is_stateless_across_instances() {
    let material = fresh_material();
    let a = ConfiguredNonceMac::present(material.clone());
    let b = ConfiguredNonceMac::present(material);
    let nonce = issue(&a, CLIENT, START);
    assert_eq!(verify(&b, CLIENT, START, &nonce), Ok(()));
}

#[test]
fn agcr_25_mac_input_is_length_prefixed() {
    let mut expected = Vec::new();
    expected.extend_from_slice(&[0, 0, 0, 25]);
    expected.extend_from_slice(b"fandhe-auth/dpop-nonce/v1");
    expected.extend_from_slice(&[0, 0, 0, 2]);
    expected.extend_from_slice(b"c1");
    expected.extend_from_slice(&[0, 0, 0, 8]);
    expected.extend_from_slice(&28_333_334_i64.to_be_bytes());
    assert_eq!(recorded_input("c1", START), expected);
    assert_ne!(recorded_input("c1", START), recorded_input("c", START));
}

#[test]
fn agcr_25_port_failure_is_never_accepted() {
    let good = port();
    let nonce = issue(&good, CLIENT, START);
    let req = NonceRequest::new(CLIENT, START, NonceStep::initial()).unwrap();
    for failing in [
        ConfiguredNonceMac::missing(),
        ConfiguredNonceMac::unavailable(),
    ] {
        assert_eq!(
            run(req.issue(&failing)).err(),
            Some(NonceError::Unavailable)
        );
        assert_eq!(
            run(req.verify_nonce(&failing, &nonce)),
            Err(NonceError::Unavailable)
        );
    }
    // 1 回目が成功して 2 回目が失敗しても、拒否ではなく失敗になる。
    let flaky = FailsAfter {
        ok: 1,
        seen: AtomicUsize::new(0),
    };
    assert_eq!(
        verify(&flaky, CLIENT, START + STEP_MS, &nonce),
        Err(NonceError::Unavailable)
    );
}

#[test]
fn agcr_25_port_calls_are_bounded() {
    let material = fresh_material();
    let nonce = issue(
        &ConfiguredNonceMac::present(material.clone()),
        CLIENT,
        START,
    );
    for (now, presented, expected, result) in [
        (START, nonce.as_str(), 1, Ok(())),
        (START + STEP_MS, nonce.as_str(), 2, Ok(())),
        (START, "x", 2, Err(NonceError::Mismatch)),
    ] {
        let p = ConfiguredNonceMac::present(material.clone());
        let count = p.calls();
        assert_eq!(verify(&p, CLIENT, now, presented), result);
        assert_eq!(calls(&count), expected);
    }
    let p = port();
    let count = p.calls();
    issue(&p, CLIENT, START);
    assert_eq!(calls(&count), 1);
    assert_eq!(
        NonceRequest::new("", START, NonceStep::initial()).err(),
        Some(NonceError::InvalidInput)
    );
}

#[test]
fn agcr_25_step_out_of_range_is_rejected() {
    for ms in [i64::MIN, -1, 0, INITIAL_NONCE_STEP_MS + 1, i64::MAX] {
        assert_eq!(
            NonceStep::from_millis(ms),
            Err(LimitsError::NonceStepOutOfRange),
            "{ms}"
        );
    }
    for ms in [1, INITIAL_NONCE_STEP_MS] {
        assert!(NonceStep::from_millis(ms).is_ok(), "{ms}");
    }
}

#[test]
fn agcr_25_rejects_value_of_another_step_length() {
    let p = port();
    let nonce = issue(&p, CLIENT, START);
    let half = NonceStep::from_millis(STEP_MS / 2).expect("step");
    let req = NonceRequest::new(CLIENT, START, half).expect("input");
    assert_eq!(run(req.verify_nonce(&p, &nonce)), Err(NonceError::Mismatch));
}

#[test]
fn agcr_25_smallest_step_at_the_minimum_time_fails_closed() {
    let step = NonceStep::from_millis(1).expect("step");
    assert_eq!(
        NonceRequest::new(CLIENT, i64::MIN, step).err(),
        Some(NonceError::InvalidInput)
    );
    assert!(NonceRequest::new(CLIENT, i64::MIN + 1, step).is_ok());
    assert!(NonceRequest::new(CLIENT, i64::MAX, step).is_ok());
}

#[test]
fn agcr_25_extreme_times_do_not_panic() {
    let p = port();
    for now in [i64::MIN, -1, 0, i64::MAX] {
        let nonce = issue(&p, CLIENT, now);
        assert_eq!(verify(&p, CLIENT, now, &nonce), Ok(()));
    }
}

#[test]
fn agcr_27_nonce_debug_hides_the_value() {
    let req = NonceRequest::new(CLIENT, START, NonceStep::initial()).unwrap();
    let issued = run(req.issue(&port())).unwrap();
    for text in [format!("{issued:?}"), format!("{issued:#?}")] {
        assert_eq!(text, "IssuedDpopNonce(..)");
    }
}
