//! 直列化と関連データの試験（`D-2026-12-30-2` の (3)(a)）。暗号の口は偽の実装〔モック〕で、値は実行時に作る。
//! 通っても満たしたことにならない（`ACPT-7`・`CG-2`）。失敗の表示に値を出さない。

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::super::super::request_values::{RandomFailed, RandomSource};
use super::super::super::tests::{FakeSha, FixedClock, starter};
use super::super::tests::{FakeSeal, seal};
use super::*;
use crate::thin_verifier::IatFutureTolerance;

#[derive(Default)]
struct Counting(AtomicUsize);

impl RandomSource for Counting {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RandomFailed> {
        let n = self.0.fetch_add(1, Ordering::SeqCst) + 1;
        buf.fill(0xab);
        buf[..8].copy_from_slice(&(n as u64).to_be_bytes());
        Ok(())
    }
}

fn pending() -> PendingAuthorization {
    starter()
        .start(
            &Counting::default(),
            &FakeSha::default(),
            &FixedClock(Some(1_000)),
        )
        .unwrap()
        .pending
}

/// 読み戻しに渡す設定。許容幅と `redirect_uri` は開始の側と違う値にする。
fn settings() -> AuthorizationSettings {
    AuthorizationSettings::new(
        ExpectedIssuer::new("https://issuer.example").unwrap(),
        "client-a",
        "https://rp.example/changed",
        vec!["openid".to_owned()],
        tolerance(),
    )
    .unwrap()
}

fn tolerance() -> IatFutureTolerance {
    IatFutureTolerance::new(Duration::from_secs(7)).unwrap()
}

fn fields(plaintext: &SecretString) -> Vec<String> {
    let fields = expose_fields::<FIELDS>(plaintext.expose()).unwrap();
    fields.iter().map(|field| (*field).to_owned()).collect()
}

fn plaintext(fields: &[String]) -> SecretString {
    encode(&fields.iter().map(String::as_str).collect::<Vec<_>>())
}

fn accepted(value: &SecretString) -> bool {
    PendingAuthorization::from_plaintext(value, &settings()).is_some()
}

#[test]
fn every_field_survives_the_round_trip() {
    let before = pending();
    let after = PendingAuthorization::from_plaintext(&before.to_plaintext(), &settings()).unwrap();
    assert!(after.state.expose() == before.state.expose());
    assert!(after.nonce.expose() == before.nonce.expose());
    assert!(after.code_verifier.expose() == before.code_verifier.expose());
    assert_eq!(after.issuer, before.issuer);
    assert_eq!(after.client_id, before.client_id);
    assert_eq!(after.redirect_uri, before.redirect_uri);
    assert_eq!(after.token_endpoint, before.token_endpoint);
    let (a, b) = (&after.guard, &before.guard);
    assert!(a.browser_binding.expose() == b.browser_binding.expose());
    assert_eq!(a.started_at, b.started_at);
    // 許容幅は保存せず、渡した値になる。
    assert_eq!(a.clock_tolerance, tolerance());
    assert_eq!(a.expires_at, b.expires_at);
}

#[test]
fn truncated_extended_and_unknown_plaintexts_are_rejected() {
    let good = pending().to_plaintext();
    let text = good.expose();
    assert!(accepted(&good));
    for end in 0..text.len() {
        assert!(!accepted(&SecretString::new(&text[..end])), "cut at {end}");
    }
    for extra in ["0:", "1:a", "x", ":"] {
        let longer = SecretString::new(format!("{text}{extra}"));
        assert!(!accepted(&longer), "{extra}");
    }
    // 長さの前置きの 0 始まりと、1 多い長さ。
    for head in ["01:1", "+1:1", "2:1"] {
        let changed = format!("{head}{}", text.strip_prefix("1:1").unwrap());
        assert!(!accepted(&SecretString::new(changed)), "{head}");
    }
    for version in ["0", "2", "01", ""] {
        let mut changed = fields(&good);
        changed[0] = version.to_owned();
        assert!(!accepted(&plaintext(&changed)), "version {version:?}");
    }
    let mut fewer = fields(&good);
    fewer.pop();
    assert!(!accepted(&plaintext(&fewer)));
    let mut more = fields(&good);
    more.push(String::new());
    assert!(!accepted(&plaintext(&more)));
}

// 読めない長さは、panic せずに拒む。
#[test]
fn unreadable_lengths_are_rejected() {
    let good = pending().to_plaintext();
    let rest = good.expose().strip_prefix("1:1").unwrap();
    for head in [
        format!("{}:1", i64::MAX),
        "-1:1".to_owned(),
        // 長さが多バイト文字の途中を指す。
        "1:é".to_owned(),
    ] {
        let changed = SecretString::new(format!("{head}{rest}"));
        assert!(!accepted(&changed), "{head}");
    }
}

// 中の発行者・`client_id` は今の設定と同じで、交換の宛先は開始と同じ条件を満たす。
#[test]
fn another_issuer_client_or_token_endpoint_is_rejected() {
    let good = fields(&pending().to_plaintext());
    for (i, value) in [
        (4, "https://other.example"),
        (5, "client-b"),
        (5, ""),
        (7, "http://issuer.example/token"),
        (7, "https://issuer.example/token?a=1"),
        (7, "https://issuer.example/token#a"),
        (7, ""),
    ] {
        let mut changed = good.clone();
        changed[i] = value.to_owned();
        assert!(!accepted(&plaintext(&changed)), "field {i} {value:?}");
    }
    // `redirect_uri` は今の設定と違っても、開始時の値を読み戻す。
    let opened = PendingAuthorization::from_plaintext(&plaintext(&good), &settings()).unwrap();
    assert_eq!(opened.redirect_uri, good[6]);
}

#[test]
fn values_in_another_shape_are_rejected() {
    let good = fields(&pending().to_plaintext());
    let upper = |v: &str| v.to_uppercase();
    let short = |v: &str| v[1..].to_owned();
    // (欄の位置, 変えた値)
    let mut cases = Vec::new();
    for i in [1, 2, 3, 8] {
        cases.push((i, upper(&good[i])));
        cases.push((i, short(&good[i])));
        cases.push((i, format!("{}g", short(&good[i]))));
    }
    for i in [9, 10] {
        for bad in ["", "x", "1.5", " 1"] {
            cases.push((i, bad.to_owned()));
        }
        cases.push((i, format!("0{}", good[i])));
        cases.push((i, format!("+{}", good[i])));
    }
    cases.push((4, "http://issuer.example".to_owned()));
    for (case, (i, value)) in cases.into_iter().enumerate() {
        let mut changed = good.clone();
        changed[i] = value;
        assert!(!accepted(&plaintext(&changed)), "case {case} field {i}");
    }
}

fn context(issuer: &str, client_id: &str, state: &str) -> PendingContext {
    let key = PendingKey::derive(&SecretString::new(state), &FakeSha::default());
    PendingContext::new(&ExpectedIssuer::new(issuer).unwrap(), client_id, &key)
}

// 関連データの全体。どの部分を変えても、復号できる値が変わる。
#[test]
fn the_context_is_the_length_prefixed_list_of_its_four_parts() {
    let state = SecretString::new("0".repeat(32));
    let key = PendingKey::derive(&state, &FakeSha::default());
    let issuer = "https://a.example";
    let got = PendingContext::new(&ExpectedIssuer::new(issuer).unwrap(), "client", &key);
    let key = key.0.expose();
    let expected = format!(
        "43:fandhe-auth/client/pending-authorization/v117:{issuer}6:client{}:{key}",
        key.len()
    );
    assert!(got.as_secret().expose() == expected);
}

// 用途の語・発行者・`client_id`・保存の鍵のどれが違っても、関連データが違う。
#[test]
fn the_context_binds_the_issuer_the_client_and_the_key() {
    let (a, b) = ("0".repeat(32), "1".repeat(32));
    let base = context("https://a.example", "client", &a);
    let text = |c: &PendingContext| c.as_secret().expose().to_owned();
    assert!(text(&base) == text(&context("https://a.example", "client", &a)));
    let others = [
        context("https://b.example", "client", &a),
        context("https://a.example", "other", &a),
        context("https://a.example", "client", &b),
        // 区切りをずらしても同じにならない。
        context("https://a.exampl", "eclient", &a),
    ];
    for (i, other) in others.iter().enumerate() {
        assert!(text(&base) != text(other), "i={i}");
        let sealed = pending().seal(seal(), &base).unwrap();
        assert!(PendingAuthorization::open(seal(), &base, &sealed, &settings()).is_some());
        let opened = PendingAuthorization::open(seal(), other, &sealed, &settings());
        assert!(opened.is_none(), "i={i}");
    }
}

// 偽の暗号の口の陽性対照: 改変と別の鍵は開けない。
#[test]
fn the_fake_cipher_rejects_changes_and_other_keys() {
    let context = context("https://a.example", "client", &"0".repeat(32));
    let sealed = pending().seal(seal(), &context).unwrap();
    let text = sealed.as_secret().expose();
    for i in 0..text.len() {
        let mut changed = text.as_bytes().to_vec();
        changed[i] = if changed[i] == b'0' { b'1' } else { b'0' };
        let changed = SealedPending::new(SecretString::new(String::from_utf8(changed).unwrap()));
        assert!(
            PendingAuthorization::open(seal(), &context, &changed, &settings()).is_none(),
            "i={i}"
        );
    }
    let other = FakeSeal::default();
    assert!(PendingAuthorization::open(&other, &context, &sealed, &settings()).is_none());
}

#[test]
fn debug_output_of_the_cipher_types_shows_no_values() {
    let context = context("https://a.example", "client", &"0".repeat(32));
    let sealed = pending().seal(seal(), &context).unwrap();
    let shown = [
        format!("{context:?}"),
        format!("{sealed:?}"),
        format!("{:?}", PendingSealFailed),
    ];
    assert_eq!(
        shown,
        [
            "PendingContext(<redacted>)",
            "SealedPending(<redacted>)",
            "PendingSealFailed",
        ]
    );
}
