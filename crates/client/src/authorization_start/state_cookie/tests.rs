//! `state` の Cookie の名前と値の試験（`OCL-49`・`CSRF-49`）。全て偽の口〔モック〕で、ブラウザは通さない。
//! 通っても満たしたことにならない（`ACPT-7`・`CG-2`）。失敗の表示に値を出さない。

use std::collections::{BTreeMap, HashSet};
use std::hash::{DefaultHasher, Hasher};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::super::request_values::{RequestState, base64url};
use super::*;

/// 任意の長さを受ける偽の SHA-256。暗号の強さは持たない。
struct FakeSha;

impl Sha256Port for FakeSha {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        let mut out = [0; 32];
        for (lane, chunk) in (0u8..).zip(out.chunks_mut(8)) {
            let mut hasher = DefaultHasher::new();
            hasher.write_u8(lane);
            hasher.write(input);
            chunk.copy_from_slice(&hasher.finish().to_be_bytes());
        }
        out
    }
}

/// 呼び出しごとに違う値を返す偽の乱数。
#[derive(Default)]
struct CountingRandom(AtomicUsize);

impl RandomSource for CountingRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RandomFailed> {
        let n = self.0.fetch_add(1, Ordering::SeqCst) + 1;
        buf.fill(0xfb);
        buf[..8].copy_from_slice(&(n as u64).to_be_bytes());
        Ok(())
    }
}

struct FailingRandom;

impl RandomSource for FailingRandom {
    fn fill(&self, _: &mut [u8]) -> Result<(), RandomFailed> {
        Err(RandomFailed)
    }
}

fn secret(value: impl Into<String>) -> SecretString {
    SecretString::new(value.into())
}

/// 接頭辞の後ろが 12 文字の base64url で、全体が Cookie の名前に使える文字だけか。
fn well_formed(name: &str) -> bool {
    name.strip_prefix("__Host-fandhe-state-")
        .is_some_and(|tag| {
            tag.len() == 12
                && tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

#[test]
fn ocl49_name_is_prefix_and_short_tag() {
    let name = StateCookieName::derive(&secret("a".repeat(32)), &FakeSha);
    assert!(well_formed(name.as_str()));
}

#[test]
fn ocl49_name_is_deterministic_and_distinct_per_state() {
    let derive = |i: usize| {
        let state = secret(format!("state-{i}"));
        StateCookieName::derive(&state, &FakeSha)
            .as_str()
            .to_owned()
    };
    let names: HashSet<String> = (0..100).map(derive).collect();
    assert_eq!(names.len(), 100);
    assert!((0..100).all(|i| names.contains(&derive(i))));
}

#[test]
fn ocl49_started_state_and_presented_value_give_the_same_name() {
    let state = RequestState::generate(&CountingRandom::default()).unwrap();
    let presented = secret(state.expose());
    assert!(
        state.cookie_name(&FakeSha).as_str()
            == StateCookieName::derive(&presented, &FakeSha).as_str()
    );
}

#[test]
fn csrf49_state_is_in_neither_name_nor_value() {
    let random = CountingRandom::default();
    let state = RequestState::generate(&random).unwrap();
    let name = state.cookie_name(&FakeSha);
    let value = BrowserBindingValue::generate(&random).unwrap();
    // 名前は `state` のダイジェストの先頭 9 バイトだけから導く（`state` の一部を名前に出さない）。
    let digest = FakeSha.digest(state.expose().as_bytes());
    let expected = format!("__Host-fandhe-state-{}", base64url(&digest[..9]));
    assert!(name.as_str() == expected);
    assert!(!value.0.expose().contains(state.expose()));
}

#[test]
fn name_shape_does_not_depend_on_the_presented_value() {
    let long = "x".repeat(100_000);
    for input in [
        "",
        ";",
        "=",
        "a; b=c",
        "\r\n",
        "\u{3042}",
        "\0",
        long.as_str(),
    ] {
        let name = StateCookieName::derive(&secret(input), &FakeSha);
        assert!(well_formed(name.as_str()), "input len={}", input.len());
    }
}

#[test]
fn csrf49_value_is_fresh_lower_hex_from_one_draw() {
    let random = CountingRandom::default();
    let mut seen = HashSet::new();
    for n in 1..=100 {
        let value = BrowserBindingValue::generate(&random).unwrap();
        let value = value.0.expose();
        assert_eq!(random.0.load(Ordering::SeqCst), n);
        assert_eq!(value.len(), 32);
        assert!(
            value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert!(seen.insert(value.to_owned()));
    }
}

#[test]
fn no_value_when_random_fails() {
    assert!(BrowserBindingValue::generate(&FailingRandom).is_err());
}

#[test]
fn secr11_debug_shows_no_inner_value() {
    let name = StateCookieName::derive(&secret("s"), &FakeSha);
    assert_eq!(format!("{name:?}"), "StateCookieName(<redacted>)");
    let value = BrowserBindingValue::generate(&CountingRandom::default()).unwrap();
    assert_eq!(format!("{value:?}"), "BrowserBindingValue(<redacted>)");
}

// CSRF-49・DPOL-32: 受ける範囲は 1〜600 秒で、既定は 600 秒。
#[test]
fn csrf49_max_age_accepts_only_one_to_six_hundred_seconds() {
    for secs in [0, 601, u32::MAX] {
        assert_eq!(StateCookieMaxAge::new(secs), None, "{secs}");
    }
    for secs in [1, 600] {
        assert_eq!(StateCookieMaxAge::new(secs), Some(StateCookieMaxAge(secs)));
    }
    assert_eq!(StateCookieMaxAge::default(), StateCookieMaxAge(600));
}

// OCL-49: 期限は開始の時刻に有効時間を足した値で、表せなければ作らない。
#[test]
fn ocl49_expires_at_adds_the_max_age_and_rejects_overflow() {
    let age = StateCookieMaxAge::new(30).unwrap();
    assert_eq!(age.expires_at(1_000), Some(1_030));
    assert_eq!(StateCookieMaxAge::default().expires_at(1_000), Some(1_600));
    assert_eq!(age.expires_at(i64::MAX - 30), Some(i64::MAX));
    assert_eq!(age.expires_at(i64::MAX - 29), None);
}

// CSRF-49: 発行値の属性は固定で、`Domain` を持たず、有効時間の既定は 10 分。
#[test]
fn csrf49_issued_value_has_exact_attributes() {
    let name = StateCookieName::derive(&secret("s"), &FakeSha);
    let value = BrowserBindingValue::generate(&CountingRandom::default()).unwrap();
    let header = StateSetCookieValue::issue(
        &name,
        &value,
        StateCookieMaxAge::default(),
        SameSite::default(),
    )
    .into_secret();
    let expected = format!(
        "{}={}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600",
        name.as_str(),
        value.0.expose()
    );
    assert!(header.expose() == expected, "header differs");
    assert!(!header.expose().contains("Domain"));
}

// CSRF-49: 消去値は発行と同じ名前と属性で、値が空、`Max-Age=0`。
#[test]
fn csrf49_clear_value_is_empty_with_max_age_zero() {
    let name = StateCookieName::derive(&secret("s"), &FakeSha);
    let header = StateSetCookieValue::clear(&name, SameSite::default()).into_secret();
    let expected = format!(
        "{}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0",
        name.as_str()
    );
    assert!(header.expose() == expected, "header differs");
}

#[test]
fn secr11_debug_shows_no_cookie_value() {
    let name = StateCookieName::derive(&secret("s"), &FakeSha);
    let value = BrowserBindingValue::generate(&CountingRandom::default()).unwrap();
    for header in [
        StateSetCookieValue::issue(
            &name,
            &value,
            StateCookieMaxAge::default(),
            SameSite::default(),
        ),
        StateSetCookieValue::clear(&name, SameSite::default()),
    ] {
        assert_eq!(format!("{header:?}"), "StateSetCookieValue(<redacted>)");
        assert_eq!(format!("{header:#?}"), "StateSetCookieValue(<redacted>)");
    }
}

/// 本体が作る形の名前。番号で区別する。
fn state_name(i: usize) -> String {
    format!("__Host-fandhe-state-{i:012}")
}

/// `range` の番号の Cookie を 1 本のヘッダの値にする。
fn header_of(range: std::ops::Range<usize>) -> Vec<u8> {
    let pairs: Vec<String> = range.map(|i| format!("{}=v", state_name(i))).collect();
    pairs.join("; ").into_bytes()
}

fn cleared(headers: &[&[u8]]) -> Vec<String> {
    state_cookies_to_clear(headers)
        .iter()
        .map(|name| name.as_str().to_owned())
        .collect()
}

fn names(range: std::ops::Range<usize>) -> Vec<String> {
    range.map(state_name).collect()
}

#[test]
fn csrf49_nothing_is_cleared_below_seven_and_all_from_seven() {
    assert!(cleared(&[]).is_empty());
    for count in 0..=6 {
        assert!(cleared(&[&header_of(0..count)]).is_empty(), "count={count}");
    }
    let cap = MAX_CLEARED_STATE_COOKIES;
    for count in [MAX_STATE_COOKIES, cap.min(MAX_STATE_COOKIES + 1), cap] {
        assert_eq!(cleared(&[&header_of(0..count)]), names(0..count));
    }
}

#[test]
fn csrf49_duplicate_names_count_once() {
    let six = header_of(0..6);
    assert!(cleared(&[&six, &six, &header_of(3..4)]).is_empty());
    let seven = header_of(0..7);
    assert_eq!(cleared(&[&seven, &six]), names(0..7));
}

#[test]
fn csrf49_all_cookie_headers_are_read() {
    let (first, second) = (header_of(0..4), header_of(4..7));
    assert_eq!(cleared(&[&first, &second]), names(0..7));
    assert!(cleared(&[&first]).is_empty());
    assert!(cleared(&[&second]).is_empty());
}

#[test]
fn csrf49_only_the_exact_name_form_counts() {
    let others = [
        "__Host-fandhe-state-00000000006=v",
        "__Host-fandhe-state-0000000000066=v",
        "__Host-fandhe-state-00000000000.=v",
        "__Host-fandhe-state-00000000000%=v",
        "__Host-fandhe-state-00000 000006=v",
        "__Host-fandhe-state-000000000006 =v",
        "__HOST-FANDHE-STATE-000000000006=v",
        "__Host-fandhe-statf-000000000006=v",
        "__Host-fandhe-state000000000006=v",
        "__Host-reg-000000000006=v",
        "fandhe-state-000000000006=v",
        "x__Host-fandhe-state-000000000006=v",
        "__Host-fandhe-state-000000000006",
        "other=__Host-fandhe-state-000000000006=v",
    ];
    let six = header_of(0..6);
    for other in others {
        assert!(cleared(&[&six, other.as_bytes()]).is_empty(), "{other}");
    }
    // 7 個あるときも、形の違う名前は消去の対象に入らない。
    let joined = others.join("; ");
    let seven = header_of(0..7);
    assert_eq!(cleared(&[joined.as_bytes(), &seven]), names(0..7));
}

// CSRF-49: 値は見ない。壊れた値・空の値でも数え、区切りの空白の有無によらない。
#[test]
fn csrf49_the_value_does_not_matter_and_broken_headers_do_not_hide_cookies() {
    let mut header = b";;; =; =x;novalue;a=\xff\xfe;\xff=1;".to_vec();
    for i in 0..7 {
        let value: &[u8] = [&b""[..], b"\xff", b"a=b", b"\"q", b" ", b"\r\n", b"v"][i];
        header.extend_from_slice(b"\t");
        header.extend_from_slice(state_name(i).as_bytes());
        header.push(b'=');
        header.extend_from_slice(value);
        header.push(b';');
    }
    assert_eq!(cleared(&[b"", b";", &header]), names(0..7));
}

// CSRF-49: 名前の 12 文字は base64url なので、`-` と `_` も数える。
#[test]
fn csrf49_names_with_hyphen_and_underscore_count() {
    let five = header_of(0..5);
    let hyphen = "__Host-fandhe-state-abcde-fghijk";
    let underscore = "__Host-fandhe-state-abcde_fghijk";
    let extra = format!("{hyphen}=v; {underscore}=v");
    let mut want = names(0..5);
    want.extend([hyphen.to_owned(), underscore.to_owned()]);
    want.sort();
    assert_eq!(cleared(&[&five, extra.as_bytes()]), want);
}

// CSRF-49: 打ち切るのは形の合う名前の数で、要求の Cookie の組の数ではない。
#[test]
fn csrf49_unrelated_cookies_do_not_hide_state_cookies() {
    let unrelated: String = (0..100).map(|i| format!("other{i}=v; ")).collect();
    let header = [unrelated.as_bytes(), &header_of(0..7)].concat();
    assert_eq!(cleared(&[&header]), names(0..7));
}

// CSRF-49: 消去値に戻る名前は形の検査を通ったものだけで、区切りや改行は入らない。
#[test]
fn csrf49_a_presented_name_cannot_inject_into_set_cookie() {
    let hostile = [
        "__Host-fandhe-state-abc\r\nabcdefg=v",
        "__Host-fandhe-state-abcdefghij\r\n=v",
        "__Host-fandhe-state-abc\0abcdefgh=v",
        "__Host-fandhe-state-abc,abcdefgh=v",
        "__Host-fandhe-state-abc; Domain=x=v",
    ];
    let joined = hostile.join("; ");
    let seven = header_of(0..7);
    let got = state_cookies_to_clear(&[joined.as_bytes(), &seven]);
    assert_eq!(got.len(), 7);
    for name in &got {
        assert!(well_formed(name.as_str()));
        let header = StateSetCookieValue::clear(name, SameSite::default()).into_secret();
        let expected = format!(
            "{}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0",
            name.as_str()
        );
        assert!(header.expose() == expected, "unexpected clear value");
    }
}

// CSRF-49: 大きい要求ヘッダでも、返す数は頭打ちになる。
#[test]
fn csrf49_the_cleared_names_are_bounded() {
    let cap = MAX_CLEARED_STATE_COOKIES;
    assert_eq!(cleared(&[&header_of(0..cap)]), names(0..cap));
    assert_eq!(cleared(&[&header_of(0..10_000)]), names(0..cap));
    let repeated = header_of(0..7).repeat(1_000);
    assert_eq!(cleared(&[&repeated]), names(0..7));
    let noise = vec![b'a'; 1 << 20];
    assert!(cleared(&[&noise]).is_empty());
}

// CSRF-49: `SameSite` は 2 つで既定は Lax。発行値と消去値はどちらも指定した値になる。
#[test]
fn csrf49_same_site_reaches_issued_and_clear_values() {
    assert_eq!(SameSite::default(), SameSite::Lax);
    let name = StateCookieName::derive(&secret("s"), &FakeSha);
    let value = BrowserBindingValue::generate(&CountingRandom::default()).unwrap();
    for same_site in [SameSite::Lax, SameSite::Strict] {
        // 値が増えたら、ここで止まる。
        let word = match same_site {
            SameSite::Lax => "Lax",
            SameSite::Strict => "Strict",
        };
        let issued =
            StateSetCookieValue::issue(&name, &value, StateCookieMaxAge::default(), same_site)
                .into_secret();
        let expected = format!(
            "{}={}; Path=/; Secure; HttpOnly; SameSite={word}; Max-Age=600",
            name.as_str(),
            value.0.expose()
        );
        assert!(issued.expose() == expected, "{word}: issued value differs");
        let cleared = StateSetCookieValue::clear(&name, same_site).into_secret();
        let expected = format!(
            "{}=; Path=/; Secure; HttpOnly; SameSite={word}; Max-Age=0",
            name.as_str()
        );
        assert!(cleared.expose() == expected, "{word}: clear value differs");
    }
}

// CSRF-49: ブラウザの試験が読む対照表は、実際の発行値・消去値の属性と一致する。
#[test]
fn csrf49_set_cookie_table_matches_issued_and_clear_values() {
    let mut scalars = BTreeMap::new();
    let mut attributes = BTreeMap::new();
    for line in include_str!("set_cookie_cases.txt").lines() {
        if line.starts_with('#') {
            continue;
        }
        let (head, rest) = line.split_once(' ').expect("row");
        match head {
            "issue" | "clear" => {
                let (config, suffix) = rest.split_once(' ').expect("attribute row");
                assert!(
                    attributes.insert((head, config), suffix).is_none(),
                    "{line}"
                );
            }
            "prefix" | "tag_chars" | "value_chars" => {
                assert!(scalars.insert(head, rest).is_none(), "{line}");
            }
            _ => panic!("unknown row: {line}"),
        }
    }
    assert_eq!(attributes.len(), 4);
    let name = StateCookieName::derive(&secret("s"), &FakeSha);
    let value = BrowserBindingValue::generate(&CountingRandom::default()).unwrap();
    let tag = name
        .as_str()
        .strip_prefix(scalars["prefix"])
        .expect("prefix");
    assert_eq!(tag.len().to_string(), scalars["tag_chars"]);
    assert_eq!(value.0.expose().len().to_string(), scalars["value_chars"]);
    for (config, same_site) in [("Lax", SameSite::Lax), ("Strict", SameSite::Strict)] {
        let issued =
            StateSetCookieValue::issue(&name, &value, StateCookieMaxAge::default(), same_site)
                .into_secret();
        let expected = [
            name.as_str(),
            "=",
            value.0.expose(),
            attributes[&("issue", config)],
        ]
        .concat();
        assert!(
            issued.expose() == expected,
            "{config}: issued value differs"
        );
        let cleared = StateSetCookieValue::clear(&name, same_site).into_secret();
        let expected = [name.as_str(), "=", attributes[&("clear", config)]].concat();
        assert!(
            cleared.expose() == expected,
            "{config}: clear value differs"
        );
    }
}
