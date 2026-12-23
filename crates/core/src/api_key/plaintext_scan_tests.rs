//! 平文の 7 形の走査の試験（TASK-766 9/10）。完全な鍵の形の固定の文字列は書かず、実行時に発行する。
//! 根拠: AMTH-16・AMTH-17・AUDB-77・AUDB-6・SECR-23。失敗の文言は形と面の名前だけを出す。

use std::collections::BTreeSet;

use fandhe_auth_secret::SecretString;

use super::expiry_tests::expiry;
use super::format_tests::Recording;
use super::memory_store::MemoryApiKeyStore;
use super::plaintext_scan::{ALL, Finding, Form, ScanBlind, Surface, needles, scan};
use super::scope_tests::granted;
use super::store::*;
use super::store_contract_tests::run;
use super::verify::verify_api_key;
use super::*;
use crate::db_contract::PrincipalId;
use crate::ports::fixed::FixedRng;

fn prefix() -> ApiKeyPrefix {
    ApiKeyPrefix::new("tstkey").unwrap()
}

fn plain_of(seed: u64) -> SecretString {
    let mut k = issue(&prefix(), &FixedRng::new(seed), &Recording::new()).unwrap();
    k.take_plaintext().unwrap()
}

fn forms(found: &[Finding]) -> BTreeSet<Form> {
    found.iter().map(|f| f.form).collect()
}

fn synthetic(text: &str) -> Vec<Vec<u8>> {
    vec![format!("xx{text}yy").into_bytes()]
}

#[test]
fn needles_cover_seven_forms_in_order() {
    let n = needles(&plain_of(1)).unwrap();
    assert_eq!(n.len(), 7);
    assert!(n.iter().map(|x| x.form).eq(ALL));
}

/// 陽性対照: 形ごとに埋めた面でその形（と、その針を含む形）だけを検知し、埋めない面は 0 件（AUDB-6）。
#[test]
fn each_form_is_detected_alone_and_clean_surface_is_clean() {
    let n = needles(&plain_of(1)).unwrap();
    let other = needles(&plain_of(2)).unwrap();
    for target in &n {
        let hay = synthetic(target.text.expose());
        let found = forms(&scan(Surface::Synthetic, &hay, &n));
        let want: BTreeSet<Form> = n
            .iter()
            .filter(|x| target.text.expose().contains(x.text.expose()))
            .map(|x| x.form)
            .collect();
        assert!(found.contains(&target.form), "{:?}", target.form);
        assert_eq!(found, want, "{:?}", target.form);
        // 別の値の同じ形だけを含む面は検知しない。
        let o = other.iter().find(|x| x.form == target.form).unwrap();
        let hay = synthetic(o.text.expose());
        assert!(
            scan(Surface::Synthetic, &hay, &n).is_empty(),
            "{:?}",
            target.form
        );
    }
    let all: Vec<Vec<u8>> = n.iter().flat_map(|x| synthetic(x.text.expose())).collect();
    assert_eq!(forms(&scan(Surface::Synthetic, &all, &n)).len(), 7);
    assert!(scan(Surface::Synthetic, &synthetic("nothing"), &n).is_empty());
    assert!(scan(Surface::Synthetic, &[], &n).is_empty());
}

#[test]
fn unusable_input_is_blind_not_clean() {
    for bad in [
        "nounderscore",
        "tstkey_short_xx",
        "tstkey_!!!!!!!!!!!!!!!!!!!!!!_xx",
    ] {
        assert_eq!(needles(&SecretString::new(bad)).err(), Some(ScanBlind));
    }
}

#[test]
fn needle_debug_shows_form_only() {
    let n = needles(&plain_of(1)).unwrap();
    for x in &n {
        let d = format!("{x:?}");
        assert!(!d.contains(x.text.expose()));
        assert!(d.contains(&format!("{:?}", x.form)));
    }
}

struct Collected {
    surfaces: Vec<(Surface, Vec<Vec<u8>>)>,
    plains: Vec<SecretString>,
}

fn dbg<T: std::fmt::Debug + ?Sized>(x: &T) -> Vec<u8> {
    format!("{x:?}").into_bytes()
}

fn disp<T: std::fmt::Display + ?Sized>(x: &T) -> Vec<u8> {
    format!("{x}").into_bytes()
}

/// 発行から失効までを流し、平文が現れうる面を集める。
fn collect() -> Collected {
    let sha = Recording::new();
    let store = MemoryApiKeyStore::new();
    let who = PrincipalId::new(vec![1]).unwrap();
    let mut debug = Vec::new();
    let mut display = Vec::new();
    let mut fields = Vec::new();
    let mut plains = Vec::new();
    let mut presented: Vec<SecretString> = Vec::new();
    let mut keys = Vec::new();
    for i in 1..=3u8 {
        let mut k = issue(&prefix(), &FixedRng::new(u64::from(i)), &sha).unwrap();
        debug.push(dbg(&k));
        let plain = k.take_plaintext().unwrap();
        assert!(k.take_plaintext().is_none());
        debug.push(dbg(&k));
        debug.push(dbg(k.hash()));
        let parsed = ApiKeyValue::parse(plain.expose(), &prefix(), &sha).unwrap();
        debug.push(dbg(&parsed));
        let new = NewApiKey::new(
            &k,
            ApiKeyId::from_bytes([i; 16]),
            granted(who.clone(), ApiKeyScope::new(["read".to_owned()]).unwrap()),
            ApiKeyName::new("ci").unwrap(),
            expiry(0, 10_000),
        );
        debug.push(dbg(&new));
        let rec = new.into_recorded();
        debug.extend(rec.records().map(dbg));
        run(store.issue_api_key(rec)).unwrap();
        presented.push(SecretString::new(plain.expose().to_owned()));
        keys.push(k);
        plains.push(plain);
    }
    let found = run(store.lookup_api_key(keys[0].hash(), 1)).unwrap();
    debug.push(dbg(&found));
    for s in run(store.list_api_keys(&who)).unwrap() {
        debug.push(dbg(&s));
        let mut f = s.name().as_str().as_bytes().to_vec();
        f.extend(s.scope().items().iter().flat_map(|x| x.bytes()));
        f.extend(s.id().as_bytes());
        f.extend(s.expires_at_ms().to_le_bytes());
        f.extend(s.last_used_at_ms().unwrap_or(0).to_le_bytes());
        fields.push(f);
    }
    run(store.record_api_key_use(&ApiKeyId::from_bytes([1; 16]), 5)).unwrap();
    let revoke = ApiKeyRevocation::new(who.clone(), ApiKeyId::from_bytes([2; 16]), 6);
    debug.push(dbg(&revoke));
    let rec = revoke.into_recorded();
    debug.extend(rec.records().map(dbg));
    run(store.revoke_api_key(rec)).unwrap();
    // 提示値: 受理・失効・チェックサム不一致・形の誤り・未知。
    let bad_sum = {
        let mut t = presented[0].expose().to_owned();
        let last = if t.ends_with('A') { 'B' } else { 'A' };
        t.pop();
        t.push(last);
        SecretString::new(t)
    };
    let unknown = plain_of(99);
    let mut cases: Vec<SecretString> = presented
        .iter()
        .map(|p| SecretString::new(p.expose().to_owned()))
        .collect();
    cases.push(SecretString::new(bad_sum.expose().to_owned()));
    cases.push(SecretString::new({
        let t = presented[0].expose();
        t[..t.len() - 1].to_owned()
    }));
    cases.push(SecretString::new(unknown.expose().to_owned()));
    for raw in &cases {
        match run(verify_api_key(&store, raw.expose(), &prefix(), &sha, 7)) {
            Ok(r) => debug.push(dbg(&r)),
            Err(e) => {
                debug.push(dbg(&e));
                display.push(disp(&e));
                let r = e.fold();
                debug.push(dbg(&r));
                display.push(disp(&r));
            }
        }
    }
    for e in [
        ApiKeyValue::parse(bad_sum.expose(), &prefix(), &sha).err(),
        ApiKeyValue::parse("x", &prefix(), &sha).err(),
    ]
    .into_iter()
    .flatten()
    {
        debug.push(dbg(&e));
        display.push(disp(&e));
    }
    plains.push(bad_sum);
    plains.push(unknown);
    Collected {
        surfaces: vec![
            (Surface::StoreDump, store.dump_rows()),
            (Surface::Debug, debug),
            (Surface::Display, display),
            (Surface::ListFields, fields),
        ],
        plains,
    }
}

/// 発行の戻り値の 1 回だけが平文の出口で、他の面には 7 形のどれも出ない（AMTH-16・AMTH-17）。
#[test]
fn amth16_amth17_no_surface_shows_plaintext_in_any_form() {
    let c = collect();
    assert_eq!(c.plains.len(), 5);
    // 陽性対照: 何も見えない走査・ハッシュも見つけられない走査を合格にしない。
    for (s, hay) in &c.surfaces {
        assert!(
            !hay.is_empty() && hay.iter().any(|h| !h.is_empty()),
            "{s:?}"
        );
    }
    let dump = &c.surfaces[0].1;
    assert!(dump.iter().any(|d| d.len() == 32));
    for p in &c.plains {
        let n = needles(p).unwrap();
        for (s, hay) in &c.surfaces {
            let found = scan(*s, hay, &n);
            assert!(found.is_empty(), "{found:?}");
        }
    }
}

/// 出力の面に各形の平文が混ざる変異を検知する。
#[test]
fn amth16_output_mutants_are_detected_in_all_forms() {
    let c = collect();
    let n = needles(&c.plains[0]).unwrap();
    let mut mutants = 0;
    for target in &n {
        for (s, hay) in &c.surfaces {
            let mut leaked = hay.clone();
            leaked.push(format!("v={}", target.text.expose()).into_bytes());
            let found = scan(*s, &leaked, &n);
            assert!(
                forms(&found).contains(&target.form),
                "{s:?} {:?}",
                target.form
            );
            mutants += 1;
        }
    }
    assert_eq!(mutants, 7 * 4);
}
