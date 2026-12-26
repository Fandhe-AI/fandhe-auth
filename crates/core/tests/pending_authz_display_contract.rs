//! 保留した認可要求の表示の判定の契約テスト（TASK-774 7/8・#5828）。
//! 根拠: UISF-5・UISF-2・SECR-23・DPOL-1。
//! 期待は試験側のリテラルの表で持ち、検査関数は本番の実装・別に書いた参照実装・規則を緩めた変異のどれにも掛ける。
//! 「代替実装」は試験の中の参照実装と読む（Claude の読み。決定ではない）。
//! `login_hint` の欄が無いこと（UISF-20）の型の固定は `pending_authz_display.rs`。
//!
//! 範囲外: 使い方の文書（docs/records/task-774.md）、組込み先が流す公開の契約の部品（作るかは人が決める）、描画と HTTP（組込み先）。
//! 限界: 〔仮想〕の確認で、UISF-5（検討中）を満たした根拠にも確定にもならない（ACPT-7）。人のレビュー（TASK-83）の代わりにならない。

use std::cell::Cell;

use fandhe_auth_core::db_contract::{
    AuthCodeClientId, AuthCodeRedirectUri, AuthCodeScope, HeldPendingAuthz, PendingAuthzNonce,
    PendingAuthzRequest, PendingAuthzState, PkceS256Challenge, Rejection, StoreError,
};
use fandhe_auth_core::pending_authz_display::{PendingAuthzDisplay, pending_authz_display};
use fandhe_auth_secret::SecretString;

const EXPIRES: i64 = 2_000;
const CLIENT: &[u8] = b"MARK-client";
const PLAIN_URI: &str = "https://rp.example/cb";
const UNSAFE_URI: &str = "https://rp.example/cb?a=1&b=<\"'>";
const ESCAPED_URI: &str = "https://rp.example/cb?a=1&amp;b=&lt;&quot;&#x27;&gt;";

type Found = Result<Option<HeldPendingAuthz>, StoreError>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Shown,
    Invalid,
    Unavailable,
}

/// 判定の結果の試験側の射影。無効でも中身を持てる形にして、中身を運ぶ変異を書けるようにする。
struct Observed {
    kind: Kind,
    client: Option<Vec<u8>>,
    texts: Vec<SecretString>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reason {
    Kind,
    Client,
    Texts,
    Unstable,
}

#[derive(Clone, Copy)]
enum Input {
    Held(&'static str),
    Missing,
    Fail(StoreError),
}

/// SECR-23: 秘密値の型に入れる値は固定せず、実行時に組み立てる。
fn runtime_secret() -> SecretString {
    use std::hash::{BuildHasher, Hasher};
    let tag = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    SecretString::new(format!("MARK-{tag:x}"))
}

fn found(input: Input) -> Found {
    let uri = match input {
        Input::Held(uri) => uri,
        Input::Missing => return Ok(None),
        Input::Fail(error) => return Err(error),
    };
    let request = PendingAuthzRequest::new(
        AuthCodeClientId::new(CLIENT.to_vec()).expect("client"),
        AuthCodeRedirectUri::new(uri.to_owned()).expect("redirect uri"),
        PkceS256Challenge::new(&[0; 32]).expect("pkce"),
        AuthCodeScope::new(["MARK-scope".to_owned()]).expect("scope"),
        PendingAuthzNonce::new(runtime_secret()),
        PendingAuthzState::new(runtime_secret()),
        None,
        None,
    );
    Ok(Some(
        HeldPendingAuthz::new(request, 1_000, EXPIRES).expect("held"),
    ))
}

/// ケース名・入力・時刻・期待の種別と `redirect_uri` の表示。
fn cases() -> Vec<(&'static str, Input, i64, Kind, Option<&'static str>)> {
    use Kind::{Invalid, Shown, Unavailable};
    let held = Input::Held(PLAIN_URI);
    let rejected = |r| Input::Fail(StoreError::Rejected(r));
    let before = EXPIRES - 1;
    let mut all = vec![
        ("just before expiry", held, before, Shown, Some(PLAIN_URI)),
        (
            "unsafe redirect uri",
            Input::Held(UNSAFE_URI),
            before,
            Shown,
            Some(ESCAPED_URI),
        ),
        ("at expiry", held, EXPIRES, Invalid, None),
        ("after expiry", held, EXPIRES + 1, Invalid, None),
        ("far future", held, i64::MAX, Invalid, None),
        ("missing", Input::Missing, before, Invalid, None),
        (
            "retryable",
            Input::Fail(StoreError::Retryable),
            before,
            Unavailable,
            None,
        ),
        (
            "unknown",
            Input::Fail(StoreError::Unknown),
            before,
            Unavailable,
            None,
        ),
    ];
    for (name, r) in [
        ("already registered", Rejection::AlreadyRegistered),
        ("already consumed", Rejection::AlreadyConsumed),
        ("expired", Rejection::Expired),
        ("reused", Rejection::Reused),
        ("capacity reached", Rejection::CapacityReached),
        ("already linked", Rejection::AlreadyLinked),
        ("last login method", Rejection::LastLoginMethod),
        ("collision", Rejection::Collision),
        ("actor not accepted", Rejection::ActorNotAccepted),
    ] {
        all.push((name, rejected(r), before, Invalid, None));
    }
    all
}

fn same(a: &Observed, b: &Observed) -> bool {
    // SECR-10: 比較のために中身を生の `String` へ写さない。
    a.kind == b.kind
        && a.client == b.client
        && a.texts
            .iter()
            .map(SecretString::expose)
            .eq(b.texts.iter().map(SecretString::expose))
}

/// 違反した（ケース名, 理由）。文字列の並びは完全一致で見るため、`nonce`・`state`・scope が混ざると違反になる。
fn violations(f: impl Fn(Found, i64) -> Observed) -> Vec<(&'static str, Reason)> {
    let mut out = Vec::new();
    for (name, input, now, kind, text) in cases() {
        let first = f(found(input), now);
        // DPOL-1: 同じ入力は同じ結果。
        let second = f(found(input), now);
        if first.kind != kind {
            out.push((name, Reason::Kind));
        }
        if first.client.as_deref() != (kind == Kind::Shown).then_some(CLIENT) {
            out.push((name, Reason::Client));
        }
        let texts: Vec<&str> = first.texts.iter().map(|t| t.expose()).collect();
        if texts != text.into_iter().collect::<Vec<_>>() {
            out.push((name, Reason::Texts));
        }
        // 呼ぶごとに変わる `nonce`・`state` を出す実装も、ここで違反になる。
        if !same(&first, &second) {
            out.push((name, Reason::Unstable));
        }
    }
    out
}

fn without_contents(kind: Kind) -> Observed {
    Observed {
        kind,
        client: None,
        texts: Vec::new(),
    }
}

// 別に書いた参照実装。本番の判定もエスケープも呼ばない。
fn escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

fn reference(found: Found, now_ms: i64) -> Observed {
    match found {
        Ok(Some(held)) if now_ms < held.expires_at_ms() => Observed {
            kind: Kind::Shown,
            client: Some(held.request().client().as_bytes().to_vec()),
            texts: vec![SecretString::new(escape(
                held.request().redirect_uri().as_str(),
            ))],
        },
        Ok(_) | Err(StoreError::Rejected(_)) => without_contents(Kind::Invalid),
        Err(_) => without_contents(Kind::Unavailable),
    }
}

fn core_impl(found: Found, now_ms: i64) -> Observed {
    match pending_authz_display(found, now_ms) {
        PendingAuthzDisplay::Shown(view) => Observed {
            kind: Kind::Shown,
            client: Some(view.client().as_bytes().to_vec()),
            texts: vec![SecretString::new(
                view.redirect_uri_html().as_str().to_owned(),
            )],
        },
        PendingAuthzDisplay::Invalid => without_contents(Kind::Invalid),
        PendingAuthzDisplay::Unavailable => without_contents(Kind::Unavailable),
        _ => panic!("unknown display"),
    }
}

/// 有効な結果にだけ、保留の値を 1 つ足す変異。
fn leaks(pick: fn(&HeldPendingAuthz) -> SecretString) -> impl Fn(Found, i64) -> Observed {
    move |found, now_ms| {
        let extra = match &found {
            Ok(Some(held)) => Some(pick(held)),
            _ => None,
        };
        let mut out = reference(found, now_ms);
        if out.kind == Kind::Shown {
            out.texts.extend(extra);
        }
        out
    }
}

fn assert_detects(label: &str, f: impl Fn(Found, i64) -> Observed, expected: &[(&str, Reason)]) {
    let found = violations(f);
    for case in expected {
        assert!(found.contains(case), "{label}: {case:?}");
    }
}

#[test]
fn contract_holds_for_core_impl() {
    assert!(cases().len() >= 16);
    assert_eq!(violations(core_impl), []);
}

#[test]
fn contract_holds_for_reference_impl() {
    assert_eq!(violations(reference), []);
}

#[test]
fn loosened_expiry_is_detected() {
    assert_detects(
        "ignores expiry",
        |f, _| reference(f, i64::MIN),
        &[("at expiry", Reason::Kind), ("after expiry", Reason::Texts)],
    );
    assert_detects(
        "inclusive boundary",
        |f, now| reference(f, if now == EXPIRES { now - 1 } else { now }),
        &[("at expiry", Reason::Kind)],
    );
}

#[test]
fn contents_on_an_invalid_result_are_detected() {
    assert_detects(
        "invalid with redirect uri",
        |f, now| {
            let uri = match &f {
                Ok(Some(held)) => Some(escape(held.request().redirect_uri().as_str())),
                _ => None,
            };
            let mut out = reference(f, now);
            if out.kind == Kind::Invalid {
                out.texts.extend(uri.map(SecretString::new));
            }
            out
        },
        &[("at expiry", Reason::Texts)],
    );
    assert_detects(
        "invalid with client",
        |f, now| {
            let client = match &f {
                Ok(Some(held)) => Some(held.request().client().as_bytes().to_vec()),
                _ => None,
            };
            let mut out = reference(f, now);
            if out.kind == Kind::Invalid {
                out.client = client;
            }
            out
        },
        &[("at expiry", Reason::Client)],
    );
}

#[test]
fn misread_store_results_are_detected() {
    assert_detects(
        "retryable as invalid",
        |f, now| match f {
            Err(StoreError::Retryable) => without_contents(Kind::Invalid),
            other => reference(other, now),
        },
        &[("retryable", Reason::Kind)],
    );
    assert_detects(
        "unknown as invalid",
        |f, now| match f {
            Err(StoreError::Unknown) => without_contents(Kind::Invalid),
            other => reference(other, now),
        },
        &[("unknown", Reason::Kind)],
    );
    assert_detects(
        "rejection as unavailable",
        |f, now| match f {
            Err(StoreError::Rejected(_)) => without_contents(Kind::Unavailable),
            other => reference(other, now),
        },
        &[
            ("already consumed", Reason::Kind),
            ("expired", Reason::Kind),
        ],
    );
    assert_detects(
        "missing as unavailable",
        |f, now| match f {
            Ok(None) => without_contents(Kind::Unavailable),
            other => reference(other, now),
        },
        &[("missing", Reason::Kind)],
    );
}

#[test]
fn wrong_contents_of_a_valid_result_are_detected() {
    assert_detects(
        "no escaping",
        |f, now| {
            let raw = match &f {
                Ok(Some(held)) => Some(held.request().redirect_uri().as_str().to_owned()),
                _ => None,
            };
            let mut out = reference(f, now);
            if out.kind == Kind::Shown {
                out.texts = raw.map(SecretString::new).into_iter().collect();
            }
            out
        },
        &[("unsafe redirect uri", Reason::Texts)],
    );
    let shown = [("just before expiry", Reason::Texts)];
    assert_detects(
        "leaks nonce",
        leaks(|h| SecretString::new(h.request().nonce().expect("nonce").expose())),
        &shown,
    );
    assert_detects(
        "leaks state",
        leaks(|h| SecretString::new(h.request().state().expect("state").expose())),
        &shown,
    );
    assert_detects(
        "leaks scope",
        leaks(|h| SecretString::new(h.request().scope().iter().collect::<String>())),
        &shown,
    );
    // 強すぎる側。
    assert_detects(
        "rejects a valid request",
        |f, _| reference(f, i64::MAX),
        &[("just before expiry", Reason::Kind)],
    );
}

#[test]
fn unstable_implementation_is_detected() {
    let flip = Cell::new(false);
    assert_detects(
        "alternates",
        |f, now| {
            flip.set(!flip.get());
            reference(f, if flip.get() { now } else { i64::MAX })
        },
        &[("just before expiry", Reason::Unstable)],
    );
}
