//! 接続の秘密がログと試験の記録に出ないことの試験（`TASK-722` 6/8。`HOST-4`・`HOST-5`・`HOST-6`）。
//!
//! 根拠: `SECR-11`〜`SECR-14`・`SECR-17`・`SECR-18`・`SECR-23`・`SECR-26`・`AAUD-30`・`AAUD-31`・`THRT-25`。
//! core はログを持たない（`DPOL-1`）ので、組込み先が戻り値をそのまま書くログを [`HostLog`] で模す〔モック〕。
//! 走査は `secrecy_scan` の 1 つだけを使う。値は実行時に作り、漏れる形はこの試験 module の中だけで作る（`DPOL-30`）。
//! 限界: `tracing`・`log` の経路、実環境のログ・ダンプは見ない。
//! 合格は `HOST-4`・`HOST-5`・`SECR-23` を満たした（確定した）ことを意味しない（`ACPT-7`・`CG-2`）。

use std::collections::HashMap;
use std::fmt::Debug;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

use fandhe_auth_secret::SecretString;

use super::ConnectionId;
use super::connection_secrets::fetch_connection_secrets;
use super::connection_secrets_rotation_tests::assert_secret;
use super::connection_secrets_tests::{A, B, Behave, Rig, Secrets, failures};
use super::connection_status_tests::conn;
use super::flow_store_tests::run;
use super::secrecy_scan::{
    Finding, Form, Kind, Registry, assert_clean, assert_value_independent, dumps, error_surface,
    get, registry, scan, value_independent,
};
use crate::secret_provider::fake::{ALL_FAILURES, FakeSecretProvider, Injected};
use crate::secret_provider::{ConnectionSecrets, SecretProvider};

/// 組込み先が戻り値をそのまま書くログの代役。
#[derive(Default)]
struct HostLog {
    lines: Vec<String>,
}

impl HostLog {
    fn result(&mut self, op: &str, value: &impl Debug) {
        self.lines
            .extend(dumps(value).map(|text| format!("{op} {text}")));
    }

    fn error(&mut self, op: &str, e: &impl std::error::Error) {
        self.lines.extend(
            error_surface(e)
                .into_iter()
                .map(|text| format!("{op} {text}")),
        );
    }
}

// 接続 A・B と回転後の秘密。登録簿の値なら出れば検出されるので、別の種類の値を借りる。
const SECRET_A: Kind = Kind::ClientSecret;
const SECRET_B: Kind = Kind::Code;
const ROTATED_A: Kind = Kind::Verifier;

fn fake(reg: &Registry) -> FakeSecretProvider {
    FakeSecretProvider::new([
        (conn(A), get(reg, SECRET_A).clone()),
        (conn(B), get(reg, SECRET_B).clone()),
    ])
}

fn fake_secrets(reg: &Registry, behave: Behave) -> Secrets {
    Secrets::with_values(
        behave,
        get(reg, SECRET_A).clone(),
        get(reg, SECRET_B).clone(),
    )
}

/// 経路の印。全て出ていなければ走査は空振りしている。
const OPS: [&str; 10] = [
    "begin-ok",
    "complete-ok",
    "fetch-rejected",
    "begin-rejected",
    "complete-rejected",
    "secret-error",
    "rotation-ok",
    "rotation-rejected",
    "requests",
    "injected",
];

/// 秘密が通る流れの戻り値を全て書いたログ。出力は `reg` の値だけで変わりうる。
fn flow_lines(reg: &Registry) -> Vec<String> {
    let mut log = HostLog::default();

    let secrets = fake(reg);
    for connection in [A, B] {
        let rig = Rig::new();
        let begun = rig.start(connection, &secrets);
        log.result("begin-ok", &begun);
        let Ok(out) = begun else {
            panic!("begin failed");
        };
        let done = rig.complete(&out, connection, &secrets);
        assert!(done.is_ok(), "completion failed");
        log.result("complete-ok", &done);
    }

    for (behave, _) in failures() {
        let secrets = fake_secrets(reg, behave);
        let fetched = run(fetch_connection_secrets(&secrets, &conn(A)));
        assert!(fetched.is_err(), "fetch passed");
        log.result("fetch-rejected", &fetched);
        let Err(e) = Rig::new().start(A, &secrets) else {
            panic!("begin passed");
        };
        log.error("begin-rejected", &e);
        let rig = Rig::new();
        let out = rig.stored(A);
        let Err(e) = rig.complete(&out, A, &secrets) else {
            panic!("completion passed");
        };
        log.error("complete-rejected", &e);
    }

    for failure in ALL_FAILURES {
        let secrets = fake(reg);
        secrets.set_outcome(&conn(A), failure);
        let Err(e) = run(secrets.connection_secrets(&conn(A))) else {
            panic!("provider passed");
        };
        log.error("secret-error", &e);
        log.result("injected", &failure);
    }

    let rig = Rig::new();
    let secrets = fake(reg);
    let (Ok(first), Ok(pending)) = (rig.start(A, &secrets), rig.start(A, &secrets)) else {
        panic!("begin failed");
    };
    secrets.replace_secret(&conn(A), get(reg, ROTATED_A).clone());
    let done = rig.complete(&first, A, &secrets);
    assert!(done.is_ok(), "completion failed after rotation");
    log.result("rotation-ok", &done);
    secrets.set_outcome(&conn(A), ALL_FAILURES[0]);
    let Err(e) = rig.complete(&pending, A, &secrets) else {
        panic!("completion passed");
    };
    log.error("rotation-rejected", &e);
    let Err(e) = rig.start(A, &secrets) else {
        panic!("begin passed");
    };
    log.error("rotation-rejected", &e);
    log.result("requests", &secrets.requests());

    log.lines
}

// HOST-5・SECR-23・AAUD-30: ログに値が出ず、値・長さにも依らない。
#[test]
fn host5_secr23_host_log_of_secret_flows_is_clean() {
    let reg = registry();
    let lines = flow_lines(&reg);
    for op in OPS {
        let mark = format!("{op} ");
        assert!(lines.iter().any(|l| l.starts_with(&mark)), "no line: {op}");
    }
    assert_clean("host-log", &lines, &reg);
    assert_value_independent("host-log", flow_lines);
}

fn container(reg: &Registry) -> ConnectionSecrets {
    ConnectionSecrets::new(conn(A), get(reg, SECRET_A).clone())
}

// HOST-4・SECR-13・SECR-14・SECR-18: 入れ物に入れても、100 回の試行で 0 件。
#[test]
fn host4_secr18_container_output_is_clean_over_100_trials() {
    #[derive(Debug)]
    struct Holder {
        _inner: ConnectionSecrets,
    }
    for _ in 0..100 {
        let reg = registry();
        let mut log = HostLog::default();
        log.result("plain", &container(&reg));
        log.result("option", &Some(container(&reg)));
        log.result("vec", &vec![container(&reg)]);
        log.result("tuple", &(container(&reg), 1));
        log.result("map", &HashMap::from([(1, container(&reg))]));
        log.result(
            "struct",
            &Holder {
                _inner: container(&reg),
            },
        );
        assert_clean("container", &log.lines, &reg);
    }
}

macro_rules! assert_not_impl {
    ($t:ty: $($bound:tt)+) => {
        const _: fn() = || {
            trait AmbiguousIfImpl<A> {
                fn some_item() {}
            }
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            impl<T: ?Sized + $($bound)+> AmbiguousIfImpl<u8> for T {}
            let _ = <$t as AmbiguousIfImpl<_>>::some_item;
        };
    };
}

// SECR-12・SECR-17: 表示と直列化の口を持たない。
assert_not_impl!(ConnectionSecrets: std::fmt::Display);
assert_not_impl!(ConnectionSecrets: serde::Serialize);

/// `f` の panic の文言。panic しなければ失敗にする。
fn panic_text(f: impl FnOnce()) -> String {
    let Err(payload) = catch_unwind(AssertUnwindSafe(f)) else {
        panic!("expected a panic");
    };
    match payload.downcast::<String>() {
        Ok(text) => *text,
        Err(payload) => match payload.downcast::<&str>() {
            Ok(text) => (*text).to_owned(),
            Err(_) => panic!("panic payload is not text"),
        },
    }
}

// SECR-23・SECR-26: 秘密を扱う試験が落ちたときの文言にも値が出ない。
#[test]
fn secr26_failure_messages_of_secret_tests_are_clean() {
    let reg = registry();
    let secrets = fake(&reg);
    let unknown: ConnectionId = conn("unregistered");
    let texts = [
        panic_text(|| secrets.set_outcome(&unknown, Injected::Provide)),
        panic_text(|| secrets.replace_secret(&unknown, get(&reg, ROTATED_A).clone())),
        panic_text(|| {
            let _ = run(fetch_connection_secrets(&secrets, &conn(A))).unwrap_err();
        }),
        panic_text(|| {
            let _ = run(fetch_connection_secrets(&secrets, &unknown)).unwrap();
        }),
        panic_text(|| assert_secret(&container(&reg), get(&reg, ROTATED_A))),
        // 走査が落ちるときの文言は件数と形だけ。
        panic_text(|| {
            let leaked = get(&reg, SECRET_A).expose().to_owned();
            assert_clean("planted", &[leaked], &reg);
        }),
    ];
    assert!(texts.iter().all(|t| !t.is_empty()), "empty panic text");
    assert_clean("failure-messages", &texts, &reg);
}

/// 値を印字するマクロ。
const PRINTING: [&str; 13] = [
    "assert_eq!",
    "assert_ne!",
    "debug_assert_eq!",
    "debug_assert_ne!",
    "print!",
    "println!",
    "eprint!",
    "eprintln!",
    "dbg!",
    "panic!",
    "unreachable!",
    "todo!",
    "unimplemented!",
];

/// 先頭の括弧から対応する閉じ括弧までの部分。閉じなければ `None`。文字列と文字の中の括弧は数えない。
fn delimited(code: &str) -> Option<&str> {
    let bytes = code.as_bytes();
    let (mut depth, mut i) = (0usize, 0);
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(&code[..=i]);
                }
            }
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'\'' if bytes.get(i + 2) == Some(&b'\'') => i += 2,
            _ => {}
        }
        i += 1;
    }
    None
}

/// `PRINTING` の引数に `.expose()` が入る箇所の件数。括弧が閉じなければ `None`。
fn printed_exposures(src: &str) -> Option<usize> {
    let code = src
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut found = 0;
    for name in PRINTING {
        for (at, _) in code.match_indices(name) {
            let before = code[..at].chars().next_back();
            if before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                continue;
            }
            let args = delimited(code[at + name.len()..].trim_start())?;
            found += usize::from(args.contains(".expose()"));
        }
    }
    Some(found)
}

// SECR-26: 秘密を扱う試験と本番部が、取り出した値を印字するマクロへ渡していない（字句の検査）。
// 限界: `assert!` の文言の引数と、変数に移した後の印字は見えない。この file は見本を持つので対象外。
#[test]
fn secr26_tests_do_not_print_exposed_values() {
    let sources = [
        include_str!("../secret_provider.rs"),
        include_str!("../secret_provider/fake.rs"),
        include_str!("../secret_provider/contract_tests.rs"),
        include_str!("connection_secrets.rs"),
        include_str!("connection_secrets_tests.rs"),
        include_str!("connection_secrets_rotation_tests.rs"),
    ];
    for (i, src) in sources.into_iter().enumerate() {
        assert!(src.contains(".expose()"), "file {i}: nothing to check");
        assert!(
            printed_exposures(src) == Some(0),
            "file {i}: exposed value reaches a printing macro, or unbalanced"
        );
    }
    let planted = "assert_eq!(\n    s.expose(),\n    \")\",\n);";
    assert!(printed_exposures(planted) == Some(1), "planted not counted");
    assert!(
        printed_exposures("panic!(\"x\"").is_none(),
        "unbalanced passed"
    );
}

/// `ConnectionSecrets` の欄の並びを組で写し、秘密の型だけを差し替える（型を宣言しない）。
fn swapped_lines<T: Debug>(client_secret: T) -> Vec<String> {
    let mut log = HostLog::default();
    log.result("swapped", &(conn(A), client_secret));
    log.lines
}

fn has(findings: &[Finding], form: Form) -> bool {
    findings
        .iter()
        .any(|f| f.kind == Some(SECRET_A) && f.form == form)
}

// AAUD-31: 秘密値の型を生の型に差し替えた変異を検知する。
#[test]
fn aaud31_swapping_the_secret_type_is_detected() {
    let reg = registry();
    let value: &SecretString = get(&reg, SECRET_A);
    assert_clean("secret-typed", &swapped_lines(value.clone()), &reg);
    let text = scan(&swapped_lines(value.expose().to_owned()), &reg);
    assert!(has(&text, Form::Raw), "String swap not detected");
    let bytes = scan(&swapped_lines(value.expose().as_bytes().to_vec()), &reg);
    assert!(has(&bytes, Form::Decimal), "byte swap not detected");
}

// AAUD-31: 値を運ぶ誤りは `Display` と `Debug` の両方で検知する。
#[test]
fn aaud31_error_carrying_the_secret_is_detected() {
    let reg = registry();
    let mut log = HostLog::default();
    log.error(
        "leaky",
        &std::io::Error::other(get(&reg, SECRET_A).expose().to_owned()),
    );
    let findings = scan(&log.lines, &reg);
    for surface in [0, 1] {
        assert!(
            findings.iter().any(|f| f.surface == surface),
            "surface {surface} not detected"
        );
    }
}

// AAUD-31: 生の値を含む失敗の文言を検知する。`resume_unwind` は hook を呼ばず、値は出力に書かれない。
#[test]
fn aaud31_leaky_failure_message_is_detected() {
    let reg = registry();
    let leaky = swapped_lines(get(&reg, SECRET_A).expose().to_owned()).concat();
    let text = panic_text(|| resume_unwind(Box::new(leaky)));
    assert!(has(&scan(&[text], &reg), Form::Raw), "leak not detected");
}

// SECR-11: 走査の形で拾えない先頭の数文字・長さは、値を替えた比較で検知する。
#[test]
fn secr11_partial_and_length_leaks_are_detected_in_host_log() {
    fn line(value: &impl Debug) -> Vec<String> {
        let mut log = HostLog::default();
        log.result("leaky", value);
        log.lines
    }
    assert!(
        !value_independent(|r| line(&&get(r, SECRET_A).expose()[..4])),
        "prefix leak not detected"
    );
    assert!(
        !value_independent(|r| line(&get(r, SECRET_A).expose().len())),
        "length leak not detected"
    );
    assert!(value_independent(|_| line(&"fixed")), "fixed line rejected");
}
