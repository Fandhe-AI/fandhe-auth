//! Plugin が状態を持たないことの試験（TASK-737 の 3/6・#5417。参照: `PLG-21`）。
//!
//! 読み方: 契約の形（trait）は未決のため、模擬 Plugin は固有メソッドだけを持つ。
//! 同じインスタンスで 2 つの接続の流れを交互に流して結果が変わらないことと、
//! `plugin-*` crate のソースに可変状態・ファイル・DB の語が無いことを確かめる。
//!
//! 状態を持つ変異の検知は `plugin_stateless/mutations.rs`（4/6・#5418）。
//!
//! 限界: 模擬の合格は照合の仕組みが動くことの確認で、実物の Plugin の証拠ではない（未検証）。
//! 走査は語の照合で、ブロックコメント・マクロ生成・外部 crate 内の状態は見えない。
//! 例外の表 `ALLOWED` にあるファイルと語の組は数えないため、その中で増えた状態も見えない。
//! 100 回は `PLG-21` の操作の回数で、要件の値ではない。〔モック〕の合格を確定の根拠にしない（`ACPT-7`）。
//! 人のセキュリティレビュー（`TASK-83`）の代わりにならない。

use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundMethod, OutboundRequest, OutboundResponse,
};
use fandhe_auth_secret::SecretString;

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// 試験用の入力 1 件分（1 接続の 1 回の流れ）。
struct Flow {
    conn: &'static str,
    issuer: String,
    url: String,
    client_secret: SecretString,
    nonce: SecretString,
    code: SecretString,
}

fn flow(conn: &'static str) -> Flow {
    Flow {
        conn,
        issuer: format!("https://{conn}.idp.test"),
        url: format!("https://{conn}.idp.test/token"),
        client_secret: SecretString::new(format!("cs-{conn}-{}", conn.len() * 7)),
        nonce: SecretString::new(format!("nonce-{conn}-{}", conn.len() * 3)),
        code: SecretString::new(format!("code-{conn}-{}", conn.len() * 5)),
    }
}

/// 宛先の URL から接続を決め、その接続の秘密と code が載るときだけ応答する。状態を持たない。
struct FakeIdp {
    flows: Vec<Flow>,
}

impl OutboundHttp for FakeIdp {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        let f = self
            .flows
            .iter()
            .find(|f| f.url == req.url())
            .ok_or(OutboundError::Denied)?;
        let body = req.body().ok_or(OutboundError::Denied)?.expose();
        let secret_ok = req
            .headers()
            .iter()
            .any(|(n, v)| n == "x-client-secret" && v.expose() == f.client_secret.expose());
        if !secret_ok || !body.contains(f.code.expose()) {
            return Err(OutboundError::Denied);
        }
        let reply = format!("{}|{}", f.issuer, f.nonce.expose());
        Ok(OutboundResponse::new(200, vec![], SecretString::new(reply)))
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Fail {
    Transport,
    Issuer,
    Nonce,
}

#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    conn: &'static str,
    issuer: String,
}

/// 欄を持たない模擬 Plugin。結果は引数だけで決まる。
struct MockPlugin;

impl MockPlugin {
    fn begin(&self, f: &Flow) -> String {
        format!("{}?conn={}", f.issuer, f.conn)
    }

    fn complete(
        &self,
        f: &Flow,
        expect_issuer: &str,
        expect_nonce: &SecretString,
        http: &impl OutboundHttp,
    ) -> Result<Outcome, Fail> {
        let req = OutboundRequest::new(OutboundMethod::Post, f.url.clone())
            .with_header("x-client-secret", f.client_secret.clone())
            .with_body(SecretString::new(format!("code={}", f.code.expose())));
        let res = block_on(http.send(req)).map_err(|_| Fail::Transport)?;
        let (iss, nonce) = res.body().expose().split_once('|').ok_or(Fail::Transport)?;
        if iss != expect_issuer {
            return Err(Fail::Issuer);
        }
        if nonce != expect_nonce.expose() {
            return Err(Fail::Nonce);
        }
        Ok(Outcome {
            conn: f.conn,
            issuer: iss.to_owned(),
        })
    }

    fn run(&self, f: &Flow, http: &impl OutboundHttp) -> Result<Outcome, Fail> {
        self.complete(f, &f.issuer, &f.nonce, http)
    }
}

/// 同じ `plugin` で `cases` を順に `rounds` 回流し、期待と違った回数を返す（PLG-21）。
/// 失敗の文言には件数だけを出し、出力（秘密を含みうる）は出さない。
fn count_mismatches<P, I, O: PartialEq>(
    plugin: &P,
    cases: &[(I, O)],
    rounds: usize,
    call: impl Fn(&P, &I) -> O,
) -> usize {
    let mut n = 0;
    for _ in 0..rounds {
        for (input, expected) in cases {
            if call(plugin, input) != *expected {
                n += 1;
            }
        }
    }
    n
}

fn idp() -> FakeIdp {
    FakeIdp {
        flows: vec![flow("alpha"), flow("bravo")],
    }
}

fn expected(conn: &'static str) -> Result<Outcome, Fail> {
    Ok(Outcome {
        conn,
        issuer: format!("https://{conn}.idp.test"),
    })
}

#[test]
fn plg_21_connections_differ() {
    let (a, b) = (flow("alpha"), flow("bravo"));
    assert_ne!(a.issuer, b.issuer);
    assert!(a.client_secret.expose() != b.client_secret.expose());
    assert_ne!(expected("alpha"), expected("bravo"));
    // A の流れに B の秘密を渡しても成功しない。
    let mixed = Flow {
        client_secret: b.client_secret.clone(),
        ..flow("alpha")
    };
    assert_eq!(MockPlugin.run(&mixed, &idp()), Err(Fail::Transport));
}

#[test]
fn plg_21_same_input_gives_same_result() {
    let (p, http) = (MockPlugin, idp());
    for c in ["alpha", "bravo"] {
        let f = flow(c);
        assert_eq!(p.begin(&f), p.begin(&f));
        assert_eq!(p.run(&f, &http), p.run(&f, &http));
        assert_eq!(p.run(&f, &http), expected(c));
    }
}

#[test]
fn plg_21_alternating_connections_do_not_mix() {
    let http = idp();
    let (a, b) = (flow("alpha"), flow("bravo"));
    let cases_ab = [
        ((&a, 0u8), expected("alpha")),
        ((&b, 0u8), expected("bravo")),
    ];
    let cases_ba = [
        ((&b, 0u8), expected("bravo")),
        ((&a, 0u8), expected("alpha")),
    ];
    for cases in [&cases_ab, &cases_ba] {
        let n = count_mismatches(&MockPlugin, cases, 100, |p, (f, _)| p.run(f, &http));
        assert_eq!(n, 0, "run の不一致が {n} 件");
    }
    let begins = [
        ((&a, 0u8), MockPlugin.begin(&a)),
        ((&b, 0u8), MockPlugin.begin(&b)),
    ];
    let n = count_mismatches(&MockPlugin, &begins, 100, |p, (f, _)| p.begin(f));
    assert_eq!(n, 0, "begin の不一致が {n} 件");
}

#[test]
fn plg_21_used_instance_matches_fresh_instance() {
    let http = idp();
    let (a, b) = (flow("alpha"), flow("bravo"));
    let used = MockPlugin;
    for _ in 0..100 {
        let _ = used.run(&a, &http);
        let _ = used.run(&b, &http);
    }
    let fresh = MockPlugin;
    for f in [&a, &b] {
        assert_eq!(used.run(f, &http), fresh.run(f, &http));
        assert_eq!(used.begin(f), fresh.begin(f));
    }
}

#[test]
fn plg_21_failure_leaves_no_state() {
    let http = idp();
    let (a, b) = (flow("alpha"), flow("bravo"));
    let wrong_nonce = SecretString::new("wrong-nonce");
    let p = MockPlugin;
    for _ in 0..100 {
        assert_eq!(
            p.complete(&a, &a.issuer, &wrong_nonce, &http),
            Err(Fail::Nonce)
        );
        assert_eq!(p.run(&a, &http), expected("alpha"));
        assert_eq!(
            p.complete(&b, "https://other.idp.test", &b.nonce, &http),
            Err(Fail::Issuer)
        );
        assert_eq!(p.run(&b, &http), expected("bravo"));
    }
}

#[test]
fn plg_21_count_mismatches_detects_stateful_plugin() {
    // 照合の関数が空振りしないことの陽性対照（変異による確認は `mutations.rs`）。
    let calls = std::cell::Cell::new(0u32);
    let cases = [(1u32, 1u32), (2, 2)];
    // 呼び出しの回数が結果に混ざる（状態を持つ）模擬は、2 回目以降で不一致になる。
    let n = count_mismatches(&(), &cases, 3, |_, i| {
        calls.set(calls.get() + 1);
        *i + u32::from(calls.get() > 2)
    });
    assert!(n >= 1);
}

#[test]
fn plg_21_stateful_mock_is_detected_and_stateless_is_not() {
    // 状態を持つ版と持たない版の 2 形で比べる（PLG-21。結果の根拠: 持つ版だけが不一致になる）。
    let http = idp();
    let a = flow("alpha");
    let want = expected("alpha");
    let cases = [(&a, want)];
    let calls = std::cell::Cell::new(0u32);
    // 呼び出しの回数が結果に残る版: 2 回目以降は結果が変わる。
    let stateful = |p: &MockPlugin, f: &&Flow| {
        calls.set(calls.get() + 1);
        if calls.get() > 1 {
            Err(Fail::Nonce)
        } else {
            p.run(f, &http)
        }
    };
    assert!(count_mismatches(&MockPlugin, &cases, 5, stateful) >= 1);
    let stateless = |p: &MockPlugin, f: &&Flow| p.run(f, &http);
    assert_eq!(count_mismatches(&MockPlugin, &cases, 5, stateless), 0);
}

// ---- ソースの走査 ----

const STATE_WORDS: [&str; 17] = [
    "thread_local",
    "lazy_static",
    "once_cell",
    "Cell",
    "RefCell",
    "UnsafeCell",
    "OnceCell",
    "OnceLock",
    "LazyCell",
    "LazyLock",
    "Once",
    "mpsc",
    "Mutex",
    "RwLock",
    "fs",
    "File",
    "OpenOptions",
];
const DB_WORDS: [&str; 6] = [
    "db_contract",
    "sqlx",
    "tokio_postgres",
    "postgres",
    "diesel",
    "rusqlite",
];

/// 走査の例外（`crates/` からの相対パス, 語）。どちらも完全一致で、ワイルドカードは持たない。
/// 根拠は Issue #5715 の 2026-12-24 の利用者の決定（JWKS の保持に使う型）。
/// 期限の日付は置かず、対象のファイル・部品を足すとき、移すか消すとき、もとの仕様の行が変わるときに伺う（issuecomment-8018409772）。
/// 代償: このファイルの中で同じ型の余計な状態が増えても、この検査では見つけられない。
const ALLOWED: [(&str, &str); 4] = [
    ("plugin-oidc/src/jwks/cache.rs", "Mutex"),
    ("plugin-oidc/src/jwks/cache.rs", "AtomicU64"),
    ("plugin-oidc/src/jwks/cache/tests.rs", "Mutex"),
    ("plugin-oidc/src/jwks/cache/tests.rs", "AtomicU64"),
];

/// `rel`（`crates/` からの相対パス）のソースにある、例外を除いた禁止の語。
/// 例外のファイルでは `static`（寿命の `'static` を除く）も数え、プロセス全体の状態を許さない。
fn violations(rel: &str, src: &str) -> Vec<(String, usize)> {
    let mut hits = scan(src);
    hits.retain(|(w, _)| !ALLOWED.iter().any(|(p, a)| *p == rel && *a == w.as_str()));
    if ALLOWED.iter().any(|(p, _)| *p == rel) {
        // `static mut` は `scan` が数えた分と重なってもよい（0 件かだけを見る）。
        let statics = words(src)
            .into_iter()
            .filter(|(w, _, lifetime)| w == "static" && !*lifetime);
        hits.extend(statics.map(|(w, line, _)| (w, line)));
    }
    hits
}

fn crates_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates ディレクトリが無い")
}

/// `crates/` からの相対パス（区切りは `/`）。
fn relative(file: &Path) -> String {
    let rel = file.strip_prefix(crates_dir()).expect("crates の外のパス");
    let parts: Vec<_> = rel.iter().map(|c| c.to_string_lossy()).collect();
    parts.join("/")
}

/// 識別子の列（語, 行番号, 直前が `'` か）。行頭が `//` の行は読み飛ばす。行をまたいで並べる。
fn words(src: &str) -> Vec<(String, usize, bool)> {
    let mut out = Vec::new();
    for (i, line) in src.lines().enumerate() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        let mut cur = String::new();
        let mut prev = ' ';
        let mut lifetime = false;
        for c in line.chars().chain(std::iter::once(' ')) {
            if c.is_alphanumeric() || c == '_' {
                if cur.is_empty() {
                    lifetime = prev == '\'';
                }
                cur.push(c);
            } else if !cur.is_empty() {
                out.push((std::mem::take(&mut cur), i + 1, lifetime));
            }
            prev = c;
        }
    }
    out
}

/// 禁止の語の出現（語, 行番号）。`static mut` は改行をまたいでも数え、`'static` の寿命は数えない。
fn scan(src: &str) -> Vec<(String, usize)> {
    let ws = words(src);
    let mut hits = Vec::new();
    for (k, (w, line, lifetime)) in ws.iter().enumerate() {
        let w = w.as_str();
        let bad = STATE_WORDS.contains(&w)
            || DB_WORDS.contains(&w)
            || (w.starts_with("Atomic") && w.len() > 6)
            || (w == "static" && !*lifetime && ws.get(k + 1).is_some_and(|(n, _, _)| n == "mut"));
        if bad {
            hits.push((w.to_owned(), *line));
        }
    }
    hits
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let rd = fs::read_dir(dir).unwrap_or_else(|_| panic!("{} を読めない", dir.display()));
    for e in rd {
        let p = e.expect("読めない項目").path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn plg_21_scan_detects_each_forbidden_word() {
    for w in STATE_WORDS.iter().chain(DB_WORDS.iter()) {
        assert!(!scan(&format!("use x::{w};")).is_empty(), "{w} を数えない");
    }
    assert!(!scan("static mut N: u32 = 0;").is_empty());
    // 同じ行に `'static` があっても、改行をまたいでも見落とさない。
    assert!(!scan("static mut S: &'static str = \"\";").is_empty());
    assert!(!scan("static\n    mut N: u32 = 0;").is_empty());
    assert!(!scan("static\nmut N: u32 = 0;").is_empty());
    assert!(!scan("use std::sync::atomic::AtomicU64;").is_empty());
    // 陰性対照。
    assert!(scan("static N: u32 = 0;\nfn f(x: &'static str) {}").is_empty());
    assert!(scan("fn f(x: &'static mut u32) {}").is_empty());
    assert!(scan("// Mutex と File の説明\nlet x = 1;").is_empty());
}

/// `crates/plugin-*` のディレクトリと、その `src` の `*.rs`。0 件の空振りでは失敗する。
fn plugin_crates() -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut crates: Vec<PathBuf> = fs::read_dir(crates_dir())
        .expect("crates を読めない")
        .map(|e| e.expect("読めない項目").path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("plugin-"))
        })
        .collect();
    crates.sort();
    let mut files = Vec::new();
    for c in &crates {
        rs_files(&c.join("src"), &mut files);
    }
    // 対象 crate・ファイルが 0 件の空振りで通さない（PLG-21）。
    assert!(
        !crates.is_empty() && !files.is_empty(),
        "plugin-* crate {} 件・*.rs {} 件",
        crates.len(),
        files.len()
    );
    (crates, files)
}

#[test]
fn plg_21_plugin_sources_have_no_persistent_state() {
    let (_, files) = plugin_crates();
    let mut found = Vec::new();
    for f in &files {
        let src = fs::read_to_string(f).unwrap_or_else(|_| panic!("{} を読めない", f.display()));
        for (w, line) in violations(&relative(f), &src) {
            found.push(format!("{}:{line} {w}", f.display()));
        }
    }
    assert!(
        found.is_empty(),
        "状態を持つ語が {} 件: {found:?}",
        found.len()
    );
}

#[test]
fn plg_21_state_exception_is_limited_to_path_and_word() {
    const CACHE: &str = "plugin-oidc/src/jwks/cache.rs";
    const TESTS: &str = "plugin-oidc/src/jwks/cache/tests.rs";
    // 例外を増やすときは、この期待も直す必要がある。
    let pairs = [
        (CACHE, "Mutex"),
        (CACHE, "AtomicU64"),
        (TESTS, "Mutex"),
        (TESTS, "AtomicU64"),
    ];
    assert_eq!(ALLOWED, pairs);
    let allowed_src = "use std::sync::Mutex;\nuse core::sync::atomic::AtomicU64;";
    for rel in [CACHE, TESTS] {
        assert_eq!(violations(rel, allowed_src), [], "{rel}");
    }
    // 別のファイルへは広がらない。
    for rel in [
        "plugin-oidc/src/lib.rs",
        "plugin-oidc/src/jwks.rs",
        "plugin-oidc/src/cache.rs",
        "plugin-oidc/src/jwks/cache/more.rs",
        "plugin-oidc/src/jwks/cache.rs.rs",
        "plugin-other/src/jwks/cache.rs",
        "x/plugin-oidc/src/jwks/cache.rs",
    ] {
        assert_eq!(violations(rel, allowed_src).len(), 2, "{rel}");
    }
    // 例外のファイルでも、ほかの語は数える。
    let others = STATE_WORDS
        .iter()
        .chain(DB_WORDS.iter())
        .filter(|w| **w != "Mutex")
        .chain(["AtomicU32", "AtomicBool", "AtomicUsize"].iter());
    for w in others {
        let src = format!("use x::{w};");
        assert_eq!(violations(CACHE, &src).len(), 1, "{w}");
    }
    for rel in [CACHE, TESTS] {
        for src in [
            "static N: Mutex<u32> = Mutex::new(0);",
            "pub(crate) static\n    N: AtomicU64 = AtomicU64::new(0);",
            "static mut N: u32 = 0;",
        ] {
            assert!(!violations(rel, src).is_empty(), "{rel}: {src}");
        }
        assert_eq!(violations(rel, "fn f(x: &'static str) {}"), [], "{rel}");
    }
}

#[test]
fn plg_21_state_exception_is_still_used() {
    // 使われなくなった例外（ファイルの移動・削除を含む）は残さない。
    for (rel, word) in ALLOWED {
        let src = fs::read_to_string(crates_dir().join(rel))
            .unwrap_or_else(|_| panic!("{rel} を読めない"));
        assert!(
            scan(&src).iter().any(|(w, _)| w == word),
            "{rel} の例外 {word} は使われていない"
        );
    }
}

#[path = "plugin_stateless/mutations.rs"]
mod mutations;

#[path = "plugin_stateless/network.rs"]
mod network;
