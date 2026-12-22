//! CSRF の Gate の検査を外す口が無いことの走査（`TASK-523` の 8/8・#614。参照: `CSRF-7`・`DPOL-30`〜`DPOL-32`・`D-2026-10-30-1`・`D-2026-12-03-20`・`D-2026-12-19-4`・`D-2026-12-19-12`）。
//!
//! 読み方: Gate の木（core の `csrf_gate.rs`・`csrf_gate/`・backend の暫定の枠）と本番 6 crate の `src/`（コメントを除く）、
//! core・backend の `Cargo.toml`・`build.rs` を規則 K1〜K5 で数え、0 件で合格とする。K1 feature・K2 cfg・K3 環境変数と外部の入力・
//! K4 実行時の設定（欄・列挙子・シグネチャ・大域の状態の固定）・K5 受付は `#[cfg(test)]` の側だけにあり `decide` を通ること。
//! 除外のパスと許可 origin は `CSRF-20`・`CSRF-1` が認める設定で、検査を外す口ではない（数えない。ほかの設定が増えないことは K4 が固定する）。
//! 外す口（許可リスト・環境変数・引数）は置かない。構造が読めない・番兵が欠けるときは合格にせず失敗にする。
//!
//! 限界: 発見的な文字列の走査で、マクロが作るコード・依存の内部・語の表に無い名前は見えない。0 件は「対象が無い」ことを表すだけ。
//! 登録箇所が 1 つであること・本番の経路から Gate なしの受付へ届かないことは `#610` と組込み先に残る。Gate なしの構成で攻撃が通る
//! 検出力の対照は `TASK-526`・`TASK-524`（この段は Gate なしの受付を作らない。対照が流れることは `control.rs` の K6）。
//! `scripts/check-test-paths.sh`（`TASK-676`）は本番 crate 全体の汎用の走査で、この試験は
//! Gate に絞った構造の固定を足す。規則 ID・語の表は提案で人の確認待ち。〔仮想〕の確認で `CSRF-7` を確定にせず
//! （`ACPT-7`）、`TASK-83` の代わりにならない。出力は規則 ID と相対パス:行だけ。

mod control;
mod lexer;
mod self_tests;

use lexer::{
    Ident, all_attrs, attrs_before, compact, idents, line_of, mask, match_close, vis_start,
};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

const PROD_CRATES: [&str; 6] = [
    "core",
    "secret",
    "db-tests",
    "client",
    "plugin-oidc",
    "backend",
];
const MANIFEST_CRATES: [&str; 2] = ["core", "backend"];
const GATE: &str = "crates/core/src/csrf_gate.rs";
const GATE_DIR: &str = "crates/core/src/csrf_gate/";
const GATE_INTERIM: &str = "crates/backend/src/interim/csrf_gate.rs";
const RECEIVER: &str = "crates/core/src/csrf_gate/test_receiver.rs";
const LIB: &str = "crates/core/src/lib.rs";
const CORE_MANIFEST: &str = "crates/core/Cargo.toml";

/// 検査を外す語（`coding-rust.md` の V の語）。
const V_WORDS: [&str; 9] = [
    "disable",
    "skip_",
    "bypass",
    "no_csrf",
    "insecure",
    "allow_all",
    "without_gate",
    "no_gate",
    "unchecked",
];
const FEATURE_WORDS: [&str; 5] = ["csrf", "gate", "origin", "fetch", "same_site"];
const SOCKET_WORDS: [&str; 7] = [
    "TcpListener",
    "UnixListener",
    "UdpSocket",
    "hyper",
    "axum",
    "actix",
    "tiny_http",
];
const GLOBAL_WORDS: [&str; 9] = [
    "static",
    "Cell",
    "RefCell",
    "Mutex",
    "RwLock",
    "OnceLock",
    "LazyLock",
    "OnceCell",
    "thread_local",
];

#[derive(Debug, PartialEq, Eq)]
pub struct Violation {
    pub rule: &'static str,
    pub path: String,
    pub line: usize,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}:{}", self.rule, self.path, self.line)
    }
}

/// 走査の入力。`src` は本番 crate の `src/` の全 `.rs`、`manifests` は core・backend の `Cargo.toml` と `build.rs`。
pub struct Tree {
    pub src: Vec<(String, String)>,
    pub manifests: Vec<(String, String)>,
}

impl Tree {
    fn get(&self, path: &str) -> Result<&str, String> {
        self.src
            .iter()
            .chain(self.manifests.iter())
            .find(|(p, _)| p == path)
            .map(|(_, b)| b.as_str())
            .ok_or_else(|| format!("sentinel missing: {path}"))
    }
}

fn is_gate_file(p: &str) -> bool {
    p == GATE || p == GATE_INTERIM || p.starts_with(GATE_DIR)
}

fn v(rule: &'static str, path: &str, code: &str, off: usize) -> Violation {
    Violation {
        rule,
        path: path.to_owned(),
        line: line_of(code, off),
    }
}

fn has_v_word(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    V_WORDS.iter().any(|w| low.contains(w))
}

/// 波括弧の中身の範囲。`def` は定義の語頭の位置。
fn block_range(code: &str, def: usize) -> Result<(usize, usize), String> {
    let open = code[def..].find('{').map(|k| def + k).ok_or("no block")?;
    let close = match_close(code, open).ok_or("unbalanced block")?;
    Ok((open + 1, close))
}

/// `kw NAME` の形の定義の語頭の位置（全て）。
fn defs(ids: &[Ident], kw: &str, name: &str) -> Vec<usize> {
    ids.windows(2)
        .filter(|w| w[0].text == kw && w[1].text == name)
        .map(|w| w[0].start)
        .collect()
}

fn split_top(body: &str) -> Vec<String> {
    let (mut out, mut cur, mut depth, mut prev) = (Vec::new(), String::new(), 0i32, ' ');
    for c in body.chars() {
        match c {
            '(' | '[' | '{' | '<' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            '>' if prev != '-' => depth -= 1,
            ',' if depth <= 0 => {
                out.push(std::mem::take(&mut cur));
                prev = c;
                continue;
            }
            _ => {}
        }
        cur.push(c);
        prev = c;
    }
    out.push(cur);
    out
}

fn strip_attrs(item: &str) -> String {
    let mut s = item.trim().to_owned();
    while s.starts_with('#') {
        let Some(open) = s.find('[') else { break };
        let Some(close) = match_close(&s, open) else {
            break;
        };
        s = s[close + 1..].trim().to_owned();
    }
    for pre in ["pub(crate)", "pub(super)", "pub"] {
        if let Some(r) = s.strip_prefix(pre)
            && (r.starts_with(char::is_whitespace) || pre != "pub")
        {
            s = r.trim().to_owned();
            break;
        }
    }
    compact(&s)
}

fn items(code: &str, def: usize) -> Result<Vec<String>, String> {
    let (a, b) = block_range(code, def)?;
    let mut v: Vec<String> = split_top(&code[a..b])
        .iter()
        .map(|s| strip_attrs(s))
        .filter(|s| !s.is_empty())
        .collect();
    v.sort();
    Ok(v)
}

fn sorted(xs: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = xs.iter().map(|s| compact(s)).collect();
    v.sort();
    v
}

/// 型の定義の中身が期待どおりか。定義が無ければ `Err`（合格にしない）。
fn fixed_items(
    code: &str,
    ids: &[Ident],
    kw: &str,
    name: &str,
    want: &[&str],
) -> Result<bool, String> {
    let d = defs(ids, kw, name);
    let [def] = d[..] else {
        return Err(format!("{kw} {name}: {} definitions", d.len()));
    };
    Ok(items(code, def)? == sorted(want))
}

pub fn scan(tree: &Tree) -> Result<Vec<Violation>, String> {
    let mut out = Vec::new();
    let gate_src = tree.get(GATE)?;
    for s in [GATE_INTERIM, RECEIVER, LIB, CORE_MANIFEST] {
        tree.get(s)?;
    }
    if tree.src.len() < PROD_CRATES.len() {
        return Err("too few source files".into());
    }
    let gate_files: Vec<_> = tree.src.iter().filter(|(p, _)| is_gate_file(p)).collect();

    // K1・K2・K3: Gate の木の全体。
    for (p, body) in &gate_files {
        let code = mask(body, true);
        let ids = idents(&code);
        for id in &ids {
            let next = code[id.end..].trim_start();
            let call = next.starts_with('!');
            let path = next.starts_with("::");
            let rule = match id.text.as_str() {
                "feature" => Some("K1"),
                "cfg" if call => Some("K2"),
                "cfg_attr" => Some("K2"),
                "env" if path || call => Some("K3"),
                "option_env" | "include" | "include_str" | "include_bytes" if call => Some("K3"),
                "var_os" => Some("K3"),
                "fs" | "File" if path => Some("K3"),
                _ => None,
            };
            if let Some(r) = rule {
                out.push(v(r, p, &code, id.start));
            }
        }
        for (off, a) in all_attrs(&code) {
            if a.starts_with("cfg(") && (a != "cfg(test)" || p == GATE_INTERIM) {
                out.push(v("K2", p, &code, off));
            }
            if a.starts_with("path=") || a.starts_with("path(") {
                out.push(v("K3", p, &code, off));
            }
        }
    }

    // K1・K2: `lib.rs` の `mod csrf_gate;` の属性。
    let lib = mask(tree.get(LIB)?, true);
    let lib_ids = idents(&lib);
    let d = defs(&lib_ids, "mod", "csrf_gate");
    let [lib_mod] = d[..] else {
        return Err("lib.rs: mod csrf_gate not found once".into());
    };
    for a in attrs_before(&lib, vis_start(&lib, lib_mod).unwrap_or(lib_mod)).0 {
        if a.contains("feature") {
            out.push(v("K1", LIB, &lib, lib_mod));
        }
        // `cfg_attr(not(test),LINT(..))` の単一の lint 属性だけ。lint の閉じ括弧が末尾の直前でなければ別属性が併記されている。
        let lint_only = ["expect(", "allow(", "warn(", "deny("].iter().any(|l| {
            a.strip_prefix("cfg_attr(not(test),")
                .and_then(|r| r.strip_suffix(')'))
                .is_some_and(|inner| {
                    inner.starts_with(l) && match_close(inner, l.len() - 1) == Some(inner.len() - 1)
                })
        });
        if a.starts_with("cfg(") || (a.starts_with("cfg_attr(") && !lint_only) {
            out.push(v("K2", LIB, &lib, lib_mod));
        }
        if a.starts_with("path=") || a.starts_with("path(") {
            out.push(v("K3", LIB, &lib, lib_mod));
        }
    }

    // K1・K2: manifest と build.rs。
    for (p, body) in &tree.manifests {
        if p.ends_with("build.rs") {
            for w in ["rustc-cfg", "rustc-check-cfg", "rustc-env"] {
                if let Some(off) = mask(body, false).find(w) {
                    out.push(v("K2", p, body, off));
                }
            }
            continue;
        }
        let mut in_features = false;
        for (n, line) in body.lines().enumerate() {
            let t = line.trim();
            if t.starts_with('[') {
                in_features = t
                    .split('#')
                    .next()
                    .is_some_and(|h| h.trim() == "[features]");
            } else if in_features
                && !t.starts_with('#')
                && let Some((name, _)) = t.split_once('=')
            {
                let name = name
                    .trim()
                    .trim_matches('"')
                    .replace('-', "_")
                    .to_ascii_lowercase();
                if has_v_word(&name) || FEATURE_WORDS.iter().any(|w| name.contains(w)) {
                    out.push(Violation {
                        rule: "K1",
                        path: p.clone(),
                        line: n + 1,
                    });
                }
            }
        }
    }

    // K5(a): `csrf_gate.rs` の `mod` の宣言は `#[cfg(test)] mod NAME;` だけ。宣言の範囲を除いたものが本番の部分。
    let gate = mask(gate_src, true);
    let gate_ids = idents(&gate);
    let mut prod = gate.clone().into_bytes();
    let mut declared: Vec<String> = Vec::new();
    let mut test_mod_attrs: Vec<usize> = Vec::new();
    for (k, id) in gate_ids.iter().enumerate().filter(|(_, i)| i.text == "mod") {
        let Some(name) = gate_ids.get(k + 1) else {
            return Err("dangling mod".into());
        };
        let after = gate[name.end..].trim_start();
        let (attrs, first) = attrs_before(&gate, vis_start(&gate, id.start).unwrap_or(id.start));
        let ok = vis_start(&gate, id.start).is_none()
            && after.starts_with(';')
            && attrs == ["cfg(test)"];
        if !ok {
            out.push(v("K5", GATE, &gate, id.start));
            continue;
        }
        declared.push(name.text.clone());
        test_mod_attrs.push(first);
        let end = name.end + gate[name.end..].find(';').unwrap_or(0) + 1;
        for b in &mut prod[first..end] {
            if *b != b'\n' {
                *b = b' ';
            }
        }
    }
    // K2: `#[cfg(test)]` は `mod NAME;` の直前だけ。本番の関数・式に付く試験時だけの分岐は検査を外す口になる（DPOL-30・CSRF-7）。
    for (off, a) in all_attrs(&gate) {
        if a == "cfg(test)" && !test_mod_attrs.contains(&off) {
            out.push(v("K2", GATE, &gate, off));
        }
    }
    let prod = String::from_utf8(prod).expect("ASCII の空白への置き換え");
    for (p, _) in &gate_files {
        if let Some(rest) = p.strip_prefix(GATE_DIR) {
            let top = rest.split('/').next().unwrap_or("").trim_end_matches(".rs");
            if !declared.iter().any(|d| d == top) {
                out.push(Violation {
                    rule: "K5",
                    path: p.clone(),
                    line: 1,
                });
            }
        }
    }

    // K4: 構造の固定。
    let prod_ids = idents(&prod);
    let shapes: [(&str, &str, &[&str]); 3] = [
        (
            "struct",
            "CsrfGatePolicy",
            &[
                "allowed_origins: Vec<String>",
                "excluded_paths: Vec<String>",
            ],
        ),
        (
            "struct",
            "CsrfGateRequest",
            &[
                "method: &'a str",
                "path: &'a str",
                "sec_fetch_site: Option<&'a str>",
                "origin: Option<&'a str>",
                "sec_fetch_mode: Option<&'a str>",
                "sec_fetch_dest: Option<&'a str>",
            ],
        ),
        (
            "enum",
            "CsrfGateDecision",
            &["Allow", "NotChecked", "Reject"],
        ),
    ];
    for (kw, name, want) in shapes {
        if !fixed_items(&prod, &prod_ids, kw, name, want)? {
            let at = defs(&prod_ids, kw, name)[0];
            out.push(v("K4", GATE, &prod, at));
        }
    }
    let sig_at = prod_ids
        .windows(2)
        .find(|w| w[0].text == "fn" && w[1].text == "decide")
        .map(|w| w[0].start);
    let sig_at = sig_at.ok_or("fn decide not found")?;
    let sig = compact(&prod[sig_at..prod[sig_at..].find('{').map_or(prod.len(), |k| sig_at + k)]);
    if sig
        != compact(
            "fn decide(policy: &CsrfGatePolicy, request: &CsrfGateRequest<'_>) -> CsrfGateDecision",
        )
    {
        out.push(v("K4", GATE, &prod, sig_at));
    }
    for imp in defs(&prod_ids, "impl", "CsrfGatePolicy") {
        let (a, b) = block_range(&prod, imp)?;
        let fns: Vec<_> = idents(&prod[a..b])
            .windows(2)
            .filter(|w| w[0].text == "fn")
            .map(|w| w[1].text.clone())
            .collect();
        if fns != ["new"] {
            out.push(v("K4", GATE, &prod, imp));
        }
    }
    for w in prod_ids.windows(2) {
        if w[1].text == "CsrfGatePolicy" && w[0].text == "for" {
            out.push(v("K4", GATE, &prod, w[1].start));
        }
    }
    let policy_def = defs(&prod_ids, "struct", "CsrfGatePolicy");
    if let Some(&at) = policy_def.first()
        && attrs_before(&prod, vis_start(&prod, at).unwrap_or(at))
            .0
            .iter()
            .any(|a| a.contains("Default") || a.contains("Deserialize"))
    {
        out.push(v("K4", GATE, &prod, at));
    }
    for id in &prod_ids {
        let quoted = prod[..id.start].ends_with('\'');
        if (GLOBAL_WORDS.contains(&id.text.as_str()) && !quoted)
            || id.text.starts_with("Atomic")
            || has_v_word(&id.text)
        {
            out.push(v("K4", GATE, &prod, id.start));
        }
    }
    let rc = mask(tree.get(RECEIVER)?, true);
    for id in idents(&rc).iter().filter(|i| has_v_word(&i.text)) {
        out.push(v("K4", RECEIVER, &rc, id.start));
    }

    // K5(b)(c): 本番 crate の側に受付が無く、試験専用の受付の名前は Gate の木の外に出ない。
    for (p, body) in &tree.src {
        let code = mask(body, true);
        for id in idents(&code) {
            if SOCKET_WORDS.contains(&id.text.as_str()) {
                out.push(v("K5", p, &code, id.start));
            }
            if matches!(id.text.as_str(), "TestReceiver" | "test_receiver") && !is_gate_file(p) {
                out.push(v("K5", p, &code, id.start));
            }
        }
    }
    for id in prod_ids
        .iter()
        .filter(|i| matches!(i.text.as_str(), "TestReceiver" | "test_receiver"))
    {
        out.push(v("K5", GATE, &prod, id.start));
    }

    // K5(d): 番兵。`handle` は経路のハンドラより前に `decide` をちょうど 1 回呼ぶ。
    let rids = idents(&rc);
    let h = rids
        .windows(2)
        .find(|w| w[0].text == "fn" && w[1].text == "handle")
        .map(|w| w[0].start);
    let h = h.ok_or("fn handle not found")?;
    let (a, b) = block_range(&rc, h)?;
    let calls: Vec<usize> = rids
        .iter()
        .filter(|i| {
            i.start >= a
                && i.start < b
                && i.text == "decide"
                && rc[i.end..].trim_start().starts_with('(')
        })
        .map(|i| i.start)
        .collect();
    let handler = rids
        .iter()
        .find(|i| i.start >= a && i.start < b && i.text == "handler")
        .map(|i| i.start);
    // CSRF-7: 判定の結果を捨てる形・拒否処理を条件で無効にする形を許さない。`decide` は `handle` 直下の文
    // `if let Some(X) = decide(..).rejection_status() { return ..X..; }`（else なし・条件の足し込みなし）で受ける。
    let ws = |s: &str| {
        s.chars()
            .filter(|ch| !ch.is_whitespace())
            .collect::<String>()
    };
    let rejects_before_handler = |c: usize, hd: usize| -> bool {
        let pre = ws(&rc[a..c]);
        let Some(p) = pre.rfind("ifletSome(") else {
            return false;
        };
        let Some(x) = pre[p + 10..].strip_suffix(")=") else {
            return false;
        };
        let ident_ok = !x.is_empty() && x.chars().all(|ch| ch.is_alphanumeric() || ch == '_');
        let before = &pre[..p];
        let top_level = rc[a..c].matches('{').count() == rc[a..c].matches('}').count();
        if !ident_ok || !top_level || !(before.is_empty() || before.ends_with([';', '}'])) {
            return false;
        }
        let Some(rs) = rids
            .iter()
            .find(|i| i.start > c && i.start < hd && i.text == "rejection_status")
        else {
            return false;
        };
        let call = ws(&rc[c..rs.start]);
        if !call.starts_with("decide(")
            || !call.ends_with(").")
            || call.contains(['{', ';', '|'])
            || call.contains("&&")
        {
            return false;
        }
        if !ws(&rc[rs.end..hd]).starts_with("(){") {
            return false;
        }
        let Some(open) = rc[rs.end..].find('{').map(|k| rs.end + k) else {
            return false;
        };
        let Some(close) = match_close(&rc, open) else {
            return false;
        };
        let body = &rc[open + 1..close];
        let bids = idents(body);
        const BAD: [&str; 8] = [
            "if", "match", "while", "loop", "for", "else", "false", "let",
        ];
        let ok = bids.first().is_some_and(|i| i.text == "return")
            && bids.iter().any(|i| i.text == x)
            && !bids.iter().any(|i| BAD.contains(&i.text.as_str()))
            && !body.contains("&&")
            && !body.contains("||")
            && body.trim_end().ends_with(';')
            && body.matches(';').count() == 1;
        ok && close < hd && !rc[close + 1..].trim_start().starts_with("else")
    };
    match (calls.as_slice(), handler) {
        ([c], Some(hd)) if *c < hd && rejects_before_handler(*c, hd) => {}
        _ => out.push(v("K5", RECEIVER, &rc, h)),
    }
    out.sort_by(|x, y| (x.rule, &x.path, x.line).cmp(&(y.rule, &y.path, y.line)));
    out.dedup();
    Ok(out)
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("repo root")
        .to_path_buf()
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|_| panic!("unreadable: {}", dir.display()))
        .map(|e| e.expect("entry").path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

fn rel(root: &Path, p: &Path) -> String {
    p.strip_prefix(root)
        .expect("under root")
        .to_string_lossy()
        .replace('\\', "/")
}

fn load() -> Tree {
    let root = repo_root();
    let mut files = Vec::new();
    for c in PROD_CRATES {
        rs_files(&root.join("crates").join(c).join("src"), &mut files);
    }
    let read = |p: &Path| {
        (
            rel(&root, p),
            fs::read_to_string(p).unwrap_or_else(|_| panic!("unreadable: {}", rel(&root, p))),
        )
    };
    let src = files.iter().map(|p| read(p)).collect();
    let mut manifests = Vec::new();
    for c in MANIFEST_CRATES {
        for f in ["Cargo.toml", "build.rs"] {
            let p = root.join("crates").join(c).join(f);
            if p.exists() {
                manifests.push(read(&p));
            }
        }
    }
    Tree { src, manifests }
}

fn assert_rule_clean(rule: &str) {
    let found = scan(&load()).unwrap_or_else(|e| panic!("scan impossible: {e}"));
    let hits: Vec<String> = found
        .iter()
        .filter(|x| x.rule == rule)
        .map(ToString::to_string)
        .collect();
    assert!(hits.is_empty(), "{rule} violations:\n{}", hits.join("\n"));
}

#[test]
fn k1_no_feature_switch() {
    assert_rule_clean("K1");
}

#[test]
fn k2_no_cfg_switch() {
    assert_rule_clean("K2");
}

#[test]
fn k3_no_env_or_external_input() {
    assert_rule_clean("K3");
}

#[test]
fn k4_no_runtime_setting() {
    assert_rule_clean("K4");
}

#[test]
fn k5_receiver_only_on_test_side() {
    assert_rule_clean("K5");
}

#[test]
fn scan_sees_the_whole_tree() {
    let t = load();
    assert!(
        t.src.iter().any(|(p, _)| p == GATE) && t.src.iter().any(|(p, _)| p.starts_with(GATE_DIR))
    );
    assert!(t.src.len() > 20, "too few files scanned");
}
