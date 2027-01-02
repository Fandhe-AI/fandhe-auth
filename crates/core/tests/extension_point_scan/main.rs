//! 拡張点（`fandhe-backend` の同期の trait）の実装の中の I/O を探す走査（`TASK-348` 7/8。`SIGN-42`・`SIGN-62`）。
//!
//! 範囲は `crates/` の全 crate の `src`（`#[cfg(test)]` を除く）。外す引数・環境変数は置かない。
//! X0 実装は固定の表 `IMPLS` と過不足なく一致する。
//! X1 DB・ネットワーク・ファイル。X2 鍵の保存の口と鍵の読み書き。X3 鍵の生成・署名。X4 同期の待ちと `await`。
//!
//! 限界: `impl` の本体だけを見る。呼び出し先の関数の中、マクロで作る形、別のファイルの再輸出・別名、
//! 値として受け取る関数は見えない。別名は同じファイルの `use`・`type`・`extern crate` だけを追い、
//! 範囲（mod など）は区別しない。字句の照合で、人のレビュー（`TASK-83`）の代わりにならない。
//! 規則 ID と語の一覧は案で人の確認待ち（`docs/records/task-348-ext-scan.md`）。

#[expect(
    dead_code,
    reason = "字句と項目の解析を共有し、この走査は一部だけを使う"
)]
#[path = "../attempt_gate_scan/lex.rs"]
mod lex;
#[path = "../attempt_gate_scan/production.rs"]
mod production;
#[expect(dead_code, reason = "読み込みの部品を共有し、この走査は一部だけを使う")]
#[path = "../attempt_gate_scan/units.rs"]
mod units;

mod selftest;

use std::fs;
use std::sync::OnceLock;

use units::{Unit, crate_dirs, crates_dir, production_units, read_crates, unit};

/// 拡張点の trait。`fandhe-backend` の版を上げるときに見直す。
const TRAITS: [&str; 4] = ["Middleware", "RequestGate", "Interceptor", "UpgradeHandler"];

/// パス・trait・型。
type Row<'a> = (&'a str, &'a str, &'a str);

/// 拡張点の実装の固定の表。行を足すときは、本体から呼ぶ先に I/O が無いことを人が確かめる。
const IMPLS: [Row<'static>; 0] = [];

/// DB・ネットワークに触れる crate の根。`use` で取り込んだ名前も X1 にする。
const IO_CRATES: [&str; 8] = [
    "sqlx",
    "tokio",
    "tokio_postgres",
    "postgres",
    "reqwest",
    "hyper",
    "ureq",
    "fandhe_auth_adapter_pg",
];

/// 通信しない型（`std::net::IpAddr` など）に当てないため、`net` は語にしない。
const IO_NAMES: [&str; 14] = [
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "UnixStream",
    "UnixListener",
    "UnixDatagram",
    "ToSocketAddrs",
    "to_socket_addrs",
    "PgPool",
    "PgConnection",
    "fetch_one",
    "fetch_all",
    "fetch_optional",
    "OpenOptions",
];

/// 後ろに `::` が続くと X1 になる名前。
const IO_PATHS: [&str; 2] = ["fs", "File"];

const STORE_NAMES: [&str; 9] = [
    "load",
    "save",
    "load_ring",
    "save_ring",
    "SigningKeyRingPort",
    "SigningKeyStore",
    "register_signing_key",
    "switch_active_signing_key",
    "active_signing_keys",
];

const SIGN_NAMES: [&str; 13] = [
    "generate_signing_key",
    "SigningKeyGeneratePort",
    "generate_es256",
    "generate_rs256",
    "sign_es256",
    "sign_rs256",
    "public_modulus",
    "Es256SignPort",
    "Rs256SignPort",
    "issue_compact",
    "issue_for_alg",
    "issue_for_client",
    "issue_logout_token",
];

const WAIT_NAMES: [&str; 4] = ["await", "block_on", "block_in_place", "spawn_blocking"];

/// 語の一覧と規則の対応。別名はここの語の規則を引き継ぐ。
const WORD_LISTS: [(&str, &[&str]); 6] = [
    ("X1", &IO_CRATES),
    ("X1", &IO_NAMES),
    ("X1", &IO_PATHS),
    ("X2", &STORE_NAMES),
    ("X3", &SIGN_NAMES),
    ("X4", &WAIT_NAMES),
];

/// 拡張点の実装 1 つ。`body` は本体の字句。
struct Found<'a> {
    name: &'static str,
    target: String,
    body: &'a [String],
}

/// `use .. as` を含めた、trait の名前から拡張点の名前への対応。
fn trait_names<'a>(units: &[&'a Unit]) -> Vec<(&'a str, &'static str)> {
    let mut out: Vec<(&str, &'static str)> = TRAITS.iter().map(|t| (*t, *t)).collect();
    let renames: Vec<(&str, &str)> = units
        .iter()
        .flat_map(|u| &u.parsed.decls)
        .flat_map(|d| d.renames())
        .collect();
    // 別名の別名も追う。
    let mut at = 0;
    while let Some(&(name, origin)) = out.get(at) {
        for (from, to) in &renames {
            if *from == name && !out.contains(&(*to, origin)) {
                out.push((to, origin));
            }
        }
        at += 1;
    }
    out
}

/// パスの最後の名前（型引数は除く）。
fn last_name(part: &[String]) -> &str {
    part.iter()
        .take_while(|x| *x != "<")
        .filter(|x| lex::is_name(x))
        .last()
        .map_or("", String::as_str)
}

/// `impl` の頭の後ろの `{` の位置。型の位置の `impl Trait` は、親の閉じか `;` で外れる。
fn body_open(t: &[String], from: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (i, x) in t.iter().enumerate().skip(from) {
        if depth == 0 && (x == "{" || x == ";") {
            return (x == "{").then_some(i);
        }
        match x.as_str() {
            "(" | "[" | "<" | "{" => depth += 1,
            ")" | "]" | ">" | "}" => depth -= 1,
            _ => {}
        }
        if depth < 0 {
            return None;
        }
    }
    None
}

/// `open` の `<` に対応する `>` の次の位置。
fn generics_end(t: &[String], open: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (i, x) in t.iter().enumerate().skip(open) {
        match x.as_str() {
            "(" | "[" | "<" | "{" => depth += 1,
            ")" | "]" | ">" | "}" => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return Some(i + 1);
        }
    }
    None
}

fn found<'a>(t: &'a [String], names: &[(&str, &'static str)]) -> Result<Vec<Found<'a>>, String> {
    let mut out = Vec::new();
    for (i, _) in t.iter().enumerate().filter(|(_, x)| *x == "impl") {
        let mut from = i + 1;
        // `impl<..>` の型引数を読み飛ばす。
        if lex::is(t, from, "<") {
            from = match generics_end(t, from) {
                Some(end) => end,
                None => continue,
            };
        }
        let Some(open) = body_open(t, from) else {
            continue;
        };
        let header = &t[from..open];
        let Some(p) = lex::impl_for(header) else {
            continue;
        };
        let written = last_name(&header[..p]);
        let Some(&(_, name)) = names.iter().find(|n| n.0 == written) else {
            continue;
        };
        let target: Vec<String> = header[p + 1..]
            .iter()
            .take_while(|x| *x != "where")
            .cloned()
            .collect();
        out.push(Found {
            name,
            target: last_name(&target).to_owned(),
            body: &t[open..=lex::closing(t, open)?],
        });
    }
    Ok(out)
}

/// 項目の解析（`parsed.impls`）と、本体の切り出しが同じ実装を見ているか。
fn agrees(u: &Unit, names: &[(&str, &'static str)], found: &[Found]) -> bool {
    let mut parsed: Vec<(&str, &str)> = u
        .parsed
        .impls
        .iter()
        .filter_map(|i| {
            let written = last_name(&i.trait_part);
            let name = names.iter().find(|n| n.0 == written)?.1;
            Some((name, last_name(&i.target)))
        })
        .collect();
    let mut cut: Vec<(&str, &str)> = found.iter().map(|f| (f.name, f.target.as_str())).collect();
    parsed.sort_unstable();
    cut.sort_unstable();
    parsed == cut
}

/// `use` の木を、葉ごとの道（`as`・別名・`*` を含む）に分ける。途中までの道が混ざるが、葉の一部である。
fn use_paths(body: &[String]) -> Vec<Vec<&str>> {
    let mut out = Vec::new();
    // 開いている `{` までの道の長さ。
    let mut open = Vec::new();
    let mut path: Vec<&str> = Vec::new();
    for x in body {
        match x.as_str() {
            "::" => {}
            "{" => open.push(path.len()),
            "," | "}" => {
                out.push(path.clone());
                path.truncate(open.last().copied().unwrap_or(0));
                if x == "}" {
                    open.pop();
                }
            }
            word => path.push(word),
        }
    }
    out.push(path);
    out
}

/// `word` が当たる規則。`extra` はファイルの中で増えた語。
fn rules_of(word: &str, extra: &[(&'static str, &str)]) -> Vec<&'static str> {
    WORD_LISTS
        .iter()
        .filter(|l| l.1.contains(&word) || extra.contains(&(l.0, word)))
        .map(|l| l.0)
        .collect()
}

fn add<'a>(out: &mut Vec<(&'static str, &'a str)>, rule: &'static str, word: &'a str) {
    if !out.contains(&(rule, word)) {
        out.push((rule, word));
    }
}

/// `use` の宣言 1 つで増える語を足し、X1 の crate の `*` の有無を返す。
fn add_use<'a>(d: &'a lex::Decl, out: &mut Vec<(&'static str, &'a str)>) -> bool {
    let mut glob = false;
    // 取り込むのは I/O の根より下の名前だけ（並んだ別の枝は含めない）。
    for path in use_paths(&d.body) {
        // 別名が根になるのは、道の先頭（`self`・`crate`・`super` の次）だけ。
        let head = path
            .iter()
            .position(|x| !["self", "crate", "super"].contains(x));
        let root = path
            .iter()
            .position(|x| IO_CRATES.contains(x) || *x == "fs")
            .or_else(|| head.filter(|&h| out.contains(&("X1", path[h]))));
        let Some(at) = root else { continue };
        let rest = &path[at + 1..];
        glob |= rest.contains(&"*");
        for x in rest {
            if lex::is_name(x) && !["as", "self", "_"].contains(x) {
                add(out, "X1", x);
            }
        }
    }
    for (from, to) in d.renames() {
        for rule in rules_of(from, out) {
            add(out, rule, to);
        }
    }
    glob
}

/// ファイルの `use`・`type`・`extern crate` で増える語（規則 ID と語）と、X1 の crate の `*` の有無。
fn imported(u: &Unit) -> (Vec<(&'static str, &str)>, bool) {
    let mut out = Vec::new();
    let mut glob = false;
    // `extern crate <根> as <名前>`。項目の解析は拾わないので字句で見る。
    for w in u.tokens.windows(5) {
        let renamed = w[0] == "extern" && w[1] == "crate" && w[3] == "as" && w[4] != "_";
        if renamed && IO_CRATES.contains(&w[2].as_str()) {
            add(&mut out, "X1", &w[4]);
        }
    }
    // 別名の別名は、宣言の順によらず増えなくなるまで追う。
    loop {
        let before = out.len();
        for d in &u.parsed.decls {
            if d.kind == "use" {
                glob |= add_use(d, &mut out);
            } else if d.kind == "type" {
                // `body` は型引数と右辺。型引数の既定の型も右辺と同じに扱う。
                for word in &d.body {
                    for rule in rules_of(word, &out) {
                        add(&mut out, rule, &d.name);
                    }
                }
            }
        }
        if out.len() == before {
            return (out, glob);
        }
    }
}

/// 本体の中の違反の語（規則 ID と語）。
fn words_in<'a>(
    body: &'a [String],
    extra: &[(&'static str, &str)],
) -> Vec<(&'static str, &'a str)> {
    let mut out = Vec::new();
    for (i, x) in body.iter().enumerate() {
        let w = x.as_str();
        let io = IO_CRATES.contains(&w)
            || IO_NAMES.contains(&w)
            || (IO_PATHS.contains(&w) && lex::is(body, i + 1, "::"));
        for (rule, hit) in [
            ("X1", io),
            ("X2", STORE_NAMES.contains(&w)),
            ("X3", SIGN_NAMES.contains(&w)),
            ("X4", WAIT_NAMES.contains(&w)),
        ] {
            if hit || extra.contains(&(rule, w)) {
                out.push((rule, w));
            }
        }
    }
    out
}

/// 違反の一覧。出すのは規則 ID・パス・型・語だけで、ソースの行は出さない。
fn judge(all: &[&Unit], table: &[Row]) -> Vec<String> {
    let units = production_units(all);
    let names = trait_names(&units);
    let mut rows = table.to_vec();
    let mut bad = Vec::new();
    for u in &units {
        let impls = match found(&u.tokens, &names) {
            Ok(impls) if agrees(u, &names, &impls) => impls,
            _ => {
                bad.push(format!("検査不能 {} 実装の本体が決まらない", u.path));
                continue;
            }
        };
        if impls.is_empty() {
            continue;
        }
        let (extra, glob) = imported(u);
        if glob {
            bad.push(format!("X1 {} use *", u.path));
        }
        for f in impls {
            let at = format!("{} {} {}", u.path, f.name, f.target);
            let row = (u.path.as_str(), f.name, f.target.as_str());
            match rows.iter().position(|r| *r == row) {
                Some(i) => {
                    rows.remove(i);
                }
                None => bad.push(format!("X0 +{at}")),
            }
            for (rule, word) in words_in(f.body, &extra) {
                bad.push(format!("{rule} {at} {word}"));
            }
        }
    }
    // 表の行だけが残るのも違反（削除・改名・移動の検知）。
    bad.extend(rows.iter().map(|r| format!("X0 -{} {} {}", r.0, r.1, r.2)));
    bad.sort_unstable();
    bad.dedup();
    bad
}

/// 全 crate の `src`。試験専用の crate も読む。読むのは 1 回だけ。
fn real() -> &'static [Unit] {
    static REAL: OnceLock<Vec<Unit>> = OnceLock::new();
    REAL.get_or_init(|| read_crates(&crates_dir(), &[]).unwrap_or_else(|e| panic!("{e}")))
}

/// 実物に合成のファイルを 1 つ足して判定する。
fn with_added(src: &str) -> Vec<String> {
    let added = unit("core/src/zz_added.rs", src).expect("合成のソース");
    let mut all: Vec<&Unit> = real().iter().collect();
    all.push(&added);
    judge(&all, &IMPLS)
}

/// workspace の `members` のディレクトリ名。
fn members() -> Vec<String> {
    let toml = fs::read_to_string(crates_dir().join("../Cargo.toml")).expect("Cargo.toml");
    let list = toml.split_once("members = [").expect("members").1;
    let list = list.split_once(']').expect("members の終わり").0;
    let mut out: Vec<String> = list
        .split('"')
        .skip(1)
        .step_by(2)
        .map(|m| m.strip_prefix("crates/").expect("crates の下").to_owned())
        .collect();
    out.sort_unstable();
    out
}

#[test]
fn sign62_extension_point_impls_have_no_io() {
    let all: Vec<&Unit> = real().iter().collect();
    let bad = judge(&all, &IMPLS);
    assert!(bad.is_empty(), "{bad:#?}");
    // 空振りの防止（ファイル数は書いた時点の約 9 割）。
    assert_eq!(crate_dirs(&crates_dir(), &[]), members());
    let scanned = production_units(&all);
    assert!(scanned.len() >= 600, "走査したファイルが少ない");
    let names = trait_names(&scanned);
    let targets: usize = scanned
        .iter()
        .map(|u| found(&u.tokens, &names).expect("本体").len())
        .sum();
    println!("対象 {targets}・走査したファイル {}", scanned.len());
}

#[test]
fn watched_key_names_exist_in_core() {
    // 改名で監視の語が空にならないこと。
    let core: Vec<&Unit> = real()
        .iter()
        .filter(|u| u.path.starts_with("core/"))
        .collect();
    for name in STORE_NAMES.iter().chain(&SIGN_NAMES) {
        let exists = core.iter().any(|u| {
            u.parsed.funcs.iter().any(|f| f.name == *name)
                || u.parsed.traits.iter().any(|t| t.0 == *name)
                || u.parsed.types.iter().any(|t| t.name == *name)
        });
        assert!(exists, "{name} が core に無い");
    }
}

#[test]
fn every_key_port_method_is_watched() {
    // 口にメソッドが増えたら、語の一覧に足すまで落とす。
    let ports: [(&str, &[&str]); 5] = [
        ("SigningKeyRingPort", &STORE_NAMES),
        ("SigningKeyStore", &STORE_NAMES),
        ("SigningKeyGeneratePort", &SIGN_NAMES),
        ("Es256SignPort", &SIGN_NAMES),
        ("Rs256SignPort", &SIGN_NAMES),
    ];
    let mut missing = Vec::new();
    for (port, list) in ports {
        let declared: Vec<&Unit> = real()
            .iter()
            .filter(|u| u.path.starts_with("core/") && u.parsed.traits.iter().any(|t| t.0 == port))
            .collect();
        assert_eq!(declared.len(), 1, "{port} の宣言が 1 つでない");
        let methods: Vec<&str> = declared[0]
            .parsed
            .funcs
            .iter()
            .filter(|f| f.owner == port && f.implements.is_none())
            .map(|f| f.name.as_str())
            .collect();
        assert!(!methods.is_empty(), "{port} のメソッドが読めない");
        missing.extend(
            methods
                .iter()
                .filter(|m| !list.contains(m))
                .map(|m| format!("{port}::{m}")),
        );
    }
    assert!(missing.is_empty(), "{missing:?}");
}
