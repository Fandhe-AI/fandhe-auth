//! 保存した `sub`・`sid` を外へ返す口が増えていないことの走査（`TASK-707` 6/8。`AUDB-72`・`AAUD-42`・`CLM-41`）。Docker 不要。
//!
//! 範囲は `crates/*/src/` の全ファイル（`#[cfg(test)]` も含む）。固定の表との照合で、外す口は置かない。
//! E1 値・鍵の型か `PairwiseIdStore` を名指すファイル。E2 値か鍵を返す関数。E3 値を受ける関数（値の型の `self` も）。E4 まとめて返す形・変換と、値・鍵・store の別名、それらを型に名指す `static`／`const`。
//! E5 外から呼べる関数の名前。E6 鍵の型か `PairwiseIdStore` を受ける関数（引数・型引数の境界・`where`・囲む `impl`／`trait` の頭）。
//! `TASK-708` で呼び出し元を結線するときは E1 と E6 の表を意図して更新する（E2〜E5 は緩めない）。
//!
//! 限界: マクロが作るコード・`include!`・`#[path]`・依存先の crate・組込み先の実装は見えない。
//! 値・鍵を持つ公開の欄・列挙子、それを包む型を返す関数と `static`／`const`、初期化式は見ない。
//! `trait` の頭と、`self` の無い関数での `impl` の頭の境界は E3 に数えない。
//! E5 は core の `db_contract/pairwise_id.rs` と adapter-pg の 2 ファイルだけで、試験専用の `minimal-host` と `key_rotation_tests.rs` は E1〜E4 と E6 だけで見る。
//! E6 は名前の照合で、鍵や store を包む型・`PairwiseIdStore` を継ぐ別の trait だけを名指して受ける関数と、
//! 具体の実装の型だけを受ける関数は見ない。
//! 〔仮想〕の静的な走査で、`AUDB-72`・`CLM-41`・`AAUD-42` を確定にせず（`ACPT-7`・`CG-2`）、人のレビュー（`TASK-83`）の代わりにならない。
//! 規則 ID と表の形は提案で人の確認待ち。失敗の文言は規則・相対パス・識別子だけを出す。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// 保存する値の型。
const VALUES: [&str; 4] = ["PairwiseSub", "PairwiseSid", "ObtainedSub", "ObtainedSid"];
/// 鍵の型。
const KEYS: [&str; 6] = [
    "PairwiseSubKey",
    "PairwiseSidKey",
    "PairwiseSector",
    "SidLineage",
    "SidClientId",
    "PairwiseKey",
];
const STORE: &str = "PairwiseIdStore";

const CORE: &str = "core/src/db_contract/pairwise_id.rs";
const PG: &str = "adapter-pg/src/pairwise_id.rs";
/// 試験専用のメモリ実装（`TASK-716`）。
const MEMORY: &str = "minimal-host/src/memory_store/identity.rs";
/// 試験専用の保存先（鍵の入れ替え・喪失の試験。`TASK-509`）。本番の口ではない。
const ROTATION: &str = "core/src/access_claims/key_rotation_tests.rs";

/// E1: 型を名指してよいファイル。
const FILES: [&str; 10] = [
    "core/src/db_contract.rs",
    CORE,
    PG,
    "db-tests/src/contract/pairwise_id.rs",
    "db-tests/src/contract/pairwise_id/race.rs",
    "db-tests/src/contract/pairwise_id/tamper.rs",
    "db-tests/src/contract/pairwise_id/use_order.rs",
    // 契約テストの入口（値も鍵も返さず、受けるのは実装を作る関数だけ）。
    "db-tests/src/suite/pairwise_id.rs",
    MEMORY,
    ROTATION,
];

const CASES: &str = "db-tests/src/contract/pairwise_id.rs";

/// E2: 値か鍵を返す関数（重複は同じ名前の別の型の関数）。
const RETURNS: [(&str, &str); 47] = [
    (CORE, "new"),
    (CORE, "new"),
    (CORE, "new"),
    (CORE, "new"),
    (CORE, "sub"),
    (CORE, "into_sub"),
    (CORE, "sid"),
    (CORE, "into_sid"),
    (CORE, "obtain_pairwise_sub"),
    (CORE, "find_pairwise_sub"),
    (CORE, "obtain_pairwise_sid"),
    (CORE, "find_pairwise_sid"),
    // ここから鍵を返すもの（構築子と参照）。
    (CORE, "from_registered_sector"),
    (CORE, "client_id_deemed"),
    (CORE, "make"),
    (CORE, "new"),
    (CORE, "new"),
    (CORE, "new"),
    (CORE, "sector"),
    (CORE, "session"),
    (CORE, "agent_registration"),
    (CORE, "lineage"),
    (CORE, "client"),
    // 契約テストが鍵を組み立てる関数。
    (CASES, "key"),
    (CASES, "sid_key_of"),
    (CASES, "registered"),
    (CASES, "deemed"),
    (CASES, "session"),
    (CASES, "agent"),
    (CASES, "sub_key"),
    (CASES, "sid_key"),
    (PG, "stored_sub"),
    (PG, "stored_sid"),
    (PG, "read_sub"),
    (PG, "read_sid"),
    (PG, "obtain_pairwise_sub"),
    (PG, "find_pairwise_sub"),
    (PG, "obtain_pairwise_sid"),
    (PG, "find_pairwise_sid"),
    (MEMORY, "obtain_pairwise_sub"),
    (MEMORY, "find_pairwise_sub"),
    (MEMORY, "obtain_pairwise_sid"),
    (MEMORY, "find_pairwise_sid"),
    (ROTATION, "obtain_pairwise_sub"),
    (ROTATION, "find_pairwise_sub"),
    (ROTATION, "obtain_pairwise_sid"),
    (ROTATION, "find_pairwise_sid"),
];

/// E3: 値を引数に取る関数（候補の受け取り・結果の組み立て・値の型の `impl` の `self`）。
const TAKES: [(&str, &str); 20] = [
    (CORE, "new"),
    (CORE, "new"),
    (CORE, "obtain_pairwise_sub"),
    (CORE, "obtain_pairwise_sid"),
    (CORE, "as_str"),
    (CORE, "fmt"),
    (CORE, "sub"),
    (CORE, "into_sub"),
    (CORE, "outcome"),
    (CORE, "as_str"),
    (CORE, "fmt"),
    (CORE, "sid"),
    (CORE, "into_sid"),
    (CORE, "outcome"),
    (PG, "obtain_pairwise_sub"),
    (PG, "obtain_pairwise_sid"),
    (MEMORY, "obtain_pairwise_sub"),
    (MEMORY, "obtain_pairwise_sid"),
    (ROTATION, "obtain_pairwise_sub"),
    (ROTATION, "obtain_pairwise_sid"),
];

/// E6: 鍵か store を受ける関数（ファイルごと。順は問わず、同じ名前は個数ぶん並べる）。
const ACCEPTS: [(&str, &str); 9] = [
    (
        CORE,
        "from_registered_sector client_id_deemed make kind as_str fmt new principal sector \
        session agent_registration kind as_bytes fmt new as_str fmt new lineage client \
        obtain_pairwise_sub find_pairwise_sub obtain_pairwise_sid find_pairwise_sid",
    ),
    (
        PG,
        "of of obtain_pairwise_sub find_pairwise_sub obtain_pairwise_sid find_pairwise_sid",
    ),
    (
        "db-tests/src/contract/pairwise_id.rs",
        "count_sub_rows count_sid_rows sub_key sid_key obtain find count expect_stored \
        expect_obtain cases concurrent_first concurrent_first_run keeps_first_value \
        keeps_first_value_run distinct_keys distinct_keys_run",
    ),
    ("db-tests/src/contract/pairwise_id/race.rs", "race_obtain"),
    (
        "db-tests/src/contract/pairwise_id/tamper.rs",
        "try_tamper_sub try_tamper_sid tamper_cases change_refused change_refused_run",
    ),
    (
        "db-tests/src/contract/pairwise_id/use_order.rs",
        "use_order_cases saved_before_use flow trial saved_before_use_run",
    ),
    (
        "db-tests/src/suite/pairwise_id.rs",
        "pairwise_id_report pairwise_id",
    ),
    (
        MEMORY,
        "obtain_pairwise_sub find_pairwise_sub obtain_pairwise_sid find_pairwise_sid",
    ),
    (
        ROTATION,
        "obtain_pairwise_sub find_pairwise_sub obtain_pairwise_sid find_pairwise_sid",
    ),
];

/// E5: 外から呼べる関数（`pub`・公開 trait の宣言・trait の実装）。出現順。
const CORE_EXPORTS: &str = "from_registered_sector client_id_deemed kind as_str fmt new principal \
    sector new as_str fmt session agent_registration kind as_bytes fmt new as_str fmt new lineage \
    client new as_str fmt new sub into_sub outcome new sid into_sid outcome \
    obtain_pairwise_sub find_pairwise_sub obtain_pairwise_sid find_pairwise_sid";
const PG_EXPORTS: &str = "install_pairwise_id_schema new fmt obtain_pairwise_sub \
    find_pairwise_sub obtain_pairwise_sid find_pairwise_sid";

/// コメントと文字列・文字の中身を除いた字句の列。`->` と `::` は 1 字句。
fn tokens(src: &str) -> Result<Vec<String>, String> {
    let c: Vec<char> = src.chars().collect();
    let at = |i: usize| c.get(i).copied().unwrap_or('\0');
    let ident = |ch: char| ch.is_alphanumeric() || ch == '_';
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        if ch == '/' && at(i + 1) == '/' {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if ch == '/' && at(i + 1) == '*' {
            let mut depth = 0;
            loop {
                if i >= c.len() {
                    return Err("コメントが閉じない".into());
                }
                if c[i] == '/' && at(i + 1) == '*' {
                    depth += 1;
                    i += 2;
                } else if c[i] == '*' && at(i + 1) == '/' {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
        } else if ch == '"' {
            i += 1;
            while i < c.len() && c[i] != '"' {
                i += if c[i] == '\\' { 2 } else { 1 };
            }
            if i >= c.len() {
                return Err("文字列が閉じない".into());
            }
            i += 1;
        } else if ch == '\'' && (at(i + 1) == '\\' || at(i + 2) == '\'') {
            i += if at(i + 1) == '\\' { 3 } else { 2 };
            while i < c.len() && c[i] != '\'' {
                i += 1;
            }
            i += 1;
        } else if ident(ch) {
            let s = i;
            while ident(at(i)) {
                i += 1;
            }
            let word: String = c[s..i].iter().collect();
            let mut hashes = 0;
            while at(i + hashes) == '#' {
                hashes += 1;
            }
            if (word == "r" || word == "br" || word == "cr") && at(i + hashes) == '"' {
                i += hashes + 1;
                while i < c.len() && !(c[i] == '"' && (1..=hashes).all(|k| at(i + k) == '#')) {
                    i += 1;
                }
                if i >= c.len() {
                    return Err("raw 文字列が閉じない".into());
                }
                i += hashes + 1;
            } else {
                out.push(word);
            }
        } else if (ch == '-' && at(i + 1) == '>') || (ch == ':' && at(i + 1) == ':') {
            out.push([ch, at(i + 1)].iter().collect());
            i += 2;
        } else {
            if !ch.is_whitespace() {
                out.push(ch.to_string());
            }
            i += 1;
        }
    }
    Ok(out)
}

fn step(depth: &mut i32, t: &str) {
    match t {
        "(" | "[" | "<" | "{" => *depth += 1,
        ")" | "]" | ">" | "}" => *depth -= 1,
        _ => {}
    }
}

/// `from` から、深さ 0 で `stop` のどれかに当たる位置。閉じない形は `Err`。
fn until(t: &[String], from: usize, stop: &[&str]) -> Result<usize, String> {
    let mut depth = 0;
    for (i, tok) in t.iter().enumerate().skip(from) {
        if depth == 0 && stop.contains(&tok.as_str()) {
            return Ok(i);
        }
        step(&mut depth, tok);
    }
    Err("閉じない宣言".into())
}

/// `open` の `{` に対応する `}`。本体の中の比較の `<`・`>` は数えない。
fn closing(t: &[String], open: usize) -> Result<usize, String> {
    let mut depth = 0;
    for (i, tok) in t.iter().enumerate().skip(open) {
        match tok.as_str() {
            "{" => depth += 1,
            "}" => depth -= 1,
            _ => continue,
        }
        if depth == 0 {
            return Ok(i);
        }
    }
    Err("閉じない本体".into())
}

fn has(t: &[String], names: &[&str]) -> bool {
    t.iter().any(|x| names.contains(&x.as_str()))
}

struct Func {
    name: String,
    exported: bool,
    /// 鍵の型か store を受ける（E6）。
    accepts: bool,
    input: Vec<String>,
    output: Vec<String>,
}

/// `impl`・`trait` の本体の範囲と、`Self` の指す型・外から呼べるか。
struct Block {
    start: usize,
    end: usize,
    owner: String,
    exported: bool,
    /// 頭が鍵の型か store を名指す（E6）。
    keyed: bool,
}

#[derive(Default)]
struct Parsed {
    funcs: Vec<Func>,
    /// E4 の違反した識別子。
    conversions: Vec<String>,
}

/// `i` の項目の直前が `pub`・`pub(..)`（修飾子は読み飛ばす。`extern` の ABI は字句に残らない）。
fn is_public(t: &[String], i: usize) -> bool {
    let mut head = i;
    while head > 0
        && matches!(
            t[head - 1].as_str(),
            "async" | "const" | "unsafe" | "extern"
        )
    {
        head -= 1;
    }
    if head > 0 && t[head - 1] == ")" {
        // `pub(in a::b)` は長さが決まらないので、対応する `(` まで戻る。
        let Some(open) = t[..head - 1].iter().rposition(|x| x == "(") else {
            return false;
        };
        head = open + 1;
        return head >= 2 && t[head - 2] == "pub";
    }
    head > 0 && t[head - 1] == "pub"
}

fn parse(t: &[String]) -> Result<Parsed, String> {
    let sensitive: Vec<&str> = VALUES.iter().chain(&KEYS).copied().collect();
    let mut out = Parsed::default();
    let mut blocks: Vec<Block> = Vec::new();
    for i in 0..t.len() {
        let item_start = i == 0 || matches!(t[i - 1].as_str(), "}" | ";" | "]" | "{" | "unsafe");
        let trait_decl = t[i] == "trait";
        if (t[i] == "impl" && item_start) || trait_decl {
            let open = until(t, i + 1, &["{", ";"])?;
            let header = &t[i + 1..open];
            let for_at = header.iter().position(|x| x == "for");
            let owner = if trait_decl {
                header.first().cloned().unwrap_or_default()
            } else {
                let ty = &header[for_at.map_or(0, |p| p + 1)..];
                ty.iter()
                    .find(|x| sensitive.contains(&x.as_str()))
                    .cloned()
                    .unwrap_or_default()
            };
            if let Some(p) = for_at
                && has(header, &sensitive)
                // 除くのは実装する trait が `Debug` のときだけ（型引数の境界の `Debug` は見ない）。
                && header[..p].last().is_none_or(|x| x != "Debug")
            {
                let named = header.iter().find(|x| sensitive.contains(&x.as_str()));
                out.conversions
                    .push(format!("impl {}", named.map_or("", |n| n.as_str())));
            }
            if t[open] == "{" {
                blocks.push(Block {
                    start: open,
                    end: closing(t, open)?,
                    owner,
                    exported: for_at.is_some() || (trait_decl && is_public(t, i)),
                    keyed: has(header, &KEYS) || has(header, &[STORE]),
                });
            }
        }
        // 属性の中だけを見る（`cfg_attr` の中の derive も数える）。同名の関数は数えない。
        let attribute = i >= 2
            && t[i - 1] == "["
            && t[i - 2] == "#"
            && matches!(t[i].as_str(), "derive" | "cfg_attr");
        if attribute {
            let end = until(t, i + 1, &["]"])?;
            // 1 つの `cfg_attr` に `derive` は複数置けるので、全部を見る。
            for at in (i..end).filter(|k| t[*k] == "derive") {
                let close = until(t, at + 2, &[")"])?;
                let item = t[end..]
                    .iter()
                    .position(|x| matches!(x.as_str(), "struct" | "enum"))
                    .ok_or("derive の対象が無い")?;
                let name = t.get(end + item + 1).cloned().unwrap_or_default();
                let allowed = ["Debug", "Clone", "Copy", "PartialEq", "Eq", "Hash"];
                if sensitive.contains(&name.as_str())
                    && t[at + 2..close]
                        .iter()
                        .any(|x| x != "," && !allowed.contains(&x.as_str()))
                {
                    out.conversions.push(format!("derive {name}"));
                }
            }
        }
        if t[i] == "type" {
            let end = until(t, i + 1, &[";", "{"])?;
            if let Some(eq) = t[i..end].iter().position(|x| x == "=")
                // store の別名も E6 を素通りするので数える。
                && (has(&t[i + eq..end], &sensitive) || has(&t[i + eq..end], &[STORE]))
            {
                out.conversions.push(format!("alias {}", t[i + 1]));
            }
        }
        if matches!(t[i].as_str(), "static" | "const") {
            // `'static`（字句は `'` と `static`）と const 引数（`<const N`・`, const N`）は宣言でない。
            let parameter = i > 0 && matches!(t[i - 1].as_str(), "'" | "<" | ",");
            let at = i + 1 + usize::from(t.get(i + 1).is_some_and(|x| x == "mut"));
            // `名前 :` の形だけが宣言（`const fn`・`*const T`・`const {}` は外れる）。
            if !parameter && t.get(at + 1).is_some_and(|x| x == ":") {
                let end = until(t, at + 2, &["=", ";"])?;
                let mut ty = t[at + 2..end].to_vec();
                if let Some(b) = blocks
                    .iter()
                    .filter(|b| b.start < i && i < b.end)
                    .max_by_key(|b| b.start)
                {
                    for x in ty.iter_mut().filter(|x| *x == "Self") {
                        x.clone_from(&b.owner);
                    }
                }
                if has(&ty, &sensitive) || has(&ty, &[STORE]) {
                    out.conversions.push(format!("{} {}", t[i], t[at]));
                }
            }
        }
        // 戻り値の `use<..>`（捕捉の指定）は use 宣言ではない。
        if t[i] == "use" && t.get(i + 1).is_some_and(|n| n != "<") {
            let end = until(t, i + 1, &[";"])?;
            for w in t[i..end].windows(2) {
                // store の別名も E6 を素通りするので数える。
                if w[1] == "as" && (w[0] == STORE || sensitive.contains(&w[0].as_str())) {
                    out.conversions.push(format!("alias {}", w[0]));
                }
            }
        }
        // `fn(` の形（関数ポインタ型）は名前が無いので数えない。
        if t[i] != "fn" || t.get(i + 1).is_none_or(|n| n == "(") {
            continue;
        }
        let name = t[i + 1].clone();
        let open = until(t, i + 2, &["("])?;
        let close = until(t, open + 1, &[")"])?;
        let mut end = until(t, close + 1, &["{", ";", "where"])?;
        let output_end = end;
        // 型引数の境界（`<T: AsRef<..>>`）も受ける側に数える。
        let mut input: Vec<String> = t[i + 2..open].to_vec();
        input.extend_from_slice(&t[open + 1..close]);
        if t[end] == "where" {
            end = until(t, end + 1, &["{", ";"])?;
            input.extend_from_slice(&t[output_end..end]);
        }
        let mut output = t[close + 1..output_end].to_vec();
        let block = blocks
            .iter()
            .filter(|b| b.start < i && i < b.end)
            .max_by_key(|b| b.start);
        if let Some(b) = block {
            for x in input.iter_mut().chain(output.iter_mut()) {
                if x == "Self" {
                    x.clone_from(&b.owner);
                }
            }
        }
        // 値の型の `impl` の中の `self` は値の引数（値からの逆引きの口になりうる）。
        if let Some(b) = block
            && VALUES.contains(&b.owner.as_str())
            && input.iter().any(|x| x == "self")
        {
            input.push(b.owner.clone());
        }
        let keyed_block = blocks.iter().any(|b| b.keyed && b.start < i && i < b.end);
        out.funcs.push(Func {
            accepts: keyed_block || has(&input, &KEYS) || has(&input, &[STORE]),
            name,
            exported: is_public(t, i) || block.is_some_and(|b| b.exported),
            input,
            output,
        });
    }
    Ok(out)
}

/// 戻り値が集まりの形（`(` はタプル）。
fn collects(output: &[String]) -> bool {
    const MANY: [&str; 9] = [
        "Vec", "VecDeque", "HashMap", "BTreeMap", "HashSet", "BTreeSet", "Stream", "Iterator", "[",
    ];
    has(output, &MANY) || output.iter().any(|x| x == "(")
}

/// 固定の表との差を `規則 パス 識別子` にする（多い側も欠けた側も違反）。
fn diff(rule: &str, found: &[(String, String)], want: &[(&str, &str)], bad: &mut Vec<String>) {
    let mut rest: Vec<(&str, &str)> = want.to_vec();
    for (f, n) in found {
        match rest.iter().position(|w| *w == (f.as_str(), n.as_str())) {
            Some(p) => {
                rest.remove(p);
            }
            None => bad.push(format!("{rule} {f} {n}")),
        }
    }
    bad.extend(rest.iter().map(|(f, n)| format!("{rule} {f} -{n}")));
}

/// 1 ファイル分の解析結果。
struct Scan {
    path: String,
    /// 値・鍵の型か store を名指す（E1）。
    named: bool,
    parsed: Parsed,
}

fn scan(path: &str, src: &str) -> Result<Scan, String> {
    let t = tokens(src).map_err(|e| format!("{path}: {e}"))?;
    Ok(Scan {
        path: path.to_owned(),
        named: has(&t, &VALUES) || has(&t, &KEYS) || has(&t, &[STORE]),
        parsed: parse(&t).map_err(|e| format!("{path}: {e}"))?,
    })
}

/// 違反の列。`files` は `(crates/ からの相対パス, ソース)`。対象の欠け・読めない形は `Err`（fail-closed）。
fn check(files: &[(String, String)]) -> Result<Vec<String>, String> {
    let scans = files
        .iter()
        .map(|(p, s)| scan(p, s))
        .collect::<Result<Vec<_>, _>>()?;
    judge(&scans.iter().collect::<Vec<_>>())
}

fn judge(files: &[&Scan]) -> Result<Vec<String>, String> {
    if let Some(f) = FILES.iter().find(|f| !files.iter().any(|s| s.path == **f)) {
        return Err(format!("必須のファイルが無い {f}"));
    }
    let mut bad = Vec::new();
    let (mut returns, mut takes, mut accepts) = (Vec::new(), Vec::new(), Vec::new());
    for Scan {
        path,
        named,
        parsed,
    } in files.iter().copied()
    {
        if *named && !FILES.contains(&path.as_str()) {
            bad.push(format!("E1 {path}"));
        }
        bad.extend(parsed.conversions.iter().map(|c| format!("E4 {path} {c}")));
        for f in &parsed.funcs {
            // 鍵を返す形は逆引きの口になりうるので、値と同じ表で照合する。
            if has(&f.output, &VALUES) || has(&f.output, &KEYS) {
                returns.push((path.clone(), f.name.clone()));
            }
            if f.accepts {
                accepts.push((path.clone(), f.name.clone()));
            }
            if has(&f.input, &VALUES) {
                takes.push((path.clone(), f.name.clone()));
            }
            if (has(&f.output, &VALUES) || has(&f.output, &KEYS)) && collects(&f.output) {
                bad.push(format!("E4 {path} {}", f.name));
            }
        }
        for (file, want) in [(CORE, CORE_EXPORTS), (PG, PG_EXPORTS)] {
            if path == file {
                let got: Vec<&str> = parsed
                    .funcs
                    .iter()
                    .filter(|f| f.exported)
                    .map(|f| f.name.as_str())
                    .collect();
                if got != want.split_whitespace().collect::<Vec<_>>() {
                    bad.push(format!("E5 {path}"));
                }
            }
        }
    }
    diff("E2", &returns, &RETURNS, &mut bad);
    diff("E3", &takes, &TAKES, &mut bad);
    let want: Vec<(&str, &str)> = ACCEPTS
        .iter()
        .flat_map(|(file, names)| names.split_whitespace().map(move |n| (*file, n)))
        .collect();
    diff("E6", &accepts, &want, &mut bad);
    bad.sort_unstable();
    bad.dedup();
    Ok(bad)
}

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn collect(dir: &Path, rel: &str, out: &mut Vec<(String, String)>) {
    for e in fs::read_dir(dir).unwrap_or_else(|_| panic!("{rel} を読めない")) {
        let e = e.expect("エントリ");
        let name = format!("{rel}/{}", e.file_name().to_string_lossy());
        if e.path().is_dir() {
            collect(&e.path(), &name, out);
        } else if name.ends_with(".rs") {
            let src = fs::read_to_string(e.path()).unwrap_or_else(|_| panic!("{name} を読めない"));
            out.push((name, src));
        }
    }
}

/// `crates/*/src` の全 `*.rs`。crate の一覧は固定しない。読むのは 1 回だけ。
fn real() -> &'static [(String, String)] {
    static REAL: OnceLock<Vec<(String, String)>> = OnceLock::new();
    REAL.get_or_init(|| {
        let mut out = Vec::new();
        for e in fs::read_dir(crates_dir()).expect("crates") {
            let e = e.expect("エントリ");
            let src = e.path().join("src");
            if src.is_dir() {
                let rel = format!("{}/src", e.file_name().to_string_lossy());
                collect(&src, &rel, &mut out);
            }
        }
        out.sort();
        out
    })
}

/// 実物の解析結果。合成例は書き換えた 1 ファイルだけを解析し直す。
fn scanned() -> &'static [Scan] {
    static SCANNED: OnceLock<Vec<Scan>> = OnceLock::new();
    SCANNED.get_or_init(|| {
        real()
            .iter()
            .map(|(p, s)| scan(p, s).expect("読める形"))
            .collect()
    })
}

/// 実物の `path` を `src` に差し替えた違反の列（無ければ新しいファイルにする）。
fn replaced(path: &str, src: &str) -> Vec<String> {
    let changed = scan(path, src).expect("読める形");
    let mut files: Vec<&Scan> = scanned().iter().filter(|s| s.path != path).collect();
    files.push(&changed);
    judge(&files).expect("読める形")
}

fn source(path: &str) -> Option<&'static str> {
    real()
        .iter()
        .find(|(p, _)| p == path)
        .map(|(_, s)| s.as_str())
}

/// 実物の 1 ファイルの末尾に足す。
fn with(path: &str, extra: &str) -> Vec<String> {
    replaced(
        path,
        &format!("{}{extra}", source(path).unwrap_or_default()),
    )
}

#[test]
fn no_exit_for_stored_values() {
    let files: Vec<&Scan> = scanned().iter().collect();
    assert_eq!(judge(&files).expect("読める形"), Vec::<String>::new());
}

#[test]
fn scan_flags_synthetic_exits() {
    let new_file = "client/src/extra.rs";
    assert_eq!(
        with(new_file, "use x::PairwiseSid;\n"),
        [format!("E1 {new_file}")]
    );
    // 別の trait に値を返す操作を足す。
    let other = "trait Peek { fn peek(&self, k: &PairwiseSubKey) -> Option<PairwiseSub>; }\n";
    assert_eq!(
        with(PG, other),
        [format!("E2 {PG} peek"), format!("E6 {PG} peek")]
    );
    // 固有メソッド（公開）。
    let inherent = "impl PgPairwiseIdStore { pub async fn dump(&self) -> String { todo!() } }\n";
    assert_eq!(with(PG, inherent), [format!("E5 {PG}")]);
    // 鍵や store を受けて、値の型でない形にして返す・書き出す。
    let by_store = "pub async fn sub_for<S: PairwiseIdStore>(s: &S, k: &PairwiseSubKey) \
        -> Option<String> { None }\n";
    let by_key = "pub fn peek(k: &PairwiseSidKey, out: &mut String) {}\n";
    let by_where = "pub fn dump_all<S>(s: &S) -> String where S: PairwiseIdStore { todo!() }\n";
    let by_self = "impl PairwiseSubKey { pub fn peek_self(&self) -> String { todo!() } }\n";
    let by_head = "impl<S: PairwiseIdStore> W<S> { pub fn dump(&self) -> String { todo!() } }\n";
    for path in [
        "core/src/db_contract.rs",
        "db-tests/src/contract/pairwise_id.rs",
        MEMORY,
        ROTATION,
    ] {
        for (extra, name) in [
            (by_store, "sub_for"),
            (by_key, "peek"),
            (by_where, "dump_all"),
            (by_self, "peek_self"),
            (by_head, "dump"),
        ] {
            assert_eq!(with(path, extra), [format!("E6 {path} {name}")], "{extra}");
        }
    }
    let store_alias = "use x::PairwiseIdStore as Shown;\n";
    assert_eq!(
        with(PG, store_alias),
        [format!("E4 {PG} alias PairwiseIdStore")]
    );
    for (extra, found) in [
        ("type Shown = dyn PairwiseIdStore;\n", "Shown"),
        ("type Held = std::sync::Arc<dyn PairwiseIdStore>;\n", "Held"),
    ] {
        for path in [PG, "core/src/db_contract.rs"] {
            assert_eq!(
                with(path, extra),
                [format!("E4 {path} alias {found}")],
                "{extra}"
            );
        }
    }
    // 値からの逆引き。
    let reverse = "fn owner_of(v: &PairwiseSub) -> Option<PrincipalId> { None }\n";
    assert_eq!(with(PG, reverse), [format!("E3 {PG} owner_of")]);
    // 文字列から鍵を返す逆引き（trait の操作と自由関数）。
    let owner = "pub trait Lookup { fn owner(&self, sub: &str) -> Option<PairwiseSubKey>; }\n";
    let owner_of_sid = "pub fn owner_of_sid(sid: &str) -> Option<PairwiseSidKey> { None }\n";
    for path in [
        "core/src/db_contract.rs",
        "db-tests/src/contract/pairwise_id.rs",
        MEMORY,
        ROTATION,
    ] {
        for (extra, name) in [(owner, "owner"), (owner_of_sid, "owner_of_sid")] {
            assert_eq!(with(path, extra), [format!("E2 {path} {name}")], "{extra}");
        }
    }
    // 値の型の固有メソッドは `self` が値の引数。
    let methods = "impl PairwiseSub { pub fn reveal(&self) -> String { todo!() } \
        pub fn owner(self) -> Option<PrincipalId> { None } }\n";
    for path in [
        "core/src/db_contract.rs",
        "db-tests/src/contract/pairwise_id.rs",
        MEMORY,
        ROTATION,
    ] {
        assert_eq!(
            with(path, methods),
            [format!("E3 {path} owner"), format!("E3 {path} reveal")]
        );
    }
    // where 節で値を受ける形。
    let bound = "fn owner_by<T>(v: T) -> u8 where T: AsRef<PairwiseSid> { 0 }\n";
    assert_eq!(with(PG, bound), [format!("E3 {PG} owner_by")]);
    // 型引数の境界で値を受ける形と、値から作る形。
    let inline = "fn owner_by<T: AsRef<PairwiseSid>>(v: T) -> u8 { 0 }\n";
    assert_eq!(with(PG, inline), [format!("E3 {PG} owner_by")]);
    let made = "fn leak<T: From<PairwiseSub>>() -> T { todo!() }\n";
    assert_eq!(with(PG, made), [format!("E3 {PG} leak")]);
    let many = "fn all() -> Vec<(SidClientId, PairwiseSid)> { Vec::new() }\n";
    assert_eq!(
        with(PG, many),
        [format!("E2 {PG} all"), format!("E4 {PG} all")]
    );
    let display = "impl std::fmt::Display for PairwiseSub {}\n";
    assert_eq!(with(PG, display), [format!("E4 {PG} impl PairwiseSub")]);
    let from = "impl From<PairwiseSidKey> for String {}\n";
    assert_eq!(with(PG, from), [format!("E4 {PG} impl PairwiseSidKey")]);
    // 型引数の境界の `Debug` は除外の理由にしない。
    for extra in [
        "impl<T: std::fmt::Debug> From<PairwiseSub> for W<T> {}\n",
        "impl<T: core::fmt::Debug> Shown<T> for PairwiseSub {}\n",
    ] {
        assert_eq!(
            with(PG, extra),
            [format!("E4 {PG} impl PairwiseSub")],
            "{extra}"
        );
    }
    let derive = "#[derive(Debug, Serialize)]\nstruct SidClientId(String);\n";
    assert_eq!(with(PG, derive), [format!("E4 {PG} derive SidClientId")]);
    let cfg_derive = "#[cfg_attr(unix, derive(Serialize))]\nstruct PairwiseSid(String);\n";
    assert_eq!(
        with(PG, cfg_derive),
        [format!("E4 {PG} derive PairwiseSid")]
    );
    // 1 つの `cfg_attr` の 2 つ目以降の `derive` も見る。
    let second =
        "#[cfg_attr(unix, derive(Debug), derive(Serialize))]\nstruct PairwiseSid(String);\n";
    for path in ["core/src/db_contract.rs", MEMORY, ROTATION, PG] {
        assert_eq!(
            with(path, second),
            [format!("E4 {path} derive PairwiseSid")]
        );
    }
    let crate_trait = "pub(crate) trait Text { fn text(&self) -> String; }\n";
    assert_eq!(with(CORE, crate_trait), [format!("E5 {CORE}")]);
    assert_eq!(
        with(PG, "type Shown = PairwiseSub;\n"),
        [format!("E4 {PG} alias Shown")]
    );
    assert_eq!(
        with(PG, "use x::PairwiseSid as Shown;\n"),
        [format!("E4 {PG} alias PairwiseSid")]
    );
    for public in [
        "pub fn text() -> String { String::new() }\n",
        "pub unsafe trait Text { fn text(&self) -> String; }\n",
        "pub extern \"C\" fn text() {}\n",
        "pub(in crate::db_contract) fn text() {}\n",
    ] {
        assert_eq!(with(CORE, public), [format!("E5 {CORE}")], "{public}");
    }
    // `static`／`const` も値の出口になる。
    for (extra, found) in [
        (
            "pub static LAST: std::sync::Mutex<Option<PairwiseSub>> = Mutex::new(None);\n",
            "static LAST",
        ),
        (
            "pub static DUMP: fn(&PairwiseSubKey) -> Option<String> = |_| None;\n",
            "static DUMP",
        ),
        (
            "static mut HELD: Option<PairwiseSid> = None;\n",
            "static HELD",
        ),
        (
            "pub(crate) const SECTORS: [PairwiseSector; 0] = [];\n",
            "const SECTORS",
        ),
        (
            "const OPEN: Option<&dyn PairwiseIdStore> = None;\n",
            "const OPEN",
        ),
        (
            "impl PairwiseSub { pub const EMPTY: Option<Self> = None; }\n",
            "const EMPTY",
        ),
    ] {
        for path in [PG, CORE] {
            assert_eq!(with(path, extra), [format!("E4 {path} {found}")], "{extra}");
        }
    }
    // 表にある関数が欠けた側（改名）も違反。
    let renamed = source(PG)
        .expect("PG")
        .replace("fn stored_sub(", "fn renamed_sub(");
    assert_eq!(
        replaced(PG, &renamed),
        [
            format!("E2 {PG} -stored_sub"),
            format!("E2 {PG} renamed_sub")
        ]
    );
}

#[test]
fn scan_ignores_comments_literals_and_similar_names() {
    let extra = "// fn a(v: PairwiseSub)\n/* PairwiseSid /* nested */ */\n\
        const S: &str = \"PairwiseSub\";\nconst R: &str = r#\"a \" PairwiseSid\"#;\n\
        fn k<'a>(v: &'a SidLineageKind, s: PairwiseSectorKind) -> char { '\"' }\n";
    assert_eq!(with("client/src/extra.rs", extra), Vec::<String>::new());
    // 値を名指していても `static`／`const` の宣言でない形。
    let not_items = "fn g<const N: usize>(s: &'static str, p: *const u8) {}\n\
        impl<T, const N: usize> W<T, N> {}\n\
        const fn h() -> Option<PairwiseSub> { None }\n\
        fn i(s: &'static PairwiseSid, p: *const PairwiseSub) {}\n\
        static NAMES: [&str; 1] = [\"a\"];\n";
    let parsed = parse(&tokens(not_items).expect("字句")).expect("読める形");
    assert_eq!(parsed.conversions, Vec::<String>::new());
}

#[test]
fn scan_fails_closed() {
    assert!(check(&[]).is_err());
    let mut missing = real().to_vec();
    missing.retain(|(p, _)| p != PG);
    assert!(check(&missing).is_err());
    for broken in ["fn f(a: u8", "/* open", "const S: &str = \"open"] {
        let mut files = real().to_vec();
        files.push(("client/src/broken.rs".into(), broken.into()));
        assert!(check(&files).is_err(), "{broken}");
    }
}

/// `src` の trait `name` の関数の (名前, 戻り値の字句列)。
fn port_returns(src: &str, name: &str) -> Vec<(String, Vec<String>)> {
    let t = tokens(src).expect("字句");
    let at = t
        .windows(2)
        .position(|w| w[0] == "trait" && w[1] == name)
        .expect(name);
    let open = until(&t, at, &["{"]).expect("開き");
    let end = closing(&t, open).expect("閉じ");
    let funcs = parse(&t[at - 1..=end]).expect("宣言").funcs;
    funcs.into_iter().map(|f| (f.name, f.output)).collect()
}

/// `db-tests` の試験の確認専用の口（本番メンバーの `src/` にある）。行数と試行の結果だけを返す形を、
/// 戻り値の字句列の完全一致で固定する。合否に入れるかは人が決める。
#[test]
fn test_only_ports_return_counts_and_outcomes_only() {
    let base = crates_dir().join("db-tests/src/contract");
    for (file, name, ret, ops) in [
        (
            "pairwise_id.rs",
            "PairwiseIdReadBack",
            "Result<u64, StoreError>",
            ["count_sub_rows", "count_sid_rows"],
        ),
        (
            "pairwise_id/tamper.rs",
            "PairwiseTamperProbe",
            "PairwiseTamperOutcome",
            ["try_tamper_sub", "try_tamper_sid"],
        ),
    ] {
        let src = fs::read_to_string(base.join(file)).expect(file);
        let shape = format!("-> impl Future<Output = {ret}> + Send");
        let want = tokens(&shape).expect("字句");
        let want: Vec<_> = ops.map(|op| (op.to_owned(), want.clone())).into();
        assert_eq!(port_returns(&src, name), want, "{name}");
        // 値を足した形や別の型へ替えた形は一致しない。
        let from = format!("Output = {ret}>");
        assert!(src.contains(&from), "{from}");
        for other in [
            format!("({ret}, String)"),
            "Result<(u64, &str), StoreError>".to_owned(),
            "Box<str>".to_owned(),
        ] {
            let changed = src.replacen(&from, &format!("Output = {other}>"), 1);
            assert_ne!(port_returns(&changed, name), want, "{name} {other}");
        }
    }
}
