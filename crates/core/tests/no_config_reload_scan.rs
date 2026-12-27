//! 設定の再読み込みの口が本体に無いことの走査（`TASK-298` の 6/8・#460。参照: `OCL-8`・`OCL-2`・`HOST-22`・`LIB-2`・`D-2026-10-30-1`・`D-2026-10-17-47`）。
//!
//! 読み方: 本体 4 crate（`core`・`secret`・`db-tests`・`client`）の `src/` の全 `.rs`（コメントを除く。`#[cfg(test)]` も数える）と `Cargo.toml` を、
//! 規則 RL1〜RL8 で数える（0 件で合格）。RL1 待ち受け・RL2 シグナル・RL3 監視と更新時刻・RL4 再読み込みの名前・
//! RL5 登録の `&mut self`・RL6 登録の内部の可変性とファイル・環境変数・RL7 `AuthConfig`・`ValidConfig` の `&mut self`（空白・ライフタイム付きも。`auth_config.rs`・`auth_config/` 配下の本番ファイルの全体と、`core/src/` の本番ファイルの型名を含む `impl`）・RL8 監視系の直接の依存。
//! 外す口（許可リスト・環境変数・feature）は置かない（`DPOL-30`〜`DPOL-32`）。誤検出は語の一覧か名前を直して解く。
//!
//! 限界: 一覧に無い名前、マクロで組む名前、推移の依存（runtime・HTTP は `make lib-deps`）、組込み先の実行時の経路は見えない。
//! 規則 ID と語の一覧は提案で、人の確認待ち。〔仮想〕の確認で `OCL-8` を確定にせず（`ACPT-7`）、`TASK-83` の代わりにならない。

use std::fs;
use std::path::{Path, PathBuf};

const BODY_CRATES: [&str; 4] = ["core", "secret", "db-tests", "client"];

const RL1: [&str; 3] = ["TcpListener", "UnixListener", "UdpSocket"];
const RL2: [&str; 9] = [
    "signal_hook",
    "tokio::signal",
    "ctrlc",
    "sigaction",
    "libc::signal",
    "nix::sys::signal",
    "SIGHUP",
    "SIGUSR1",
    "SIGUSR2",
];
const RL3: [&str; 9] = [
    "notify::",
    "notify_debouncer",
    "inotify",
    "kqueue",
    "fsevent",
    "RecommendedWatcher",
    "PollWatcher",
    "hotwatch",
    ".modified()",
];
const RL4_PREFIXES: [&str; 8] = [
    "hot_reload",
    "reconfigure",
    "set_config",
    "replace_config",
    "swap_config",
    "apply_config",
    "update_config",
    "refresh_config",
];
const RL6: [&str; 14] = [
    "Cell<",
    "RefCell",
    "Mutex",
    "RwLock",
    "Atomic",
    "OnceLock",
    "OnceCell",
    "LazyLock",
    "static mut",
    "thread_local!",
    "ArcSwap",
    "std::fs",
    "fs::",
    "env::",
];
const RL8: [&str; 7] = [
    "signal-hook",
    "notify",
    "inotify",
    "ctrlc",
    "hotwatch",
    "kqueue",
    "fsevent",
];

const REGISTRY: &str = "core/src/client_registry.rs";
const REGISTRY_LOAD: &str = "core/src/client_registry/load.rs";
const AUTH_CONFIG: &str = "core/src/auth_config.rs";
const AUTH_CONFIG_DIR: &str = "core/src/auth_config/";

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates ディレクトリ")
        .to_path_buf()
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|_| panic!("{} を読めない", dir.display()));
    for e in entries {
        let p = e.expect("エントリ").path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// `"` で始まる文字列の直後の位置（閉じなければ末尾）。
fn string_end(b: &[u8], i: usize) -> usize {
    let mut j = i + 1;
    while j < b.len() {
        match b[j] {
            b'\\' => j += 2,
            b'"' => return j + 1,
            _ => j += 1,
        }
    }
    b.len()
}

/// 接頭辞（`r`・`br`・`cr`）の直後 `j` から raw 文字列が始まるなら、その直後の位置。
fn raw_string_end(b: &[u8], j: usize) -> Option<usize> {
    let mut k = j;
    while b.get(k) == Some(&b'#') {
        k += 1;
    }
    if b.get(k) != Some(&b'"') {
        return None;
    }
    let hashes = k - j;
    let mut m = k + 1;
    while m < b.len() {
        if b[m] == b'"' && b[m + 1..].iter().take_while(|&&c| c == b'#').count() >= hashes {
            return Some(m + 1 + hashes);
        }
        m += 1;
    }
    Some(b.len())
}

/// `'` で始まる文字リテラルの直後の位置。ライフタイムなら `None`。
fn char_end(src: &str, i: usize) -> Option<usize> {
    let b = src.as_bytes();
    if *b.get(i + 1)? == b'\\' {
        let end = (i + 14).min(b.len());
        return (i + 3..end).find(|&j| b[j] == b'\'').map(|j| j + 1);
    }
    let e = i + 1 + src[i + 1..].chars().next()?.len_utf8();
    (b.get(e) == Some(&b'\'')).then_some(e + 1)
}

/// コメントを空白に置き換える（改行は残す）。文字列・raw 文字列・文字リテラルの中は触れない。
/// path 属性の検出専用。
fn blank_comments(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    out[i] = b' ';
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let mut depth = 0usize;
                while i < b.len() {
                    let pair = (b[i], b.get(i + 1).copied());
                    if pair == (b'/', Some(b'*')) {
                        depth += 1;
                        out[i..i + 2].fill(b' ');
                        i += 2;
                    } else if pair == (b'*', Some(b'/')) {
                        depth -= 1;
                        out[i..i + 2].fill(b' ');
                        i += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        if b[i] != b'\n' {
                            out[i] = b' ';
                        }
                        i += 1;
                    }
                }
            }
            b'"' => i = string_end(b, i),
            b'\'' => i = char_end(src, i).unwrap_or(i + 1),
            c if is_ident(c) => {
                let s = i;
                while i < b.len() && is_ident(b[i]) {
                    i += 1;
                }
                if matches!(&b[s..i], b"r" | b"br" | b"cr") {
                    i = raw_string_end(b, i).unwrap_or(i);
                }
            }
            _ => i += 1,
        }
    }
    String::from_utf8(out).expect("コメントは ASCII の空白に置き換わる")
}

/// 属性（`[` の位置 `start` から対応する `]` まで）の中の識別子 `path` の行番号を `hits` に足し、直後の位置を返す。
fn scan_attr(t: &str, start: usize, hits: &mut Vec<usize>) -> usize {
    let b = t.as_bytes();
    let (mut i, mut depth) = (start, 0usize);
    let line_of = |at: usize| b[..at].iter().filter(|&&c| c == b'\n').count() + 1;
    while i < b.len() {
        match b[i] {
            b'[' => {
                depth += 1;
                i += 1;
            }
            b']' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return i;
                }
            }
            b'"' => i = string_end(b, i),
            b'\'' => i = char_end(t, i).unwrap_or(i + 1),
            c if is_ident(c) => {
                let (s, mut e) = (i, i);
                while e < b.len() && is_ident(b[e]) {
                    e += 1;
                }
                let (mut name_s, mut name_e) = (s, e);
                if matches!(&b[s..e], b"r" | b"br" | b"cr") {
                    if let Some(end) = raw_string_end(b, e) {
                        i = end;
                        continue;
                    }
                    if &b[s..e] == b"r" && b.get(e) == Some(&b'#') {
                        // raw 識別子 `r#path`
                        name_s = e + 1;
                        name_e = name_s;
                        while name_e < b.len() && is_ident(b[name_e]) {
                            name_e += 1;
                        }
                    }
                }
                if &b[name_s..name_e] == b"path" {
                    hits.push(line_of(s));
                }
                i = name_e;
            }
            _ => i += 1,
        }
    }
    i
}

/// 属性の中に識別子 `path`（raw 識別子を含む。単語の完全一致。文字列の中は除く）がある行番号。
/// `=` の有無・コメントの位置・`cfg_attr` の入れ子によらず数える。広めに拒否する側に倒す。
fn path_attr_lines(src: &str) -> Vec<usize> {
    let t = blank_comments(src);
    let b = t.as_bytes();
    let mut hits = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'#' => {
                let mut j = i + 1;
                while j < b.len() && (b[j] == b'!' || b[j].is_ascii_whitespace()) {
                    j += 1;
                }
                i = if b.get(j) == Some(&b'[') {
                    scan_attr(&t, j, &mut hits)
                } else {
                    i + 1
                };
            }
            b'"' => i = string_end(b, i),
            b'\'' => i = char_end(&t, i).unwrap_or(i + 1),
            c if is_ident(c) => {
                let s = i;
                while i < b.len() && is_ident(b[i]) {
                    i += 1;
                }
                if matches!(&b[s..i], b"r" | b"br" | b"cr") {
                    i = raw_string_end(b, i).unwrap_or(i);
                }
            }
            _ => i += 1,
        }
    }
    hits
}

/// （ファイル名, 本文）の組の並び。
type Texts = Vec<(String, String)>;
type Inputs = (Texts, Texts);

fn rs_texts(crate_name: &str) -> Vec<(String, String)> {
    let src = crates_dir().join(crate_name).join("src");
    let mut files = Vec::new();
    rs_files(&src, &mut files);
    files.sort();
    files
        .into_iter()
        .map(|f| {
            let rel = f
                .strip_prefix(&src)
                .expect("src 配下")
                .display()
                .to_string();
            let text = fs::read_to_string(&f).unwrap_or_else(|_| panic!("{rel} を読めない"));
            (format!("{crate_name}/src/{rel}"), text)
        })
        .collect()
}

fn line_of(text: &str, at: usize) -> usize {
    text.as_bytes()[..at]
        .iter()
        .filter(|&&c| c == b'\n')
        .count()
        + 1
}

/// `needle` の出現の行番号（全て）。
fn find_all(text: &str, needle: &str) -> Vec<usize> {
    text.match_indices(needle)
        .map(|(i, _)| line_of(text, i))
        .collect()
}

/// `&mut self`（`& mut self`・`&'a mut self` を含む）の出現の行番号。
fn find_mut_self(text: &str) -> Vec<usize> {
    let b = text.as_bytes();
    text.match_indices("mut self")
        .filter(|(i, _)| {
            let mut j = *i;
            let skip_ws = |mut j: usize| {
                while j > 0 && b[j - 1].is_ascii_whitespace() {
                    j -= 1;
                }
                j
            };
            j = skip_ws(j);
            if j > 0 && (b[j - 1].is_ascii_alphanumeric() || b[j - 1] == b'_') {
                let mut k = j;
                while k > 0 && (b[k - 1].is_ascii_alphanumeric() || b[k - 1] == b'_') {
                    k -= 1;
                }
                if k > 0 && b[k - 1] == b'\'' {
                    j = skip_ws(k - 1);
                }
            }
            j > 0 && b[j - 1] == b'&'
        })
        .map(|(i, _)| line_of(text, i))
        .collect()
}

/// 本番の部分: 最初の `#[cfg(test)] mod ...` の行より前。
/// 項目単位の `#[cfg(test)]`（`mod` 以外）は本番の部分を切らない（後ろの本番コードを外さないため）。
fn prod_part(text: &str) -> &str {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut off = 0;
    for (i, l) in lines.iter().enumerate() {
        if l.trim() == "#[cfg(test)]" {
            let next = lines[i + 1..]
                .iter()
                .map(|x| x.trim())
                .find(|x| !x.is_empty() && !x.starts_with("#["));
            if next.is_some_and(|x| x.starts_with("mod ") || x.starts_with("pub mod ")) {
                return &text[..off];
            }
        }
        off += l.len();
    }
    text
}

fn is_test_file(name: &str) -> bool {
    name.ends_with("tests.rs") || name.contains("/tests/")
}

fn in_registry(name: &str) -> bool {
    name == REGISTRY || name.starts_with("core/src/client_registry/")
}

/// 文字列・raw 文字列・文字リテラルの中身を空白にする（長さと改行は保つ。波括弧の対応を数えるため）。
fn blank_literals(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = b.to_vec();
    let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
        for c in &mut out[from..to.min(b.len())] {
            if *c != b'\n' {
                *c = b' ';
            }
        }
    };
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'"' => {
                let e = string_end(b, i);
                blank(&mut out, i, e);
                i = e;
            }
            b'\'' => match char_end(src, i) {
                Some(e) => {
                    blank(&mut out, i, e);
                    i = e;
                }
                None => i += 1,
            },
            c if is_ident(c) => {
                let s = i;
                while i < b.len() && is_ident(b[i]) {
                    i += 1;
                }
                if matches!(&b[s..i], b"r" | b"br" | b"cr")
                    && let Some(e) = raw_string_end(b, i)
                {
                    blank(&mut out, i, e);
                    i = e;
                }
            }
            _ => i += 1,
        }
    }
    String::from_utf8(out).expect("空白への置き換えは ASCII")
}

fn has_word(h: &str, w: &str) -> bool {
    let b = h.as_bytes();
    h.match_indices(w).any(|(i, _)| {
        (i == 0 || !is_ident(b[i - 1])) && b.get(i + w.len()).is_none_or(|c| !is_ident(*c))
    })
}

/// 型名 `types` のどれかを含む `impl` ヘッダ（ジェネリクス・トレイト実装・`where` を含む）の
/// ブロック本文の `mut self` を数える。ヘッダの形は問わない。対象のブロックが 0 件なら `Err`。
fn mut_self_in_impls(
    text: &str,
    types: &[&str],
    rule: &str,
    name: &str,
) -> Result<Vec<String>, String> {
    let code = blank_literals(text);
    let b = code.as_bytes();
    let (mut v, mut found) = (Vec::new(), 0usize);
    for (i, _) in code.match_indices("impl") {
        if (i > 0 && is_ident(b[i - 1])) || b.get(i + 4).is_some_and(|c| is_ident(*c)) {
            continue;
        }
        let Some(open) = code[i..].find('{').map(|k| i + k) else {
            continue;
        };
        if code[i..open].contains(';') || !types.iter().any(|t| has_word(&code[i..open], t)) {
            continue;
        }
        let (mut depth, mut end) = (0usize, None);
        for (k, c) in code[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(open + k);
                        break;
                    }
                }
                _ => {}
            }
        }
        // 閉じないブロックは末尾までを対象にする（見逃す方向に倒さない）。
        let end = end.unwrap_or(code.len());
        found += 1;
        for (k, _) in code[open..end].match_indices("mut self") {
            v.push(format!("{rule} {name}:{}", line_of(&code, open + k)));
        }
    }
    if found == 0 {
        return Err(format!("{name}: 型 {types:?} の impl が無い"));
    }
    Ok(v)
}

/// 識別子 `fn` の直後の名前。
fn fn_names(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (i, _) in text.match_indices("fn ") {
        if i > 0 && is_ident(text.as_bytes()[i - 1]) {
            continue;
        }
        let name: String = text[i + 3..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty() {
            out.push((line_of(text, i), name));
        }
    }
    out
}

/// 依存名の照合用: 引用符（`"`・`'`）を除き、`_` を `-` にそろえる。
fn norm_dep(k: &str) -> String {
    k.trim_matches(|c| c == '"' || c == '\'').replace('_', "-")
}

fn manifest_violations(name: &str, text: &str) -> Vec<String> {
    let mut v = Vec::new();
    let mut in_deps = false;
    let mut table_key: Option<String> = None;
    for (n, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            let h = line.trim_matches(|c| c == '[' || c == ']').trim();
            let kind = |s: &str| s.ends_with("dependencies") && !s.ends_with("dev-dependencies");
            in_deps = kind(h);
            table_key = h
                .rsplit_once('.')
                .filter(|(p, _)| kind(p))
                .map(|(_, k)| k.to_string());
            if let Some(k) = &table_key {
                let k = norm_dep(k);
                let k = k.as_str();
                if RL8.iter().any(|p| k.starts_with(p)) {
                    v.push(format!("RL8 {name}:{} {k}", n + 1));
                }
            }
            continue;
        }
        if !in_deps && table_key.is_none() {
            continue;
        }
        let key = line.split(['=', ' ']).next().unwrap_or("");
        let key = norm_dep(key);
        let key = key.as_str();
        let renamed = RL8.iter().any(|p| {
            let l = line.replace('_', "-");
            l.contains(&format!("\"{p}")) || l.contains(&format!("'{p}"))
        });
        if (in_deps && RL8.iter().any(|p| key.starts_with(p))) || renamed {
            v.push(format!("RL8 {name}:{} {key}", n + 1));
        }
    }
    v
}

const CONFIG_TYPES: [&str; 2] = ["AuthConfig", "ValidConfig"];

/// 走査の本体。`Err` は検査不能（錨や対象が無い）で、失敗として扱う。
fn check(
    files: &[(String, String)],
    manifests: &[(String, String)],
) -> Result<Vec<String>, String> {
    if files.is_empty() {
        return Err("走査するファイルが 0 件".into());
    }
    for c in BODY_CRATES {
        if !files
            .iter()
            .any(|(n, _)| n.starts_with(&format!("{c}/src/")))
        {
            return Err(format!("{c}/src に対象が無い"));
        }
        if !manifests
            .iter()
            .any(|(n, _)| n == &format!("{c}/Cargo.toml"))
        {
            return Err(format!("{c}/Cargo.toml が無い"));
        }
    }
    let mut v = Vec::new();
    let mut texts: Vec<(&str, String)> = Vec::new();
    for (name, src) in files {
        let t = blank_comments(src);
        for l in path_attr_lines(src) {
            v.push(format!("RL0 {name}:{l} path 属性"));
        }
        for (rule, words) in [("RL1", &RL1[..]), ("RL2", &RL2[..]), ("RL3", &RL3[..])] {
            for w in words {
                v.extend(
                    find_all(&t, w)
                        .into_iter()
                        .map(|l| format!("{rule} {name}:{l} {w}")),
                );
            }
        }
        for (l, f) in fn_names(&t) {
            if f.contains("reload") || RL4_PREFIXES.iter().any(|p| f.starts_with(p)) {
                v.push(format!("RL4 {name}:{l} {f}"));
            }
        }
        if in_registry(name) && !is_test_file(name) {
            let p = prod_part(&t);
            for w in RL6 {
                v.extend(
                    find_all(p, w)
                        .into_iter()
                        .map(|l| format!("RL6 {name}:{l} {w}")),
                );
            }
        }
        texts.push((name.as_str(), t));
    }
    let get = |name: &str| {
        texts
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, t)| t.as_str())
    };
    const REG_TYPES: [&str; 4] = [
        "ClientRegistration",
        "LoadedRegistrations",
        "RegistrationEntry",
        "RegistrationLifetimeLimits",
    ];
    let reg = get(REGISTRY).ok_or("client_registry.rs が無い")?;
    v.extend(mut_self_in_impls(
        prod_part(reg),
        &REG_TYPES,
        "RL5",
        REGISTRY,
    )?);
    let load = get(REGISTRY_LOAD).ok_or("client_registry/load.rs が無い")?;
    v.extend(mut_self_in_impls(
        prod_part(load),
        &REG_TYPES,
        "RL5",
        REGISTRY_LOAD,
    )?);
    // 上の 2 ファイル以外の registry の本番ファイルも、型名を含む impl は全て数える（0 件でもよい）。
    for (name, t) in &texts {
        let other = in_registry(name) && !is_test_file(name);
        if other
            && *name != REGISTRY
            && *name != REGISTRY_LOAD
            && let Ok(x) = mut_self_in_impls(prod_part(t), &REG_TYPES, "RL5", name)
        {
            v.extend(x);
        }
    }
    let ac = get(AUTH_CONFIG).ok_or("auth_config.rs が無い")?;
    let ac = prod_part(ac);
    if !ac.contains("impl AuthConfig {") {
        return Err("auth_config.rs に錨 `impl AuthConfig {` が無い".into());
    }
    v.extend(
        find_mut_self(ac)
            .into_iter()
            .map(|l| format!("RL7 {AUTH_CONFIG}:{l}")),
    );
    // `auth_config/` 配下の本番ファイルも全て数える（0 件でもよい。`OCL-8`）。
    for (name, t) in &texts {
        if name.starts_with(AUTH_CONFIG_DIR) && !is_test_file(name) {
            v.extend(
                find_mut_self(prod_part(t))
                    .into_iter()
                    .map(|l| format!("RL7 {name}:{l}")),
            );
        }
    }
    // 置き場によらず、型名を含む `impl` も数える。型ごとに 1 件も無ければ検査不能。
    for ty in CONFIG_TYPES {
        let mut found = false;
        for (name, t) in &texts {
            if !name.starts_with("core/src/") || is_test_file(name) {
                continue;
            }
            if let Ok(x) = mut_self_in_impls(prod_part(t), &[ty], "RL7", name) {
                found = true;
                // 値を消費する組み立て（`mut self`）は数えない。ファイル全体の走査と同じ行は重ねない。
                let borrowed: Vec<String> = find_mut_self(prod_part(t))
                    .into_iter()
                    .map(|l| format!("RL7 {name}:{l}"))
                    .collect();
                for hit in x {
                    if borrowed.contains(&hit) && !v.contains(&hit) {
                        v.push(hit);
                    }
                }
            }
        }
        if !found {
            return Err(format!("型 {ty} の impl が無い"));
        }
    }
    for (name, text) in manifests {
        v.extend(manifest_violations(name, text));
    }
    Ok(v)
}

fn real_inputs() -> Inputs {
    let mut files = Vec::new();
    let mut manifests = Vec::new();
    for c in BODY_CRATES {
        files.extend(rs_texts(c));
        let m = crates_dir().join(c).join("Cargo.toml");
        manifests.push((
            format!("{c}/Cargo.toml"),
            fs::read_to_string(m).unwrap_or_else(|_| panic!("{c}/Cargo.toml を読めない")),
        ));
    }
    (files, manifests)
}

/// `OCL-8`: 稼働中の設定を変える口（再読み込み）が本体に 0 件。
#[test]
fn ocl8_no_config_reload_path_in_body_crates() {
    let (files, manifests) = real_inputs();
    assert!(
        files.len() >= 20,
        "走査するファイルが少なすぎる: {}",
        files.len()
    );
    assert_eq!(check(&files, &manifests), Ok(vec![]));
}

// 以下は走査自身の確認（陽性対照・陰性対照）。

fn base() -> Inputs {
    let mut files: Vec<(String, String)> = BODY_CRATES
        .iter()
        .map(|c| (format!("{c}/src/lib.rs"), "pub fn f() {}\n".to_string()))
        .collect();
    files.retain(|(n, _)| n != "core/src/lib.rs");
    files.push(("core/src/lib.rs".into(), "pub fn f() {}\n".into()));
    files.push((
        REGISTRY.into(),
        "impl ClientRegistration {\n    pub fn id(&self) {}\n}\n".into(),
    ));
    files.push((
        REGISTRY_LOAD.into(),
        "impl LoadedRegistrations {\n    pub fn n(&self) {}\n}\n".into(),
    ));
    files.push(("core/src/valid.rs".into(), "impl ValidConfig {}\n".into()));
    files.push((
        AUTH_CONFIG.into(),
        "impl AuthConfig {\n    pub fn with_x(mut self) -> Self { self }\n}\n".into(),
    ));
    let manifests = BODY_CRATES
        .iter()
        .map(|c| {
            (
                format!("{c}/Cargo.toml"),
                "[dependencies]\nserde = \"1\"\n\n[dev-dependencies]\nnotify = \"6\"\n".to_string(),
            )
        })
        .collect();
    (files, manifests)
}

fn with_file(name: &str, text: &str) -> Vec<String> {
    let (mut files, manifests) = base();
    files.retain(|(n, _)| n != name);
    files.push((name.into(), text.into()));
    check(&files, &manifests).expect("錨はある")
}

fn rules(v: &[String]) -> Vec<&str> {
    let mut r: Vec<&str> = v.iter().map(|s| s.split(' ').next().unwrap()).collect();
    r.dedup();
    r
}

#[test]
fn clean_base_passes_and_with_builder_is_not_a_path() {
    let (files, manifests) = base();
    assert_eq!(check(&files, &manifests), Ok(vec![]));
}

#[test]
fn rl1_to_rl4_are_detected_in_any_file() {
    for (text, rule) in [
        ("fn a() { let _ = TcpListener::bind(x); }", "RL1"),
        ("fn a() { let _: UdpSocket; }", "RL1"),
        ("fn a() { signal_hook::flag::register(); }", "RL2"),
        ("const S: i32 = SIGHUP;", "RL2"),
        ("use tokio::signal::unix;", "RL2"),
        ("use notify::Watcher;", "RL3"),
        ("fn a() { let _ = m.modified(); }", "RL3"),
        ("pub fn reload_config() {}", "RL4"),
        ("pub fn try_hot_reload() {}", "RL4"),
        ("pub fn apply_config_now() {}", "RL4"),
    ] {
        let v = with_file("secret/src/lib.rs", text);
        assert_eq!(rules(&v), vec![rule], "{text}: {v:?}");
    }
}

#[test]
fn words_in_comments_are_not_counted_but_strings_are() {
    assert!(
        with_file(
            "secret/src/lib.rs",
            "// TcpListener SIGHUP fn reload()\n/* inotify */\n"
        )
        .is_empty()
    );
    assert_eq!(
        rules(&with_file(
            "secret/src/lib.rs",
            "const S: &str = \"inotify\";\n"
        )),
        vec!["RL3"]
    );
}

#[test]
fn rl5_detects_mut_self_in_registration_blocks_only() {
    let v = with_file(
        REGISTRY,
        "impl ClientRegistration {\n    pub fn set(&mut self) {}\n}\n",
    );
    assert_eq!(rules(&v), vec!["RL5"]);
    let v = with_file(
        REGISTRY_LOAD,
        "impl LoadedRegistrations {\n    fn x(mut self) {}\n}\n",
    );
    assert_eq!(rules(&v), vec!["RL5"]);
    // 別の型の `&mut self` は RL5 に数えない。
    let ok = with_file(
        REGISTRY_LOAD,
        "impl LoadedRegistrations {}\nimpl Slots {\n    fn t(&mut self) {}\n}\n",
    );
    assert!(ok.is_empty(), "{ok:?}");
}

/// RL5 の錨は impl ヘッダの形によらない（ジェネリクス・トレイト実装・別ファイル・文字列中の波括弧）。
#[test]
fn rl5_detects_other_impl_header_forms() {
    for (name, text) in [
        (
            REGISTRY,
            "impl<'a> ClientRegistration<'a> {\n    fn s(&mut self) {}\n}\n",
        ),
        (
            REGISTRY,
            "impl Tr for ClientRegistration {\n    fn s(&mut self) {}\n}\n",
        ),
        (
            REGISTRY,
            "impl ClientRegistration\n{\n    fn s(&mut self) {}\n}\n",
        ),
        (
            REGISTRY_LOAD,
            "impl LoadedRegistrations {}\nimpl Tr for LoadedRegistrations where X: Y {\n    fn s(&mut self) {}\n}\n",
        ),
        (
            "core/src/client_registry/more.rs",
            "impl ClientRegistration {\n    fn s(&mut self) {}\n}\n",
        ),
        (
            REGISTRY_LOAD,
            "impl LoadedRegistrations {}\nimpl RegistrationEntry {\n    fn s(&mut self) {}\n}\n",
        ),
        (
            "core/src/client_registry/more.rs",
            "impl RegistrationLifetimeLimits {\n    fn s(&mut self) {}\n}\n",
        ),
        (
            REGISTRY,
            "impl ClientRegistration {\n    fn f() { let _ = \"{\"; }\n    fn s(&mut self) {}\n}\n",
        ),
    ] {
        let v = with_file(name, text);
        assert_eq!(rules(&v), vec!["RL5"], "{text}: {v:?}");
    }
    // 項目単位の `#[cfg(test)]` の後ろの本番コードも数える。
    let v = with_file(
        REGISTRY,
        "#[cfg(test)]\nfn t() {}\nimpl ClientRegistration {\n    fn s(&mut self) {}\n}\n",
    );
    assert_eq!(rules(&v), vec!["RL5"], "{v:?}");
    let v = with_file(
        "core/src/client_registry/more.rs",
        "#[cfg(test)]\nfn t() {}\nuse std::sync::Mutex;\n",
    );
    assert_eq!(rules(&v), vec!["RL6"], "{v:?}");
}

#[test]
fn rl6_detects_interior_mutability_and_io_in_registry_prod_part_only() {
    for w in RL6 {
        let v = with_file(
            "core/src/client_registry/extra.rs",
            &format!("fn a() {{ let _ = {w}; }}\n"),
        );
        assert!(rules(&v).contains(&"RL6"), "{w}: {v:?}");
    }
    let tail = "fn a() {}\n#[cfg(test)]\nmod t { use std::sync::Mutex; }\n";
    assert!(with_file("core/src/client_registry/extra.rs", tail).is_empty());
    let v = with_file(
        "core/src/client_registry/extra_tests.rs",
        "use std::sync::Mutex;\n",
    );
    assert!(v.is_empty(), "{v:?}");
    // registry の外は RL6 の範囲外。
    assert!(with_file("core/src/other.rs", "use std::sync::Mutex;\n").is_empty());
}

#[test]
fn rl7_detects_spaced_and_lifetime_mut_self() {
    for src in [
        "fn s(& mut self) {}",
        "fn s(&'a mut self) {}",
        "fn s(&'a  mut self) {}",
    ] {
        let v = with_file(AUTH_CONFIG, &format!("impl AuthConfig {{\n    {src}\n}}\n"));
        assert_eq!(rules(&v), vec!["RL7"], "{src}");
    }
}

#[test]
fn rl7_detects_mut_self_in_auth_config_but_not_consuming_builders() {
    let v = with_file(
        AUTH_CONFIG,
        "impl AuthConfig {\n    pub fn set(&mut self) {}\n}\n",
    );
    assert_eq!(rules(&v), vec!["RL7"]);
    assert!(
        with_file(
            AUTH_CONFIG,
            "impl AuthConfig {\n    pub fn w(mut self) -> Self { self }\n}\n"
        )
        .is_empty()
    );
}

#[test]
fn rl7_detects_mut_self_in_files_under_auth_config_dir() {
    for name in [
        "core/src/auth_config/validate.rs",
        "core/src/auth_config/nested/more.rs",
    ] {
        let v = with_file(
            name,
            "impl AuthConfig {\n    pub fn update(&mut self) {}\n}\n",
        );
        assert_eq!(v, vec![format!("RL7 {name}:2")]);
    }
    // 項目単位の `#[cfg(test)]` の後ろの本番コードも数える。
    let v = with_file(
        "core/src/auth_config/validate.rs",
        "#[cfg(test)]\nfn t() {}\nimpl AuthConfig {\n    fn s(&'a mut self) {}\n}\n",
    );
    assert_eq!(rules(&v), vec!["RL7"], "{v:?}");
    // 値を消費する組み立てと読み出し、試験の部分は数えない。
    let ok = with_file(
        "core/src/auth_config/validate.rs",
        "impl AuthConfig {\n    pub fn w(mut self) -> Self { self }\n    pub fn r(&self) {}\n}\n#[cfg(test)]\nmod t { fn s(&mut self) {} }\n",
    );
    assert!(ok.is_empty(), "{ok:?}");
}

#[test]
fn rl7_detects_mut_self_in_config_impls_anywhere_in_core() {
    for ty in ["AuthConfig", "ValidConfig"] {
        let text = format!("impl {ty} {{\n    pub fn set(&mut self) {{}}\n}}\n");
        let v = with_file("core/src/other.rs", &text);
        assert_eq!(v, vec!["RL7 core/src/other.rs:2".to_string()]);
    }
}

#[test]
fn rl7_missing_config_impl_is_not_inspectable() {
    let (mut files, manifests) = base();
    files.retain(|(n, _)| n != "core/src/valid.rs");
    assert!(check(&files, &manifests).is_err());
}

#[test]
fn rl8_detects_watcher_dependencies_but_not_dev_dependencies() {
    for text in [
        "[dependencies]\nnotify = \"6\"\n",
        "[dependencies]\nnotify-debouncer-mini = { version = \"0.4\" }\n",
        "[build-dependencies]\nsignal-hook = \"0.3\"\n",
        "[target.'cfg(unix)'.dependencies]\nctrlc = \"3\"\n",
        "[dependencies]\nsignal_hook = \"0.3\"\n",
        "[dependencies]\n'notify' = \"6\"\n",
        "[dependencies.'signal_hook']\nversion = \"0.3\"\n",
        "[dependencies]\nw = { package = 'inotify', version = \"0.10\" }\n",
        "[dependencies.hotwatch]\nversion = \"0.5\"\n",
        "[dependencies]\nw = { package = \"inotify\", version = \"0.10\" }\n",
    ] {
        let (files, mut manifests) = base();
        manifests[0].1 = text.into();
        let v = check(&files, &manifests).expect("錨はある");
        assert_eq!(rules(&v), vec!["RL8"], "{text}: {v:?}");
    }
}

#[test]
fn path_attribute_and_missing_targets_fail_closed() {
    let v = with_file("secret/src/lib.rs", "#[path = \"../x.rs\"]\nmod x;\n");
    assert_eq!(rules(&v), vec!["RL0"]);
    let (mut files, manifests) = base();
    files.retain(|(n, _)| n != AUTH_CONFIG);
    assert!(check(&files, &manifests).is_err());
    let (mut files, manifests) = base();
    files.retain(|(n, _)| n != REGISTRY_LOAD);
    files.push((REGISTRY_LOAD.into(), "fn x() {}\n".into()));
    assert!(check(&files, &manifests).is_err());
    assert!(check(&[], &[]).is_err());
    let (files, mut manifests) = base();
    manifests.pop();
    assert!(check(&files, &manifests).is_err());
}
