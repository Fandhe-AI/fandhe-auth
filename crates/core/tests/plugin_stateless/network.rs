//! `plugin-*` のソースと manifest に、直接通信の手段の語が無いことの走査（`HOST-9`・`PLG-22`。TASK-723）。
//!
//! 限界:
//! - 識別子の語の照合で、推移の依存・マクロ・外部 crate の中・ブロックコメントは区別も検出もできない。
//! - 同じプロセスの悪意のあるコードからの隔離ではない（`PLG-22`）。人のレビュー（`TASK-83`）の代わりではない。
//! - 合格は `HOST-9` を確定にしない（`ACPT-7`）。

use std::fs;

use super::{plugin_crates, words};

const NETWORK_WORDS: [&str; 30] = [
    "net",
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "UnixStream",
    "UnixListener",
    "UnixDatagram",
    "ToSocketAddrs",
    "process",
    "Command",
    "reqwest",
    "ureq",
    "isahc",
    "surf",
    "hyper",
    "hyper_util",
    "curl",
    "attohttpc",
    "minreq",
    "awc",
    "socket2",
    "mio",
    "tokio",
    "async_std",
    "smol",
    "libc",
    "rustls",
    "native_tls",
    "openssl",
    "web_sys",
];

/// Rust のソースの禁止の語（語, 行番号）。
fn scan_source(src: &str) -> Vec<(String, usize)> {
    words(src)
        .into_iter()
        .filter(|(w, _, _)| NETWORK_WORDS.contains(&w.as_str()))
        .map(|(w, line, _)| (w, line))
        .collect()
}

/// manifest の禁止の語。`#` の行は除く。`-` で区切った部分と、`-` を `_` にした全体の両方で照合する。
fn scan_manifest(toml: &str) -> Vec<(String, usize)> {
    let mut hits = Vec::new();
    for (i, line) in toml.lines().enumerate() {
        if line.trim_start().starts_with('#') {
            continue;
        }
        let tokens = line.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '-'));
        for token in tokens.filter(|t| !t.is_empty()) {
            let whole = token.replace('-', "_");
            let parts = token.split('-').chain(std::iter::once(whole.as_str()));
            if let Some(w) = parts.into_iter().find(|p| NETWORK_WORDS.contains(p)) {
                hits.push((w.to_owned(), i + 1));
            }
        }
    }
    hits
}

#[test]
fn host_9_scan_detects_each_network_word() {
    for w in NETWORK_WORDS {
        assert!(!scan_source(&format!("use x::{w};")).is_empty(), "{w}");
        assert!(!scan_manifest(&format!("{w} = \"1\"")).is_empty(), "{w}");
    }
    for manifest in [
        "native-tls = \"1\"",
        "async-std = \"1\"",
        "web-sys = \"0.3\"",
        "tokio-rustls = \"0.26\"",
        "http = { package = \"reqwest\", version = \"0.12\" }",
    ] {
        assert!(!scan_manifest(manifest).is_empty(), "{manifest}");
    }
    // 陰性対照。
    assert!(scan_source("// reqwest は使わない\nlet network = processed;").is_empty());
    assert!(scan_manifest("# reqwest は使わない\nnetwork-types = \"1\"").is_empty());
}

#[test]
fn host_9_plugin_crates_have_no_direct_network_means() {
    let (crates, mut files) = plugin_crates();
    for c in &crates {
        files.push(c.join("Cargo.toml"));
    }
    let mut found = Vec::new();
    for f in &files {
        let src = fs::read_to_string(f).unwrap_or_else(|_| panic!("{} を読めない", f.display()));
        let hits = if f.extension().is_some_and(|x| x == "rs") {
            scan_source(&src)
        } else {
            scan_manifest(&src)
        };
        for (w, line) in hits {
            found.push(format!("{}:{line} {w}", f.display()));
        }
    }
    assert!(
        found.is_empty(),
        "直接通信の語が {} 件: {found:?}",
        found.len()
    );
}
