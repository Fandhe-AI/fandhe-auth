//! `ValidConnection`・`ConnectionRegistry`・`PinnedConnection` を作る所と渡す関数・trait の実装を固定する走査（`PLG-42`）。
//!
//! 検査を通さない作り方（関数・`Self { .. }`・`From`・`Default`・derive）を足すと落ちる。足すときは、検査を通ることを
//! 確かめてから、下の一覧を直す。あわせて、検査なしで「登録済み」を表していた型と口（`RegisteredConnection`・
//! `ConnectionLookup`）が公開にも crate の中にも無いことと、固定した接続（`PinnedConnection`）を作る所と返す口を固定し、
//! 接続 ID の重ねた確かめが開始の中で Plugin の確かめ・乱数より前にあることを固定する。限界: `use` の別名、マクロが作る項目、型の別名を返す関数は見えない。
//! 〔仮想〕の静的な走査で、人のレビュー（`TASK-83`）の代わりにならない。

use std::fs;
use std::path::Path;

const TYPES: [&str; 3] = ["ValidConnection", "ConnectionRegistry", "PinnedConnection"];

fn names_type(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|word| TYPES.contains(&word))
}

/// 関数の宣言の行か（公開の範囲は問わない。非公開の関数も子の module から呼べる）。
fn declares_fn(code: &str) -> bool {
    code.contains("fn ")
        && ["pub", "fn ", "const ", "async "]
            .iter()
            .any(|start| code.starts_with(start))
}

/// `source` の中の、対象の型を返す関数・trait の実装・derive と、対象の型の `impl` の中で値を作る式。
fn surface(source: &str) -> Vec<String> {
    let lines: Vec<&str> = source
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect();
    let header = |at: usize| {
        let mut out = String::new();
        for line in &lines[at..] {
            out.push_str(line.split('{').next().unwrap_or(line).trim());
            out.push(' ');
            if line.contains('{') || line.trim_end().ends_with(';') {
                break;
            }
        }
        out.trim().to_owned()
    };
    let mut found = Vec::new();
    let mut inside = false;
    for (at, line) in lines.iter().enumerate() {
        let code = line.trim_start();
        if code.starts_with("impl") {
            let head = header(at);
            match head.split_once(" for ") {
                Some((_, target)) if names_type(target) => found.push(head.clone()),
                Some(_) => {}
                None => inside = names_type(&head),
            }
        } else if *line == "}" {
            inside = false;
        }
        if inside
            && (code.contains("Self {") || code.contains("Self("))
            && !code.contains("->")
            && !code.starts_with("impl")
        {
            found.push(format!("builds {code}"));
        }
        if declares_fn(code) {
            let head = header(at);
            if let Some((name, output)) = head.split_once("->")
                && (names_type(output) || (inside && output.contains("Self")))
            {
                let name = name.split("fn ").nth(1).unwrap_or(name);
                let name = name.split(['(', '<']).next().unwrap_or(name);
                found.push(format!("fn {name}"));
            }
        }
        if TYPES
            .iter()
            .any(|t| code.starts_with(&format!("pub struct {t} ")))
        {
            let derives = lines[..at].iter().rev().take_while(|l| l.starts_with("#["));
            found.extend(
                derives
                    .filter(|l| l.contains("derive"))
                    .map(|l| (*l).to_owned()),
            );
        }
    }
    found
}

fn walk(dir: &Path, out: &mut Vec<String>) {
    for entry in fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            walk(&path, out);
        } else if name.ends_with(".rs") && !name.ends_with("_tests.rs") {
            let source = fs::read_to_string(&path).expect("source");
            out.extend(surface(&source).iter().map(|f| format!("{name}: {f}")));
        }
    }
}

#[test]
fn plg42_only_the_checked_paths_hand_out_connections() {
    let mut found = Vec::new();
    walk(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut found,
    );
    found.sort_unstable();
    // 公開の口は `connection`・`load`・`load_next`・`pinned` だけ。`new`（空の登録簿）・`validate_*`（検査そのもの）は
    // 非公開の範囲で、残りは検査済みの値を借りて返すだけ。
    assert_eq!(
        found,
        [
            "complete.rs: fn connection",
            "connection_registry.rs: builds Self {",
            "connection_registry.rs: fn connection",
            "connection_registry.rs: fn load",
            "connection_registry.rs: fn load_next",
            "connection_registry.rs: fn new",
            "connection_registry.rs: fn validate_entry",
            "connection_registry.rs: impl fmt::Debug for ConnectionRegistry",
            "connection_validate.rs: fn validate_connection",
            "connection_validate.rs: impl fmt::Debug for ValidConnection",
            "evidence_match.rs: fn registered_connection",
            "external_login.rs: #[derive(Debug, Clone, PartialEq, Eq)]",
            "external_login.rs: fn pinned",
            "external_login.rs: fn pinned",
            "start.rs: fn connection",
            "start.rs: fn usable_connection",
        ]
    );
}

// 陽性対照: 検査を通さない作り方を足した形を拾う。
#[test]
fn plg42_the_scan_detects_unchecked_ways_to_make_them() {
    for added in [
        "impl Default for ConnectionRegistry {\n}\n",
        "impl From<ConnectionConfig> for ValidConnection {\n}\n",
        "pub fn unchecked(c: ConnectionConfig) -> ValidConnection {\n}\n",
        "impl ConnectionRegistry {\n    pub fn empty() -> Self {\n    }\n}\n",
        "#[derive(Default)]\npub struct ConnectionRegistry {\n}\n",
        "impl PinnedConnection {\n    pub fn new(a: ConnectionId, b: PluginId) -> Self {\n    }\n}\n",
        "impl PinnedConnection {\n    pub(crate) fn new(a: ConnectionId, b: PluginId) -> Self {\n    }\n}\n",
        "impl PinnedConnection {\n    pub(super) const fn new(a: ConnectionId, b: PluginId) -> Self {\n    }\n}\n",
        "impl PinnedConnection {\n    fn new(a: ConnectionId, b: PluginId) -> Option<Self> {\n    }\n}\n",
        "impl PinnedConnection {\n    fn reset(&mut self) {\n        *self = Self { connection_id, plugin_id };\n    }\n}\n",
        "impl PinnedConnection {\n    fn reset(&mut self) {\n        *self = Self(connection_id, plugin_id);\n    }\n}\n",
        "impl From<(ConnectionId, PluginId)> for PinnedConnection {\n}\n",
        "impl Default for PinnedConnection {\n}\n",
        "impl<'de> serde::Deserialize<'de> for PinnedConnection {\n}\n",
        "#[derive(Default)]\npub struct PinnedConnection {\n}\n",
        "#[derive(serde::Deserialize)]\npub struct PinnedConnection {\n}\n",
    ] {
        assert_eq!(surface(added).len(), 1, "{added}");
    }
}

/// `src` の全ての `.rs`（試験を含む）の、コメントでない行。
fn code_lines(dir: &Path, out: &mut Vec<String>) {
    for entry in fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            code_lines(&path, out);
        } else if name.ends_with(".rs") {
            let source = fs::read_to_string(&path).expect("source");
            let lines = source.lines().map(str::trim_start);
            out.extend(lines.filter(|l| !l.starts_with("//")).map(str::to_owned));
        }
    }
}

const REMOVED: [&str; 2] = ["RegisteredConnection", "ConnectionLookup"];

/// 外した型と口の名前、`PinnedConnection` を作る式、`PinnedConnection` を返す公開の関数。
fn unchecked_ways(lines: &[String]) -> (Vec<&'static str>, usize, Vec<String>) {
    let word = |line: &str, w: &str| {
        line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|part| part == w)
    };
    let removed = REMOVED
        .into_iter()
        .filter(|name| lines.iter().any(|l| word(l, name)))
        .collect();
    let built = lines
        .iter()
        .filter(|l| l.contains("PinnedConnection {"))
        .filter(|l| !l.contains("struct ") && !l.starts_with("impl") && !l.contains("->"))
        .count();
    let returned = lines
        .iter()
        .filter(|l| l.starts_with("pub ") && l.contains("fn "))
        .filter(|l| {
            l.split_once("->")
                .is_some_and(|(_, output)| word(output, "PinnedConnection"))
        })
        .map(|l| l.trim_end_matches([' ', '{']).to_owned())
        .collect();
    (removed, built, returned)
}

#[test]
fn plg42_no_unchecked_way_to_say_registered_remains() {
    let mut lines = Vec::new();
    code_lines(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut lines,
    );
    let (removed, built, mut returned) = unchecked_ways(&lines);
    assert_eq!(removed, Vec::<&str>::new());
    // `begin_external_login` の 1 か所だけが固定した接続を作る。
    assert_eq!(built, 1);
    // 接続 ID の重ねた確かめは登録簿の引きが完全一致なので、呼び出しを外しても動きの試験では分からない。
    assert_eq!(lines.iter().filter(|l| l.as_str() == CHECK).count(), 1);
    returned.sort_unstable();
    assert_eq!(
        returned,
        [
            "pub fn pinned(&self) -> &PinnedConnection",
            "pub fn pinned(&self) -> &PinnedConnection",
        ]
    );
}

const CHECK: &str = "require_exact_id(found, request.connection_id())?;";

/// `source` の `begin_external_login` で、接続 ID の確かめが Plugin の確かめ・乱数・各 port より前にあるか。
fn id_is_checked_first(source: &str) -> bool {
    let lines: Vec<&str> = source
        .lines()
        .map(str::trim_start)
        .filter(|l| !l.starts_with("//"))
        .skip_while(|l| !l.contains("fn begin_external_login("))
        .collect();
    let at = |needle: &str| lines.iter().position(|l| l.contains(needle));
    let (Some(check), Some(plugin), Some(random)) = (
        at(CHECK),
        at("plugins.descriptor(found.plugin_id())"),
        at("generate_state(ports.rng)"),
    ) else {
        return false;
    };
    let port = at("ports.").unwrap_or(random);
    check < plugin && check < random && check < port
}

// 接続 ID が違う要求では、Plugin の確かめ・乱数・SHA-256 に進まない（位置で固定する）。
#[test]
fn plg42_the_id_is_checked_before_the_plugin_and_the_random_source() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/external_login.rs");
    assert!(id_is_checked_first(
        &fs::read_to_string(path).expect("source")
    ));
}

// 陽性対照: 確かめを後ろへ動かした形・外した形を拾う。
#[test]
fn plg42_the_scan_detects_a_late_id_check() {
    let body = |steps: [&str; 4]| format!("fn begin_external_login(\n{}\n", steps.join("\n"));
    let plugin = "let d = plugins.descriptor(found.plugin_id());";
    let digest = "let x = ports.binding.protect(value);";
    let random = "let s = generate_state(ports.rng);";
    assert!(id_is_checked_first(&body([CHECK, plugin, digest, random])));
    for late in [
        [plugin, CHECK, digest, random],
        [plugin, digest, CHECK, random],
        [plugin, digest, random, CHECK],
        [digest, CHECK, plugin, random],
        [random, CHECK, plugin, digest],
        [plugin, digest, random, ""],
    ] {
        assert!(!id_is_checked_first(&body(late)), "{late:?}");
    }
}

// 陽性対照: 外した型を戻す形、固定した接続を別の所で作る形・返す公開の関数を足す形を拾う。
#[test]
fn plg42_the_scan_detects_the_removed_ways() {
    let one = |line: &str| unchecked_ways(&[line.to_owned()]);
    assert_eq!(one("pub struct RegisteredConnection {").0, [REMOVED[0]]);
    assert_eq!(one("pub(crate) trait ConnectionLookup {").0, [REMOVED[1]]);
    assert_eq!(one("let pinned = PinnedConnection {").1, 1);
    assert_eq!(
        one("pub fn unchecked(id: ConnectionId) -> PinnedConnection {").2,
        ["pub fn unchecked(id: ConnectionId) -> PinnedConnection"]
    );
}
