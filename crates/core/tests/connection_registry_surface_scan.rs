//! `ValidConnection`・`ConnectionRegistry`・`PinnedConnection` を作る所と渡す関数・trait の実装を固定する走査（`PLG-42`）。
//!
//! 検査を通さない作り方（関数・`Self { .. }`・`From`・`Default`・derive）を足すと落ちる。足すときは、検査を通ることを
//! 確かめてから、下の一覧を直す。あわせて、検査なしで「登録済み」を表していた型と口（`RegisteredConnection`・
//! `ConnectionLookup`）が公開にも crate の中にも無いことと、固定した接続（`PinnedConnection`）を作る所と返す口を固定し、
//! 接続 ID の重ねた確かめが開始の中で Plugin の確かめ・乱数より前にあることを固定する。登録簿の欄に触れる行、
//! 登録簿を変えうる関数、`ValidConnection {` を作る式も、今ある箇所に固定する。限界: `use` の別名、マクロが作る項目、型の別名を返す関数は見えない。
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

/// 接続を引き、ID を確かめ、Plugin を確かめる並び（空行とコメントのほかは、何も挟まない）。
const WINDOW: [&str; 7] = [
    "let Some(found) = connections.connection(request.connection_id()) else {",
    "return Err(BeginError {",
    "reason: BeginRejectReason::ConnectionUnknown,",
    "});",
    "};",
    CHECK,
    "let Some(descriptor) = plugins.descriptor(found.plugin_id()) else {",
];

/// `source` の `begin_external_login` で、[`WINDOW`] が各 port・乱数より前にそのまま並び、`found` の束縛が
/// 1 つだけか。ブロックコメントがあれば、並びが生きたコードか分からないので落とす。
fn id_is_checked_first(source: &str) -> bool {
    // 同じ名前の宣言が 2 つあると、ブロックコメントの中の写しを読みうる。
    let declarations = source
        .lines()
        .filter(|l| !l.trim_start().starts_with("//") && l.contains("fn begin_external_login("));
    if declarations.count() != 1 {
        return false;
    }
    let mut body = source
        .lines()
        .skip_while(|l| !l.contains("fn begin_external_login("));
    let lines: Vec<&str> = body
        .by_ref()
        .take_while(|l| *l != "}")
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
        .collect();
    let Some(start) = lines.windows(WINDOW.len()).position(|w| w == WINDOW) else {
        return false;
    };
    let end = start + WINDOW.len();
    let first = |needle: &str| lines.iter().position(|l| l.contains(needle));
    // `let` の左辺（`=` より前）に `found` がある行。
    let bindings = lines.iter().filter(|l| {
        l.split_once("let ").is_some_and(|(_, rest)| {
            let pattern = rest.split('=').next().unwrap_or(rest);
            pattern
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .any(|w| w == "found")
        })
    });
    bindings.count() == 1
        && lines
            .iter()
            .filter(|l| l.contains("require_exact_id"))
            .count()
            == 1
        && !lines.iter().any(|l| l.contains("/*") || l.contains("*/"))
        && first("ports.").is_some_and(|at| at >= end)
        && first("generate_state(ports.rng)").is_some_and(|at| at >= end)
        && first("plugins.") == Some(end - 1)
}

// 接続 ID が違う要求では、Plugin の確かめ・乱数・SHA-256 に進まない（並びと位置で固定する）。
#[test]
fn plg42_the_id_is_checked_before_the_plugin_and_the_random_source() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/external_login.rs");
    assert!(id_is_checked_first(
        &fs::read_to_string(path).expect("source")
    ));
}

// 陽性対照: 確かめを後ろへ動かす・外す・効かない形にする・`found` を覆う形を拾う。
#[test]
fn plg42_the_scan_detects_a_late_or_dead_id_check() {
    let digest = "let x = ports.binding.protect(value);";
    let random = "let s = generate_state(ports.rng);";
    let fine: Vec<&str> = [&WINDOW[..], &[digest, random]].concat();
    let body = |lines: &[&str]| format!("fn begin_external_login(\n{}\n}}\n", lines.join("\n"));
    assert!(id_is_checked_first(&body(&fine)));
    let check = 5;
    let broken = |at: usize, remove: usize, added: &[&str]| {
        let mut lines = fine.clone();
        lines.splice(at..at + remove, added.iter().copied());
        body(&lines)
    };
    for source in [
        broken(check, 1, &[]),
        broken(check, 2, &[WINDOW[6], CHECK]),
        broken(check, 1, &["if false {", CHECK, "}"]),
        broken(check, 1, &["#[cfg(any())]", CHECK]),
        broken(check, 1, &["#[cfg(any())]", "{", CHECK, "}"]),
        broken(check, 1, &["/*", CHECK, "*/"]),
        broken(0, 0, &["/*"]),
        broken(0, 0, &[digest]),
        broken(0, 0, &[random]),
        broken(0, 0, &["let d = plugins.descriptor(other);"]),
        broken(7, 0, &["let found = other;"]),
        broken(0, 0, &["let require_exact_id = |_, _| Ok(());"]),
    ] {
        assert!(!id_is_checked_first(&source), "{source}");
    }
    let copy = format!("/*\n{}*/\n{}", body(&fine), broken(check, 1, &[]));
    assert!(!id_is_checked_first(&copy));
}

/// 関数の宣言の行の名前。
fn fn_name(line: &str) -> &str {
    let rest = line.split("fn ").nth(1).unwrap_or(line);
    rest.split(['(', '<']).next().unwrap_or(rest)
}

/// 登録簿への載せ方になりうる所。`connection_registry.rs` の欄 `connections` に触れる行（欄は非公開なので、
/// 変える式はこの file にある）、登録簿を `mut` で受ける関数、`ValidConnection {` を作る式。
fn registry_sites(file: &str, source: &str) -> Vec<String> {
    let word = |line: &str, w: &str| {
        line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|part| part == w)
    };
    let mut found = Vec::new();
    let (mut inside, mut current) = (false, "-");
    let lines = source.lines().filter(|l| !l.trim_start().starts_with("//"));
    for line in lines {
        let code = line.trim();
        if code.starts_with("impl") {
            inside = word(code, "ConnectionRegistry") && !code.contains(" for ");
        } else if line == "}" {
            (inside, current) = (false, "-");
        }
        if declares_fn(code) {
            current = fn_name(code);
        }
        if file == "connection_registry.rs" && word(code, "connections") {
            found.push(format!("field {current}: {code}"));
        }
        // 宣言が複数行のときは、引数の行だけで拾う。
        if (inside && (code.contains("mut self") || code.contains("mut Self")))
            || code.contains("mut ConnectionRegistry")
        {
            found.push(format!("mut {file} {current}"));
        }
        if code.contains("ValidConnection {")
            && !code.contains("struct ")
            && !code.starts_with("impl")
            && !code.contains("->")
        {
            found.push(format!("build {file} {current}: {code}"));
        }
    }
    found
}

/// `name` の関数の直前の属性に `#[cfg(test)]` があるか。
fn is_test_only(source: &str, name: &str) -> bool {
    let lines: Vec<&str> = source
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
        .collect();
    let decl = format!("fn {name}(");
    lines
        .iter()
        .position(|l| l.contains(&decl))
        .is_some_and(|at| {
            lines[..at]
                .iter()
                .rev()
                .take_while(|l| l.starts_with("#["))
                .any(|l| *l == "#[cfg(test)]")
        })
}

fn sources(dir: &Path, out: &mut Vec<(String, String)>) {
    for entry in fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            sources(&path, out);
        } else if name.ends_with(".rs") && !name.ends_with("_tests.rs") {
            let source = fs::read_to_string(&path).expect("source");
            out.push((name.to_owned(), source));
        }
    }
}

#[test]
fn plg42_the_registry_is_filled_only_by_the_checked_paths() {
    let mut files = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    let mut found: Vec<String> = files
        .iter()
        .flat_map(|(name, source)| registry_sites(name, source))
        .collect();
    found.sort_unstable();
    // 載せるのは `load_next`（検査の後）と試験用の `register_for_test` だけで、他は読むだけ。
    assert_eq!(
        found,
        [
            "build connection_validate.rs validate_connection: Ok(ValidConnection { config })",
            "field -: connections: Vec<ValidConnection>,",
            "field connection: self.connections.iter().find(|c| c.connection_id() == id)",
            "field connection_ids: self.connections.iter().map(ValidConnection::connection_id)",
            "field len: self.connections.len()",
            "field load_next: .connections",
            "field load_next: next.connections.push(connection);",
            "field new: connections: Vec::new(),",
            "field register_for_test: .connections",
            "field register_for_test: self.connections.push(connection);",
            "field validate: .connections",
            "mut connection_registry.rs register_for_test",
        ]
    );
    let registry = files
        .iter()
        .find(|(name, _)| name == "connection_registry.rs")
        .expect("registry source");
    assert!(is_test_only(&registry.1, "register_for_test"));
}

// 陽性対照: 登録簿へ載せる口を足す・`cfg(test)` を外す・検査の外で作る形を拾う。
#[test]
fn plg42_the_scan_detects_added_ways_into_the_registry() {
    let sites = |source: &str| registry_sites("connection_registry.rs", source);
    let insert = concat!(
        "impl ConnectionRegistry {\n",
        "    pub fn insert(&mut self, c: ValidConnection) {\n",
        "        self.connections.push(c);\n",
        "    }\n}\n",
    );
    assert_eq!(sites(insert).len(), 2);
    for added in [
        "self.connections.insert(0, c);",
        "self.connections.extend(all);",
        "self.connections = all;",
        "let Self { connections } = self;",
        "let v = ValidConnection { config };",
    ] {
        assert_eq!(sites(added).len(), 1, "{added}");
    }
    let outside = "fn take(registry: &mut ConnectionRegistry) {\n}\n";
    assert_eq!(registry_sites("other.rs", outside).len(), 1);
    let test_only = "#[cfg(test)]\npub(super) fn register_for_test(\n";
    assert!(is_test_only(test_only, "register_for_test"));
    assert!(!is_test_only(
        "pub(super) fn register_for_test(\n",
        "register_for_test"
    ));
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
