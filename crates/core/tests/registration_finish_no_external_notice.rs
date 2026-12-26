//! 登録の完了を本体の外へ通知する経路が 0 件であることの走査（`TASK-247` 8/8・`LIFE-11`・`LIFE-10`・`Q-2026-10-15-11`）。
//!
//! 主は許可リストの完全一致（完了が使う trait の口・`.await`・`use` の根・呼び出し箇所）で、禁止語は補助。
//! 確定と同じ操作で渡す記録（`ChangeKind`）は内部の記録で、外部への通知に数えない。
//! 正当な結線（#1767・`TASK-584` など）を足すときは、期待の値を意図して更新する。許可を外す引数・環境変数は置かない。
//!
//! 限界: 文字列の発見的な走査で、マクロ・別名・ブロックコメントは見えない。trait でない型の引数で渡る口は禁止語だけが頼り。
//! 口の実装（組込み先の保存先・照会・検証）の中の動作は縛れない。走査の表に無い file の関数の中も見ない。
//! 〔仮想〕の確認で、`LIFE-10`・`LIFE-11` を満たした根拠や「確定」ではない（`ACPT-7`）。人のレビュー（`TASK-83`）の代わりにならない。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

// 完了の経路が使ってよい trait の口。
const FINISH_PORTS: [&str; 4] = [
    "InvitationStore",
    "RegistrationStateLookup",
    "RegistrationVerifyPort",
    "WebauthnStateStore",
];
const BINDING_PORTS: [&str; 1] = ["RegistrationStateLookup"];
// trait の引数を通らない出口になりうる語。
const EXIT_WORDS: [&str; 8] = [
    "dyn", "Fn", "FnOnce", "FnMut", "std", "spawn", "unsafe", "extern",
];
const USE_ROOTS: [&str; 4] = ["core", "crate", "fandhe_auth_secret", "super"];
// 識別子の部分一致（小文字にして比べる）。
const NOTICE_WORDS: [&str; 14] = [
    "outbound", "sink", "notice", "notif", "outbox", "webhook", "http", "mail", "smtp", "sender",
    "channel", "callback", "hook", "observer",
];
// `(ファイル, cfg(test) の数, 末尾の試験 module で切るか)`。
// `identity.rs` の cfg(test) は途中のメソッド 1 つで、切ると確定の実装が走査から外れるため全体を見る。
const NOTICE_TARGETS: [(&str, usize, bool); 11] = [
    ("src/invitation/finish.rs", 1, true),
    ("src/invitation/binding.rs", 0, false),
    ("src/db_contract/invitation.rs", 0, false),
    ("../adapter-pg/src/invitation.rs", 1, true),
    ("../minimal-host/src/memory_store/redemption.rs", 0, false),
    ("../minimal-host/src/memory_store/identity.rs", 1, false),
    // state の消費の経路と、その口の契約。
    ("src/passkey_state.rs", 9, false),
    ("src/passkey_state/finish.rs", 0, false),
    ("src/passkey_state/consume.rs", 0, false),
    ("src/passkey_state/payload.rs", 0, false),
    ("src/db_contract/webauthn_state.rs", 0, false),
];
// `(ファイル, cfg(test) の数, 末尾の試験 module で切るか, .await の数, 出口の語, 許可の根以外の use)`。
// 出口の語と use は現状の完全一致で、増えても減っても落ちる（`std` は Debug の実装、`dyn` は state ID の生成の乱数の口）。
type ExitTarget = (
    &'static str,
    usize,
    bool,
    usize,
    &'static [&'static str],
    &'static [&'static str],
);
const EXIT_TARGETS: [ExitTarget; 6] = [
    // .await は再送の照合・state の消費・確定。
    ("src/invitation/finish.rs", 1, true, 3, &[], &[]),
    ("src/invitation/binding.rs", 0, false, 0, &[], &[]),
    (
        "src/passkey_state.rs",
        9,
        false,
        0,
        &["dyn", "std", "std", "std"],
        &["finish", "issue"],
    ),
    // .await は文字列の入口からの呼び出しと、消費。
    (
        "src/passkey_state/finish.rs",
        0,
        false,
        2,
        &["std", "std", "std"],
        &[],
    ),
    // .await は文字列の入口からの呼び出しと、口の消費。
    (
        "src/passkey_state/consume.rs",
        0,
        false,
        2,
        &[],
        &["ConsumeStateError"],
    ),
    (
        "src/passkey_state/payload.rs",
        0,
        false,
        0,
        &["std", "std", "std"],
        &[],
    ),
];
// `(crates/ からのファイル, 名前, 件数)`。定義・宣言・実装と、完了からの 1 回の呼び出し。
const CALL_SITES: [(&str, &str, usize); 6] = [
    ("adapter-pg/src/invitation.rs", "redeem_invitation", 1),
    ("core/src/db_contract/invitation.rs", "redeem_invitation", 1),
    ("core/src/invitation/finish.rs", "complete_registration", 1),
    ("core/src/invitation/finish.rs", "redeem_invitation", 1),
    (
        "core/src/invitation/finish.rs",
        "verify_registration_finish",
        1,
    ),
    (
        "minimal-host/src/memory_store/identity.rs",
        "redeem_invitation",
        1,
    ),
];
const CALL_NAMES: [&str; 3] = [
    "complete_registration",
    "verify_registration_finish",
    "redeem_invitation",
];
// 走査が空振りで通らないための床（実数より小さい値）。
const MIN_TRAITS: usize = 40;
const MIN_FILES: usize = 500;

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|_| panic!("{path:?} を読めない"))
}

fn manifest(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)
}

fn code(src: &str) -> String {
    src.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn words(code: &str) -> impl Iterator<Item = &str> {
    code.split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|w| !w.is_empty())
}

const TEST_MARKER: &str = "#[cfg(test)]";

/// ファイル全体。区切りの数が `markers` でなければ失敗する。
fn checked_source(rel: &str, markers: usize) -> String {
    let src = read(&manifest(rel));
    assert_eq!(
        src.matches(TEST_MARKER).count(),
        markers,
        "{rel}: cfg(test) の数"
    );
    src
}

/// 本番のコード（最初の `#[cfg(test)]` より前）。
fn production(rel: &str, markers: usize) -> String {
    let src = checked_source(rel, markers);
    code(src.split(TEST_MARKER).next().unwrap())
}

/// 走査の対象のコード。`cut` は末尾の試験 module を対象外にする。
fn target(rel: &str, markers: usize, cut: bool) -> String {
    if cut {
        production(rel, markers)
    } else {
        code(&checked_source(rel, markers))
    }
}

fn trait_names(code: &str) -> impl Iterator<Item = &str> {
    code.lines().filter_map(|line| {
        let mut w = words(line);
        let mut head = w.next()?;
        if head == "pub" {
            head = w.next()?;
            if matches!(head, "crate" | "super") {
                head = w.next()?;
            }
        }
        if head == "unsafe" {
            head = w.next()?;
        }
        (head == "trait").then(|| w.next()).flatten()
    })
}

fn ports_used(code: &str, traits: &BTreeSet<String>) -> BTreeSet<String> {
    words(code)
        .filter(|w| traits.contains(*w))
        .map(str::to_string)
        .collect()
}

// 関数ポインタ型の `fn(`。定義の `fn name(` は当たらない。
fn fn_pointers(code: &str) -> impl Iterator<Item = &str> {
    code.match_indices("fn")
        .filter(|(i, m)| {
            let joined = code[..*i].ends_with(|c: char| c.is_alphanumeric() || c == '_');
            !joined && code[i + m.len()..].trim_start().starts_with('(')
        })
        .map(|_| "fn(")
}

fn exit_words(code: &str) -> Vec<&str> {
    words(code)
        .filter(|w| EXIT_WORDS.contains(w))
        .chain(fn_pointers(code))
        .collect()
}

fn foreign_uses(code: &str) -> Vec<&str> {
    code.lines()
        .map(str::trim_start)
        .filter_map(|l| {
            let mut w = words(l);
            let mut head = w.next()?;
            if head == "pub" {
                head = w.next()?;
                if matches!(head, "crate" | "super") {
                    head = w.next()?;
                }
            }
            (head == "use").then(|| w.next()).flatten()
        })
        .filter(|root| !USE_ROOTS.contains(root))
        .collect()
}

fn awaits(code: &str) -> usize {
    code.matches(".await").count()
}

fn notice_words(code: &str) -> Vec<&str> {
    words(code)
        .filter(|w| {
            let lower = w.to_lowercase();
            NOTICE_WORDS.iter().any(|n| lower.contains(n))
        })
        .collect()
}

fn calls(code: &str) -> BTreeMap<&'static str, usize> {
    let mut out = BTreeMap::new();
    for w in words(code) {
        if let Some(name) = CALL_NAMES.iter().find(|n| **n == w) {
            *out.entry(*name).or_insert(0) += 1;
        }
    }
    out
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap_or_else(|_| panic!("{dir:?} を読めない")) {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rs_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn core_traits() -> BTreeSet<String> {
    let mut files = Vec::new();
    rs_files(&manifest("src"), &mut files);
    let mut traits = BTreeSet::new();
    for file in files {
        let name = file.file_name().unwrap().to_string_lossy().into_owned();
        // 試験専用の trait（本番と同名のものがある）は数えない。
        if name.ends_with("_tests.rs") || name == "tests.rs" {
            continue;
        }
        traits.extend(trait_names(&code(&read(&file))).map(str::to_string));
    }
    assert!(traits.len() >= MIN_TRAITS, "trait の数: {}", traits.len());
    traits
}

fn set(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|s| (*s).to_string()).collect()
}

// LIFE-11: 完了が受け取る口は固定で、通知の口が足されると名前によらず落ちる。
#[test]
fn finish_takes_only_the_listed_ports() {
    let traits = core_traits();
    let finish = production("src/invitation/finish.rs", 1);
    let binding = production("src/invitation/binding.rs", 0);
    assert_eq!(ports_used(&finish, &traits), set(&FINISH_PORTS));
    assert_eq!(ports_used(&binding, &traits), set(&BINDING_PORTS));
}

// trait の引数を通らない出口（関数の引数・タスクの起動・外の crate）が無い。
#[test]
fn finish_has_no_other_exit() {
    for (rel, markers, cut, expected_awaits, expected_exits, expected_uses) in EXIT_TARGETS {
        let src = target(rel, markers, cut);
        assert_eq!(exit_words(&src), expected_exits, "{rel}");
        assert_eq!(foreign_uses(&src), expected_uses, "{rel}");
        assert_eq!(awaits(&src), expected_awaits, "{rel}: .await の数");
    }
}

#[test]
fn finish_path_has_no_notice_words() {
    for (rel, markers, cut) in NOTICE_TARGETS {
        let src = target(rel, markers, cut);
        assert!(!src.trim().is_empty(), "{rel} が空");
        assert_eq!(notice_words(&src), Vec::<&str>::new(), "{rel}");
    }
}

// 完了を包んで通知を足す関数や、別の確定の経路ができていない。
#[test]
fn finish_call_sites_are_fixed() {
    let parent = code(&read(&manifest("src/invitation.rs")));
    assert!(
        parent.contains("#[cfg(test)]\nmod tests {"),
        "除く試験 module が cfg(test) の下に無い"
    );
    let crates = manifest("..");
    let mut files = Vec::new();
    for entry in fs::read_dir(&crates).expect("crates を読める") {
        let dir = entry.unwrap().path();
        // db-tests は契約テストが操作を呼ぶのが役目なので除く。
        if dir.file_name().is_some_and(|n| n == "db-tests") || !dir.join("src").is_dir() {
            continue;
        }
        rs_files(&dir.join("src"), &mut files);
    }
    let excluded = manifest("src/invitation/tests");
    let excluded = excluded.strip_prefix(manifest("")).unwrap();
    let excluded = crates.join("core").join(excluded);
    let mut found = BTreeMap::new();
    let mut scanned = 0;
    for file in files {
        if file.starts_with(&excluded) {
            continue;
        }
        scanned += 1;
        let rel = file.strip_prefix(&crates).unwrap().to_string_lossy();
        for (name, n) in calls(&code(&read(&file))) {
            found.insert((rel.to_string(), name), n);
        }
    }
    assert!(scanned >= MIN_FILES, "走査数が下限未満: {scanned}");
    let expected: BTreeMap<_, _> = CALL_SITES
        .iter()
        .map(|(f, name, n)| (((*f).to_string(), *name), *n))
        .collect();
    assert_eq!(
        found, expected,
        "完了の呼び出し箇所が変わった。外部への通知でないことを確かめてから表を更新する"
    );
}

// 走査器の対照（AUDB-6）: 違反の材料を検出し、コメント行と部分一致は数えない。
#[test]
fn scanner_controls() {
    let traits = set(&["InvitationStore", "AuthEventSink"]);
    let bad = code(concat!(
        "pub(crate) async fn f<S: InvitationStore>(sink: &impl AuthEventSink, n: &dyn X, c: impl FnOnce()) {\n",
        "use fandhe_auth_core::outbound_http::OutboundHttp;\n",
        "a.await; b.await; c.await; d.await;\n",
        "complete_registration(); complete_registration();\n}",
    ));
    assert_eq!(ports_used(&bad, &traits), traits);
    assert_eq!(exit_words(&bad), ["dyn", "FnOnce"]);
    assert_eq!(
        exit_words("d: fn(&X), e: for<'a> fn (&'a X),"),
        ["fn(", "fn("]
    );
    assert!(exit_words("async fn f<S>(a: S) { g_fn(); }\nfn g(my_fn: X) {}").is_empty());
    assert_eq!(foreign_uses(&bad), ["fandhe_auth_core"]);
    assert_eq!(awaits(&bad), 4);
    assert_eq!(
        notice_words(&bad),
        ["sink", "AuthEventSink", "outbound_http", "OutboundHttp"]
    );
    assert_eq!(calls(&bad).get("complete_registration"), Some(&2));
    assert_eq!(
        trait_names("pub(crate) trait A<T>: B {\npub trait C {\ntrait D:\n").collect::<Vec<_>>(),
        ["A", "C", "D"]
    );
    let ignored = code("// complete_registration(); webhook\n    complete_registration_x();");
    assert!(calls(&ignored).is_empty());
    assert!(notice_words(&ignored).is_empty());
}
