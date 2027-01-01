//! 登録の完了を本体の外へ通知する経路が 0 件であることの走査（`TASK-247` 8/8・`LIFE-11`・`LIFE-10`・`Q-2026-10-15-11`）。
//!
//! 主は許可リストの完全一致（完了が使う trait の口とその `fn` 名・`.await`・`use` と module の経路・呼び出し箇所）で、禁止語は補助。
//! 確定と同じ操作で渡す記録（`ChangeKind`）は内部の記録で、外部への通知に数えないと読んだ（Claude の読み。人の確認待ち）。
//! 正当な結線（#1767・`TASK-584` など）を足すときは、期待の値を意図して更新する。許可を外す引数・環境変数は置かない。
//!
//! 限界: 文字列の発見的な走査で、マクロ・別名・ブロックコメントは見えない。trait でない型の引数で渡る口は禁止語だけが頼り。
//! 別の file で型に足した固有のメソッドや、固定していない trait のメソッドを呼ぶ形は見えない。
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
// `(定義の file, cfg(test) の数, 末尾の試験 module で切るか, trait の見出し, fn の名前)`。空白は除いて比べる。
type PortShape = (
    &'static str,
    usize,
    bool,
    &'static str,
    &'static [&'static str],
);
const PORT_SHAPES: [PortShape; 4] = [
    (
        "src/db_contract/invitation.rs",
        0,
        false,
        "InvitationStore:Send+Sync",
        &[
            "redeem_invitation",
            "redeem_reinvitation",
            "record_registration_attempt",
            "match_registration_attempt",
            "issue_reinvitation",
            "issue_invitation",
            "find_invitation",
            "revoke_invitation",
            "list_open_invitations",
        ],
    ),
    (
        "src/db_contract/webauthn_state.rs",
        0,
        false,
        "WebauthnStateStore:Send+Sync",
        &["issue_webauthn_state", "consume_webauthn_state"],
    ),
    (
        "src/invitation/binding.rs",
        0,
        false,
        "RegistrationStateLookup",
        &["find"],
    ),
    (
        "src/invitation/finish.rs",
        1,
        true,
        "RegistrationVerifyPort",
        &["verify_registration"],
    ),
];
// `(ファイル, use の文, 本文の module の経路)`。`use` は空白を除いた文の全体、経路は小文字で始まる `a::b` の形。
// 対象と区切りの数は `EXIT_TARGETS` と同じ。
type PathTarget = (
    &'static str,
    &'static [&'static str],
    &'static [&'static str],
);
const PATH_TARGETS: [PathTarget; 6] = [
    (
        "src/invitation/finish.rs",
        &[
            "usecore::fmt;",
            "usecrate::db_contract::{ChangeKind,CredentialId,InvitationRedemption,InvitationStore,PresentedInvitation,PrincipalId,Recorded,RegistrationBinding,RegistrationReplay,Rejection,StoreError,WebauthnStateId,WebauthnStateStore,};",
            "usecrate::passkey_state::{FinishExpectation,FinishStateError,FinishStateRejection,StateId,consume_finish_state_id,store_id_from_text,};",
            "usecrate::uniform_failure::UniformFailure;",
            "usefandhe_auth_secret::SecretString;",
            "usesuper::binding::{self,BindingRejectReason,RegistrationBindingFailure,RegistrationBindingVerified,RegistrationStateLookup,};",
        ],
        &[
            "binding::RegistrationBinding::verify_reason",
            "fmt::Debug",
            "fmt::Formatter",
            "fmt::Result",
        ],
    ),
    (
        "src/invitation/binding.rs",
        &[
            "usecore::fmt;",
            "usecrate::db_contract::{PresentedInvitation,WebauthnStateId};",
            "usecrate::uniform_failure::UniformFailure;",
            "usefandhe_auth_secret::SecretString;",
            "usesuper::InviteInvalid;",
        ],
        &["fmt::Debug", "fmt::Formatter", "fmt::Result"],
    ),
    (
        "src/passkey_state.rs",
        &[
            "pub(crate)usefinish::{FinishExpectation,FinishStateError,FinishStateRejection,consume_finish_state_id,};",
            "pub(crate)useissue::{IssueStateError,issue_state};",
            "usecrate::db_contract::{PrincipalId,WebauthnStateId};",
            "usecrate::ports::{Rng,RngError};",
            "usefandhe_auth_secret::SecretString;",
        ],
        &[
            "char::from",
            "std::fmt::Debug",
            "std::fmt::Formatter",
            "std::fmt::Result",
            "usize::from",
        ],
    ),
    (
        "src/passkey_state/finish.rs",
        &[
            "usecrate::db_contract::{PrincipalId,StoreError,WebauthnStateStore};",
            "usesuper::{ChallengeKind,StateBinding,StateId,consume::{ConsumeStateError,consume_state},payload::DecodedState,};",
        ],
        &[
            "fandhe_auth_secret::SecretString",
            "std::fmt::Debug",
            "std::fmt::Formatter",
            "std::fmt::Result",
        ],
    ),
    (
        "src/passkey_state/consume.rs",
        &[
            "useConsumeStateError::{Internal,StateInvalid,Store};",
            "usecrate::db_contract::{Rejection,StoreError,WebauthnStateStore};",
            "usesuper::{StateId,payload,payload::DecodedState};",
        ],
        &["payload::decode", "super::store_id_from_text"],
    ),
    (
        "src/passkey_state/payload.rs",
        &[
            "usecrate::db_contract::{PrincipalId,WebauthnStatePayload};",
            "usecrate::passkey_state::StateBinding;",
            "usefandhe_auth_secret::SecretString;",
        ],
        &[
            "std::fmt::Debug",
            "std::fmt::Formatter",
            "std::fmt::Result",
            "u32::from_be_bytes",
            "u32::try_from",
            "usize::try_from",
        ],
    ),
];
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
const NOTICE_TARGETS: [(&str, usize, bool); 20] = [
    ("src/invitation/finish.rs", 1, true),
    ("src/invitation/binding.rs", 0, false),
    ("src/db_contract/invitation.rs", 0, false),
    // 参照実装。完了が呼ぶ契約の操作（再送の照合・state の消費・確定）と、その補助の file。
    // `memory_store.rs` は別の領域の通知の記録も持つので入れていない。
    ("../adapter-pg/src/invitation.rs", 1, true),
    ("../adapter-pg/src/webauthn_state.rs", 1, true),
    ("../adapter-pg/src/credential.rs", 1, true),
    ("../adapter-pg/src/principal.rs", 1, true),
    ("../minimal-host/src/memory_store/redemption.rs", 0, false),
    ("../minimal-host/src/memory_store/identity.rs", 1, false),
    ("../minimal-host/src/memory_store/reinvitation.rs", 0, false),
    ("../minimal-host/src/memory_store/credential.rs", 0, false),
    ("../minimal-host/src/memory_store/records.rs", 0, false),
    ("../minimal-host/src/memory_store/digest.rs", 1, false),
    ("../minimal-host/src/memory_store/flow.rs", 0, false),
    ("../minimal-host/src/memory_store/webauthn.rs", 0, false),
    // state の消費の経路と、その口の契約。
    ("src/passkey_state.rs", 10, false),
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
        10,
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
const CALL_SITES: [(&str, &str, usize); 10] = [
    ("adapter-pg/src/invitation.rs", "redeem_invitation", 1),
    ("core/src/db_contract/invitation.rs", "redeem_invitation", 1),
    ("core/src/invitation/finish.rs", "complete_registration", 1),
    ("core/src/invitation/finish.rs", "redeem_invitation", 1),
    (
        "core/src/invitation/finish.rs",
        "verify_registration_finish",
        1,
    ),
    // メモリ実装の割り込みの試験の口（試験専用）が、同じ保存先の完了を呼ぶ。外部への通知は無い。
    (
        "minimal-host/src/memory_store/contract_suite_tests.rs",
        "redeem_invitation",
        3,
    ),
    // 発行の試験の模擬の保存先の定義で、完了の呼び出しではない。
    (
        "core/src/invitation_issue/store_tests.rs",
        "redeem_invitation",
        1,
    ),
    // 取り消しと一覧の試験の模擬の保存先の定義。同上。
    (
        "core/src/invitation_revoke/tests.rs",
        "redeem_invitation",
        1,
    ),
    // 再招待の発行の試験の模擬の保存先の定義。同上。
    (
        "core/src/reinvite_issue/tests/store_tests.rs",
        "redeem_invitation",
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

/// 印の後ろが 1 つの module だけで、その閉じ括弧でファイルが終わるか（rustfmt 済みの字下げを前提にする）。
fn ends_with_one_module(tail: &str) -> bool {
    let tail = code(tail);
    let top: Vec<&str> = tail
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with(' ') && !l.starts_with("#["))
        .collect();
    matches!(top[..], [open, "}"] if open.trim_start_matches("pub(crate) ").starts_with("mod ") && open.ends_with('{'))
        && tail.trim_end().ends_with("\n}")
}

/// 本番のコード（最初の `#[cfg(test)]` より前）。後ろに本番のコードがあれば失敗する。
fn production(rel: &str, markers: usize) -> String {
    let src = checked_source(rel, markers);
    if markers == 0 {
        return code(&src);
    }
    let (head, tail) = src.split_once(TEST_MARKER).expect("区切りの数は確認済み");
    assert!(
        ends_with_one_module(tail),
        "{rel}: 試験 module の後ろにコードがある"
    );
    code(head)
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

/// trait の `(見出し, fn の名前)`。見出しは `trait` の後ろから `{` まで（空白は除く）。
fn trait_shape<'a>(code: &'a str, name: &str) -> (String, Vec<&'a str>) {
    let start = code
        .match_indices("trait ")
        .map(|(i, m)| i + m.len())
        .find(|i| words(&code[*i..]).next() == Some(name))
        .unwrap_or_else(|| panic!("trait {name} が無い"));
    let open = start + code[start..].find('{').expect("trait の本体");
    let mut depth = 0usize;
    let close = code[open..]
        .char_indices()
        .find(|(_, c)| {
            match c {
                '{' => depth += 1,
                '}' => depth -= 1,
                _ => {}
            }
            depth == 0
        })
        .map(|(i, _)| open + i)
        .expect("trait の閉じ括弧");
    let header = code[start..open].split_whitespace().collect();
    let mut body = words(&code[open..close]);
    let mut fns = Vec::new();
    while let Some(w) = body.next() {
        if w == "fn" {
            fns.extend(body.next());
        }
    }
    (header, fns)
}

/// `use` の文の全体（空白を除く）と、残りの本文にある小文字で始まる `a::b` の経路。
fn module_paths(code: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut uses = BTreeSet::new();
    let mut body = String::new();
    let mut statement: Option<String> = None;
    for line in code.lines() {
        let head = line.trim_start();
        let head = head
            .strip_prefix("pub(crate) ")
            .or_else(|| head.strip_prefix("pub(super) "))
            .or_else(|| head.strip_prefix("pub "))
            .unwrap_or(head);
        if statement.is_none() && head.starts_with("use ") {
            statement = Some(String::new());
        }
        if let Some(mut s) = statement.take() {
            s.extend(line.split_whitespace());
            s.push(' ');
            if line.contains(';') {
                uses.insert(s.split_whitespace().collect());
            } else {
                statement = Some(s);
            }
        } else {
            body.push_str(line);
            body.push('\n');
        }
    }
    // `::` の前後の空白と改行を詰めてから、経路の文字だけの塊に分ける。
    let body = body
        .split("::")
        .map(str::trim)
        .collect::<Vec<_>>()
        .join("::");
    let paths = body
        .split(|c: char| !c.is_alphanumeric() && !matches!(c, '_' | ':' | '$'))
        .flat_map(|chunk| {
            // 型の注記などの単独の `:` で切る。
            chunk
                .replace("::", "\0")
                .split(':')
                .map(|p| p.replace('\0', "::"))
                .collect::<Vec<_>>()
        })
        .filter(|p| {
            let p = p.trim_end_matches("::");
            p.contains("::") && !p.starts_with(char::is_uppercase)
        })
        .map(|p| p.trim_end_matches("::").to_string())
        .collect();
    (uses, paths)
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

// 許可した口にメソッドや上位の trait が足されると落ちる。
#[test]
fn finish_ports_have_only_the_listed_methods() {
    for (rel, markers, cut, expected_header, expected_fns) in PORT_SHAPES {
        let src = target(rel, markers, cut);
        let name = words(expected_header).next().unwrap();
        let (header, fns) = trait_shape(&src, name);
        assert_eq!(header, expected_header, "{rel}");
        assert_eq!(fns, expected_fns, "{rel}: {name} の fn");
    }
}

// `use` と、本文に直に書いた module の経路（`crate::`・`super::`・外の crate・子の module）は固定。
#[test]
fn finish_path_refers_only_to_listed_paths() {
    for ((rel, expected_uses, expected_paths), exit) in PATH_TARGETS.iter().zip(EXIT_TARGETS) {
        let (exit_rel, markers, cut, ..) = exit;
        assert_eq!(*rel, exit_rel, "2 つの表の対象が違う");
        let (uses, paths) = module_paths(&target(rel, markers, cut));
        assert_eq!(uses, set(expected_uses), "{rel}: use");
        assert_eq!(paths, set(expected_paths), "{rel}: 経路");
    }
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
    let excluded = crates.join("core/src/invitation/tests");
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
    // 許可した口に同期のメソッドと上位の trait を足した形。
    let widened = code(concat!(
        "pub trait InvitationStore: Send + Relay {\n",
        "    fn redeem_invitation(&self) -> impl Future<Output = ()> + Send;\n",
        "    fn publish_completion(&self, _: &PrincipalId) {}\n",
        "    async fn more(&self);\n}\n",
        "fn outside() {}",
    ));
    assert_eq!(
        trait_shape(&widened, "InvitationStore"),
        (
            "InvitationStore:Send+Relay".to_string(),
            vec!["redeem_invitation", "publish_completion", "more"]
        )
    );
    // `use` を使わずに経路を直に書く形。
    let (uses, paths) = module_paths(&code(concat!(
        "use crate::{\n    a::B,\n};\n",
        "fn f(x: relay::T) { crate::relay::announce(x); super ::g();\n",
        "    ::ext::send(); other_crate::\n    h(); Self::i(); Type::j(); }",
    )));
    assert_eq!(uses, set(&["usecrate::{a::B,};"]));
    assert_eq!(
        paths,
        set(&[
            "::ext::send",
            "crate::relay::announce",
            "other_crate::h",
            "relay::T",
            "super::g",
        ])
    );
    // 試験 module の後ろに本番のコードを足した形。
    assert!(ends_with_one_module("\nmod tests {\n    fn t() {}\n}\n"));
    assert!(!ends_with_one_module(
        "\nmod tests {\n    fn t() {}\n}\nfn late() {}\n"
    ));
    assert!(!ends_with_one_module(
        "\nmod tests {\n}\nimpl X {\n    fn late() {}\n}\n"
    ));
    let ignored = code("// complete_registration(); webhook\n    complete_registration_x();");
    assert!(calls(&ignored).is_empty());
    assert!(notice_words(&ignored).is_empty());
}
