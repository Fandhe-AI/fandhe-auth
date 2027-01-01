//! `SESS-38` の 5 操作の入口が再認証の関門を通ること・関門を外す設定が無いことの走査（`TASK-236` 4/8）。
//!
//! 見るもの: 各入口の本体で関門の呼び出しが書き込みより前にあり結果を `?` で返すこと、書き込みの呼び出しが
//! 入口と既存の定義の外に無いこと、関門と入口に feature・環境変数の分岐と `bool` の切り替えが無いこと。
//! あわせて、セッションの再認証の時刻を進める関数の出現を固定する（`TASK-236` 7/8）。
//! 復旧コードの消費に届く呼び出しの出現も固定する（`TASK-256` 3/6）。
//! 発見的な走査で（別名・マクロ経由・別の module を挟む呼び出しは見えない）、人のレビュー（`TASK-83`）の代わりにならない。
//! 正当な呼び出し箇所を足すときは期待の表を意図して更新する。許可を外す引数・環境変数は置かない。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// 入口 1 件。`writes` はすべて `gates` の後に現れる。
struct Entry {
    file: &'static str,
    function: &'static str,
    gates: &'static [&'static str],
    writes: &'static [&'static str],
}

const ENTRIES: [Entry; 12] = [
    Entry {
        file: "passkey_add.rs",
        function: "start_passkey_add",
        gates: &["require_fresh("],
        writes: &["issue_state("],
    },
    Entry {
        file: "passkey_add.rs",
        function: "finish_passkey_add",
        gates: &["require_fresh("],
        writes: &[
            "consume_finish_state_id(",
            ".register_additional_credential(",
        ],
    },
    Entry {
        file: "passkey_delete.rs",
        function: "delete_passkey_with_session",
        gates: &["require_fresh("],
        writes: &["remove_credential_ledger_first("],
    },
    Entry {
        file: "recovery_code_reissue.rs",
        function: "reissue_recovery_codes_with_session",
        gates: &["require_fresh("],
        writes: &[".reissue_recovery_codes("],
    },
    Entry {
        file: "contact_change.rs",
        function: "change_contact_with_session",
        gates: &["require_fresh("],
        writes: &["ContactChange {", ".apply("],
    },
    // 鮮度の結果は認可の後の判定へ渡すので、`?` を求めるのはセッションの解決だけ。
    Entry {
        file: "invitation_issue.rs",
        function: "issue_invitation_with_session",
        gates: &["resolve_session(", "check_recent_auth("],
        writes: &["run_admin_operation_recorded("],
    },
    Entry {
        file: "invitation_revoke.rs",
        function: "revoke_invitation_with_session",
        gates: &["resolve_session(", "check_recent_auth("],
        writes: &["run_admin_operation_recorded("],
    },
    Entry {
        file: "principal_state_change.rs",
        function: "suspend_principal_with_session",
        gates: &["resolve_session(", "check_recent_auth("],
        writes: &["run_admin_operation_recorded("],
    },
    Entry {
        file: "principal_state_change.rs",
        function: "resume_principal_with_session",
        gates: &["resolve_session(", "check_recent_auth("],
        writes: &["run_admin_operation_recorded("],
    },
    Entry {
        file: "principal_state_change.rs",
        function: "delete_principal_with_session",
        gates: &["resolve_session(", "check_recent_auth("],
        writes: &["run_admin_operation_recorded("],
    },
    // 本人の削除は認可を問わないので、再認証の関門が書き込みの前の唯一の判定になる。
    Entry {
        file: "principal_state_change.rs",
        function: "delete_own_principal_with_session",
        gates: &["require_fresh("],
        writes: &["delete_principal_ledger_first("],
    },
    Entry {
        file: "reinvite_issue.rs",
        function: "issue_reinvite_with_session",
        gates: &["resolve_session(", "check_recent_auth("],
        writes: &["run_admin_operation_recorded("],
    },
];

/// `(語, ファイル, 件数)`。本番部の出現の全部。
const SITES: [(&str, &str, usize); 51] = [
    // 本人の停止・再開・削除の操作、保存の契約（宣言）、台帳先行の入口の呼び出し。
    ("AdminOperation::Delete", "principal_state_change.rs", 1),
    ("delete_principal", "db_contract/principal_state.rs", 1),
    ("delete_principal", "ledger_append.rs", 1),
    ("delete_principal_ledger_first", "ledger_append.rs", 1),
    (
        "delete_principal_ledger_first",
        "principal_state_change.rs",
        3,
    ),
    ("AdminOperation::Suspend", "principal_state_change.rs", 1),
    ("AdminOperation::Resume", "principal_state_change.rs", 1),
    ("suspend_principal", "db_contract/principal_state.rs", 1),
    ("suspend_principal", "ledger_append.rs", 1),
    ("resume_principal", "db_contract/principal_state.rs", 1),
    ("resume_principal", "ledger_append.rs", 1),
    ("suspend_principal_ledger_first", "ledger_append.rs", 1),
    (
        "suspend_principal_ledger_first",
        "principal_state_change.rs",
        2,
    ),
    ("resume_principal_ledger_first", "ledger_append.rs", 1),
    (
        "resume_principal_ledger_first",
        "principal_state_change.rs",
        2,
    ),
    // 操作中のセッションの条件。関門の後の値からだけ作り、作る箇所を増やさない（もう 1 件は個別失効の公開の口）。
    ("ActingSessionCondition::new", "reauth_gate.rs", 1),
    (
        "ActingSessionCondition::new",
        "db_contract/revocation.rs",
        1,
    ),
    // passkey の追加の state の発行と消費は、`issue_state` などが共用なので種類の値で数える。
    ("StateBinding::AddPasskey", "passkey_add.rs", 1),
    ("StateBinding::AddPasskey", "passkey_state/payload.rs", 2),
    ("FinishExpectation::AddPasskey", "passkey_add.rs", 1),
    ("register_credential", "db_contract/credential.rs", 1),
    // セッションのある追加は条件つきの 1 操作だけ。条件の無い `register_credential` は入口に現れない。
    (
        "register_additional_credential",
        "db_contract/credential.rs",
        1,
    ),
    ("register_additional_credential", "passkey_add.rs", 1),
    ("reissue_recovery_codes", "db_contract/recovery_code.rs", 1),
    ("reissue_recovery_codes", "recovery_code_reissue.rs", 1),
    // 発行の書き込みの入力は、関門の後の 1 か所でだけ作る。
    ("RecoveryCodeReissue::new", "recovery_code_reissue.rs", 1),
    (
        "revoke_credential_with_notice",
        "db_contract/revocation.rs",
        1,
    ),
    // 削除は台帳先行の入口を通す。入口は鮮度を確かめないので、呼ぶのは関門を持つ 1 か所だけ（取り込みと呼び出し）。
    ("revoke_credential_with_notice", "ledger_append.rs", 1),
    ("remove_credential_ledger_first", "ledger_append.rs", 1),
    ("remove_credential_ledger_first", "passkey_delete.rs", 2),
    ("AdminOperation::Invite", "invitation_issue.rs", 1),
    (
        "AdminOperation::InviteAdministrator",
        "invitation_issue.rs",
        1,
    ),
    // 招待の発行の保存の契約（宣言と、関門の後の 1 か所の呼び出し）。
    ("issue_invitation", "db_contract/invitation.rs", 1),
    ("issue_invitation", "invitation_issue.rs", 1),
    // 招待の取り消しの入口と、保存の契約（宣言と、関門の後の 1 か所の呼び出し）。
    (
        "AdminOperation::RevokeInvitation",
        "invitation_revoke.rs",
        1,
    ),
    // 再招待の発行の入口（関門の後の 1 か所）。
    ("AdminOperation::Reinvite", "reinvite_issue.rs", 1),
    ("revoke_invitation", "db_contract/invitation.rs", 1),
    ("revoke_invitation", "invitation_revoke.rs", 1),
    // 監査の操作の語。
    ("revoke_invitation", "host_authorizer/audit.rs", 1),
    // HAPR-1・HAPR-3: 再認証の時刻を進める入口。呼び出しは UV を伴う検証の後にだけ足す。
    ("record_passkey_reauthentication", "session_value.rs", 1),
    ("reauthenticate_session", "session_value.rs", 1),
    // 上の 2 つの入口が使う保存の契約（宣言と呼び出し）。
    (
        "record_session_reauthentication",
        "db_contract/session.rs",
        1,
    ),
    ("record_session_reauthentication", "session_value.rs", 1),
    ("renew_session_value", "db_contract/session.rs", 1),
    ("renew_session_value", "session_value.rs", 1),
    // LIFE-62: 復旧コードの消費は開始の 1 操作だけ。消費だけの操作は宣言のほかに呼び出しを置かない。
    ("start_recovery", "db_contract/recovery_flow.rs", 1),
    ("start_recovery", "recovery_code_redeem.rs", 1),
    ("consume_recovery_code", "db_contract/recovery_code.rs", 1),
    (
        "find_recovery_code_owner",
        "db_contract/recovery_code.rs",
        1,
    ),
    ("find_recovery_code_owner", "recovery_code_redeem.rs", 1),
    // 確認コードの印。作る口を足すときに件数が変わる。
    ("RecoveryConfirmationAccepted", "recovery_code_redeem.rs", 4),
];

const GATED_FILES: [&str; 10] = [
    "reauth_gate.rs",
    "reauth_gate/window.rs",
    "passkey_add.rs",
    "passkey_delete.rs",
    "recovery_code_reissue.rs",
    "contact_change.rs",
    "invitation_issue.rs",
    "invitation_revoke.rs",
    "principal_state_change.rs",
    "reinvite_issue.rs",
];

const SWITCHES: [&str; 6] = [
    "cfg(feature",
    "cfg!(",
    "cfg_attr(feature",
    "env::",
    "env!(",
    "option_env!",
];

fn src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

/// 行コメントと末尾の試験 module を除いた本番部。
fn production(src: &str) -> String {
    let code: Vec<&str> = src
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect();
    let code = code.join("\n");
    match code.find("#[cfg(test)]\nmod tests {") {
        Some(at) => code[..at].to_owned(),
        None => code,
    }
}

fn load(rel: &str) -> String {
    let path = src_dir().join(rel);
    let src = fs::read_to_string(&path).unwrap_or_else(|_| panic!("{rel} を読めない"));
    production(&src)
}

/// 関数の本体（最初の `{` から対応する `}` まで）。
fn body<'a>(src: &'a str, function: &str) -> Option<&'a str> {
    let start = src.find(&format!("async fn {function}<"))?;
    let rest = &src[start..];
    // 署名は `{` を含まないので、最初の `{` が本体の開き括弧。
    let open = rest.find('{')?;
    let mut depth = 0usize;
    for (i, c) in rest[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&rest[open..=open + i]);
                }
            }
            _ => {}
        }
    }
    None
}

fn check(src: &str, entry: &Entry) -> Result<(), &'static str> {
    let body = body(src, entry.function).ok_or("entry not found")?;
    let first_gate = body.find(entry.gates[0]).ok_or("gate missing")?;
    let statement = &body[first_gate..];
    let statement = &statement[..statement.find(';').ok_or("gate statement")?];
    if !statement.contains('?') {
        return Err("gate result ignored");
    }
    let mut last_gate = 0;
    for gate in entry.gates {
        last_gate = last_gate.max(body.find(gate).ok_or("gate missing")?);
    }
    for write in entry.writes {
        let at = body.find(write).ok_or("write missing")?;
        if at < last_gate {
            return Err("write before gate");
        }
    }
    Ok(())
}

fn has_switch(src: &str) -> bool {
    SWITCHES.iter().any(|s| src.contains(s))
}

fn is_test_path(rel: &str) -> bool {
    rel.trim_end_matches(".rs")
        .split('/')
        .any(|part| part == "tests" || part.ends_with("_tests"))
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).expect("src を読めない") {
        let p = e.expect("エントリ").path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// 識別子の単位での出現数（前後が識別子の文字でないもの）。
fn count(src: &str, word: &str) -> usize {
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    src.match_indices(word)
        .filter(|(at, _)| {
            !src[..*at].chars().next_back().is_some_and(ident)
                && !src[at + word.len()..].chars().next().is_some_and(ident)
        })
        .count()
}

/// `ContactChange` の構築の数。宣言と `impl` の開き以外の `ContactChange {` を全部数える。
fn constructions(src: &str) -> usize {
    let declared: usize = ["struct ", "impl ", "for "]
        .iter()
        .map(|head| src.matches(&format!("{head}ContactChange {{")).count())
        .sum();
    src.matches("ContactChange {").count() - declared
}

#[test]
fn sess_38_every_entry_passes_the_gate_first() {
    for entry in &ENTRIES {
        let got = check(&load(entry.file), entry);
        assert!(got == Ok(()), "{}: {got:?}", entry.function);
    }
}

#[test]
fn sess_38_writes_have_no_other_call_site() {
    let root = src_dir();
    let mut files = Vec::new();
    rs_files(&root, &mut files);
    assert!(files.len() >= 100, "scanned {} files", files.len());
    let mut found = BTreeMap::new();
    for file in files {
        let rel = file.strip_prefix(&root).expect("相対パス");
        let rel = rel.to_str().expect("パス").replace('\\', "/");
        if is_test_path(&rel) {
            continue;
        }
        let src = load(&rel);
        for (word, _, _) in SITES {
            let n = count(&src, word);
            if n > 0 {
                found.insert((word, rel.clone()), n);
            }
        }
        if rel != "contact_change.rs" {
            assert!(!src.contains("ContactChange {"), "{rel}");
        }
    }
    let want: BTreeMap<(&str, String), usize> = SITES
        .iter()
        .map(|(word, file, n)| ((*word, (*file).to_owned()), *n))
        .collect();
    assert!(found == want, "{found:#?}");
    assert!(constructions(&load("contact_change.rs")) == 1);
}

#[test]
fn sess_38_the_gate_cannot_be_switched_off() {
    let mut flags = Vec::new();
    for file in GATED_FILES {
        let src = load(file);
        assert!(!has_switch(&src), "{file}");
        flags.extend(
            src.lines()
                .filter(|l| l.contains(": bool") || l.contains("-> bool"))
                .map(|l| (file, l.trim().to_owned())),
        );
    }
    let want = vec![
        (
            "invitation_issue.rs",
            "pub(crate) human_confirmed: bool,".to_owned(),
        ),
        (
            "invitation_revoke.rs",
            "pub(crate) human_confirmed: bool,".to_owned(),
        ),
        (
            "principal_state_change.rs",
            "pub(crate) human_confirmed: bool,".to_owned(),
        ),
    ];
    assert!(flags == want, "{flags:?}");
}

// 陰性対照: 関門を 1 つずつ外した写し・結果を捨てた写し・順序を逆にした写し・切り替えを足した写しを検出する。
#[test]
fn the_scan_detects_broken_copies() {
    for entry in &ENTRIES {
        let src = load(entry.file);
        for gate in entry.gates {
            let removed = src.replace(gate, "no_gate(");
            assert!(
                check(&removed, entry) == Err("gate missing"),
                "{}: {gate}",
                entry.function
            );
        }
        // 書き込みの呼び出しを 1 つずつ関門の前に足す。
        let original = body(&src, entry.function).expect("body");
        for write in entry.writes {
            // `{` で終わる語は、本体の対応が崩れないように閉じる。
            let close = if write.ends_with('{') { "}" } else { "" };
            let early = format!("{{ {write}{close};{}", &original[1..]);
            let reordered = src.replace(original, &early);
            assert!(
                check(&reordered, entry) == Err("write before gate"),
                "{}",
                entry.function
            );
        }
    }
    // 追加の入口が条件の無い書き込みへ戻ると落ちる。
    let entry = &ENTRIES[1];
    let reverted =
        load(entry.file).replace(".register_additional_credential(", ".register_credential(");
    assert!(check(&reverted, entry) == Err("write missing"));
    assert!(count(&reverted, "register_credential") == 1);
    // 代入でない形（引数・戻り値）の構築を足した写しも数える。
    let src = load("contact_change.rs");
    let extra = format!("{src}\nfn f() {{ g(ContactChange {{}}) }}");
    assert!(constructions(&extra) == 2);
    // 時刻を進める呼び出しを、入口のファイルの写しへ足すと数に出る。
    let src = load("contact_change.rs");
    for word in [
        "record_passkey_reauthentication",
        "reauthenticate_session",
        "record_session_reauthentication",
        "renew_session_value",
    ] {
        assert!(count(&src, word) == 0, "{word}");
        let added = format!("{src}\nfn f() {{ {word}(); }}");
        assert!(count(&added, word) == 1, "{word}");
    }
    let entry = &ENTRIES[0];
    let ignored = format!(
        "async fn {}<S>()\n{{\n    let _ = require_fresh(s).await;\n    issue_state(x);\n}}",
        entry.function
    );
    assert!(check(&ignored, entry) == Err("gate result ignored"));
    assert!(has_switch("#[cfg(feature = \"x\")]"));
    assert!(has_switch("std::env::var(\"X\")"));
}
