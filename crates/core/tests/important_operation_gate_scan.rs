//! `SESS-38` の 5 操作の入口が再認証の関門を通ること・関門を外す設定が無いことの走査（`TASK-236` 4/8）。
//!
//! 見るもの: 各入口の本体で関門の呼び出しが書き込みより前にあり結果を `?` で返すこと、書き込みの呼び出しが
//! 入口と既存の定義の外に無いこと、関門と入口に feature・環境変数の分岐と `bool` の切り替えが無いこと。
//! あわせて、セッションの再認証の時刻を進める関数の出現を固定する（`TASK-236` 7/8）。
//! 復旧コードの消費に届く呼び出しの出現も固定する（`TASK-256` 3/6）。
//! 5 操作の入口に現れる保存の操作（契約の宣言から導く）と、条件つきの値の受け渡し・型の形も固定する。
//! 発見的な走査で（別名・マクロ経由・別の module を挟む呼び出しは見えない）、人のレビュー（`TASK-83`）の代わりにならない。
//! 招待の `InvitationIssueEffect` の別の実装は見ない。保存の実装が条件を守るかは契約テストが見る。
//! 正当な呼び出し箇所を足すときは期待の表を意図して更新する。許可を外す引数・環境変数は置かない。

use std::collections::{BTreeMap, BTreeSet};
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
    // 本人の削除は、再認証の関門と組込み先の認可の後でだけ書く。
    Entry {
        file: "principal_state_change.rs",
        function: "delete_own_principal_with_session",
        gates: &["require_fresh(", "authorize_admin_action_recorded("],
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
const SITES: [(&str, &str, usize); 60] = [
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
    ("issue_reinvitation", "db_contract/invitation.rs", 1),
    ("issue_reinvitation", "reinvite_issue.rs", 1),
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
    // 条件の無い書き込み。core に呼び出しを置かない（宣言だけ）。
    (
        "revoke_unused_recovery_codes",
        "db_contract/recovery_code.rs",
        1,
    ),
    ("register_principal_contact", "db_contract/principal.rs", 1),
    // 条件つきの書き込みの拒否を写す口。コードなどの消費の側から呼ぶと、使用済みをセッションの無効と読み違える。
    ("of_acting_write", "reauth_gate/rejection.rs", 1),
    ("of_acting_write", "passkey_add.rs", 1),
    ("of_acting_write", "passkey_delete.rs", 1),
    ("of_acting_write", "recovery_code_reissue.rs", 1),
    ("of_acting_write", "invitation_issue.rs", 1),
    // 確認コードの印。宣言・`Debug` の 2 件・段 2 と入口の引数。作る口は無い（下の `LIFE-62` の照合）。
    ("RecoveryConfirmationAccepted", "recovery_code_redeem.rs", 5),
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

/// 5 操作の 1 件。`surface` は入口のファイルの本番部に現れてよい保存の操作の全部。
/// `passkey_add.rs` の state の発行と消費は credential を増やさず、補助関数の中なので含めない。
struct FinalWrite {
    file: &'static str,
    function: &'static str,
    surface: &'static [(&'static str, usize)],
    /// 書き込みの入力の型と、その宣言（と契約の操作）があるファイル。
    input_file: &'static str,
    input_type: &'static str,
    /// 保存の契約が無い操作は `None`。
    contract_op: Option<&'static str>,
}

const FINAL_WRITES: [FinalWrite; 5] = [
    FinalWrite {
        file: "passkey_add.rs",
        function: "finish_passkey_add",
        surface: &[("register_additional_credential", 1)],
        input_file: "db_contract/credential.rs",
        input_type: "CredentialAddition",
        contract_op: Some("register_additional_credential"),
    },
    FinalWrite {
        file: "passkey_delete.rs",
        function: "delete_passkey_with_session",
        // 取り込みと呼び出し。契約の書き込みは `DELETE_RELAY` が見る。
        surface: &[("remove_credential_ledger_first", 2)],
        input_file: "db_contract/revocation.rs",
        input_type: "CredentialRevocation",
        contract_op: Some("revoke_credential_with_notice"),
    },
    FinalWrite {
        file: "recovery_code_reissue.rs",
        function: "reissue_recovery_codes_with_session",
        surface: &[("reissue_recovery_codes", 1)],
        input_file: "db_contract/recovery_code.rs",
        input_type: "RecoveryCodeReissue",
        contract_op: Some("reissue_recovery_codes"),
    },
    FinalWrite {
        file: "contact_change.rs",
        function: "change_contact_with_session",
        surface: &[],
        input_file: "contact_change.rs",
        input_type: "ContactChange",
        contract_op: None,
    },
    FinalWrite {
        file: "invitation_issue.rs",
        function: "issue_invitation_with_session",
        surface: &[("issue_invitation", 1)],
        input_file: "db_contract/invitation.rs",
        input_type: "InvitationIssuance",
        contract_op: Some("issue_invitation"),
    },
];

/// passkey の削除の書き込みが 1 段先にある台帳先行の入口と、その本体に現れてよい操作の全部。
const DELETE_RELAY: (&str, &str, &[(&str, usize)]) = (
    "ledger_append.rs",
    "remove_credential_ledger_first",
    &[
        ("in_scope", 1),
        ("passkeys_of", 1),
        ("revoke_credential_with_notice", 1),
        ("write_ledger_first", 1),
    ],
);

fn src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

/// 行コメントと試験 module を除いた本番部。module の終わりは行頭が `}` の行とする
/// （波括弧の対応は、試験の文字列の中の括弧で崩れるので数えない）。
fn production(src: &str) -> String {
    let lines: Vec<&str> = src
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect();
    let mut kept = Vec::new();
    let mut at = 0;
    while at < lines.len() {
        let module = lines[at] == "#[cfg(test)]" && lines.get(at + 1) == Some(&"mod tests {");
        let close = module
            .then(|| lines[at + 2..].iter().position(|l| l.starts_with('}')))
            .flatten();
        match close {
            Some(len) => at += len + 3,
            None => {
                kept.push(lines[at]);
                at += 1;
            }
        }
    }
    kept.join("\n")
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
    // LIFE-62: 印の後に `{` が続くのは宣言と `Debug` の impl だけ。構築・印を返す関数・固有の impl を足すと落ちる。
    let marks = load("recovery_code_redeem.rs");
    assert!(marks.matches("RecoveryConfirmationAccepted {").count() == 2);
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
    // 消費の側の写しに、拒否を写す口の呼び出しを足すと数に出る。
    let src = load("recovery_code_redeem.rs");
    assert!(count(&src, "of_acting_write") == 0);
    let added = format!("{src}\nfn f() {{ of_acting_write(e); }}");
    assert!(count(&added, "of_acting_write") == 1);
    let entry = &ENTRIES[0];
    let ignored = format!(
        "async fn {}<S>()\n{{\n    let _ = require_fresh(s).await;\n    issue_state(x);\n}}",
        entry.function
    );
    assert!(check(&ignored, entry) == Err("gate result ignored"));
    assert!(has_switch("#[cfg(feature = \"x\")]"));
    assert!(has_switch("std::env::var(\"X\")"));
}

// 試験の module の後ろの本番のコードも走査に残る。
#[test]
fn the_production_part_keeps_code_after_the_test_module() {
    let module = "#[cfg(test)]\nmod tests {\n    fn t() {\n        hidden();\n    }\n}\n";
    let src = format!("fn a() {{ before(); }}\n{module}fn b() {{ after(); }}\n");
    let got = production(&src);
    assert!(count(&got, "before") == 1 && count(&got, "after") == 1);
    assert!(count(&got, "hidden") == 0);
    let twice = format!("{src}{module}fn c() {{ last(); }}\n");
    let got = production(&twice);
    assert!(count(&got, "after") == 1 && count(&got, "last") == 1);
    assert!(count(&got, "hidden") == 0);
    // 閉じの行が無い形は取り除かない（余分に残る側は件数の一致で落ちる）。
    let open = "#[cfg(test)]\nmod tests {\n    hidden();\n";
    assert!(count(&production(open), "hidden") == 1);
    // 1 行の空の module は、後ろの行を取り除く起点にしない。
    let empty = "#[cfg(test)]\nmod tests {}\nfn d() {\n    after();\n}\n";
    assert!(count(&production(empty), "after") == 1);
    // 閉じの行に続きがあっても、後ろの項目を捨てない。
    let tail = "#[cfg(test)]\nmod tests {\n    hidden();\n} // tests\nfn e() {\n    after();\n}\n";
    let got = production(tail);
    assert!(count(&got, "after") == 1 && count(&got, "hidden") == 0);
}

/// 本番部の全ファイル（相対パスと中身）。
fn production_files() -> Vec<(String, String)> {
    let root = src_dir();
    let mut files = Vec::new();
    rs_files(&root, &mut files);
    files
        .iter()
        .filter_map(|file| {
            let rel = file.strip_prefix(&root).expect("相対パス");
            let rel = rel.to_str().expect("パス").replace('\\', "/");
            (!is_test_path(&rel)).then(|| (rel.clone(), load(&rel)))
        })
        .collect()
}

fn fn_name(rest: &str) -> String {
    rest.chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect()
}

/// 保存の操作の名前。`…Store`・`…Ledger` の trait の操作と、台帳先行の入口の関数。
fn store_methods() -> BTreeSet<String> {
    let mut methods = BTreeSet::new();
    for (rel, src) in production_files() {
        let mut in_store = false;
        for line in src.lines() {
            let head = line
                .strip_prefix("pub trait ")
                .or_else(|| line.strip_prefix("pub(crate) trait "));
            if let Some(rest) = head {
                let name = fn_name(rest);
                let store = name.ends_with("Store") || name.ends_with("Ledger");
                in_store = store && !line.ends_with("{}");
            } else if line == "}" {
                in_store = false;
            } else if in_store {
                let rest = line
                    .strip_prefix("    fn ")
                    .or_else(|| line.strip_prefix("    async fn "));
                methods.extend(rest.map(fn_name));
            }
            if rel == "ledger_append.rs" {
                // 非公開の補助関数も数える。中継の本体から呼ぶと表と食い違って落ちる。
                let rest = line
                    .strip_prefix("pub(crate) async fn ")
                    .or_else(|| line.strip_prefix("async fn "));
                methods.extend(rest.map(fn_name));
            }
        }
    }
    // 導出の空振りを合格にしない。
    assert!(methods.len() >= 90, "{} methods", methods.len());
    for known in [
        "register_credential",
        "register_additional_credential",
        "revoke_credential_with_notice",
        "reissue_recovery_codes",
        "issue_invitation",
        "register_principal_contact",
        "remove_credential_ledger_first",
        "check_before_append",
        "insert_session",
        "revoke_session",
        "link_external_identity",
        "complete_recovery",
        "suspend_principal",
        "consume_webauthn_state",
        "append_ledger_entry",
        "rotate_refresh",
        "issue_api_key",
    ] {
        assert!(methods.contains(known), "{known}");
    }
    methods
}

/// `src` に現れる保存の操作と件数。
fn surface<'a>(src: &str, methods: &'a BTreeSet<String>) -> BTreeMap<&'a str, usize> {
    methods
        .iter()
        .map(|m| (m.as_str(), count(src, m)))
        .filter(|(_, n)| *n > 0)
        .collect()
}

/// `struct <name> {` の宣言に、条件の欄がそのままの型である。
fn holds_condition(src: &str, name: &str) -> bool {
    let Some(start) = src.find(&format!("struct {name} {{")) else {
        return false;
    };
    let decl = &src[start..];
    let decl = &decl[..decl.find("\n}").unwrap_or(decl.len())];
    decl.lines()
        .any(|l| l.trim() == "acting: ActingSessionCondition,")
}

/// 入口の本番部 `src` と、入力の型の宣言元の本番部 `input` を判定する。
fn check_final_write(
    src: &str,
    input: &str,
    write: &FinalWrite,
    methods: &BTreeSet<String>,
) -> Result<(), &'static str> {
    let want: BTreeMap<&str, usize> = write.surface.iter().copied().collect();
    if surface(src, methods) != want {
        return Err("store surface");
    }
    let entry = ENTRIES
        .iter()
        .find(|e| e.function == write.function)
        .ok_or("entry not listed")?;
    let body = body(src, write.function).ok_or("entry not found")?;
    if count(body, "into_acting_session") != 1 {
        return Err("condition handoff count");
    }
    let handoff = body.find("into_acting_session()").ok_or("handoff form")?;
    for gate in entry.gates {
        if handoff < body.find(gate).ok_or("gate missing")? {
            return Err("handoff before gate");
        }
    }
    if !holds_condition(input, write.input_type) {
        return Err("input type without condition");
    }
    if let Some(op) = write.contract_op {
        let start = input
            .find(&format!("fn {op}("))
            .ok_or("contract op missing")?;
        let signature = &input[start..];
        let signature = &signature[..signature.find("->").ok_or("contract signature")?];
        if count(signature, write.input_type) != 1 {
            return Err("contract input type");
        }
    }
    Ok(())
}

fn check_delete_relay(src: &str, methods: &BTreeSet<String>) -> Result<(), &'static str> {
    let (_, function, allowed) = DELETE_RELAY;
    let body = body(src, function).ok_or("relay not found")?;
    let want: BTreeMap<&str, usize> = allowed.iter().copied().collect();
    if surface(body, methods) != want {
        return Err("relay surface");
    }
    Ok(())
}

#[test]
fn sess_38_entries_use_only_conditional_writes() {
    let methods = store_methods();
    let mut seen = BTreeSet::new();
    for write in &FINAL_WRITES {
        let got = check_final_write(&load(write.file), &load(write.input_file), write, &methods);
        assert!(got == Ok(()), "{}: {got:?}", write.function);
        seen.insert(write.function);
    }
    assert!(seen.len() == 5, "{seen:?}");
    let got = check_delete_relay(&load(DELETE_RELAY.0), &methods);
    assert!(got == Ok(()), "{}: {got:?}", DELETE_RELAY.1);
}

// 陰性対照: 条件の無い書き込みを足した写し・置き換えた写し・条件の受け渡しと型を崩した写しを検出する。
#[test]
fn the_scan_detects_unconditional_writes() {
    let methods = store_methods();
    for write in &FINAL_WRITES {
        let name = write.function;
        let src = load(write.file);
        let input = load(write.input_file);
        let run = |src: &str, input: &str| check_final_write(src, input, write, &methods);

        for method in &methods {
            let added = format!("{src}\nfn f() {{ s.{method}(); }}");
            let got = run(&added, &input);
            assert!(got == Err("store surface"), "{name}: {method}: {got:?}");
        }

        let handoff = "into_acting_session()";
        let removed = src.replace(handoff, "other()");
        let doubled = src.replace(handoff, "into_acting_session().into_acting_session()");
        for copy in [&removed, &doubled] {
            assert!(
                run(copy, &input) == Err("condition handoff count"),
                "{name}"
            );
        }
        let original = body(&removed, name).expect("body");
        let early = format!("{{ {handoff};{}", &original[1..]);
        let moved = removed.replace(original, &early);
        assert!(run(&moved, &input) == Err("handoff before gate"), "{name}");

        // 入口と宣言元が同じファイルのときは、両方に同じ写しを渡す。
        let broken = |copy: String| {
            if write.file == write.input_file {
                run(&copy, &copy)
            } else {
                run(&src, &copy)
            }
        };
        let field = "acting: ActingSessionCondition,";
        let decl = format!("struct {} {{", write.input_type);
        let at = input.find(&decl).expect("decl");
        let (head, tail) = input.split_at(at);
        for replacement in ["acting: Option<ActingSessionCondition>,", ""] {
            let copy = format!("{head}{}", tail.replacen(field, replacement, 1));
            assert!(
                broken(copy) == Err("input type without condition"),
                "{name}: {replacement}"
            );
        }
        if let Some(op) = write.contract_op {
            let at = input.find(&format!("fn {op}(")).expect("op");
            let (head, tail) = input.split_at(at);
            let copy = format!("{head}{}", tail.replacen(write.input_type, "Other", 1));
            assert!(broken(copy) == Err("contract input type"), "{name}");
        }
    }
    // 条件つきの呼び出しを、表に無い別の本物の操作へ置き換えた写し。
    for (file, from, to) in [
        (
            "passkey_add.rs",
            "register_additional_credential",
            "register_credential",
        ),
        (
            "passkey_delete.rs",
            "remove_credential_ledger_first",
            "suspend_principal_ledger_first",
        ),
        (
            "passkey_delete.rs",
            "remove_credential_ledger_first",
            "revoke_principal_with_notice",
        ),
        (
            "recovery_code_reissue.rs",
            "reissue_recovery_codes",
            "revoke_unused_recovery_codes",
        ),
        (
            "invitation_issue.rs",
            "issue_invitation",
            "redeem_invitation",
        ),
    ] {
        let write = FINAL_WRITES.iter().find(|w| w.file == file).expect("write");
        assert!(methods.contains(to), "{to}");
        let src = load(file);
        let reverted = src.replace(&format!("{from}("), &format!("{to}("));
        assert!(reverted != src, "{file}");
        let got = check_final_write(&reverted, &load(write.input_file), write, &methods);
        assert!(got == Err("store surface"), "{file}: {to}: {got:?}");
    }
    let relay = load(DELETE_RELAY.0);
    let original = body(&relay, DELETE_RELAY.1).expect("relay");
    for changed in [
        original.replace(
            "revoke_credential_with_notice",
            "revoke_principal_with_notice",
        ),
        format!("{{ s.register_credential();{}", &original[1..]),
    ] {
        assert!(changed != original);
        let copy = relay.replace(original, &changed);
        assert!(check_delete_relay(&copy, &methods) == Err("relay surface"));
    }
}
