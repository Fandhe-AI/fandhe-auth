//! DB 契約の書き込みの操作の名前と原子性の形の走査（`TASK-584` の 3/8。参照: `AUDB-1`・`AUDB-2`・`AUDB-3`）。
//!
//! 読む範囲は `src/db_contract.rs` と `src/db_contract/*.rs`。`fn` の署名を集め、次の 2 つを 0 件で保つ。
//! 規則の語の一覧は Claude の案で、決定ではない。
//! - R1 汎用の名前: 汎用の動詞だけ、または「汎用の動詞＋汎用の名詞」の名前（領域の名詞を含む名前は検出しない）。
//! - R2 原子性の外出し: 開始・確定・巻き戻し・ロックを操作にする名前、またはトランザクション・接続の型を署名に出す形。
//!
//! - R3 運用・検査用の口: `ops`・`dump` を含む操作名、先頭が `backup`・`restore`・`migrate` の操作名、全表を読む並びの名前、
//!   `Ops` を名乗る宣言（`trait`・`struct`・`enum`・`type`・`mod`）。manifest の feature・依存のキーにも `ops` を置かない（`AUDB-1`・`DPOL-38`）。
//!   分離の実行は組込み先で、本体は口を置かないことだけを守る。
//!
//! 範囲外: trait 単位の汎用 CRUD の走査（`scripts/check-db-contract.sh` の G1〜G3）、契約テスト本体の語の走査（同 W1）、make への結線（#685）、
//! `AUDB-2` の変異による検知（`TASK-585`）。
//!
//! 限界: 文字列の照合で、マクロ生成は見えない。行頭が `//` の行だけを読み飛ばす。
//! 〔仮想〕の確認で、`AUDB-1` の確定の範囲を広げない（`ACPT-7`）。人のセキュリティレビュー（`TASK-83`）の代わりにならない。

use std::fs;

const VERBS: [&str; 14] = [
    "insert", "update", "upsert", "delete", "put", "set", "save", "write", "store", "execute",
    "exec", "query", "modify", "patch",
];
const NOUNS: [&str; 10] = [
    "row", "rows", "record", "records", "table", "column", "entity", "item", "raw", "any",
];
const TX_WORDS: [&str; 6] = ["begin", "commit", "rollback", "lock", "unlock", "savepoint"];
const TX_TYPES: [&str; 4] = ["Transaction", "Savepoint", "Connection", "Tx<"];

/// AUDB-1・DPOL-38: raw 識別子の `r#` 接頭辞を外す（`r#"..."#` のような文字列リテラルは対象外）。
fn strip_raw_ident(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        let prev_ok = i == 0 || !(chars[i - 1].is_alphanumeric() || chars[i - 1] == '_');
        if prev_ok
            && chars[i] == 'r'
            && chars.get(i + 1) == Some(&'#')
            && chars
                .get(i + 2)
                .is_some_and(|c| c.is_alphabetic() || *c == '_')
        {
            i += 2;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// `//` で始まる行を除いたソースから、`fn <名前>` と署名（`;` か `{` まで）を集める。
fn signatures(src: &str) -> Vec<(String, String)> {
    let code: String = strip_raw_ident(
        &src.lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n"),
    );
    let mut out = Vec::new();
    let mut rest = code.as_str();
    while let Some(i) = rest.find("fn ") {
        let before_ok = rest[..i]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        let after = &rest[i + 3..];
        if before_ok {
            let name: String = after
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let end = after.find([';', '{']).unwrap_or(after.len());
            if !name.is_empty() {
                out.push((name, after[..end].to_string()));
            }
        }
        rest = after;
    }
    out
}

/// R1（汎用の名前）の違反の理由を返す（無ければ `None`）。
fn r1_violation(name: &str) -> Option<&'static str> {
    let parts: Vec<&str> = name.split('_').collect();
    if VERBS.contains(&name) {
        return Some("R1: 汎用の動詞だけの名前");
    }
    if parts.len() == 2 && VERBS.contains(&parts[0]) && NOUNS.contains(&parts[1]) {
        return Some("R1: 汎用の動詞＋汎用の名詞の名前");
    }
    None
}

/// `s` から識別子 `ident` の完全一致（前後が英数字・`_` でない）だけを除く。
fn remove_whole_ident(s: &str, ident: &str) -> String {
    let is_id = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find(ident) {
        let before_ok = !rest[..i].chars().next_back().is_some_and(is_id);
        let after = &rest[i + ident.len()..];
        let after_ok = !after.chars().next().is_some_and(is_id);
        if before_ok && after_ok {
            out.push_str(&rest[..i]);
        } else {
            out.push_str(&rest[..i + ident.len()]);
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// R2（原子性の外出し）の違反の理由を返す（無ければ `None`）。名前は全トークンを照合する。
fn r2_violation(name: &str, sig: &str) -> Option<&'static str> {
    if name.split('_').any(|p| TX_WORDS.contains(&p)) {
        return Some("R2: 原子性の開始・終了を操作として外に出す名前");
    }
    // 外部ログインの接続の識別子 `ConnectionId` は DB の接続の型ではないので除いて照合する。
    // 識別子の境界（前後が英数字・`_` でない）の `ConnectionId` だけを除く（`DbConnectionId`・`ConnectionIdPool` 等は残す）。
    let sig = remove_whole_ident(sig, "ConnectionId");
    if TX_TYPES.iter().any(|t| sig.contains(t)) {
        return Some("R2: トランザクション・接続の型を署名に出す");
    }
    None
}

const OPS_ANYWHERE: [&str; 2] = ["ops", "dump"];
const OPS_LEADING: [&str; 3] = ["backup", "restore", "migrate"];
const OPS_SEQ: [&[&str]; 3] = [&["all", "tables"], &["all", "rows"], &["full", "table"]];
const DECL_KW: [&str; 5] = ["trait", "struct", "enum", "type", "mod"];

/// snake_case・CamelCase・`-` を小文字のトークンに分ける。
fn tokens(name: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = name.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c == '_' || c == '-' {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            // 連続大文字（`OPS`・`DB_OPS`）は 1 トークン。`OpsTrait`・`DbOps` は大文字で区切る。
            let prev_lower = i > 0 && !chars[i - 1].is_uppercase();
            let next_lower = chars.get(i + 1).is_some_and(|n| n.is_lowercase());
            if c.is_uppercase() && !cur.is_empty() && (prev_lower || next_lower) {
                out.push(std::mem::take(&mut cur));
            }
            cur.extend(c.to_lowercase());
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// R3（運用・検査用の口）の操作名の違反の理由を返す（無ければ `None`）。
fn r3_name_violation(name: &str) -> Option<&'static str> {
    let t = tokens(name);
    let t: Vec<&str> = t.iter().map(String::as_str).collect();
    if t.iter().any(|p| OPS_ANYWHERE.contains(p))
        || t.first().is_some_and(|p| OPS_LEADING.contains(p))
        || OPS_SEQ.iter().any(|q| t.windows(q.len()).any(|w| w == *q))
    {
        return Some("R3: 運用・検査用の口の名前");
    }
    None
}

/// 行頭が `//` の行を除いた全文を 1 つの語列にし、宣言（`trait` 等）の次の語を集める。
/// 宣言と名前の間の改行・コメント行があっても見落とさない。
fn decl_names(src: &str) -> Vec<String> {
    let body = strip_raw_ident(
        &src.lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n"),
    );
    let words: Vec<&str> = body
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .collect();
    words
        .windows(2)
        .filter(|w| DECL_KW.contains(&w[0]))
        .map(|w| w[1].to_string())
        .collect()
}

/// R3 の宣言名の違反の理由を返す（`Ops` のトークンを含む名前。部分文字列では照合しない）。
fn r3_decl_violation(name: &str) -> Option<&'static str> {
    tokens(name)
        .iter()
        .any(|p| p == "ops")
        .then_some("R3: Ops を名乗る宣言")
}

/// 引用符の外の `#` 以降（TOML の行末コメント）を除く。
fn strip_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    for (i, c) in line.char_indices() {
        match (quote, c) {
            (None, '"' | '\'') => quote = Some(c),
            (Some(q), _) if c == q => quote = None,
            (None, '#') => return &line[..i],
            _ => {}
        }
    }
    line
}

/// DPOL-38: TOML の基本文字列（`"..."`）内のエスケープ（`\uXXXX`・`\UXXXXXXXX`・`\n` 等）を復号する。
/// リテラル文字列（`'...'`）は復号しない。引用符・バックスラッシュに復号される場合は `_` にして
/// 引用符の対応を壊さない。
fn decode_toml_escapes(line: &str) -> String {
    let mut out = String::new();
    let mut quote: Option<char> = None;
    let mut it = line.chars().peekable();
    while let Some(c) = it.next() {
        match (quote, c) {
            (None, '"' | '\'') => {
                quote = Some(c);
                out.push(c);
            }
            (Some(q), _) if c == q => {
                quote = None;
                out.push(c);
            }
            (Some('"'), '\\') => {
                let Some(e) = it.next() else { break };
                let n = match e {
                    'u' => 4,
                    'U' => 8,
                    _ => 0,
                };
                let decoded = if n > 0 {
                    let hex: String = (0..n).filter_map(|_| it.next()).collect();
                    u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32)
                } else {
                    match e {
                        'b' => Some('\u{8}'),
                        't' => Some('\t'),
                        'n' => Some('\n'),
                        'f' => Some('\u{c}'),
                        'r' => Some('\r'),
                        _ => Some(e),
                    }
                };
                out.push(match decoded {
                    Some('"' | '\'' | '\\') | None => '_',
                    Some(d) => d,
                });
            }
            _ => out.push(c),
        }
    }
    out
}

/// 引用符の外の `seps` で分ける（引用符は残す）。
fn split_outside_quotes(s: &str, seps: &[char]) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut quote: Option<char> = None;
    for c in s.chars() {
        match (quote, c) {
            (None, '"' | '\'') => quote = Some(c),
            (Some(q), _) if c == q => quote = None,
            (None, c) if seps.contains(&c) => {
                out.push(String::new());
                continue;
            }
            _ => {}
        }
        out.last_mut().unwrap().push(c);
    }
    out
}

/// 1 行に現れる全てのキー（節ヘッダの各部分、`=` の左のドット区切りの各部分、
/// インライン表の中のキー）を引用符を外して返す。
fn line_keys(line: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let line = line.trim();
    let key_texts: Vec<String> = if line.starts_with('[') {
        vec![line.trim_matches(|c| c == '[' || c == ']').to_string()]
    } else {
        split_outside_quotes(line, &['{', '}', ','])
            .into_iter()
            .filter_map(|seg| {
                let mut it = split_outside_quotes(&seg, &['=']).into_iter();
                let k = it.next()?;
                it.next().map(|_| k)
            })
            .collect()
    };
    for k in key_texts {
        for part in split_outside_quotes(&k, &['.']) {
            keys.push(
                part.trim()
                    .trim_matches(|c| c == '"' || c == '\'')
                    .trim()
                    .to_string(),
            );
        }
    }
    keys
}

/// DPOL-38: manifest の節を問わず、全てのキーと節ヘッダの各部分に `ops` のトークンがあれば理由を返す。
fn manifest_ops_violation(toml: &str) -> Option<&'static str> {
    toml.lines()
        .map(|l| decode_toml_escapes(strip_comment(l).trim()))
        .any(|l| {
            line_keys(&l)
                .iter()
                .any(|k| tokens(k).iter().any(|p| p == "ops"))
        })
        .then_some("R3: manifest のキー・節ヘッダ名に ops")
}

/// 抽出から判定までを通した違反の件数（実物と合成の入力で同じ経路を使う）。
fn r3_count(src: &str) -> usize {
    signatures(src)
        .iter()
        .filter(|(n, _)| r3_name_violation(n).is_some())
        .count()
        + decl_names(src)
            .iter()
            .filter(|n| r3_decl_violation(n).is_some())
            .count()
}

fn contract_sources() -> Vec<(String, String)> {
    let mut files = vec!["src/db_contract.rs".to_string()];
    let entries: Vec<_> = fs::read_dir("src/db_contract")
        .expect("src/db_contract を読めない")
        .map(|e| e.unwrap())
        .collect();
    assert!(
        entries.iter().all(|e| e.path().is_file()),
        "src/db_contract の下位ディレクトリは走査の対象外で、見落とす"
    );
    let mut dir: Vec<String> = entries
        .iter()
        .map(|e| format!("src/db_contract/{}", e.file_name().to_string_lossy()))
        .filter(|p| p.ends_with(".rs"))
        .collect();
    dir.sort();
    files.extend(dir);
    files
        .into_iter()
        .map(|f| {
            let s = fs::read_to_string(&f).unwrap_or_else(|_| panic!("{f} を読めない"));
            (f, s)
        })
        .collect()
}

#[test]
fn detector_catches_generic_shapes() {
    for (n, s) in [
        ("insert", "insert(&self) -> R"),
        ("update_row", "update_row(&self)"),
        ("delete_record", "delete_record(&self)"),
        ("begin", "begin(&self) -> Tx<'_>"),
        ("rollback_all", "rollback_all(&self)"),
        ("consume", "consume(&self, tx: &mut Transaction)"),
        ("open", "open(&self, c: &mut Connection)"),
        ("open", "open(&self, c: &DbConnection, id: ConnectionId)"),
        ("acquire_lock", "acquire_lock(&self)"),
        ("create_savepoint", "create_savepoint(&self)"),
    ] {
        assert!(
            r1_violation(n).is_some() || r2_violation(n, s).is_some(),
            "{n} を検出できない"
        );
    }
    for (n, s) in [
        ("consume", "consume(&self, now: u64)"),
        ("connection_id", "connection_id(&self) -> &ConnectionId"),
        ("register_credential", "register_credential(&self)"),
        ("delete_credential", "delete_credential(&self)"),
        ("revoke_session", "revoke_session(&self)"),
    ] {
        assert!(
            r1_violation(n).is_none() && r2_violation(n, s).is_none(),
            "{n} を誤検出した"
        );
    }
    // R1 と R2 は独立に評価する（R1 の違反が R2 を隠さない）。
    assert!(r1_violation("insert").is_some() && r2_violation("insert", "insert()").is_none());
    assert!(r2_violation("begin", "begin()").is_some() && r1_violation("begin").is_none());
    let sigs = signatures("// fn insert();\npub trait X {\n    fn consume(&self) -> R;\n}\n");
    assert_eq!(sigs.len(), 1);
    assert_eq!(sigs[0].0, "consume");
}

#[test]
fn audb_scan_is_not_vacuous() {
    let srcs = contract_sources();
    assert!(srcs.len() >= 15, "走査したファイルが少ない: {}", srcs.len());
    let traits: usize = srcs
        .iter()
        .map(|(_, s)| s.matches("pub trait ").count())
        .sum();
    // 14 の領域（TASK-584）に ExternalStore（TASK-800 2/6）・PendingAuthzStore（TASK-609 3/8）・RecoveryFlowStore（TASK-621 2/6）・IdentityLinkStore（TASK-751 4/8）・EnrollmentStore（TASK-758 1/6）・PairwiseIdStore（TASK-707 1/8）を足して 20。
    // 領域の trait ではない受け口 AuditCopyReconciler（TASK-499 3/6）を 1 個足して 21。
    // 墓標の台帳の TombstoneLedger・LedgerApplicationStore（AUDB-68）を足して 23。
    // 領域の trait ではない受け口 IssuanceRecordTransfer（AAUD-11）と、本人の状態の PrincipalStateStore（LIFE-49・TASK-266）を足して 25。
    // 復元の世代の GenerationStore・AppliedGenerationStore（ORST-1・TASK-558）を足して 27。
    assert_eq!(traits, 27, "pub trait の数が 27 ではない");
}

#[test]
fn audb_1_write_ops_have_domain_names() {
    for (f, s) in contract_sources() {
        for (n, _) in signatures(&s) {
            if let Some(r) = r1_violation(&n) {
                panic!("{f}: fn {n}: {r}");
            }
        }
    }
}

#[test]
fn audb_2_no_transaction_exposed() {
    for (f, s) in contract_sources() {
        for (n, sig) in signatures(&s) {
            if let Some(r) = r2_violation(&n, &sig) {
                panic!("{f}: fn {n}: {r}");
            }
        }
    }
}

#[test]
fn r3_detector_catches_ops_shapes() {
    for n in [
        "dump_text",
        "backup",
        "restore",
        "migrate",
        "read_all_tables",
        "ops_run",
        "OPS_RUN",
    ] {
        assert!(r3_name_violation(n).is_some(), "{n} を検出できない");
    }
    for n in [
        "consume",
        "revoke_session",
        "register_credential",
        "invalidate_after_restore",
    ] {
        assert!(r3_name_violation(n).is_none(), "{n} を誤検出した");
    }
    for n in ["Ops", "DbOps", "ops", "OPS", "DB_OPS", "OPSTrait"] {
        assert!(r3_decl_violation(n).is_some(), "{n} を検出できない");
    }
    for n in ["SessionStore", "Options", "Operations", "OPTIONS"] {
        assert!(r3_decl_violation(n).is_none(), "{n} を誤検出した");
    }
    assert!(manifest_ops_violation("[features]\nops = []\n").is_some());
    // DPOL-38: ルートのドット区切り・インライン表の中のキーも検出する。
    assert!(manifest_ops_violation("features.ops = []\n").is_some());
    assert!(manifest_ops_violation("dependencies.ops = \"1\"\n").is_some());
    assert!(manifest_ops_violation("dependencies.foo-ops.version = \"1\"\n").is_some());
    assert!(manifest_ops_violation("\"\\u006fps\".x = 1\n").is_some());
    assert!(
        manifest_ops_violation("[dependencies]\nfoo = { version = \"1\", foo-ops = 1 }\n")
            .is_some()
    );
    assert!(manifest_ops_violation("[package]\nfoo = { ops = 1 }\n").is_some());
    assert!(manifest_ops_violation("dependencies.serde.version = \"1\"\n").is_none());
    assert!(manifest_ops_violation("[dependencies]\nfoo = { package = \"ops\" }\n").is_none());
    assert!(manifest_ops_violation("[features]\ndb-ops = []\n").is_some());
    assert!(manifest_ops_violation("[features]\ndefault = []\n").is_none());
    // DPOL-38: 単一引用符キー・行末コメント・`.` 区切りキーも検出する。
    assert!(manifest_ops_violation("[features]\n'ops' = []\n").is_some());
    assert!(manifest_ops_violation("[dependencies.ops] # c\nversion = \"1\"\n").is_some());
    assert!(manifest_ops_violation("[dependencies]\nfoo-ops.workspace = true\n").is_some());
    assert!(manifest_ops_violation("[features]\ndefault = [] # ops\n").is_none());
    assert!(manifest_ops_violation("[package]\nname = \"ops\"\n").is_none());
    assert!(manifest_ops_violation("[ features ]\nops = []\n").is_some());
    assert!(manifest_ops_violation("[ features ]\ndefault = []\n").is_none());
    // DPOL-38: 引用符付きの節名でも検出する。
    assert!(manifest_ops_violation("[\"features\"]\nops = []\n").is_some());
    assert!(manifest_ops_violation("['features']\nops = []\n").is_some());
    assert!(manifest_ops_violation("[\"features\"]\ndefault = []\n").is_none());
    assert!(manifest_ops_violation("[\"dependencies\"]\nfoo-ops = \"1\"\n").is_some());
    assert!(manifest_ops_violation("[\"dependencies\".\"ops\"]\nversion = \"1\"\n").is_some());
    // DPOL-38: 基本文字列の Unicode エスケープを復号して検出する。リテラル文字列は復号しない。
    assert!(manifest_ops_violation("[features]\n\"\\u006fps\" = []\n").is_some());
    assert!(manifest_ops_violation("[dependencies]\n\"foo-\\u006fps\" = \"1\"\n").is_some());
    assert!(
        manifest_ops_violation("[dependencies.\"\\U0000006fps\"]\nversion = \"1\"\n").is_some()
    );
    assert!(manifest_ops_violation("[features]\n'\\u006fps' = []\n").is_none());
    assert!(manifest_ops_violation("[\"f\\u0065atures\"]\nops = []\n").is_some());
    assert!(manifest_ops_violation("[features.\"\\u006fps\"]\n").is_some());
    for h in [
        "[dependencies.foo-ops]",
        "[dependencies.ops]",
        "[dev-dependencies.\"db-ops\"]",
        "[features.ops]",
        "[target.'cfg(unix)'.dependencies.foo-ops]",
        "[workspace.dependencies.ops]",
        "[dependencies . ops]",
        "[ dependencies .\t\"foo-ops\" ]",
        "[ features . ops ]",
    ] {
        assert!(
            manifest_ops_violation(&format!("{h}\nversion = \"1\"\n")).is_some(),
            "{h} を検出できない"
        );
    }
    for h in [
        "[dependencies.serde]",
        "[dependencies]",
        "[features]",
        "[dependencies.options]",
    ] {
        assert!(
            manifest_ops_violation(&format!("{h}\n")).is_none(),
            "{h} を誤検出した"
        );
    }
}

#[test]
fn r3_pipeline_catches_synthetic_violation() {
    let bad = "pub trait SessionStore {\n    fn dump_text(&self) -> String;\n}\n";
    assert_eq!(r3_count(bad), 1);
    assert_eq!(r3_count("pub trait Ops {}\nmod ops;\n"), 2);
    let ok = "// pub trait Ops {}\npub trait SessionStore {\n    fn revoke_session(&self);\n}\n";
    assert_eq!(r3_count(ok), 0);
}

#[test]
fn r3_detector_catches_raw_identifiers() {
    // AUDB-1・DPOL-38: raw 識別子で書いた宣言・操作名も同じ名前として検査する。
    assert_eq!(r3_count("pub trait r#Ops {}\n"), 1);
    assert_eq!(
        r3_count("pub trait X {\n    fn r#dump_text(&self);\n}\n"),
        1
    );
    assert_eq!(r3_count("mod r#ops;\n"), 1);
    // AUDB-1: 宣言と名前の間に改行・コメント行があっても検出する。
    assert_eq!(r3_count("pub trait\nOps {}\n"), 1);
    assert_eq!(r3_count("pub struct\n// c\n\nDbOps;\n"), 1);
    assert_eq!(r3_count("pub\nenum\n  Ops {}\n"), 1);
    assert_eq!(r3_count("pub trait\n// Ops\nSessionStore {}\n"), 0);
    assert_eq!(strip_raw_ident("trait r#Ops fn r#a"), "trait Ops fn a");
    // 誤検出しない: 文字列リテラル・通常の識別子・語中の `r#`。
    assert_eq!(strip_raw_ident("r#\"x\"#"), "r#\"x\"#");
    assert_eq!(strip_raw_ident("for#x"), "for#x");
    assert_eq!(
        r3_count("pub trait r#SessionStore {\n    fn r#revoke_session(&self);\n}\n"),
        0
    );
}

#[test]
fn audb_1_no_ops_surface_in_contract() {
    for (f, s) in contract_sources() {
        assert_eq!(r3_count(&s), 0, "{f}: 運用・検査用の口がある");
    }
}

/// 走査対象は本 crate と db-tests の manifest だけで、workspace ルートの
/// `[workspace.dependencies]` は対象外（各 crate が継ぐ名前は各 manifest 側で検出する）。
#[test]
fn dpol_38_no_ops_feature_in_manifests() {
    for f in ["Cargo.toml", "../db-tests/Cargo.toml"] {
        let s = fs::read_to_string(f).unwrap_or_else(|_| panic!("{f} を読めない"));
        if let Some(r) = manifest_ops_violation(&s) {
            panic!("{f}: {r}");
        }
    }
}

#[test]
fn r2_connection_id_is_matched_on_identifier_boundary() {
    // AUDB-2: `ConnectionId` そのものだけを除き、別の型名に含まれる `Connection` は検出する。
    assert_eq!(r2_violation("open_x", "(&self, id: ConnectionId)"), None);
    assert!(r2_violation("open_x", "(&self, id: DbConnectionId)").is_some());
    assert!(r2_violation("open_x", "(&self, id: ConnectionIdPool)").is_some());
}
