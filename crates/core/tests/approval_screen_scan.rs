//! 承認の要約と確認の手順の安全条件の走査（`TASK-776` の 7/10。参照: `UISF-37`・`UISF-12`・`UISF-14`・`UISF-2`・`HAPR-3`）。
//!
//! 読み方: 本体は画面を持たない（`LIB-1`）。対象は画面へ渡す型と判定の本番コード
//! （`src/approval_summary.rs`・`src/approval_confirmation.rs`）で、描画された画面ではない。
//! 規則ごとに判定を純粋な関数（ソースを受けて違反の一覧を返す）に分け、実物と対照（変異・合成）の両方に当てる。
//!
//! 受けない部分: ユーザーコードの照合の案内（要約に載せるかは未決。`TODO(#5839)`）、受容性の観察（仕様は `docs/records/task-776.md`）、
//! 組込み先の画面、承認の遷移の呼び出し箇所（遷移がまだ無い）。
//! 限界: 文字列の照合で、マクロ生成は見えない。行頭が `//` の行と行末の `//` 以降は読まない。試験専用メンバーは見ない。
//! 〔仮想〕の確認で、`UISF-37` などを満たした根拠や確定ではない（`ACPT-7`）。人のセキュリティレビュー（`TASK-83`）
//! と人の観察の代わりにならない。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use fandhe_auth_core::approval_summary::SummaryItem;

const SUMMARY: &str = "src/approval_summary.rs";
const CONFIRM: &str = "src/approval_confirmation.rs";
const HUMAN_APPROVAL: &str = "src/host_authorizer/human_approval.rs";
const ADMIN_OPERATION: &str = "src/host_authorizer/admin_operation.rs";
const REINVITE_ENTRY: &str = "src/host_authorizer/reinvite_entry.rs";
// HAPR-8: 再招待の確認の明示を受ける入口の名前（固定）。この 2 件だけ。
const REINVITE_ENTRIES: [&str; 2] = ["accept_admin_body", "accept_ops_attest"];
// 入口の型。入口のファイルの外で使ってよい箇所は [`ENTRY_TYPE_USES`] に足す。
const REINVITE_ENTRY_TYPES: [&str; 3] = [
    "ReinviteConfirmation",
    "AdminReinviteBody",
    "OpsAttestInput",
];
// 入口の型を使ってよい行（完全なパス・前後の空白を除いた行・件数）。別名・再輸出・作り口・使用の追加は落ちる（TASK-263）。
const ENTRY_TYPE_USES: [(&str, &[(&str, usize)]); 2] = [
    (
        "src/reinvite_issue.rs",
        &[
            (
                "use crate::host_authorizer::reinvite_entry::{AdminReinviteBody, ReinviteConfirmation};",
                1,
            ),
            ("pub(crate) body: AdminReinviteBody<'a>,", 1),
            ("confirmation: ReinviteConfirmation,", 3),
        ],
    ),
    (
        "src/reinvite_issue/tests.rs",
        &[
            (
                "use crate::host_authorizer::reinvite_entry::{AdminReinviteBody, ReinviteConfirmation};",
                1,
            ),
            (
                "type Received = (ActingSessionCondition, PrincipalId, ReinviteConfirmation);",
                1,
            ),
            ("confirmation: ReinviteConfirmation,", 1),
            (") -> AdminReinviteBody<'_> {", 1),
            ("AdminReinviteBody {", 1),
            ("body: AdminReinviteBody<'_>,", 1),
            (
                "fn(HumanConfirmationMethod) -> AdminReinviteBody<'static>,",
                1,
            ),
        ],
    ),
];
// 自動の承認者・LLM を示す語。
const AUTO_APPROVER_WORDS: [&str; 8] = [
    "ai",
    "llm",
    "agent",
    "auto",
    "automatic",
    "bot",
    "machine",
    "model",
];
// 本番メンバー（`scripts/check-crypto-primitives.sh` の PROD_DIRS と同じ）。
const PROD_SRC: [&str; 6] = [
    "src",
    "../secret/src",
    "../db-tests/src",
    "../client/src",
    "../plugin-oidc/src",
    "../backend/src",
];
// 走査するファイル数の下限（書いた時点の数）。空振りで通らない床で、緩めない。
const MIN_SCANNED_FILES: usize = 82;
// 出所つきの型。検査していない申告値を持つ 3 型と、観測値の 2 型。
const SOURCED: [&str; 3] = ["DeclaredEnvironment", "RegisteredClient", "RecordedScopes"];
const SOURCED_ALL: [&str; 5] = [
    "DeclaredEnvironment",
    "RegisteredClient",
    "RecordedScopes",
    "StartSource",
    "StartedAt",
];
// 検査を通った記録の型だけを受ける、試験用でない crate 内の作り口（DGRT-3。名前・可視性・置き場・署名の完全一致で 1 件だけ許す）。
const CHECKED_CTOR: &str = "from_device_start";
const CHECKED_CTOR_SIG: &str =
    "pub(crate) fn from_device_start(record: &StartRecordedScope) -> Self {";
const CTORS: [&str; 3] = [
    "from_unverified_declaration",
    "from_registration",
    "from_recorded_request",
];

fn read(file: &str) -> String {
    fs::read_to_string(file).unwrap_or_else(|_| panic!("{file} を読めない"))
}

fn names(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|s| (*s).to_string()).collect()
}

/// 本番のコード（列 0 の `#[cfg(test)]` + `mod tests {` より前）を返す。
/// 区切りがちょうど 1 つでない、試験の後ろに本番コードがある形は誤りにする。
fn production(src: &str) -> Result<&str, String> {
    let marker = "\n#[cfg(test)]\nmod tests {";
    if src.matches(marker).count() != 1 || src.matches("\n#[cfg(test)]").count() != 1 {
        return Err("列 0 の cfg(test) が 1 つの mod tests ではない".into());
    }
    let (head, tail) = src.split_once(marker).unwrap();
    if !tail.lines().any(|l| l == "}") {
        return Err("mod tests の閉じが見つからない".into());
    }
    if tail
        .lines()
        .skip_while(|l| *l != "}")
        .skip(1)
        .any(|l| !l.trim().is_empty())
    {
        return Err("mod tests の後ろに本番コードがある".into());
    }
    Ok(head)
}

struct Clean {
    /// コメントとリテラルの中身を除いた、空でない行（字下げは残す）。リテラルは `""` に置く。
    lines: Vec<String>,
    literals: Vec<String>,
    /// 読めない形（閉じない文字列など）。あれば走査を誤りにする。
    error: Option<String>,
}

/// `'` の位置が文字リテラルなら、その長さ（`'` を含む）を返す。ライフタイムは `None`。
fn char_literal_len(cs: &[char], i: usize) -> Option<usize> {
    match (cs.get(i + 1)?, cs.get(i + 2)) {
        ('\\', _) => {
            let end = cs[i + 3..].iter().position(|c| *c == '\'')?;
            Some(end + 4)
        }
        (_, Some('\'')) => Some(3),
        _ => None,
    }
}

/// 全体を 1 パスで読み、`//` コメント・文字列・raw string・文字リテラルを分ける。
fn clean(src: &str) -> Clean {
    let cs: Vec<char> = src.chars().collect();
    let (mut code, mut literals, mut error) = (String::new(), Vec::new(), None);
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i];
        let prev_ident = i > 0 && (cs[i - 1].is_ascii_alphanumeric() || cs[i - 1] == '_');
        if c == '/' && cs.get(i + 1) == Some(&'/') {
            while i < cs.len() && cs[i] != '\n' {
                i += 1;
            }
        } else if c == 'r' && !prev_ident && matches!(cs.get(i + 1), Some('"' | '#')) {
            let hashes = cs[i + 1..].iter().take_while(|c| **c == '#').count();
            if cs.get(i + 1 + hashes) != Some(&'"') {
                code.push(c);
                i += 1;
                continue;
            }
            let start = i + 2 + hashes;
            let close: Vec<char> = std::iter::once('"')
                .chain(std::iter::repeat_n('#', hashes))
                .collect();
            match (start..cs.len()).find(|j| cs[*j..].starts_with(&close)) {
                Some(j) => {
                    literals.push(cs[start..j].iter().collect());
                    code.push_str("\"\"");
                    i = j + close.len();
                }
                None => {
                    error = Some("閉じない raw string がある".to_string());
                    break;
                }
            }
        } else if c == '"' {
            let mut j = i + 1;
            let mut lit = String::new();
            let mut closed = false;
            while j < cs.len() {
                match cs[j] {
                    '\\' => {
                        lit.push('\\');
                        if let Some(n) = cs.get(j + 1) {
                            lit.push(*n);
                        }
                        j += 2;
                    }
                    '"' => {
                        closed = true;
                        j += 1;
                        break;
                    }
                    ch => {
                        lit.push(ch);
                        j += 1;
                    }
                }
            }
            if !closed {
                error = Some("閉じない文字列がある".to_string());
                break;
            }
            literals.push(lit);
            code.push_str("\"\"");
            i = j;
        } else if c == '\'' {
            match char_literal_len(&cs, i) {
                Some(n) => {
                    literals.push(cs[i + 1..i + n - 1].iter().collect());
                    code.push_str("''");
                    i += n;
                }
                None => {
                    code.push(c);
                    i += 1;
                }
            }
        } else {
            code.push(c);
            i += 1;
        }
    }
    let lines = code
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.trim().is_empty())
        .map(str::to_string)
        .collect();
    Clean {
        lines,
        literals,
        error,
    }
}

/// 識別子（`[A-Za-z0-9_]` の連なり）をまるごと切り出す。部分文字列では照合しない。
fn idents(src: &str) -> Vec<&str> {
    src.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .collect()
}

/// snake・camel の語（小文字）に分ける。`ApprovedByAi` は approved・by・ai。
fn words(ident: &str) -> Vec<String> {
    let chars: Vec<char> = ident.chars().collect();
    let (mut out, mut cur) = (Vec::new(), String::new());
    for (i, &c) in chars.iter().enumerate() {
        if c == '_' {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        let prev = i.checked_sub(1).map(|p| chars[p]);
        let next_lower = chars.get(i + 1).is_some_and(char::is_ascii_lowercase);
        let boundary = c.is_ascii_uppercase()
            && prev.is_some_and(|p| {
                p.is_ascii_lowercase()
                    || p.is_ascii_digit()
                    || (p.is_ascii_uppercase() && next_lower)
            });
        if boundary && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        cur.push(c.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Kind {
    Fn,
    Const,
}

struct Item {
    kind: Kind,
    vis: String,
    name: String,
    /// 関数は戻り値の部分、定数は型の部分。
    ty: String,
    attrs: Vec<String>,
    impl_ty: Option<String>,
}

fn impl_target(header: &str) -> Option<String> {
    let t = match header.rfind(" for ") {
        Some(i) => &header[i + 5..],
        None => header.trim_start_matches("impl"),
    };
    idents(t).first().map(|s| (*s).to_string())
}

/// `fn` の後ろ（名前から）の署名から、引数リストの閉じ括弧より後ろの `->` 以降を返す。
/// 総称・引数の中の `->`（`Fn() -> X`）は戻り値に数えない。
fn ret_part(rest: &str) -> &str {
    let b = rest.as_bytes();
    let (mut angle, mut i) = (0usize, 0);
    while i < b.len() {
        match b[i] {
            b'-' if b.get(i + 1) == Some(&b'>') => i += 1,
            b'<' => angle += 1,
            b'>' => angle = angle.saturating_sub(1),
            b'(' if angle == 0 => break,
            _ => {}
        }
        i += 1;
    }
    let mut depth = 0usize;
    while i < b.len() {
        match b[i] {
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    i += 1;
                    break;
                }
            }
            _ => {}
        }
        i += 1;
    }
    rest.get(i..)
        .unwrap_or("")
        .trim_start()
        .strip_prefix("->")
        .unwrap_or("")
}

/// 型の文字列の中で、`target` の識別子が参照（`&`・`&'a`・`&mut` の直後）でない位置にあるか。
fn names_by_value(ty: &str, target: impl Fn(&str) -> bool) -> bool {
    let b = ty.as_bytes();
    let (mut i, mut found) = (0, false);
    while i < b.len() {
        if b[i].is_ascii_alphanumeric() || b[i] == b'_' {
            let st = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            if target(&ty[st..i]) {
                // 直前を、空白・`mut`・ライフタイムを飛ばして遡り、`&` なら参照。
                let mut head = ty[..st].trim_end();
                loop {
                    if let Some(h) = head.strip_suffix("mut") {
                        head = h.trim_end();
                    } else if let Some(pos) = head.rfind('\'').filter(|p| {
                        head[p + 1..]
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_')
                    }) {
                        head = head[..pos].trim_end();
                    } else {
                        break;
                    }
                }
                if !head.ends_with('&') {
                    found = true;
                }
            }
        } else {
            i += 1;
        }
    }
    found
}

/// 関数と定数を、可視性・属性・所属する `impl` の型つきで集める。
fn items(lines: &[String]) -> Vec<Item> {
    let mut out = Vec::new();
    let mut cur_impl: Option<String> = None;
    let mut i = 0;
    while i < lines.len() {
        let line = &lines[i];
        if line.starts_with("impl") {
            cur_impl = impl_target(line);
        } else if line == "}" {
            cur_impl = None;
        }
        let t = line.trim_start();
        let (vis, after) = if let Some(r) = t.strip_prefix("pub(crate) ") {
            ("pub(crate)", r)
        } else if t.starts_with("pub(") {
            ("pub(restricted)", t.split_once(") ").map_or("", |(_, r)| r))
        } else if let Some(r) = t.strip_prefix("pub ") {
            ("pub", r)
        } else {
            ("private", t)
        };
        let mut attrs = Vec::new();
        let mut k = i;
        while k > 0 && lines[k - 1].trim_start().starts_with("#[") {
            attrs.push(lines[k - 1].trim().to_string());
            k -= 1;
        }
        let konst = after
            .strip_prefix("const ")
            .or_else(|| after.strip_prefix("static "))
            .filter(|r| !r.starts_with("fn ") && !r.starts_with("unsafe fn "));
        if let Some(r) = konst {
            if let Some((name, ty)) = r.split_once(':') {
                out.push(Item {
                    kind: Kind::Const,
                    vis: vis.into(),
                    name: name.trim().into(),
                    ty: ty.split('=').next().unwrap_or("").trim().into(),
                    attrs,
                    impl_ty: cur_impl.clone(),
                });
            }
            i += 1;
            continue;
        }
        let mut rest0 = after;
        while let Some(r) = ["const ", "async ", "unsafe "]
            .iter()
            .find_map(|q| rest0.strip_prefix(q))
        {
            rest0 = r;
        }
        if rest0.starts_with("fn ") {
            let mut sig = String::new();
            let mut j = i;
            while j < lines.len() {
                sig.push_str(lines[j].trim());
                sig.push(' ');
                if lines[j].contains('{') || lines[j].trim_end().ends_with(';') {
                    break;
                }
                j += 1;
            }
            let rest = &sig[sig.find("fn ").unwrap() + 3..];
            let name = rest.split(['(', '<']).next().unwrap().trim().to_string();
            let ret = ret_part(rest);
            let ret = ret.split(" where ").next().unwrap_or("");
            let ret = ret.split('{').next().unwrap_or("").trim().to_string();
            out.push(Item {
                kind: Kind::Fn,
                vis: vis.into(),
                name,
                ty: ret,
                attrs,
                impl_ty: cur_impl.clone(),
            });
            i = j;
        }
        i += 1;
    }
    out
}

/// `pub struct NAME`・`pub enum NAME` の (derive の識別子, 定義の行。見出しと閉じを含む)。
fn type_def(lines: &[String], keyword: &str, name: &str) -> Option<(Vec<String>, Vec<String>)> {
    let head = format!("pub {keyword} {name}");
    let at = lines.iter().position(|l| {
        l.strip_prefix(&head)
            .is_some_and(|r| !r.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
    })?;
    // 属性のブロック（複数行の `#[derive(...)]` を含む）を、`[` と `]` の対応で遡って集める。
    let (mut derive, mut attr_text, mut open, mut k) = (Vec::new(), Vec::new(), 0i32, at);
    while k > 0
        && (open != 0
            || lines[k - 1].trim_start().starts_with("#[")
            || lines[k - 1].trim_end().ends_with(']'))
    {
        let l = &lines[k - 1];
        open += l.matches(']').count() as i32 - l.matches('[').count() as i32;
        attr_text.push(l.trim());
        k -= 1;
    }
    attr_text.reverse();
    for seg in attr_text.join(" ").split("#[") {
        if seg.trim_start().starts_with("derive") {
            derive.extend(idents(seg).iter().map(|s| (*s).to_string()));
        }
    }
    let mut body = Vec::new();
    for l in &lines[at..] {
        body.push(l.clone());
        if l == "}" || l.trim_end().ends_with(';') {
            break;
        }
    }
    Some((derive, body))
}

/// 本体の中身（見出しの型名より後ろ）に、可視性 `pub` の欄があるか。
fn has_pub_field(body: &[String], name: &str) -> bool {
    let text = body.join("\n");
    let after = text.split_once(name).map_or("", |(_, r)| r);
    idents(after).contains(&"pub")
}

fn enum_variants(lines: &[String], name: &str) -> Option<Vec<String>> {
    let (_, body) = type_def(lines, "enum", name)?;
    Some(
        body.iter()
            .skip(1)
            .map(|l| l.trim().trim_end_matches(',').to_string())
            .filter(|l| !l.is_empty() && l != "}" && !l.starts_with('#'))
            .collect(),
    )
}

fn struct_field_types(lines: &[String], name: &str) -> Option<Vec<String>> {
    let (_, body) = type_def(lines, "struct", name)?;
    Some(
        body.iter()
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .map(|(_, t)| t.trim().trim_end_matches(',').to_string())
            .collect(),
    )
}

fn prod_lines(src: &str) -> Result<Clean, String> {
    let prod = production(src)?;
    let c = clean(prod);
    if let Some(e) = &c.error {
        return Err(format!("走査できない形: {e}"));
    }
    let raw = prod
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    for banned in [
        "/*",
        "macro_rules!",
        "include!",
        "include_str!",
        "include_bytes!",
        "#[path",
    ] {
        if raw.contains(banned) {
            return Err(format!("走査できない形 {banned} がある"));
        }
    }
    Ok(c)
}

macro_rules! lines_or_return {
    ($src:expr) => {
        match prod_lines($src) {
            Ok(c) => c,
            Err(e) => return vec![e],
        }
    };
}

// UISF-37・UISF-24: 要約の項目は 5 件で、列挙子と欄の型が固定の集合と一致する。
fn check_five_items(src: &str) -> Vec<String> {
    let c = lines_or_return!(src);
    let mut v = Vec::new();
    match enum_variants(&c.lines, "SummaryItem") {
        Some(vars) => {
            let set: BTreeSet<String> = vars.iter().cloned().collect();
            if set.len() != vars.len() {
                v.push("SummaryItem の列挙子が重複している".into());
            }
            let want = [
                "Client",
                "Scope",
                "DeclaredEnvironment",
                "StartedAt",
                "StartSource",
            ];
            if set != names(&want) {
                v.push(format!("SummaryItem の列挙子が 5 件の固定と違う: {vars:?}"));
            }
        }
        None => v.push("SummaryItem の定義が無い".into()),
    }
    match struct_field_types(&c.lines, "ApprovalSummary") {
        Some(types) => {
            let set: BTreeSet<String> = types.iter().cloned().collect();
            let want = [
                "RegisteredClient",
                "RecordedScopes",
                "DeclaredEnvironment",
                "StartedAt",
                "StartSource",
            ];
            if types.len() != 5 || set != names(&want) {
                v.push(format!(
                    "ApprovalSummary の欄が 5 件の固定と違う: {types:?}"
                ));
            }
        }
        None => v.push("ApprovalSummary の定義が無い".into()),
    }
    if let Some((_, body)) = type_def(&c.lines, "struct", "ApprovalSummary")
        && has_pub_field(&body, "ApprovalSummary")
    {
        v.push("ApprovalSummary に pub の欄がある".into());
    }
    v
}

// UISF-13・DGRT-2: コード入力を省ける URL の名前（`verification_uri_complete`）は本番の全メンバーに 0 件。
fn check_no_complete_uri(src: &str) -> Vec<String> {
    let mut v = Vec::new();
    for l in src.lines().filter(|l| !l.trim_start().starts_with("//")) {
        let norm: String = l.to_lowercase().chars().filter(|c| *c != '_').collect();
        if norm.contains("verificationuricomplete") {
            v.push("verification_uri_complete の名前がある".into());
        }
    }
    v
}

// UISF-37・UISF-13: 要約と確認の本番部分に、リンク・URL・コードの語とリテラルが 0 件。
fn check_no_code_or_link(src: &str) -> Vec<String> {
    let c = lines_or_return!(src);
    let mut v = Vec::new();
    let joined = c.lines.join("\n");
    for id in idents(&joined) {
        let ws = words(id);
        for w in &ws {
            if [
                "url",
                "uri",
                "link",
                "href",
                "qr",
                "verification",
                "usercode",
            ]
            .contains(&w.as_str())
            {
                v.push(format!("識別子 {id} に禁じる語 {w}"));
            }
        }
        if ws.windows(2).any(|p| p[0] == "user" && p[1] == "code") {
            v.push(format!("識別子 {id} に user と code が隣り合う"));
        }
    }
    for lit in &c.literals {
        let l = lit.to_lowercase();
        for b in [
            "http://",
            "https://",
            "/device",
            "href",
            "javascript:",
            "<script",
        ] {
            if l.contains(b) {
                v.push(format!("リテラルに {b}"));
            }
        }
    }
    v
}

// UISF-12・DGRT-33: 検査していない値を持つ 3 型は、試験専用の作り口以外に値で作る口を持たない。
fn check_unverified_constructors(src: &str) -> Vec<String> {
    let c = lines_or_return!(src);
    let mut v = Vec::new();
    let its = items(&c.lines);
    for name in CTORS {
        let m: Vec<&Item> = its
            .iter()
            .filter(|i| i.kind == Kind::Fn && i.name == name)
            .collect();
        match m.as_slice() {
            [i] => {
                if i.attrs != ["#[cfg(test)]"] || i.vis != "pub(crate)" {
                    v.push(format!("{name} が cfg(test) の pub(crate) ではない"));
                }
            }
            _ => v.push(format!("{name} の定義が 1 件ではない")),
        }
    }
    let checked: Vec<&Item> = its
        .iter()
        .filter(|i| i.kind == Kind::Fn && i.name == CHECKED_CTOR)
        .collect();
    match checked.as_slice() {
        [i] => {
            if i.vis != "pub(crate)"
                || i.impl_ty.as_deref() != Some("RecordedScopes")
                || i.attrs.iter().any(|a| a.contains("cfg(test)"))
            {
                v.push(format!("{CHECKED_CTOR} の可視性か置き場が違う"));
            }
            let sigs = c.lines.iter().filter(|l| l.trim() == CHECKED_CTOR_SIG);
            if sigs.count() != 1 {
                v.push(format!("{CHECKED_CTOR} の署名が記録の型の参照だけではない"));
            }
        }
        _ => v.push(format!("{CHECKED_CTOR} の定義が 1 件ではない")),
    }
    for i in its
        .iter()
        .filter(|i| !CTORS.contains(&i.name.as_str()) && i.name != CHECKED_CTOR)
    {
        let in_sourced = i.impl_ty.as_deref().is_some_and(|t| SOURCED.contains(&t));
        // 戻り値の一部（`Result<T, &str>` の `T` など）が値で出所つきの型なら数える。
        let by_value = names_by_value(&i.ty, |t| {
            SOURCED.contains(&t) || (in_sourced && t == "Self")
        });
        if by_value {
            v.push(format!("{} が出所つきの型を値で返す", i.name));
        }
    }
    for t in SOURCED {
        match type_def(&c.lines, "struct", t) {
            Some((_, body)) if has_pub_field(&body, t) => v.push(format!("{t} に pub の欄がある")),
            Some(_) => {}
            None => v.push(format!("{t} の定義が無い")),
        }
    }
    v
}

// UISF-12・ADLG-7: 出所つきの型に変換の trait を足さない。手書きの Debug 以外の impl・Default・Debug の derive を拒む。
fn check_no_conversions(src: &str) -> Vec<String> {
    let c = lines_or_return!(src);
    let mut v = Vec::new();
    let mut found = BTreeSet::new();
    for l in c
        .lines
        .iter()
        .filter(|l| l.starts_with("impl") && l.contains(" for "))
    {
        if idents(l).iter().any(|t| SOURCED_ALL.contains(t)) {
            let tr = l.split_once(" for ").unwrap().0;
            let tr = tr.trim_start_matches("impl").trim();
            found.insert((tr.to_string(), impl_target(l).unwrap_or_default()));
        }
    }
    let want: BTreeSet<(String, String)> = ["DeclaredEnvironment", "RegisteredClient"]
        .iter()
        .map(|t| ("std::fmt::Debug".to_string(), (*t).to_string()))
        .collect();
    if found != want {
        v.push(format!(
            "出所つきの型への trait impl が想定と違う: {found:?}"
        ));
    }
    for t in SOURCED_ALL {
        let Some((derive, _)) = type_def(&c.lines, "struct", t) else {
            v.push(format!("{t} の定義が無い"));
            continue;
        };
        if derive.iter().any(|d| d == "Default") {
            v.push(format!("{t} が Default を derive している"));
        }
        if SOURCED[..2].contains(&t) && derive.iter().any(|d| d == "Debug") {
            v.push(format!("{t} が Debug を derive している"));
        }
    }
    v
}

// UISF-2・LGUI-14: 生の値の口とエスケープ済みの口の名前は、列挙した集合と完全一致。
fn check_raw_outlets(src: &str) -> Vec<String> {
    let c = lines_or_return!(src);
    let its = items(&c.lines);
    let fns = |ty: &str| -> BTreeSet<String> {
        its.iter()
            .filter(|i| i.kind == Kind::Fn && idents(&i.ty).contains(&ty))
            .map(|i| i.name.clone())
            .collect()
    };
    let raw: BTreeSet<String> = fns("str").union(&fns("String")).cloned().collect();
    let mut v = Vec::new();
    let raw_want = [
        "as_unescaped_text",
        "name",
        "id",
        "client_name",
        "client_id",
        "as_slice",
        "scopes",
    ];
    if raw != names(&raw_want) {
        v.push(format!("生の値の口が列挙と違う: {raw:?}"));
    }
    let html_want = ["to_safe_html", "name_html", "id_html", "to_safe_html_each"];
    if fns("SafeHtml") != names(&html_want) {
        v.push(format!("SafeHtml の口が列挙と違う: {:?}", fns("SafeHtml")));
    }
    v
}

fn forbidden_words(lines: &[String], list: &[&str]) -> Vec<String> {
    let mut v = Vec::new();
    for id in idents(&lines.join("\n")) {
        for w in words(id) {
            if list.contains(&w.as_str()) {
                v.push(format!("識別子 {id} に禁じる語 {w}"));
            }
        }
    }
    v
}

// UISF-14・ADLG-7: 要約は組み立てた値を持つだけで、判定・承認の語と `bool` を返す関数を持たない。
fn check_summary_no_judgement(src: &str) -> Vec<String> {
    let c = lines_or_return!(src);
    let mut v = forbidden_words(
        &c.lines,
        &[
            "approve",
            "approved",
            "deny",
            "denied",
            "reject",
            "judge",
            "confirm",
            "confirmation",
            "permit",
            "decision",
        ],
    );
    for i in items(&c.lines).iter().filter(|i| i.kind == Kind::Fn) {
        if idents(&i.ty).contains(&"bool") {
            v.push(format!("{} が bool を返す", i.name));
        }
    }
    v
}

// UISF-14・HAPR-9: 判定の入口は 1 つで、要約の申告を判定の入力にしない。
fn check_confirmation_entry(src: &str) -> Vec<String> {
    let c = lines_or_return!(src);
    let mut v = Vec::new();
    let entries: BTreeSet<String> = items(&c.lines)
        .iter()
        .filter(|i| i.kind == Kind::Fn && idents(&i.ty).contains(&"ConfirmationOutcome"))
        .map(|i| i.name.clone())
        .collect();
    if entries != names(&["judge_confirmation"]) {
        v.push(format!("判定の入口が 1 つではない: {entries:?}"));
    }
    let banned = [
        "approval_summary",
        "ApprovalSummary",
        "SummaryItem",
        "SummaryValue",
        "Provenance",
    ];
    for id in idents(&c.lines.join("\n")) {
        if banned.contains(&id) || SOURCED_ALL.contains(&id) {
            v.push(format!("判定が要約の {id} を引いている"));
        }
    }
    v
}

// HAPR-3・HAPR-9・HAPR-1: 確認の手順に自動の承認者・自由文・外部の入力の識別子が無い。
fn check_confirmation_inputs(src: &str) -> Vec<String> {
    let c = lines_or_return!(src);
    let mut v = forbidden_words(&c.lines, &AUTO_APPROVER_WORDS);
    for id in idents(&c.lines.join("\n")) {
        if ["String", "str", "env", "SystemTime", "Instant", "fs", "net"].contains(&id) {
            v.push(format!("識別子 {id} がある"));
        }
    }
    v
}

// HAPR-9・HAPR-10: 判定の側（human_approval）に再招待の注記・監査の確認の型が現れない（注記は別の経路で保存する）。
fn check_attestation_off_judgement(src: &str) -> Vec<String> {
    let c = lines_or_return!(src);
    idents(&c.lines.join("\n"))
        .into_iter()
        .filter(|id| {
            [
                "ReinviteAttestation",
                "AttestationId",
                "AuditConfirmation",
                "AuditConfirmationId",
                "AuditConfirmationMethod",
                "ReinviteConfirmation",
                "AdminReinviteBody",
                "OpsAttestInput",
                "ReinviteEntryRejected",
            ]
            .contains(id)
        })
        .map(|id| format!("判定の側に注記の型 {id} がある"))
        .collect()
}

// HAPR-8・HAPR-3: 再招待の確認の明示を受ける入口は固定の一覧だけで、自動の承認者を示す語が無い。
fn check_reinvite_entry(src: &str) -> Vec<String> {
    let c = lines_or_return!(src);
    let mut entries: Vec<String> = items(&c.lines)
        .iter()
        .filter(|i| {
            i.kind == Kind::Fn
                && i.vis != "private"
                && names_by_value(&i.ty, |t| {
                    t == "ReinviteConfirmation"
                        || (i.impl_ty.as_deref() == Some("ReinviteConfirmation") && t == "Self")
                })
        })
        .map(|i| i.name.clone())
        .collect();
    entries.sort();
    let mut v = Vec::new();
    // 型の定義の探索は `pub struct` の形だけを見るため、`pub(crate)` を畳む。
    let lines: Vec<String> = c
        .lines
        .iter()
        .map(|l| l.replacen("pub(crate) struct", "pub struct", 1))
        .collect();
    match type_def(&lines, "struct", "ReinviteConfirmation") {
        Some((_, body)) if has_pub_field(&body, "ReinviteConfirmation") => {
            v.push("ReinviteConfirmation に pub の欄がある".to_string());
        }
        Some(_) => {}
        None => v.push("ReinviteConfirmation の定義が無い".to_string()),
    }
    let mut want: Vec<String> = REINVITE_ENTRIES.iter().map(|s| s.to_string()).collect();
    want.sort();
    if entries != want {
        v.push(format!("確認の入口が固定の一覧と違う: {entries:?}"));
    }
    v.extend(forbidden_words(&c.lines, &AUTO_APPROVER_WORDS));
    v
}

// HAPR-8: 入口の型は、入口のファイルと許可した使用箇所の外に現れない（他の経路から確認を作らせない）。
fn check_entry_types_confined(files: &[(String, String)]) -> Vec<String> {
    let mut v = Vec::new();
    for (name, src) in files {
        if name.ends_with("host_authorizer/reinvite_entry.rs") {
            continue;
        }
        // 本番領域の切り出しに依存せず、コメントとリテラルを除いたファイル全体を走査する。
        // 走査できない形は黙って飛ばさず違反にする。
        let c = clean(src);
        if let Some(e) = &c.error {
            v.push(format!("{name} は走査できない形: {e}"));
            continue;
        }
        let allowed: &[(&str, usize)] = ENTRY_TYPE_USES
            .iter()
            .find(|(path, _)| name == path)
            .map_or(&[], |(_, uses)| uses);
        let mut found: BTreeMap<&str, usize> = BTreeMap::new();
        for line in c.lines.iter().map(|l| l.trim()) {
            if idents(line)
                .iter()
                .any(|id| REINVITE_ENTRY_TYPES.contains(id))
            {
                *found.entry(line).or_default() += 1;
            }
        }
        for (line, n) in found {
            if !allowed.contains(&(line, n)) {
                v.push(format!(
                    "{name} に許可の無い入口の型の使用がある: {line}（{n} 件）"
                ));
            }
        }
    }
    v
}

// UISF-30: 承認口の拒否の型は欄を持たず、値（デバイスコード・トークン・他の本人・内部の識別子）を示す語を持たない。
// 案内の差は許されるため、列挙子の数は固定しない。結果の型は 2 つの列挙子だけ。
fn check_refusal_carries_no_values(src: &str) -> Vec<String> {
    let c = lines_or_return!(src);
    // 型の定義の探索は `pub enum` の形だけを見るため、`pub(crate)` を畳む。
    let lines: Vec<String> = c
        .lines
        .iter()
        .map(|l| l.replacen("pub(crate) enum", "pub enum", 1))
        .collect();
    let mut v = Vec::new();
    match enum_variants(&lines, "ConfirmationRefusal") {
        None => v.push("ConfirmationRefusal の定義が無い".to_string()),
        Some(vs) => {
            for l in vs {
                if !idents(&l).iter().eq([l.as_str()].iter()) {
                    v.push(format!("拒否の列挙子 {l} が欄を持つ"));
                }
            }
        }
    }
    let outcome = enum_variants(&lines, "ConfirmationOutcome");
    let expected = ["ConditionsMet", "Refused(ConfirmationRefusal)"];
    if outcome.as_deref() != Some(&expected.map(String::from)[..]) {
        v.push(format!("結果の列挙子が固定の集合ではない: {outcome:?}"));
    }
    let body: Vec<String> = ["ConfirmationRefusal", "ConfirmationOutcome"]
        .iter()
        .filter_map(|n| type_def(&lines, "enum", n))
        .flat_map(|(_, body)| body)
        .collect();
    v.extend(forbidden_words(
        &body,
        &[
            "device",
            "token",
            "principal",
            "handle",
            "code",
            "secret",
            "user",
            "client",
        ],
    ));
    for id in idents(&body.join("\n")) {
        let w = words(id);
        if w.windows(2).any(|p| p[0] == "request" && p[1] == "id") {
            v.push(format!("識別子 {id} に request と id が隣り合う"));
        }
    }
    v
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap_or_else(|_| panic!("{dir:?} を読めない")) {
        let file = entry.unwrap().path();
        if file.is_dir() {
            rs_files(&file, out);
        } else if file.extension().is_some_and(|e| e == "rs") {
            out.push(file);
        }
    }
}

fn prod_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    for dir in PROD_SRC {
        rs_files(Path::new(dir), &mut files);
    }
    for want in [
        SUMMARY,
        CONFIRM,
        HUMAN_APPROVAL,
        ADMIN_OPERATION,
        REINVITE_ENTRY,
    ] {
        assert!(
            files.iter().any(|f| f == Path::new(want)),
            "走査した一覧に {want} が無い（パッケージの根で動いていない）"
        );
    }
    files
}

fn script_prod_dirs() -> BTreeSet<String> {
    let s = read("../../scripts/check-crypto-primitives.sh");
    let line = s
        .lines()
        .find(|l| l.starts_with("PROD_DIRS=("))
        .expect("PROD_DIRS の行が無い");
    let inner = line
        .trim_start_matches("PROD_DIRS=(")
        .split(')')
        .next()
        .unwrap();
    inner.split_whitespace().map(str::to_string).collect()
}

fn assert_none(what: &str, v: Vec<String>) {
    assert!(v.is_empty(), "{what}: {v:?}");
}

#[test]
fn scan_covers_production_members() {
    let local: BTreeSet<String> = PROD_SRC
        .iter()
        .map(|d| {
            if *d == "src" {
                "core".to_string()
            } else {
                d.trim_start_matches("../")
                    .trim_end_matches("/src")
                    .to_string()
            }
        })
        .collect();
    assert_eq!(
        local,
        script_prod_dirs(),
        "本番メンバーの一覧が script と違う"
    );
    let n = prod_files().len();
    assert!(n >= MIN_SCANNED_FILES, "走査数が下限未満: {n}");
}

// UISF-37・UISF-24: 項目は 5 件。今の形の観測で、ユーザーコードを載せるかが決まったら（#5839）この期待を更新する。
#[test]
fn uisf_37_summary_has_exactly_five_items() {
    assert_none("要約の形", check_five_items(&read(SUMMARY)));
    let src = read(SUMMARY);
    let c = clean(production(&src).unwrap());
    let vars: BTreeSet<String> = enum_variants(&c.lines, "SummaryItem")
        .unwrap()
        .into_iter()
        .collect();
    let all: BTreeSet<String> = SummaryItem::ALL.iter().map(|i| format!("{i:?}")).collect();
    assert_eq!(vars, all, "列挙子と ALL が違う");
    assert_eq!(SummaryItem::ALL.len(), 5);
}

// UISF-37・UISF-13・DGRT-2: 名前は全メンバーで禁じる。`user_code` などは開始の応答の実装を止めるため全体では禁じない。
// 開始の応答の試験が `src/` にできるときは、この名前を書かず、メンバー名の一覧の完全一致で確かめる。
#[test]
fn uisf_37_no_url_with_user_code() {
    for f in prod_files() {
        let src = fs::read_to_string(&f).unwrap();
        assert_none(&format!("{f:?}"), check_no_complete_uri(&src));
    }
}

// UISF-37・UISF-13: user と code の隣り合いの 0 件は今の観測で、ユーザーコードを載せる判断（#5839）が出たら更新する。
// URL・リンクの 0 件はその判断と関係なく保つ。
#[test]
fn uisf_37_summary_files_have_no_code_or_link_identifiers() {
    for f in [SUMMARY, CONFIRM] {
        assert_none(f, check_no_code_or_link(&read(f)));
    }
}

// 検査を通った値を受ける口を足すとき（#3871・#2148・#6235。#1286・#1289 は `from_device_start` で揃った）は、検査が揃ったことを確かめてこの期待を更新する。
#[test]
fn uisf_12_unverified_constructors_are_test_only() {
    assert_none("作り口", check_unverified_constructors(&read(SUMMARY)));
}

#[test]
fn uisf_12_no_conversions_on_sourced_types() {
    assert_none("変換", check_no_conversions(&read(SUMMARY)));
}

// 生の値の口が増えたら、エスケープ済みの口があるかを確かめてから期待を更新する。
#[test]
fn uisf_2_every_raw_outlet_is_enumerated() {
    assert_none("口", check_raw_outlets(&read(SUMMARY)));
}

#[test]
fn uisf_14_summary_holds_no_judgement() {
    assert_none("要約", check_summary_no_judgement(&read(SUMMARY)));
    assert_none("判定の入口", check_confirmation_entry(&read(CONFIRM)));
}

// 承認の遷移を呼ぶ箇所が 1 つであること（HAPR-3 の残り）は、遷移がまだ無いので数えない。
#[test]
fn hapr_3_confirmation_has_no_automatic_approver_or_free_text() {
    assert_none("確認の入力", check_confirmation_inputs(&read(CONFIRM)));
    // HOST-16・HAPR-1: 人の承認の判定も同じ規則（自動の承認者・自由文を欄に持たない）。
    assert_none(
        "人の承認の入力",
        check_confirmation_inputs(&read(HUMAN_APPROVAL)),
    );
    // HAPR-20: 管理者の 6 操作の関門も同じ規則。
    assert_none(
        "管理操作の関門の入力",
        check_confirmation_inputs(&read(ADMIN_OPERATION)),
    );
}

#[test]
fn hapr_9_attestation_types_are_absent_from_judgement() {
    assert_none(
        "判定の側の注記の型",
        check_attestation_off_judgement(&read(HUMAN_APPROVAL)),
    );
}

#[test]
fn hapr_8_reinvite_entry_is_the_enumerated_one() {
    assert_none("再招待の入口", check_reinvite_entry(&read(REINVITE_ENTRY)));
    let files: Vec<(String, String)> = prod_files()
        .iter()
        .map(|f| {
            let n = f.to_string_lossy().into_owned();
            let src = fs::read_to_string(f).unwrap();
            (n, src)
        })
        .collect();
    assert_none("入口の型の置き場", check_entry_types_confined(&files));
}

#[test]
fn uisf_30_refusal_carries_no_values() {
    assert_none(
        "承認口の拒否",
        check_refusal_carries_no_values(&read(CONFIRM)),
    );
}

fn mutated(file: &str, from: &str, to: &str) -> String {
    let src = read(file);
    assert_eq!(
        src.matches(from).count(),
        1,
        "変異の対象が 1 件ではない: {from}"
    );
    src.replacen(from, to, 1)
}

// 陽性対照: 本物のソースへの 1 か所の変異で、対応する規則が違反を出す。
#[test]
fn scanner_positive_controls() {
    let s = |from: &str, to: &str| mutated(SUMMARY, from, to);
    let c = |from: &str, to: &str| mutated(CONFIRM, from, to);
    let hit = |what: &str, v: Vec<String>| assert!(!v.is_empty(), "検知できない: {what}");
    hit(
        "6 つ目の欄",
        check_five_items(&s(
            "    start_source: StartSource,\n}",
            "    start_source: StartSource,\n    extra: u8,\n}",
        )),
    );
    hit(
        "pub の欄",
        check_five_items(&s(
            "    client: RegisteredClient,\n    scopes",
            "    pub client: RegisteredClient,\n    scopes",
        )),
    );
    hit(
        "6 つ目の列挙子",
        check_five_items(&s(
            "pub enum SummaryItem {",
            "pub enum SummaryItem {\n    UserCode,",
        )),
    );
    hit(
        "完全版の URL の名前",
        check_no_complete_uri("let verification_uri_complete = 1;\n"),
    );
    hit(
        "型名の形",
        check_no_complete_uri("struct VerificationUriComplete;\n"),
    );
    hit(
        "識別子 user_code",
        check_no_code_or_link(&s("pub fn client(&self)", "pub fn user_code(&self)")),
    );
    hit(
        "識別子 url",
        check_no_code_or_link(&s("pub fn client(&self)", "pub fn verification_url(&self)")),
    );
    hit(
        "リテラル",
        check_no_code_or_link(&s(
            "f.write_str(\"DeclaredEnvironment(..)\")",
            "f.write_str(\"https://example.invalid/device\")",
        )),
    );
    hit(
        "cfg(test) の無い作り口",
        check_unverified_constructors(&s(
            "    #[cfg(test)]\n    pub(crate) fn from_registration",
            "    pub(crate) fn from_registration",
        )),
    );
    hit(
        "pub の作り口",
        check_unverified_constructors(&s(
            "    pub(crate) fn from_registration",
            "    pub fn from_registration",
        )),
    );
    hit(
        "Self を返す口",
        check_unverified_constructors(&s(
            "impl DeclaredEnvironment {",
            "impl DeclaredEnvironment {\n    pub fn forge() -> Self {\n        Self(String::new())\n    }",
        )),
    );
    hit(
        "検査済みの口が pub",
        check_unverified_constructors(&s(
            "pub(crate) fn from_device_start",
            "pub fn from_device_start",
        )),
    );
    hit(
        "検査済みの口が Vec を受ける",
        check_unverified_constructors(&s(
            "from_device_start(record: &StartRecordedScope)",
            "from_device_start(record: Vec<String>)",
        )),
    );
    hit(
        "検査済みの口が 2 件",
        check_unverified_constructors(&s(
            "impl RecordedScopes {",
            "impl RecordedScopes {\n    pub(crate) fn from_device_start(record: &StartRecordedScope) -> Self {\n        Self(vec![])\n    }",
        )),
    );
    hit(
        "検査済みの口の欠け",
        check_unverified_constructors(&s(
            "    pub(crate) fn from_device_start",
            "    pub(crate) fn from_device_start_x",
        )),
    );
    hit(
        "型名を値で返す口",
        check_unverified_constructors(&s(
            "impl RecordedScopes {",
            "impl RecordedScopes {\n    pub fn forge() -> RecordedScopes {\n    }",
        )),
    );
    hit(
        "定数の口",
        check_unverified_constructors(&s(
            "impl RegisteredClient {",
            "impl RegisteredClient {\n    pub const EMPTY: Self = Self;",
        )),
    );
    hit(
        "pub の欄の出所つきの型",
        check_unverified_constructors(&s(
            "pub struct DeclaredEnvironment(String);",
            "pub struct DeclaredEnvironment(pub String);",
        )),
    );
    let tail = "\n\nimpl std::str::FromStr for RecordedScopes {\n}\n";
    hit(
        "FromStr",
        check_no_conversions(&s(
            "\n#[cfg(test)]\nmod tests {",
            &format!("{tail}\n#[cfg(test)]\nmod tests {{"),
        )),
    );
    hit(
        "Default の derive",
        check_no_conversions(&s(
            "#[derive(Debug, Clone, Copy, PartialEq, Eq)]\npub struct StartedAt",
            "#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]\npub struct StartedAt",
        )),
    );
    hit(
        "Debug の derive",
        check_no_conversions(&s(
            "#[derive(Clone)]\npub struct RegisteredClient",
            "#[derive(Debug, Clone)]\npub struct RegisteredClient",
        )),
    );
    hit(
        "生の口",
        check_raw_outlets(&s(
            "impl RegisteredClient {",
            "impl RegisteredClient {\n    pub fn raw(&self) -> &str {\n        &self.id\n    }",
        )),
    );
    hit(
        "SafeHtml の口",
        check_raw_outlets(&s(
            "impl RegisteredClient {",
            "impl RegisteredClient {\n    pub fn extra_html(&self) -> SafeHtml {\n    }",
        )),
    );
    hit(
        "bool を返す関数",
        check_summary_no_judgement(&s(
            "impl ApprovalSummary {",
            "impl ApprovalSummary {\n    pub fn ready(&self) -> bool {\n    }",
        )),
    );
    hit(
        "承認の語",
        check_summary_no_judgement(&s("pub fn client(&self)", "pub fn approve(&self)")),
    );
    let second = "\npub(crate) const fn judge_again(input: ConfirmationInput) -> ConfirmationOutcome {\n    judge_confirmation(input)\n}\n\n#[cfg(test)]\nmod tests {";
    hit(
        "判定の 2 つ目の入口",
        check_confirmation_entry(&c("\n#[cfg(test)]\nmod tests {", second)),
    );
    hit(
        "要約を引く判定",
        check_confirmation_entry(&c(
            "pub(crate) enum ConfirmationMethod {",
            "pub(crate) enum ConfirmationMethod {\n    Summary(ApprovalSummary),",
        )),
    );
    hit(
        "自動の承認者",
        check_confirmation_inputs(&c(
            "pub(crate) enum ConfirmationMethod {",
            "pub(crate) enum ConfirmationMethod {\n    ApprovedByAi,",
        )),
    );
    hit(
        "自由文の欄",
        check_confirmation_inputs(&c(
            "    pub(crate) pending: bool,\n}",
            "    pub(crate) pending: bool,\n    pub(crate) note: &'static str,\n}",
        )),
    );
    hit(
        "欄を持つ拒否",
        check_refusal_carries_no_values(&c(
            "    ReauthRequired,\n",
            "    ReauthRequired(String),\n",
        )),
    );
    hit(
        "結果の型の差し替え",
        check_refusal_carries_no_values(&c("Refused(ConfirmationRefusal),", "Refused(String),")),
    );
    hit(
        "値を示す識別子",
        check_refusal_carries_no_values(&c(
            "    NotPending,\n}",
            "    NotPending,\n    DeviceCodeWrong,\n}",
        )),
    );
    hit(
        "内部の識別子",
        check_refusal_carries_no_values(&c(
            "    NotPending,\n}",
            "    NotPending,\n    UnknownRequestId,\n}",
        )),
    );
    let h = |from: &str, to: &str| mutated(HUMAN_APPROVAL, from, to);
    hit(
        "判定の入力に注記を足した変異",
        check_attestation_off_judgement(&h(
            "pub(crate) struct HumanApprovalInput {",
            "pub(crate) struct HumanApprovalInput {\n    note: ReinviteAttestation,",
        )),
    );
    hit(
        "人の承認の自動の承認者",
        check_confirmation_inputs(&h(
            "pub(crate) enum HumanConfirmationMethod {",
            "pub(crate) enum HumanConfirmationMethod {\n    ApprovedByAi,",
        )),
    );
    hit(
        "人の承認の自由文の欄",
        check_confirmation_inputs(&h(
            "    pub(crate) method: Option<HumanConfirmationMethod>,\n}",
            "    pub(crate) method: Option<HumanConfirmationMethod>,\n    pub(crate) note: &'static str,\n}",
        )),
    );
    hit(
        "判定の関数の文字列の引数",
        check_confirmation_inputs(&h(
            "const fn judge_conditions(",
            "const fn judge_conditions(note: &str, ",
        )),
    );
}

// 陽性対照: 再招待の入口の規則。
#[test]
fn scanner_reinvite_entry_positive_controls() {
    let r = |from: &str, to: &str| mutated(REINVITE_ENTRY, from, to);
    assert_none("本物の入口", check_reinvite_entry(&read(REINVITE_ENTRY)));
    assert!(
        !check_reinvite_entry(&r(
            "/// 入口に共通の検査。",
            "pub(crate) fn accept_other_attest(b: AdminReinviteBody<'_>) -> Result<ReinviteConfirmation, ReinviteEntryRejected> {\n    accept_admin_body(b)\n}\n\n/// 入口に共通の検査。"
        ))
        .is_empty(),
        "3 つ目の入口を足した変異"
    );
    assert!(
        !check_reinvite_entry(&r(
            "pub(crate) fn accept_ops_attest(",
            "pub(crate) fn accept_renamed("
        ))
        .is_empty(),
        "入口を改名した変異（一覧の欠け）"
    );
    assert!(
        !check_reinvite_entry(&r(
            "/// 入口に共通の検査。",
            "impl AdminReinviteBody<'_> {\n    pub(crate) fn accept_admin_body(self) -> Result<ReinviteConfirmation, ReinviteEntryRejected> {\n        loop {}\n    }\n}\n\n/// 入口に共通の検査。"
        ))
        .is_empty(),
        "入口と同名の関数を別の impl に足した変異（重複）"
    );
    let ops_file = (
        "src/other.rs".to_string(),
        "pub(crate) struct S<'a> {\n    i: OpsAttestInput<'a>,\n}\n".to_string(),
    );
    assert!(
        !check_entry_types_confined(&[ops_file]).is_empty(),
        "他のファイルに運用コマンドの入口の型を置いた変異"
    );
    assert!(
        !check_attestation_off_judgement(&mutated(
            HUMAN_APPROVAL,
            "pub(crate) struct HumanApprovalInput {",
            "pub(crate) struct HumanApprovalInput {\n    c: OpsAttestInput<'static>,"
        ))
        .is_empty(),
        "判定の側に運用コマンドの入口の型を足した変異"
    );
    assert!(
        !check_reinvite_entry(&r(
            "pub(crate) struct ReinviteEntryRejected;",
            "pub(crate) struct ReinviteEntryRejected;\n\npub(crate) struct AutoApprover;"
        ))
        .is_empty(),
        "自動の承認者の語を足した変異"
    );
    let file = (
        "src/other.rs".to_string(),
        "pub(crate) struct S {\n    c: ReinviteConfirmation,\n}\n\n#[cfg(test)]\nmod tests {\n}\n"
            .to_string(),
    );
    assert!(
        !check_entry_types_confined(&[file]).is_empty(),
        "他のファイルに入口の型を置いた変異"
    );
    assert!(
        !check_reinvite_entry(&r(
            "impl ReinviteConfirmation {",
            "impl ReinviteConfirmation {\n    pub(crate) fn forge() -> Self {\n        loop {}\n    }\n"
        ))
        .is_empty(),
        "impl 内で Self を返す入口を足した変異"
    );
    assert!(
        !check_reinvite_entry(&r(
            "    human_confirmed: bool,\n    attestation: ReinviteAttestation,",
            "    pub human_confirmed: bool,\n    attestation: ReinviteAttestation,"
        ))
        .is_empty(),
        "確認の型に pub の欄を足した変異"
    );
    // 本番領域の切り出しに依存せず、mod tests が複数ある形のファイルでも入口の型を見つける。
    let multi = (
        "src/multi.rs".to_string(),
        "struct S {\n    c: ReinviteConfirmation,\n}\n\n#[cfg(test)]\nmod a {\n}\n\n#[cfg(test)]\nmod b {\n}\n"
            .to_string(),
    );
    assert!(
        !check_entry_types_confined(&[multi]).is_empty(),
        "cfg(test) が複数あるファイルに入口の型を置いた変異"
    );
    assert!(
        !check_attestation_off_judgement(&mutated(
            HUMAN_APPROVAL,
            "pub(crate) struct HumanApprovalInput {",
            "pub(crate) struct HumanApprovalInput {\n    c: ReinviteConfirmation,"
        ))
        .is_empty(),
        "判定の側に確認の型を足した変異"
    );
}

// HAPR-8: 使用箇所の許可は、完全なパス・行の形・件数だけに効く。期待は許可表から作らない。
#[test]
fn scanner_entry_type_uses_are_narrow() {
    let flagged = |name: &str, src: &str| {
        !check_entry_types_confined(&[(name.to_string(), src.to_string())]).is_empty()
    };
    let path = "src/reinvite_issue.rs";
    let used =
        "use crate::host_authorizer::reinvite_entry::{AdminReinviteBody, ReinviteConfirmation};\n";
    assert!(!flagged(path, used));
    assert!(flagged(path, &used.repeat(2)));
    for src in [
        "pub(crate) use crate::host_authorizer::reinvite_entry::ReinviteConfirmation as C;\n",
        "pub(crate) use crate::host_authorizer::reinvite_entry::{AdminReinviteBody, ReinviteConfirmation};\n",
        "AdminReinviteBody, ReinviteConfirmation, ReinviteEntryRejected, accept_admin_body,\n",
        "pub use crate::host_authorizer::reinvite_entry::{\n    AdminReinviteBody, ReinviteConfirmation,\n};\n",
        "pub(crate) type C = ReinviteConfirmation;\n",
        "pub(crate) fn f() -> ReinviteConfirmation {\n",
        "c: AdminReinviteBody<'_>,\n",
        "c: OpsAttestInput<'_>,\n",
        "use crate::host_authorizer::reinvite_entry::ReinviteConfirmation;\n",
        "pub(crate) confirmation: ReinviteConfirmation,\n",
        "pub(crate) body: AdminReinviteBody<'a>,\npub(crate) body: AdminReinviteBody<'a>,\n",
    ] {
        assert!(flagged(path, src), "{src}");
    }
    for other in [
        "src/other.rs",
        "src/x/reinvite_issue.rs",
        "../backend/src/reinvite_issue.rs",
        "src/reinvite_issue/more.rs",
    ] {
        assert!(flagged(other, used), "{other}");
    }
}

// 陰性対照と読み方の対照: 通るべき形を誤って拒まない。
#[test]
fn scanner_negative_controls() {
    assert!(check_no_complete_uri("// verification_uri_complete\n").is_empty());
    assert!(words("ApprovedByAi") == ["approved", "by", "ai"]);
    assert!(words("AI") == ["ai"]);
    assert!(words("from_observed_peer") == ["from", "observed", "peer"]);
    // 語の境界: ApprovalSummary は承認の語に当たらない。AgentDeclared は要約では許す。
    let ok =
        "pub struct ApprovalSummary {\n    a: AgentDeclared,\n}\n\n#[cfg(test)]\nmod tests {\n}\n";
    let src = format!("\n{ok}");
    assert!(check_summary_no_judgement(&src).is_empty());
    // コメント行と行末のコメントの語は読まない。
    let commented = "// fn can_approve(&self) -> bool\npub struct A; // approve\n\n#[cfg(test)]\nmod tests {\n}\n";
    assert!(check_summary_no_judgement(&format!("\n{commented}")).is_empty());
    // 参照を返す読み出しは値で作る口に数えない。
    let refs =
        "impl DeclaredEnvironment {\n    pub fn get(&self) -> &DeclaredEnvironment {\n    }\n}\n";
    let its = items(&clean(refs).lines);
    assert_eq!(its.len(), 1);
    assert!(its[0].ty.contains('&'));
    // 複数行に分かれた署名を読める。
    let multi = "impl X {\n    pub fn new(\n        a: u8,\n    ) -> Self {\n    }\n}\n";
    let its = items(&clean(multi).lines);
    assert_eq!((its[0].name.as_str(), its[0].ty.trim()), ("new", "Self"));
    assert_eq!(its[0].impl_ty.as_deref(), Some("X"));
}

// 指摘への対照: 複合の戻り値・引数の `->`・字句の分離・複数行の derive。
#[test]
fn scanner_lexical_and_signature_controls() {
    let ret = |sig: &str| items(&clean(sig).lines)[0].ty.clone();
    assert_eq!(
        ret("pub fn f(g: impl Fn() -> u8) -> Result<DeclaredEnvironment, &'static str> {\n}"),
        "Result<DeclaredEnvironment, &'static str>"
    );
    assert_eq!(ret("pub fn f<F: Fn() -> u8>(g: F) -> Self {\n}"), "Self");
    assert_eq!(ret("pub fn f(g: fn() -> u8) {\n}"), "");
    let by_value = |t: &str| names_by_value(t, |i| i == "DeclaredEnvironment");
    assert!(by_value("Result<DeclaredEnvironment, &'static str>"));
    assert!(by_value("(&str, DeclaredEnvironment)"));
    assert!(!by_value("&DeclaredEnvironment"));
    assert!(!by_value("&'a mut DeclaredEnvironment"));
    // コメント内の引用符・raw string・文字リテラル `'"'` が後続のコードを吸わない。
    let c = clean("// \"\nlet a = r#\"x\" y\"#; let b = '\"'; let c = 1;\n");
    assert!(c.error.is_none());
    assert_eq!(c.lines, ["let a = \"\"; let b = ''; let c = 1;"]);
    assert_eq!(c.literals, ["x\" y", "\""]);
    // 文字リテラル `'\''` の閉じ引用符を取り違えない。
    let c = clean("let a = '\\''; let b = 1;\n");
    assert_eq!(c.lines, ["let a = ''; let b = 1;"]);
    assert_eq!(c.literals, ["\\'"]);
    assert!(clean("let a = \"open;\n").error.is_some());
    assert!(prod_lines("\nlet a = \"open;\n\n#[cfg(test)]\nmod tests {\n}\n").is_err());
    // 複数行の derive を読む。
    let lines = clean("#[derive(\n    Debug,\n    Clone,\n)]\npub struct A;\n").lines;
    let (derive, _) = type_def(&lines, "struct", "A").unwrap();
    assert!(derive.contains(&"Debug".to_string()) && derive.contains(&"Clone".to_string()));
}

#[test]
fn scanner_rejects_unreadable_forms() {
    let ok = "pub struct A;\n\n#[cfg(test)]\nmod tests {\n}\n";
    assert!(production(&format!("\n{ok}")).is_ok());
    // 区切りが 2 つ、試験の後ろに本番コード、区切りが無い、走査できない形。
    assert!(production(&format!("\n{ok}\n#[cfg(test)]\nmod tests {{\n}}\n")).is_err());
    assert!(production(&format!("\n{ok}\npub fn late() {{}}\n")).is_err());
    assert!(production("\npub struct A;\n").is_err());
    assert!(prod_lines(&format!("\nmacro_rules! m {{}}\n{ok}")).is_err());
    assert!(prod_lines(&format!("\n/* c */\n{ok}")).is_err());
    assert!(check_five_items("not a source").len() == 1);
}
