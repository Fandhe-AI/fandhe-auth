//! 規則 HS1〜HS7。どれもソースの一覧を受けて違反の一覧を返す。期待値は実装の表から導かずリテラルで持つ。
//! 違反には規則・ファイル・行・識別子だけを出し、リテラルの本文は出さない。

use std::collections::BTreeSet;

use crate::Source;
use crate::lexer::{all_attrs, compact, idents, line_of, match_close};

#[derive(Debug, PartialEq, Eq)]
pub struct Violation {
    pub rule: &'static str,
    pub path: String,
    pub line: usize,
    pub what: String,
}

fn violation(rule: &'static str, path: &str, line: usize, what: &str) -> Violation {
    Violation {
        rule,
        path: path.to_string(),
        line,
        what: what.to_string(),
    }
}

const HOME: &str = "core/src/security_headers.rs";
const HOME_DIR: &str = "core/src/security_headers/";

fn is_home(s: &Source) -> bool {
    s.path == HOME || s.path.starts_with(HOME_DIR)
}

// HS1: ヘッダの名前・指令の名前・CSP の語
const HEADER_WORDS: [&str; 16] = [
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "default-src",
    "script-src",
    "style-src",
    "connect-src",
    "form-action",
    "frame-ancestors",
    "base-uri",
    "'self'",
    "'none'",
    "wasm-unsafe-eval",
    "nosniff",
    "no-referrer",
];

/// HS1: 値の置き場は `security_headers` の 1 か所だけ（`CSRF-28`〜`CSRF-32`・`CSRF-51`）。
pub fn hs1(sources: &[Source]) -> Vec<Violation> {
    let mut out = Vec::new();
    for s in sources.iter().filter(|s| !is_home(s)) {
        for l in &s.literals {
            let low = l.text.to_ascii_lowercase();
            let word = HEADER_WORDS.iter().find(|w| low.contains(**w));
            if let Some(word) = word.copied().or((l.text == "DENY").then_some("DENY")) {
                out.push(violation("HS1", &s.path, l.line, word));
            }
        }
    }
    out
}

const ALLOWED_LITERALS: [&str; 26] = [
    "default-src",
    "script-src",
    "style-src",
    "connect-src",
    "form-action",
    "frame-ancestors",
    "base-uri",
    "'none'",
    "'self'",
    "'wasm-unsafe-eval'",
    "CSP directive is duplicated: {}",
    "CSP directive is not allowed: {}",
    "CSP directive has unexpected sources: {}",
    "required CSP directive is missing: {}",
    "Content-Security-Policy",
    "; ",
    "X-Frame-Options",
    "DENY",
    "X-Content-Type-Options",
    "nosniff",
    "Referrer-Policy",
    "no-referrer",
    "required response header is missing",
    "response header is duplicated",
    "response header has an unexpected value",
    "{what}: {}",
];

/// HS2: リテラルは許可の一覧と完全一致する。緩める語は一覧に無い（`CSRF-28`・`CSRF-30`〜`CSRF-32`・`UISF-10`・`UISF-22`）。
pub fn hs2(sources: &[Source]) -> Vec<Violation> {
    let allowed = BTreeSet::from(ALLOWED_LITERALS);
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for s in sources.iter().filter(|s| is_home(s)) {
        for l in &s.literals {
            match allowed.get(l.text.as_str()) {
                Some(w) => {
                    seen.insert(*w);
                }
                None => out.push(violation("HS2", &s.path, l.line, "一覧に無いリテラル")),
            }
        }
    }
    for missing in allowed.difference(&seen) {
        out.push(violation("HS2", HOME, 0, missing));
    }
    out
}

const ENUMS: [(&str, &str); 8] = [
    ("ScreenScripting", "Standard LoadsWebAuthnWasm"),
    (
        "CspDirective",
        "DefaultSrc ScriptSrc StyleSrc ConnectSrc FormAction FrameAncestors BaseUri",
    ),
    ("CspSource", "None SelfOrigin WasmUnsafeEval"),
    ("StyleSrcMode", "SelfOnly"),
    ("FrameOptions", "Deny"),
    ("ContentTypeOptions", "Nosniff"),
    ("ReferrerPolicy", "NoReferrer"),
    (
        "ScreenHeader",
        "ContentSecurityPolicy FrameOptions ContentTypeOptions ReferrerPolicy",
    ),
];

/// `head`（`enum X` など）に続く波括弧の中身の範囲。
fn body(code: &str, head: &str) -> Option<(usize, usize)> {
    let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let at = code.match_indices(head).map(|(i, _)| i).find(|i| {
        !code
            .as_bytes()
            .get(i + head.len())
            .is_some_and(|c| ident(*c))
    })?;
    let open = at + code[at..].find('{')?;
    Some((open + 1, match_close(code, open)?))
}

/// 列挙型の中身から、属性と括弧を除いた列挙子の名前を並び順に返す。
fn variants(inner: &str) -> String {
    let mut depth = 0usize;
    let mut top = String::new();
    for c in inner.chars() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            '#' => {}
            _ if depth == 0 => top.push(c),
            _ => {}
        }
    }
    top.split(',')
        .filter_map(|p| p.split_whitespace().next())
        .collect::<Vec<_>>()
        .join(" ")
}

/// HS3: 値の列挙型の列挙子は増えも減りもしない（`CSRF-28`〜`CSRF-32`・`LIB-22`）。
pub fn hs3(sources: &[Source]) -> Vec<Violation> {
    let mut out = Vec::new();
    for (name, want) in ENUMS {
        let head = format!("enum {name}");
        let found: Vec<String> = sources
            .iter()
            .filter(|s| is_home(s))
            .filter_map(|s| body(&s.code, &head).map(|(a, b)| variants(&s.code[a..b])))
            .collect();
        if found != [want] {
            out.push(violation("HS3", HOME, 0, name));
        }
    }
    out
}

/// HS4: wasm の例外の語は定義・語への変換・`LoadsWebAuthnWasm` の枝だけに現れる（`CSRF-29`・`UISF-10`・`UISF-36`）。
pub fn hs4(sources: &[Source]) -> Vec<Violation> {
    let mut out = Vec::new();
    for s in sources {
        let code = s.code.as_str();
        let arm = body(code, "fn required_directives").and_then(|(a, b)| {
            let head = "ScreenScripting::LoadsWebAuthnWasm =>";
            body(&code[a..b], head).map(|(c, d)| (a + c, a + d))
        });
        let whole = body(code, "fn required_directives");
        for id in idents(code) {
            let ranges = match id.text.as_str() {
                "WasmUnsafeEval" => [body(code, "enum CspSource"), body(code, "fn token"), arm],
                "ConnectSrc" => [body(code, "enum CspDirective"), body(code, "fn name"), arm],
                "LoadsWebAuthnWasm" => [body(code, "enum ScreenScripting"), whole, None],
                _ => continue,
            };
            let inside = ranges
                .iter()
                .flatten()
                .any(|(a, b)| (*a..*b).contains(&id.start));
            if s.path != HOME || !inside {
                out.push(violation("HS4", &s.path, line_of(code, id.start), &id.text));
            }
        }
    }
    out
}

// 型ごとに同じ頭の宣言は、その数だけ並べる
const PUB_ITEMS: [&str; 36] = [
    "pubuseresponse_check::{HeaderRuleError,ScreenHeader}",
    "pubenumScreenScripting",
    "pubenumCspDirective",
    "pubconstfnname(self)->&'staticstr",
    "pubconstfnname(self)->&'staticstr",
    "pubenumCspSource",
    "pubconstfntoken(self)->&'staticstr",
    "pubenumStyleSrcMode",
    "pubenumCspRuleError",
    "pubstructContentSecurityPolicy",
    "pubconstHEADER_NAME:&'staticstr",
    "pubconstHEADER_NAME:&'staticstr",
    "pubconstHEADER_NAME:&'staticstr",
    "pubconstHEADER_NAME:&'staticstr",
    "pubfnstandard(style:StyleSrcMode)->Self",
    "pubfnfor_screen(screen:ScreenScripting,style:StyleSrcMode)->Self",
    "pubfnscreen(&self)->ScreenScripting",
    "pubfnfrom_directives(directives:Vec<(CspDirective,Vec<CspSource>)>,)->Result<Self,CspRuleError>",
    "pubfnfrom_directives_for_screen(screen:ScreenScripting,directives:Vec<(CspDirective,Vec<CspSource>)>,)->Result<Self,CspRuleError>",
    "pubfndirectives(&self)->&[(CspDirective,Vec<CspSource>)]",
    "pubfnheader_value(&self)->String",
    "pubenumFrameOptions",
    "pubconstfnvalue(self)->&'staticstr",
    "pubconstfnvalue(self)->&'staticstr",
    "pubconstfnvalue(self)->&'staticstr",
    "pubenumContentTypeOptions",
    "pubenumReferrerPolicy",
    "pubstructSecurityHeaders",
    "pubfnnew(csp:ContentSecurityPolicy)->Self",
    "pubfncsp(&self)->&ContentSecurityPolicy",
    "pubfnframe_options(&self)->FrameOptions",
    "pubfncontent_type_options(&self)->ContentTypeOptions",
    "pubfnreferrer_policy(&self)->ReferrerPolicy",
    "pubenumScreenHeader",
    "pubenumHeaderRuleError",
    "pubfnrequired_headers(&self)->Vec<(ScreenHeader,String)>",
];
// check_response は入力を受ける唯一の検査の口
const CHECK_RESPONSE: &str =
    "pubfncheck_response(&self,observed:&[(&str,&str)])->Result<(),HeaderRuleError>";

const IMPLS: [&str; 13] = [
    "implCspDirective",
    "implCspSource",
    "implcore::fmt::DisplayforCspRuleError",
    "implstd::error::ErrorforCspRuleError",
    "implContentSecurityPolicy",
    "implFrameOptions",
    "implContentTypeOptions",
    "implReferrerPolicy",
    "implSecurityHeaders",
    "implScreenHeader",
    "implcore::fmt::DisplayforHeaderRuleError",
    "implstd::error::ErrorforHeaderRuleError",
    "implSecurityHeaders",
];

const PLAIN: &str = "derive(Clone,Copy,Debug,PartialEq,Eq)";
const OWNED: &str = "derive(Clone,Debug,PartialEq,Eq)";

/// 宣言の頭（`{`・`;`・`=` の手前まで。`use` は `;` まで）を、空白を除いて返す。
fn header(code: &str, at: usize) -> String {
    let rest = &code[at..];
    let is_use = rest.split_whitespace().nth(1) == Some("use");
    let mut depth = 0usize;
    let mut end = rest.len();
    for (i, c) in rest.char_indices() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth = depth.saturating_sub(1),
            ';' if depth == 0 => end = i,
            '{' | '=' if depth == 0 && !is_use => end = i,
            _ => continue,
        }
        if end == i {
            break;
        }
    }
    compact(&rest[..end])
}

// `ENUMS` に無い公開型
const OTHER_TYPES: [&str; 4] = [
    "SecurityHeaders",
    "ContentSecurityPolicy",
    "CspRuleError",
    "HeaderRuleError",
];

/// 項目の位置の `impl` が本体の公開型へ向くか。引数などの `impl Trait` と `where` 節は見ない。
fn impls_ours(code: &str, at: usize) -> bool {
    let before = code[..at].trim_end();
    let item =
        before.is_empty() || before.ends_with(['{', '}', ';', ']']) || before.ends_with("unsafe");
    if !item {
        return false;
    }
    let head = &code[at..];
    let head = &head[..head.find('{').unwrap_or(head.len())];
    let mut target = Vec::new();
    for id in idents(head) {
        match id.text.as_str() {
            "where" => break,
            // `for<'a>` は区切りにしない
            "for" if !head[id.end..].trim_start().starts_with('<') => target.clear(),
            _ => target.push(id.text),
        }
    }
    target
        .iter()
        .any(|t| ENUMS.iter().any(|(name, _)| name == t) || OTHER_TYPES.contains(&t.as_str()))
}

/// HS5: 公開の口・`impl`・`derive` は一覧どおりで、後から書き換える口が無い（`CSRF-7`・`CSRF-28`）。
pub fn hs5(sources: &[Source]) -> Vec<Violation> {
    let mut out = Vec::new();
    let (mut pubs, mut impls, mut derives) = (Vec::new(), Vec::new(), Vec::new());
    for s in sources {
        let code = s.code.as_str();
        for id in idents(code) {
            let line = || line_of(code, id.start);
            match id.text.as_str() {
                "pub" if is_home(s) => pubs.push(header(code, id.start)),
                "impl" if is_home(s) => impls.push(header(code, id.start)),
                // 別のファイルからの実装の追加も拒む
                "impl" if impls_ours(code, id.start) => {
                    out.push(violation("HS5", &s.path, line(), "外の impl"));
                }
                "mut" if is_home(s) && code[id.end..].trim_start().starts_with("self") => {
                    out.push(violation("HS5", &s.path, line(), "mut self"));
                }
                _ => {}
            }
        }
        if is_home(s) {
            derives.extend(
                all_attrs(code)
                    .into_iter()
                    .map(|(_, a)| a)
                    .filter(|a| a.starts_with("derive")),
            );
        }
    }
    let mut want: Vec<&str> = PUB_ITEMS.to_vec();
    want.push(CHECK_RESPONSE);
    let mut want_impls = IMPLS.to_vec();
    let want_derives = [
        PLAIN, PLAIN, PLAIN, PLAIN, PLAIN, PLAIN, PLAIN, PLAIN, PLAIN, PLAIN, OWNED, OWNED,
    ];
    let mut want_derives = want_derives.to_vec();
    pubs.sort_unstable();
    impls.sort_unstable();
    derives.sort_unstable();
    want.sort_unstable();
    want_impls.sort_unstable();
    want_derives.sort_unstable();
    for (what, same) in [
        ("公開の宣言", pubs == want),
        ("impl", impls == want_impls),
        ("derive", derives == want_derives),
    ] {
        if !same {
            out.push(violation("HS5", HOME, 0, what));
        }
    }
    out
}

/// HS6: 検査を外す入力（条件つきの構成・環境変数・取り込み・マクロ）が無い（`CSRF-7`・`DPOL-30`〜`DPOL-32`）。
pub fn hs6(sources: &[Source]) -> Vec<Violation> {
    const WORDS: [&str; 9] = [
        "cfg",
        "cfg_attr",
        "feature",
        "env",
        "option_env",
        "macro_rules",
        "include",
        "include_str",
        "include_bytes",
    ];
    let mut out = Vec::new();
    for s in sources.iter().filter(|s| is_home(s)) {
        for id in idents(&s.code) {
            if WORDS.contains(&id.text.as_str()) {
                out.push(violation(
                    "HS6",
                    &s.path,
                    line_of(&s.code, id.start),
                    &id.text,
                ));
            }
        }
        for (at, attr) in all_attrs(&s.code) {
            if attr.starts_with("path") {
                out.push(violation("HS6", &s.path, line_of(&s.code, at), "path"));
            }
        }
    }
    out
}

/// `<` の後（空白・`/`・名前空間を挟んでもよい）に `script` が来る形。
fn has_script_tag(low: &str) -> bool {
    low.split('<').skip(1).any(|part| {
        let part = part.trim_start_matches(|c: char| c.is_whitespace() || c == '/');
        let name = part
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == ':' || c == '-'))
            .next()
            .unwrap_or_default();
        name.rsplit(':').next() == Some("script")
    })
}

/// 区切り（先頭・空白・引用符・`/`）の後の `on` + 英字 + `=`。
fn has_event_attribute(low: &str) -> bool {
    low.match_indices("on").any(|(i, _)| {
        let start = low[..i]
            .chars()
            .next_back()
            .is_none_or(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '/'));
        let rest = &low[i + 2..];
        let name = rest.trim_start_matches(|c: char| c.is_ascii_alphabetic());
        start && name.len() < rest.len() && name.trim_start().starts_with('=')
    })
}

// 承認の型を使う本番のファイル（書いた時点の一覧）。増減は人が確かめてから直す。
const APPROVAL_FILES: [&str; 3] = [
    "core/src/approval_confirmation.rs",
    "core/src/approval_exchange.rs",
    "core/src/approval_summary.rs",
];
// 承認のファイルが使わない、マークアップを組む口と wasm の画面
const APPROVAL_BANNED: [&str; 7] = [
    "html_literal",
    "Markup",
    "__from_markup",
    "include",
    "include_str",
    "include_bytes",
    "LoadsWebAuthnWasm",
];

fn is_approval(s: &Source) -> bool {
    let by_name = s
        .path
        .split_once("/src/")
        .is_some_and(|(_, rest)| rest.split('/').any(|p| p.starts_with("approval")));
    by_name
        || idents(&s.code)
            .iter()
            .any(|i| i.text == "ApprovalSummary" || i.text == "SummaryValue")
}

/// HS7: 承認画面のスクリプトは 0 個（`UISF-23`・`D-2026-12-22-9` の (3)(e)・`D-2026-12-11-1` の (3)(問1)）。
pub fn hs7(sources: &[Source]) -> Vec<Violation> {
    let mut out = Vec::new();
    // (a) どの本体の出力が承認画面へ行くかは分からないので、本番の全部に当てる
    for s in sources {
        for l in &s.literals {
            let low = l.text.to_ascii_lowercase();
            for (what, hit) in [
                ("script タグ", has_script_tag(&low)),
                ("javascript の URL", low.contains("javascript:")),
                ("イベント属性", has_event_attribute(&low)),
            ] {
                if hit {
                    out.push(violation("HS7", &s.path, l.line, what));
                }
            }
        }
    }
    // (b) 承認のファイルはマークアップの口を使わない
    let approval: Vec<&Source> = sources.iter().filter(|s| is_approval(s)).collect();
    let paths: BTreeSet<&str> = approval.iter().map(|s| s.path.as_str()).collect();
    if paths != BTreeSet::from(APPROVAL_FILES) {
        out.push(violation(
            "HS7",
            "core/src",
            0,
            "承認のファイルの一覧が違う",
        ));
    }
    for s in approval {
        for id in idents(&s.code) {
            if APPROVAL_BANNED.contains(&id.text.as_str()) {
                out.push(violation(
                    "HS7",
                    &s.path,
                    line_of(&s.code, id.start),
                    &id.text,
                ));
            }
        }
    }
    out
}

pub fn all(sources: &[Source]) -> Vec<Violation> {
    [hs1, hs2, hs3, hs4, hs5, hs6, hs7]
        .iter()
        .flat_map(|rule| rule(sources))
        .collect()
}
