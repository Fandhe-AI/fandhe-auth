//! `SafeHtml` のエスケープの網羅の試験（TASK-771 の 3/8。参照: UISF-2・UISF-18・UISF-8 の本体の部分）。
//!
//! 期待は試験側にリテラルで持つ表（`ENTITIES`）から作り、実装から導かない。入力は攻撃者が選べる値の表と全スカラー値。
//! UISF-8 は「状態を変える form の `action` はリテラルで、利用者の値から作らない」という本体の部分だけを、
//! リテラルの骨格に攻撃値を入れても構造が変わらないことで確かめる（当て方は Claude の読み）。
//!
//! 範囲の外: URL の scheme・`<script>`/`<style>` の中・引用符なしの属性値・イベントハンドラ属性・コメントの文脈
//! （型は保証しない）。SSR のソース走査・JS 無効の form POST・実ブラウザの確認は別の作業と組込み先。
//! 〔仮想〕の確認で、確定・標準準拠の根拠にならない（ACPT-7・CG-2）。

use fandhe_auth_core::html_literal;
use fandhe_auth_core::ui_safety::SafeHtml;

/// UISF-18: 文字と実体参照の対応。
const ENTITIES: [(char, &str); 5] = [
    ('&', "&amp;"),
    ('<', "&lt;"),
    ('>', "&gt;"),
    ('"', "&quot;"),
    ('\'', "&#x27;"),
];

/// 攻撃者が選べる値（ハンドル・表示名・申告値・client_id・scope 等）を想定した入力。
const ATTACKS: &[&str] = &[
    "<script>alert(1)</script>",
    "\"><img src=x onerror=alert(1)>",
    "' autofocus onfocus=alert(1) x='",
    "</form><form method=\"post\" action=\"https://evil.example/x\">",
    "\" formaction=\"https://evil.example/x",
    "&lt;script&gt;",
    "&#60;",
    "&#x3C;",
    "&amp;amp;",
    "<!-- x -->",
    "<![CDATA[x]]>",
    // テキストの文脈では無害。href の文脈は型の範囲の外。
    "javascript:alert(1)",
    // 制御文字・書式文字はそのまま通る。開始時の拒否は別の担当（DGRT-33）。
    "a\0b\tc\r\nd\u{202E}e\u{85}f",
    // 全角の山括弧は `<` `>` ではない。
    "\u{FF1C}script\u{FF1E}",
    "",
];

fn entity_of(c: char) -> Option<&'static str> {
    ENTITIES.iter().find(|(k, _)| *k == c).map(|(_, v)| *v)
}

/// 試験側の期待。表だけから組み立てる。
fn expected(input: &str) -> String {
    let mut out = String::new();
    for c in input.chars() {
        match entity_of(c) {
            Some(e) => out.push_str(e),
            None => out.push(c),
        }
    }
    out
}

fn unesc(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    'outer: while let Some(c) = rest.chars().next() {
        if c == '&' {
            for (k, v) in ENTITIES {
                if let Some(r) = rest.strip_prefix(v) {
                    out.push(k);
                    rest = r;
                    continue 'outer;
                }
            }
            panic!("unknown entity start in {s:?}");
        }
        out.push(c);
        rest = &rest[c.len_utf8()..];
    }
    out
}

/// 構造の文字だけを順に抜き出す。
fn skeleton(s: &str) -> String {
    s.chars().filter(|c| "<>\"'".contains(*c)).collect()
}

fn assert_no_raw_specials(out: &str, what: &str) {
    assert!(
        !out.contains(['<', '>', '"', '\'']),
        "raw special in output for {what:?}: {out:?}"
    );
}

// UISF-2・UISF-18: 攻撃値の出力に生の構造文字が無く、元に戻せる。
#[test]
fn attacker_values_have_no_raw_specials() {
    for a in ATTACKS {
        let out = SafeHtml::escape_text(a);
        assert_no_raw_specials(out.as_str(), a);
        assert_eq!(out.as_str(), expected(a), "input {a:?}");
        assert_eq!(unesc(out.as_str()), *a, "round trip {a:?}");
    }
}

// UISF-18: 全スカラー値のうち変わるのは 5 文字だけ。
#[test]
fn only_five_chars_change_over_all_scalars() {
    let all: String = (0..=0x10FFFFu32).filter_map(char::from_u32).collect();
    let out = SafeHtml::escape_text(&all);
    assert_eq!(out.as_str(), expected(&all));
    assert_no_raw_specials(out.as_str(), "all scalars");
    let changed = all.chars().filter(|c| entity_of(*c).is_some()).count();
    assert_eq!(changed, 5);
}

// UISF-18: 実体の形の入力は復号されず、`&` だけが置き換わる。
#[test]
fn pre_encoded_entities_are_not_decoded() {
    let cases = [
        ("&lt;script&gt;", "&amp;lt;script&amp;gt;"),
        ("&#60;", "&amp;#60;"),
        ("&#x3C;", "&amp;#x3C;"),
        ("&amp;amp;", "&amp;amp;amp;"),
    ];
    for (input, want) in cases {
        let out = SafeHtml::escape_text(input);
        assert_eq!(out.as_str(), want);
        assert_eq!(unesc(out.as_str()), input);
    }
}

// UISF-2・UISF-18: 引用符で囲んだ属性値から出られない。
#[test]
fn quoted_attribute_value_cannot_break_out() {
    const PREFIX: &str = "<input type=\"hidden\" name=\"h\" value=\"";
    const SUFFIX: &str = "\">";
    for a in ATTACKS {
        let mut h = html_literal!("<input type=\"hidden\" name=\"h\" value=\"");
        h.push_text(a);
        h.push(html_literal!("\">"));
        let out = h.as_str();
        assert_eq!(
            skeleton(out),
            skeleton(&format!("{PREFIX}{SUFFIX}")),
            "{a:?}"
        );
        let body = out
            .strip_prefix(PREFIX)
            .and_then(|r| r.strip_suffix(SUFFIX))
            .unwrap_or_else(|| panic!("frame changed for {a:?}"));
        assert_eq!(body, SafeHtml::escape_text(a).as_str());
        assert!(!body.contains('"'));
    }
}

// UISF-8（本体の部分）・UISF-2: form の骨格・action は攻撃値で変わらない。
#[test]
fn form_action_stays_literal_with_attacker_values() {
    const HEAD: &str = "<form method=\"post\" action=\"/logout\">\
<input type=\"hidden\" name=\"h\" value=\"";
    const MID: &str = "\"><button type=\"submit\">";
    const TAIL: &str = "</button></form>";
    for a in ATTACKS {
        let mut h = html_literal!(
            "<form method=\"post\" action=\"/logout\"><input type=\"hidden\" name=\"h\" value=\""
        );
        h.push_text(a);
        h.push(html_literal!("\"><button type=\"submit\">"));
        h.push_text(a);
        h.push(html_literal!("</button></form>"));
        let out = h.as_str();
        assert!(out.starts_with(HEAD), "{a:?}");
        assert_eq!(
            skeleton(out),
            skeleton(&format!("{HEAD}{MID}{TAIL}")),
            "{a:?}"
        );
        assert_eq!(out.matches("<form").count(), 1, "{a:?}");
        assert_eq!(out.matches("action=\"").count(), 1, "{a:?}");
        assert_eq!(out.matches("formaction=\"").count(), 0, "{a:?}");
    }
}

// UISF-18: どこで分けて足しても結果は同じ（途中の実体の状態を持たない）。
#[test]
fn push_text_is_stateless_across_splits() {
    for a in ATTACKS {
        let whole = SafeHtml::escape_text(a);
        for (i, _) in a.char_indices().chain(std::iter::once((a.len(), ' '))) {
            let (l, r) = a.split_at(i);
            let mut h = SafeHtml::escape_text("");
            h.push_text(l);
            h.push_text(r);
            assert_eq!(h.as_str(), whole.as_str(), "{a:?} at {i}");
        }
    }
}

// UISF-2: `push` でつないでもエスケープは保たれる。
#[test]
fn push_concatenation_keeps_escaping() {
    let mut h = SafeHtml::escape_text("");
    for a in ATTACKS {
        h.push(SafeHtml::escape_text(a));
    }
    assert_no_raw_specials(h.as_str(), "concatenation");
    let all: String = ATTACKS.concat();
    assert_eq!(h.as_str(), expected(&all));
}

// UISF-18: 長い入力も全て置き換わる。
#[test]
fn long_attacker_input_is_fully_escaped() {
    let input = "<".repeat(100_000);
    let out = SafeHtml::escape_text(&input);
    assert_eq!(out.as_str().len(), 400_000);
    assert!(!out.as_str().contains('<'));
}
