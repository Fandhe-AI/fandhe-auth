//! 試験だけのコードを除く判定（`attempt_gate_scan` の部品）。
//!
//! 除くのは、確かに試験だけと言える形に限る。言えない形は本番として数えるか、検査不能（`Err`）にする。

use super::lex::{closing, is, is_name};

/// `#[cfg(test)]` の項目を除いた字句と、別ファイルの mod の宣言。
pub struct Production {
    pub tokens: Vec<String>,
    /// 試験だけの宣言が指す mod のパス（`a/b`）。
    pub test_mods: Vec<String>,
    /// 本番の宣言が指す mod のパス。インラインの mod も含む。
    pub mods: Vec<String>,
    /// 先頭の属性に `#![cfg(test)]` があるファイル全体。
    pub whole_file_is_test: bool,
}

/// ソースの場所を変える形。読むファイルが決まらない。
fn relocates(t: &[String], i: usize) -> Result<(), String> {
    if is(t, i, "include") && (is(t, i + 1, "!") || is(t, i + 1, "as")) {
        return Err("`include!` がある".into());
    }
    if is(t, i, "#") {
        let open = i + 1 + usize::from(is(t, i + 1, "!"));
        if is(t, open, "[") && is(t, open + 1, "path") {
            return Err("`#[path]` がある".into());
        }
    }
    if is(t, i, "cfg_attr") && is(t, i + 1, "(") {
        let args = &t[i + 1..closing(t, i + 1)?];
        if args.windows(2).any(|w| w[0] == "path" && w[1] == "=") {
            return Err("`cfg_attr` の中に `path` がある".into());
        }
    }
    Ok(())
}

/// マクロの呼び出し・定義の開き括弧か。`if !(..)` も当たるが、除かない側に倒れるだけ。
fn opens_macro(t: &[String], i: usize) -> bool {
    let bang = |k: usize| k > 0 && is(t, k, "!") && is_name(&t[k - 1]);
    (i > 1 && bang(i - 1)) || (i > 2 && bang(i - 2) && is(t, i - 3, "macro_rules"))
}

/// `mod 名 {` か `mod 名 ;` の名前。`r#` の残る名前はファイルに当たらず、除かない側に倒れる。
fn mod_name<'a>(t: &'a [String], i: usize, end: &str) -> Option<&'a str> {
    let name = t.get(i + 1).filter(|n| is_name(n))?;
    (is(t, i, "mod") && is(t, i + 2, end)).then_some(name.as_str())
}

/// 本番の字句が宣言する mod のパス。
fn declared(t: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut around: Vec<Option<&str>> = Vec::new();
    for (i, x) in t.iter().enumerate() {
        match x.as_str() {
            "{" => around.push(i.checked_sub(2).and_then(|k| mod_name(t, k, "{"))),
            "}" => {
                around.pop();
            }
            _ => {}
        }
        if let Some(name) = mod_name(t, i, ";").or(mod_name(t, i, "{")) {
            let mut path: Vec<&str> = around.iter().copied().flatten().collect();
            path.push(name);
            out.push(path.join("/"));
        }
    }
    out
}

/// `#[cfg(test)] mod name { .. }` の中で宣言した別ファイルの mod。`open` は開き括弧。
fn nested_files(t: &[String], name: &str, open: usize) -> Result<Vec<String>, String> {
    let end = closing(t, open)?;
    let mut out = Vec::new();
    let mut depth = 0;
    for i in open + 1..end {
        match t[i].as_str() {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth -= 1,
            _ => {}
        }
        if let Some(inner) = mod_name(t, i, ";") {
            if depth != 0 {
                return Err("試験の mod の、さらに囲みの中に `mod 名;` がある".into());
            }
            out.push(format!("{name}/{inner}"));
        }
    }
    if !out.is_empty() {
        (open..end).try_for_each(|i| relocates(t, i))?;
    }
    Ok(out)
}

/// 完全に `cfg(test)` の形だけを除く（`cfg(any(test, ..))` などは本番として数える）。
pub fn production(t: &[String]) -> Result<Production, String> {
    const ITEMS: [&str; 13] = [
        "fn", "struct", "enum", "trait", "impl", "use", "const", "static", "type", "mod", "async",
        "unsafe", "extern",
    ];
    const ATTR: [&str; 5] = ["cfg", "(", "test", ")", "]"];
    let attr_at = |i: usize| ATTR.iter().enumerate().all(|(k, w)| is(t, i + k, w));
    let inner_at = |i: usize| is(t, i, "#") && is(t, i + 1, "!") && is(t, i + 2, "[");
    let mut out = Vec::new();
    let mut test_mods = Vec::new();
    // ファイル全体に掛かる内側の属性は、先頭の並びだけ。
    let mut whole = false;
    let mut lead = 0;
    while inner_at(lead) {
        whole |= attr_at(lead + 3);
        lead = closing(t, lead + 2)? + 1;
    }
    // 開いている括弧ごとに、マクロの中か。
    let mut open: Vec<bool> = Vec::new();
    let mut i = 0;
    while i < t.len() {
        relocates(t, i)?;
        if i >= lead && inner_at(i) && attr_at(i + 3) {
            return Err("ファイルの先頭でない所に `#![cfg(test)]` がある".into());
        }
        let in_macro = open.last() == Some(&true);
        if in_macro && is(t, i, "mod") && is(t, i + 2, ";") {
            return Err("マクロの中に `mod 名;` がある".into());
        }
        // マクロの中の属性は、マクロが捨てて本番の項目を作れるので、除かない。
        if in_macro || !(is(t, i, "#") && is(t, i + 1, "[") && attr_at(i + 2)) {
            match t[i].as_str() {
                "(" | "[" | "{" => open.push(in_macro || opens_macro(t, i)),
                ")" | "]" | "}" => {
                    open.pop();
                }
                _ => {}
            }
            out.push(t[i].clone());
            i += 1;
            continue;
        }
        let mut k = i + 7;
        while is(t, k, "#") {
            let end = closing(t, k + 1)?;
            (k..end).try_for_each(|a| relocates(t, a))?;
            k = end + 1;
        }
        if is(t, k, "pub") {
            k += 1;
            if is(t, k, "(") {
                k = closing(t, k)? + 1;
            }
        }
        let item = t.get(k).is_some_and(|x| ITEMS.contains(&x.as_str()));
        let mut files = Vec::new();
        if let Some(name) = mod_name(t, k, ";") {
            files.push(name.to_owned());
        } else if let Some(name) = mod_name(t, k, "{") {
            files = nested_files(t, name, k + 2)?;
        }
        // 囲みの名前を追わないので、除くファイルの場所を決められない。
        if !files.is_empty() && !open.is_empty() {
            return Err("囲みの中に、別ファイルを指す `#[cfg(test)] mod` がある".into());
        }
        test_mods.append(&mut files);
        i = item_end(t, k, item)?;
    }
    Ok(Production {
        mods: declared(&out),
        tokens: out,
        test_mods,
        whole_file_is_test: whole,
    })
}

/// `k` から始まる項目の次の位置。`;` か最初の `{..}`（マクロの本体を含む）まで。
/// 欄・腕・式・型引数は `,`・親の閉じの手前でも止める。残りすぎた字句は本番として数える側。
fn item_end(t: &[String], mut k: usize, item: bool) -> Result<usize, String> {
    let mut depth = 0i32;
    let mut angle = 0i32;
    loop {
        let Some(x) = t.get(k) else {
            return Err("`#[cfg(test)]` の項目の終わりが無い".into());
        };
        if depth == 0 {
            if x == "{" && !is(t, k.wrapping_sub(1), "::") {
                return Ok(closing(t, k)? + 1);
            }
            if x == ";" || (!item && x == ",") {
                return Ok(k + 1);
            }
            let parent = matches!(x.as_str(), "}" | ")" | "]");
            if parent && item {
                return Err("`#[cfg(test)]` の項目が親の閉じまでに終わらない".into());
            }
            // 型引数の並びの閉じ。`=>` は閉じでない。
            let arrow = is(t, k.wrapping_sub(1), "=");
            if parent || (!item && x == ">" && angle == 0 && !arrow) {
                return Ok(k);
            }
            match x.as_str() {
                "<" => angle += 1,
                ">" if !arrow => angle -= 1,
                _ => {}
            }
        }
        match x.as_str() {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth -= 1,
            _ => {}
        }
        k += 1;
    }
}
