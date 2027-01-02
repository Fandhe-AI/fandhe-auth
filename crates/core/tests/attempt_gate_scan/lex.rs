//! 字句と項目の解析（`attempt_gate_scan` の部品）。型の解決はせず、字句の並びだけを見る。

/// キーワード。同じ綴りの raw 識別子だけ `r#` を残し、宣言の始まりと区別する。
const KEYWORDS: [&str; 52] = [
    "abstract", "as", "async", "await", "become", "box", "break", "const", "continue", "crate",
    "do", "dyn", "else", "enum", "extern", "false", "final", "fn", "for", "gen", "if", "impl",
    "in", "let", "loop", "macro", "match", "mod", "move", "mut", "override", "priv", "pub", "ref",
    "return", "self", "static", "struct", "super", "trait", "true", "try", "type", "typeof",
    "unsafe", "unsized", "use", "virtual", "where", "while", "yield", "Self",
];

/// コメントと文字列・文字の中身を除いた字句の列。`->` と `::` は 1 字句。閉じない形は `Err`。
pub fn tokens(src: &str) -> Result<Vec<String>, String> {
    let c: Vec<char> = src.chars().collect();
    let at = |i: usize| c.get(i).copied().unwrap_or('\0');
    let ident = |ch: char| ch.is_alphanumeric() || ch == '_';
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        if ch == '/' && at(i + 1) == '/' {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if ch == '/' && at(i + 1) == '*' {
            let mut depth = 0;
            loop {
                if i >= c.len() {
                    return Err("コメントが閉じない".into());
                }
                if c[i] == '/' && at(i + 1) == '*' {
                    depth += 1;
                    i += 2;
                } else if c[i] == '*' && at(i + 1) == '/' {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
        } else if ch == '"' {
            i += 1;
            while i < c.len() && c[i] != '"' {
                i += if c[i] == '\\' { 2 } else { 1 };
            }
            if i >= c.len() {
                return Err("文字列が閉じない".into());
            }
            i += 1;
        } else if ch == '\'' && (at(i + 1) == '\\' || at(i + 2) == '\'') {
            i += if at(i + 1) == '\\' { 3 } else { 2 };
            while i < c.len() && c[i] != '\'' {
                i += 1;
            }
            if i >= c.len() {
                return Err("文字が閉じない".into());
            }
            i += 1;
        } else if ident(ch) || (ch == '$' && ident(at(i + 1))) {
            // マクロの変数（`$name`）は 1 字句にする。
            let s = i;
            i += 1;
            while ident(at(i)) {
                i += 1;
            }
            let word: String = c[s..i].iter().collect();
            let mut hashes = 0;
            while at(i + hashes) == '#' {
                hashes += 1;
            }
            if (word == "r" || word == "br" || word == "cr") && at(i + hashes) == '"' {
                i += hashes + 1;
                while i < c.len() && !(c[i] == '"' && (1..=hashes).all(|k| at(i + k) == '#')) {
                    i += 1;
                }
                if i >= c.len() {
                    return Err("raw 文字列が閉じない".into());
                }
                i += hashes + 1;
            } else if word == "r" && hashes == 1 && ident(at(i + 1)) {
                let s = i + 1;
                i = s;
                while ident(at(i)) {
                    i += 1;
                }
                let raw: String = c[s..i].iter().collect();
                let keyword = KEYWORDS.contains(&raw.as_str());
                out.push(if keyword { format!("r#{raw}") } else { raw });
            } else {
                out.push(word);
            }
        } else if (ch == '-' && at(i + 1) == '>') || (ch == ':' && at(i + 1) == ':') {
            out.push([ch, at(i + 1)].iter().collect());
            i += 2;
        } else {
            if !ch.is_whitespace() {
                out.push(ch.to_string());
            }
            i += 1;
        }
    }
    Ok(out)
}

/// 名前を `_` と大文字の境目で小文字の語に分ける。
pub fn words(name: &str) -> Vec<String> {
    let c: Vec<char> = name.chars().collect();
    let mut spaced = String::new();
    for (i, ch) in c.iter().enumerate() {
        // `OTPPassed` は `P` と `Passed` の間、`Gate2Passed` は `2` と `P` の間でも分ける。
        let after_upper = i > 0 && c[i - 1].is_uppercase();
        let before_lower = c.get(i + 1).is_some_and(|n| n.is_lowercase());
        if *ch == '_' || (ch.is_uppercase() && (!after_upper || before_lower)) {
            spaced.push(' ');
        }
        spaced.extend(ch.to_lowercase().filter(|c| *c != '_'));
    }
    spaced.split_whitespace().map(str::to_owned).collect()
}

fn step(depth: &mut i32, t: &str) {
    match t {
        "(" | "[" | "<" | "{" => *depth += 1,
        ")" | "]" | ">" | "}" => *depth -= 1,
        _ => {}
    }
}

/// `from` から、深さ 0 で `stop` のどれかに当たる位置。閉じない形は `Err`。
fn until(t: &[String], from: usize, stop: &[&str]) -> Result<usize, String> {
    let mut depth = 0;
    for (i, tok) in t.iter().enumerate().skip(from) {
        if depth == 0 && stop.contains(&tok.as_str()) {
            return Ok(i);
        }
        step(&mut depth, tok);
    }
    Err("閉じない宣言".into())
}

/// `open`（`(`・`[`・`{`）に対応する閉じ。ほかの括弧と比較の `<`・`>` は数えない。
pub fn closing(t: &[String], open: usize) -> Result<usize, String> {
    let (o, c) = match t.get(open).map(String::as_str) {
        Some("(") => ("(", ")"),
        Some("[") => ("[", "]"),
        Some("{") => ("{", "}"),
        _ => return Err("開き括弧が無い".into()),
    };
    let mut depth = 0;
    for (i, tok) in t.iter().enumerate().skip(open) {
        if tok == o {
            depth += 1;
        } else if tok == c {
            depth -= 1;
            if depth == 0 {
                return Ok(i);
            }
        }
    }
    Err("閉じない括弧".into())
}

pub fn has(t: &[String], names: &[&str]) -> bool {
    t.iter().any(|x| names.contains(&x.as_str()))
}

/// 名前の字句（マクロの変数と raw 識別子を含む）。
pub fn is_name(x: &str) -> bool {
    let x = x.strip_prefix('$').or(x.strip_prefix("r#")).unwrap_or(x);
    !x.is_empty() && x.chars().all(|c| c.is_alphanumeric() || c == '_')
}

pub fn is(t: &[String], i: usize, w: &str) -> bool {
    t.get(i).is_some_and(|x| x == w)
}

/// マクロの照合部の変数（`$name:ident`）。`$name: 型` の宣言とは種別の語で分ける。
fn is_matcher(t: &[String], i: usize) -> bool {
    const KINDS: [&str; 16] = [
        "ident",
        "ty",
        "tt",
        "expr",
        "expr_2021",
        "path",
        "pat",
        "pat_param",
        "vis",
        "item",
        "block",
        "stmt",
        "meta",
        "lifetime",
        "literal",
        "guard",
    ];
    t.get(i).is_some_and(|x| x.starts_with('$'))
        && is(t, i + 1, ":")
        && t.get(i + 2).is_some_and(|x| KINDS.contains(&x.as_str()))
}

/// `impl`・`trait` の囲み。
#[derive(Clone)]
pub struct Block {
    start: usize,
    end: usize,
    /// `Self` の指す型（trait は trait の名前）。
    pub owner: String,
    /// `pub trait` の宣言。
    pub public_trait: bool,
    /// 囲みの型引数・`where`・指す型の型引数（trait は名前の後ろの全部）。
    bounds: Vec<String>,
    /// 型引数の名前。
    params: Vec<String>,
    /// trait の実装なら、その trait の字句。
    implements: Option<Vec<String>>,
    /// `impl` の指す型の字句（trait の宣言は空）。
    self_ty: Vec<String>,
}

pub struct Func {
    pub name: String,
    pub owner: String,
    /// 字句の `pub` か、`pub trait` の宣言の中。`pub(..)` は含めない。
    pub public: bool,
    /// 型引数・引数・`where`（`Self` は指す型に置き換える）。
    pub input: Vec<String>,
    /// 戻り値（`Self` は指す型に置き換える）。
    pub output: Vec<String>,
    /// 囲みの `impl`・`trait` の型引数と `where`。
    pub outer: Vec<String>,
    /// 自分と囲みの `impl`・`trait` の型引数の名前。同じ名前の trait を隠す。
    pub params: Vec<String>,
    /// 囲みの `impl`・`trait` の型引数の名前だけ。`outer` の中では自分の型引数は見えない。
    pub outer_params: Vec<String>,
    /// 第 1 引数が `self`（`&`・`mut`・生存期間つきを含む）。`input` には型が現れない。
    pub receiver: bool,
    pub is_async: bool,
    /// 本体（`{ .. }`）を持つ。マクロに渡す名前だけの形は偽。
    pub has_body: bool,
    /// 囲みが trait の実装なら、その trait の字句（`Self` は指す型に置き換える）。
    pub implements: Option<Vec<String>>,
    /// 囲みの `impl` の指す型の字句の全体。タプル・配列は `owner` に型の名前が出ないので、こちらを見る。
    pub self_ty: Vec<String>,
}

/// 型の定義。`fields` は欄・列挙子の字句（非公開の欄も含む）。
pub struct Type {
    pub name: String,
    pub public: bool,
    /// 可視性の印が無い（`pub(..)` は含めない）。
    pub private: bool,
    pub fields: Vec<String>,
    /// 型引数（既定の型を含む）と `where`。
    pub bounds: Vec<String>,
    /// 欄のある `struct` で、公開の欄が無い（外の crate は値を組み立てられない）。
    pub sealed: bool,
}

/// trait の実装の頭。`bounds` は型引数と `where`。
pub struct Impl {
    pub bounds: Vec<String>,
    pub trait_part: Vec<String>,
    pub target: Vec<String>,
}

/// 公開の別名・定数・再輸出などの宣言。`kind` は `type`・`const`・`static`・`use`。
pub struct Decl {
    pub kind: &'static str,
    pub name: String,
    pub public: bool,
    /// 可視性の印が無い（`pub(..)` は含めない）。
    pub private: bool,
    pub body: Vec<String>,
}

impl Decl {
    /// `use` の `元の名前 as 新しい名前`。
    pub fn renames(&self) -> impl Iterator<Item = (&str, &str)> {
        let body: &[String] = if self.kind == "use" { &self.body } else { &[] };
        body.windows(3)
            .filter(|w| w[1] == "as" && w[2] != "_")
            .map(|w| (w[0].as_str(), w[2].as_str()))
    }
}

/// `trait`・`impl` の関連定数（自由な `const` は入れない）。
pub struct Const {
    pub name: String,
    pub owner: String,
    /// 字句の `pub` か、`pub trait` の宣言の中。
    pub public: bool,
    /// 型（`Self` は指す型に置き換える）。
    pub ty: Vec<String>,
    /// 囲みの型引数と `where`。
    pub outer: Vec<String>,
    /// 値（`= ..`）を持つ。
    pub has_body: bool,
    /// 囲みが trait の実装なら、その trait の字句。
    pub implements: Option<Vec<String>>,
}

#[derive(Default)]
pub struct Parsed {
    pub funcs: Vec<Func>,
    pub types: Vec<Type>,
    pub traits: Vec<(String, bool, Vec<String>)>,
    pub impls: Vec<Impl>,
    pub decls: Vec<Decl>,
    pub consts: Vec<Const>,
    /// `derive` を付けた型の名前と、並べた trait の字句。
    pub derives: Vec<(String, Vec<String>)>,
}

/// 項目の直前が単独の `pub`（修飾子は読み飛ばす）。マクロの変数（`$vis`）は公開の側に倒す。
fn is_public(t: &[String], i: usize) -> bool {
    let mut head = i;
    while head > 0
        && matches!(
            t[head - 1].as_str(),
            "async" | "const" | "unsafe" | "extern" | "safe" | "default" | "gen"
        )
    {
        head -= 1;
    }
    head > 0 && (t[head - 1] == "pub" || t[head - 1].starts_with('$'))
}

/// 可視性の印（`pub`・`pub(..)`・マクロの変数）が無い `struct`・`type`・`use` などの宣言か。
fn is_private(t: &[String], i: usize) -> bool {
    !is_public(t, i) && !(i > 0 && t[i - 1] == ")")
}

/// `impl` が項目の始まり（型の位置の `impl Trait` でない）か。`*`・`+`・`?` はマクロの繰り返しの後ろ。
fn starts_item(t: &[String], i: usize) -> bool {
    i == 0
        || matches!(
            t[i - 1].as_str(),
            "}" | ";" | "]" | "{" | "unsafe" | "*" | "+" | "?"
        )
        // `m!(impl ..)` と `=> (impl ..)`。
        || (i >= 2 && matches!(t[i - 1].as_str(), "(" | "[") && matches!(t[i - 2].as_str(), "!" | ">"))
}

/// `impl` の頭（型引数の後ろ）の中の、trait と型を分ける `for`。`where` の後ろと `for<'a>` は除く。
pub fn impl_for(header: &[String]) -> Option<usize> {
    (0..header.len())
        .take_while(|&p| header[p] != "where")
        .find(|&p| {
            let bound =
                is(header, p + 1, "<") && (is(header, p + 2, "'") || is(header, p + 2, ">"));
            header[p] == "for" && !bound
        })
}

/// 単独の `pub`。`pub(crate)` などの限定は数えない。読めない形は公開の側に倒す。
fn has_public_field(fields: &[String]) -> bool {
    fields.iter().enumerate().any(|(i, x)| {
        // `pub (crate::X, u8)` はタプル型の公開の欄なので、直後の `)` まで見る。
        let restricted = is(fields, i + 1, "(")
            && (is(fields, i + 2, "in")
                || (["crate", "super", "self"]
                    .iter()
                    .any(|w| is(fields, i + 2, w))
                    && is(fields, i + 3, ")")));
        x == "pub" && !restricted
    })
}

/// 引数の並びの先頭が受け手の `self` か。
fn takes_self(params: &[String]) -> bool {
    let mut i = usize::from(is(params, 0, "&"));
    if is(params, i, "'") {
        i += 2;
    }
    i += usize::from(is(params, i, "mut"));
    is(params, i, "self") && !is(params, i + 1, "::")
}

/// 先頭の `<..>` が宣言する型引数・const 引数の名前（深さ 1 の全部。境界と既定値は見ない）。
pub fn type_params(t: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0;
    let mut i = 0;
    while let Some(x) = t.get(i) {
        step(&mut depth, x);
        if depth == 0 {
            break;
        }
        if depth == 1 && (x == "<" && i == 0 || x == ",") {
            let mut at = i + 1;
            while is(t, at, "#") {
                at = closing(t, at + 1).map_or(t.len(), |end| end + 1);
            }
            at += usize::from(is(t, at, "const"));
            out.extend(t.get(at).filter(|n| is_name(n)).cloned());
        }
        i += 1;
    }
    out
}

fn replace_self(t: &mut [String], owner: &str) {
    for x in t.iter_mut().filter(|x| *x == "Self") {
        owner.clone_into(x);
    }
}

pub fn parse(t: &[String]) -> Result<Parsed, String> {
    let mut out = Parsed::default();
    let mut blocks: Vec<Block> = Vec::new();
    for i in 0..t.len() {
        let inner = blocks
            .iter()
            .filter(|b| b.start < i && i < b.end)
            .max_by_key(|b| b.start)
            .cloned();
        let (owner, outer, mut params) = inner.as_ref().map_or_else(Default::default, |b| {
            (b.owner.clone(), b.bounds.clone(), b.params.clone())
        });
        let implements = inner.as_ref().and_then(|b| b.implements.clone());
        let self_ty = inner.as_ref().map_or_else(Vec::new, |b| b.self_ty.clone());
        match t[i].as_str() {
            "trait" if !is_matcher(t, i + 1) => {
                let open = until(t, i + 1, &["{", ";"])?;
                let name = t.get(i + 1).cloned().unwrap_or_default();
                let public = is_public(t, i);
                let header = t[i + 2..open].to_vec();
                out.traits.push((name.clone(), public, header.clone()));
                if t[open] == "{" {
                    blocks.push(Block {
                        start: open,
                        end: closing(t, open)?,
                        owner: name,
                        public_trait: public,
                        params: type_params(&header),
                        bounds: header,
                        implements: None,
                        self_ty: Vec::new(),
                    });
                }
            }
            "impl" if starts_item(t, i) => {
                let open = until(t, i + 1, &["{", ";"])?;
                if t[open] != "{" {
                    continue;
                }
                let end = closing(t, open)?;
                let mut from = i + 1;
                if is(t, from, "<") {
                    from = until(t, from + 1, &[">"])? + 1;
                }
                let header = &t[from..open];
                let for_at = impl_for(header);
                let target = &header[for_at.map_or(0, |p| p + 1)..];
                let target: Vec<String> = target
                    .iter()
                    .take_while(|x| *x != "where")
                    .cloned()
                    .collect();
                // 型の名前は、型引数の手前の最後の語。
                let name = target
                    .iter()
                    .take_while(|x| *x != "<")
                    .filter(|x| is_name(x))
                    .last()
                    .cloned()
                    .unwrap_or_default();
                let mut bounds = t[i + 1..from].to_vec();
                bounds.extend(header.iter().skip_while(|x| *x != "where").cloned());
                if let Some(p) = for_at {
                    out.impls.push(Impl {
                        bounds: bounds.clone(),
                        trait_part: header[..p].to_vec(),
                        target: target.clone(),
                    });
                }
                let self_ty = target.clone();
                bounds.extend(target.into_iter().skip_while(|x| x != "<"));
                let implements = for_at.map(|p| {
                    let mut part = header[..p].to_vec();
                    replace_self(&mut part, &name);
                    part
                });
                blocks.push(Block {
                    start: open,
                    end,
                    owner: name,
                    public_trait: false,
                    bounds,
                    params: type_params(&t[i + 1..from]),
                    implements,
                    self_ty,
                });
            }
            // `union` は文脈依存の語なので、項目の始まりで後ろに名前がある形だけ。
            "struct" | "enum" | "union"
                if !is_matcher(t, i + 1)
                    && (t[i] != "union"
                        || starts_item(t, i)
                        || is_public(t, i)
                        || is(t, i.wrapping_sub(1), ")")) =>
            {
                let Some(name) = t.get(i + 1).filter(|n| is_name(n)) else {
                    continue;
                };
                let mut at = until(t, i + 2, &["{", "(", ";", "where"])?;
                // `where` 節の丸括弧は欄でないので、節を飛ばして本体を取る。
                if t[at] == "where" {
                    at = until(t, at + 1, &["{", ";"])?;
                }
                let mut bounds = t[i + 2..at].to_vec();
                let fields = match t[at].as_str() {
                    ";" => Vec::new(),
                    _ => {
                        // タプル struct の `where` は欄の後ろにある。
                        let close = closing(t, at)?;
                        if t[at] == "(" {
                            bounds.extend_from_slice(&t[close..until(t, close + 1, &[";"])?]);
                        }
                        t[at + 1..close].to_vec()
                    }
                };
                out.types.push(Type {
                    name: name.clone(),
                    public: is_public(t, i),
                    private: is_private(t, i),
                    sealed: t[i] == "struct" && !fields.is_empty() && !has_public_field(&fields),
                    fields,
                    bounds,
                });
            }
            "derive" if i >= 2 && is(t, i + 1, "(") => {
                let close = closing(t, i + 1)?;
                if let Some(k) = t[close..]
                    .iter()
                    .position(|x| matches!(x.as_str(), "struct" | "enum" | "union"))
                {
                    let name = t.get(close + k + 1).cloned().unwrap_or_default();
                    out.derives.push((name, t[i + 2..close].to_vec()));
                }
            }
            "type" if !is_matcher(t, i + 1) => {
                let end = until(t, i + 1, &[";"])?;
                let name = t.get(i + 1).cloned().unwrap_or_default();
                let public = is_public(t, i) || inner.as_ref().is_some_and(|b| b.public_trait);
                let mut body = t[i + 2..end].to_vec();
                replace_self(&mut body, &owner);
                out.decls.push(Decl {
                    kind: "type",
                    name,
                    public,
                    // 関連型は、囲みの trait を通して外から指せる。
                    private: !public && inner.is_none() && is_private(t, i),
                    body,
                });
            }
            "const" | "static" => {
                // 型引数の `const N` と `'static` は宣言でない。`名前 :` の形だけを見る。
                let parameter = i > 0 && matches!(t[i - 1].as_str(), "'" | "<" | ",");
                let at = i + 1 + usize::from(is(t, i + 1, "mut"));
                if parameter || !is(t, at + 1, ":") || is_matcher(t, at) {
                    continue;
                }
                let end = until(t, at + 2, &["=", ";"])?;
                let mut body = t[at + 2..end].to_vec();
                replace_self(&mut body, &owner);
                let public = is_public(t, i) || inner.as_ref().is_some_and(|b| b.public_trait);
                if t[i] == "const" && inner.is_some() {
                    out.consts.push(Const {
                        name: t[at].clone(),
                        owner,
                        public,
                        ty: body.clone(),
                        outer,
                        has_body: t[end] == "=",
                        implements,
                    });
                }
                out.decls.push(Decl {
                    kind: if t[i] == "const" { "const" } else { "static" },
                    name: t[at].clone(),
                    public,
                    private: is_private(t, i),
                    body,
                });
            }
            // 戻り値の `use<..>` は use 宣言でない。
            "use" if !is(t, i + 1, "<") => {
                let end = until(t, i + 1, &[";"])?;
                out.decls.push(Decl {
                    kind: "use",
                    name: String::new(),
                    public: is_public(t, i),
                    private: is_private(t, i),
                    body: t[i + 1..end].to_vec(),
                });
            }
            // `fn(` は関数ポインタ型。
            "fn" if !is(t, i + 1, "(") => {
                let name = t.get(i + 1).cloned().ok_or("名前の無い fn")?;
                // 名前の後ろが `(`・`<` でない形は関数宣言でない（マクロの定義の照合部と、呼び出しに渡す名前）。
                if !is(t, i + 2, "(") && !is(t, i + 2, "<") {
                    // 引数の並びをマクロの変数で受ける形は読めない。
                    if name == "$" || t.get(i + 2).is_some_and(|x| x.starts_with('$')) {
                        return Err("マクロの変数で作る fn".into());
                    }
                    // 渡す名前は、引数の無い公開の関数として名前だけを見る。
                    if !name.starts_with('$') {
                        out.funcs.push(Func {
                            name,
                            owner,
                            public: true,
                            input: Vec::new(),
                            output: Vec::new(),
                            outer: Vec::new(),
                            params: Vec::new(),
                            outer_params: Vec::new(),
                            receiver: false,
                            is_async: false,
                            has_body: false,
                            implements,
                            self_ty,
                        });
                    }
                    continue;
                }
                let open = until(t, i + 2, &["("])?;
                let close = closing(t, open)?;
                let mut end = until(t, close + 1, &["{", ";", "where"])?;
                let output_end = end;
                let mut input = t[i + 2..open].to_vec();
                input.extend_from_slice(&t[open + 1..close]);
                if t[end] == "where" {
                    end = until(t, end + 1, &["{", ";"])?;
                    input.extend_from_slice(&t[output_end..end]);
                }
                let mut output = t[close + 1..output_end].to_vec();
                if output.first().is_some_and(|x| x == "->") {
                    output.remove(0);
                }
                let mut head = i;
                while head > 0 && matches!(t[head - 1].as_str(), "const" | "unsafe" | "extern") {
                    head -= 1;
                }
                let outer_params = params.clone();
                params.extend(type_params(&t[i + 2..open]));
                replace_self(&mut input, &owner);
                replace_self(&mut output, &owner);
                out.funcs.push(Func {
                    name,
                    public: is_public(t, i) || inner.as_ref().is_some_and(|b| b.public_trait),
                    owner,
                    input,
                    output,
                    outer,
                    params,
                    outer_params,
                    receiver: takes_self(&t[open + 1..close]),
                    is_async: head > 0 && t[head - 1] == "async",
                    has_body: t[end] == "{",
                    implements,
                    self_ty,
                });
            }
            _ => {}
        }
    }
    Ok(out)
}
