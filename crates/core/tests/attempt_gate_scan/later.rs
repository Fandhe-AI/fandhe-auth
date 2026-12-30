//! 後から足す検証の関数と方式の crate に掛かる判定（`attempt_gate_scan` の部品。`TASK-815` 7/8。`HOST-26`）。規則 ID は案で人の確認待ち。
//!
//! G7 `SecretString` を欄か型引数に持つ公開の型（非公開の型を挟む形を含む）は、種の型か固定の表にある。
//! G8 外部の trait の実装のメソッドは、秘密の型を受けず、検証の動詞で始まらない（`Debug::fmt`・`Drop::drop` を除く）。
//! 本体の trait の実装のメソッドと関連定数は、秘密の型が入るなら、宣言の側が G1 に掛かる形（か非公開の trait）である。
//! 外部の trait の関連定数に秘密の型が入る形と、秘密の型引数の本体の trait の実装が継ぎうる既定の項目も同じに見る。

use std::fs;
use std::path::{Path, PathBuf};

use super::lex::{Func, closing, has, is, is_name};
use super::selftest::{added, expect, mutated};
use super::{
    Named, PRODUCTION, SEEDS, Unit, add_aliases, crates_dir, is_verb, judge, module_dir, named,
    read_crates, real, script_list, takes_gate, unit,
};

/// マクロが作る型の定義があるファイルと、そのマクロ・呼び出しの名前。
const MACRO_FILE: &str = "core/src/db_contract/pending_authz.rs";
const MACRO: &str = "opaque_secret";
const MACRO_TYPES: [&str; 2] = ["PendingAuthzNonce", "PendingAuthzState"];
/// G8 で数えない（trait, メソッド）の組。
const HARMLESS: [(&str, &str); 2] = [("Debug", "fmt"), ("Drop", "drop")];

const STORED: &str = "発行した値か、受け取って保存する値";
const SAVED: &str = "保存する本体と保存用のハッシュ";
const OWN: &str = "自分の側の秘密と通信の入れ物";
const ASSEMBLED: &str = "本体が公開の設定と保存の鍵から組み立て、暗号の口に渡す値（保存しない）";

/// G7 の固定の表: (ファイル, 型名, 理由)。理由は `docs/records/attempt-gate-later-task-815.md` と揃える。
#[rustfmt::skip]
const HOLDERS: [(&str, &str, &str); 25] = [
    ("client/src/pending_port.rs", "PendingContext", ASSEMBLED),
    ("client/src/pending_port.rs", "PendingStartKey", STORED),
    ("client/src/pending_port.rs", "SealedPending", STORED),
    ("client/src/refresh_coalesce/session_refresh.rs", "RenewedTokens", STORED),
    ("client/src/refresh_coalesce/session_refresh.rs", "StoredRefresh", STORED),
    ("client/src/refresh_coalesce/session_refresh.rs", "SessionRefresher", "束ねの結果に更新後の値を持つ入口（`run` は G1 の表の判定待ち）"),
    ("core/src/client_registry/load.rs", "RegistrationValue", "組込み先が読み込む登録の項目の値"),
    ("core/src/client_registry/load.rs", "LoadedRegistrations", "読み込んだ登録の束（外へは件数だけ）"),
    ("core/src/db_contract/recovery_code.rs", "NewRecoveryCode", STORED),
    ("core/src/db_contract/session.rs", "SessionId", "内部の識別子（値との関係は未決。`TASK-213`）"),
    ("core/src/db_contract/session_record.rs", "SessionValueHash", SAVED),
    ("core/src/db_contract/token.rs", "NewRefresh", STORED),
    ("core/src/db_contract/webauthn_state.rs", "WebauthnStatePayload", SAVED),
    ("core/src/external_assertion.rs", "AuthEvidence", "Plugin の観測値を運ぶ認証根拠（外から観測値は付けられない）"),
    ("core/src/external_login.rs", "BeginOutcome", "開始で本体が作って返す値"),
    ("core/src/external_login.rs", "FlowState", "保存する進行中の状態（比較用の形と封じた値）"),
    ("core/src/external_login.rs", "StateToken", "本体が作って渡す値"),
    ("core/src/outbound_http.rs", "OutboundRequest", OWN),
    ("core/src/outbound_http.rs", "OutboundResponse", OWN),
    ("core/src/secret_provider.rs", "ConnectionSecrets", OWN),
    ("db-tests/src/mock.rs", "FixedSecrets", "模擬の秘密の提供が返すために持つ値"),
    ("db-tests/src/contract/plugin/flow.rs", "PluginFlow", "契約テストが作って渡す流れの値"),
    ("db-tests/src/contract/plugin/idp.rs", "IdpAnswer", "契約テストの模擬 IdP の応答"),
    ("db-tests/src/contract/revocation/principal_scope.rs", "PrincipalScopeFixture", "契約テストの準備の束"),
    ("db-tests/src/contract/session_token_store.rs", "StoredRecord", "契約テストの読み戻しの結果"),
];

pub(super) fn check(units: &[&Unit], carriers: &[Named], bad: &mut Vec<String>) {
    holders(units, bad);
    foreign_methods(units, carriers, bad);
    foreign_consts(units, carriers, bad);
    inherited_defaults(units, carriers, bad);
}

/// `SecretString` とその別名、それを持つ非公開の型。公開の型に届いたら、そこから先へは広げない。
fn inner_holders(units: &[&Unit]) -> Vec<Named> {
    let mut set: Vec<Named> = vec![("SecretString".to_owned(), None)];
    loop {
        let before = set.len();
        add_aliases(units, &mut set);
        for u in units {
            for t in u.parsed.types.iter().filter(|t| !t.public) {
                let mut parts = t.fields.iter().chain(&t.bounds);
                if parts.any(|f| named(&set, &u.path, f)) && !named(&set, &u.path, &t.name) {
                    // `pub(..)` の型の名前は crate の中だけ。別の crate の同じ綴りに当てない。
                    let dir = if t.private {
                        module_dir(&u.path).to_owned()
                    } else {
                        u.path.split('/').take(2).collect::<Vec<_>>().join("/")
                    };
                    set.push((t.name.clone(), Some(dir)));
                }
            }
        }
        if before == set.len() {
            return set;
        }
    }
}

/// `opaque_secret!` の呼び出しが作る型の名前と呼び出しのあるファイル（本番の全ファイル。名前順）。
fn macro_calls<'a>(units: &[&'a Unit]) -> Vec<(String, &'a str)> {
    let mut out = Vec::new();
    for u in units {
        let t = &u.tokens;
        for i in (0..t.len()).filter(|&i| t[i] == MACRO && is(t, i + 1, "!")) {
            let name = closing(t, i + 2)
                .ok()
                .and_then(|end| t[i + 3..end].iter().rev().find(|x| is_name(x)));
            out.push((name.cloned().unwrap_or_default(), u.path.as_str()));
        }
    }
    out.sort_unstable();
    out
}

fn holders(units: &[&Unit], bad: &mut Vec<String>) {
    let set = inner_holders(units);
    let mut rows: Vec<(&str, &str)> = HOLDERS.iter().map(|x| (x.0, x.1)).collect();
    let mut from_macro = 0;
    for u in units {
        let path = u.path.as_str();
        for t in u.parsed.types.iter().filter(|t| t.public) {
            let mut parts = t.fields.iter().chain(&t.bounds);
            if !parts.any(|f| named(&set, path, f)) || SEEDS.contains(&t.name.as_str()) {
                continue;
            }
            // マクロの変数の名前は表の行にしない。行にすると後から作る型が全て通る。
            if t.name.starts_with('$') {
                if path == MACRO_FILE {
                    from_macro += 1;
                } else {
                    bad.push(format!("G7 {path} {}", t.name));
                }
                continue;
            }
            match rows.iter().position(|x| *x == (path, t.name.as_str())) {
                Some(i) => {
                    rows.remove(i);
                }
                None => bad.push(format!("G7 {path} {}", t.name)),
            }
        }
    }
    bad.extend(rows.iter().map(|x| format!("G7 {} -{}", x.0, x.1)));
    let calls = macro_calls(units);
    if from_macro != 1 || !calls.iter().map(|c| c.0.as_str()).eq(MACRO_TYPES) {
        let at: Vec<String> = calls.iter().map(|(n, p)| format!("{p} {n}")).collect();
        bad.push(format!("G7 {MACRO_FILE} {MACRO} x{from_macro} {at:?}"));
    }
}

/// trait の字句の名前（型引数の手前の最後の語）。
fn trait_name(part: &[String]) -> &str {
    part.iter()
        .take_while(|x| *x != "<")
        .filter(|x| is_name(x))
        .last()
        .map_or("", String::as_str)
}

/// 本体の trait のメソッドの宣言が、全て G1 の側で見える（候補になる・口を取る）か非公開か。宣言が無ければ偽。
/// 型引数のまま受ける宣言は、動詞でなければ G1 の候補にならない。
fn judged_at_declaration(units: &[&Unit], carriers: &[Named], from: &str, method: &str) -> bool {
    let mut found = units
        .iter()
        .flat_map(|u| u.parsed.funcs.iter().map(move |f| (u.path.as_str(), f)))
        .filter(|(_, f)| f.implements.is_none() && f.owner == from && f.name == method)
        .peekable();
    found.peek().is_some()
        && found.all(|(path, d)| {
            let secret = |t: &[String]| t.iter().any(|x| named(carriers, path, x));
            !d.public
                || is_verb(method)
                || takes_gate(&d.input, &d.params)
                || takes_gate(&d.outer, &d.outer_params)
                || secret(&d.input)
                || secret(&d.outer)
                || secret(&d.output)
        })
}

/// 本体の trait の関連定数の宣言が、全て G1 の側で見える（型に秘密の型がある）か非公開か。宣言が無ければ偽。
fn const_judged_at_declaration(
    units: &[&Unit],
    carriers: &[Named],
    from: &str,
    name: &str,
) -> bool {
    let mut found = units
        .iter()
        .flat_map(|u| u.parsed.consts.iter().map(move |c| (u.path.as_str(), c)))
        .filter(|(_, c)| c.implements.is_none() && c.owner == from && c.name == name)
        .peekable();
    found.peek().is_some()
        && found.all(|(path, c)| !c.public || c.ty.iter().any(|x| named(carriers, path, x)))
}

fn own_traits<'a>(units: &[&'a Unit]) -> Vec<&'a str> {
    units
        .iter()
        .flat_map(|u| &u.parsed.traits)
        .map(|t| t.0.as_str())
        .collect()
}

/// trait の実装の関連定数。型か、囲みの型引数・指す型の型引数に秘密の型があるものを見る。
/// trait の型引数だけが秘密で、型に現れない定数は数えない。
fn foreign_consts(units: &[&Unit], carriers: &[Named], bad: &mut Vec<String>) {
    let ours = own_traits(units);
    for u in units {
        let path = u.path.as_str();
        let secret = |t: &[String]| t.iter().any(|x| named(carriers, path, x));
        for c in &u.parsed.consts {
            let Some(part) = &c.implements else {
                continue;
            };
            let from = trait_name(part);
            let judged =
                ours.contains(&from) && const_judged_at_declaration(units, carriers, from, &c.name);
            if (secret(&c.ty) || secret(&c.outer)) && !judged {
                bad.push(format!("G8 {path} {from} for {}::{}", c.owner, c.name));
            }
        }
    }
}

/// `name` と、`use .. as ..` を遡って届く元の名前。どのファイルの別名も辿る（厳しい側）。
fn original_names<'a>(units: &[&'a Unit], name: &'a str) -> Vec<&'a str> {
    let mut out = vec![name];
    let mut i = 0;
    while let Some(&x) = out.get(i) {
        for d in units.iter().flat_map(|u| &u.parsed.decls) {
            for (from, to) in d.renames() {
                if to == x && !out.contains(&from) {
                    out.push(from);
                }
            }
        }
        i += 1;
    }
    out
}

/// 秘密の型引数で本体の trait を実装すると、書かなくても既定の項目が継がれる。宣言の側で見えない項目を数える。
fn inherited_defaults(units: &[&Unit], carriers: &[Named], bad: &mut Vec<String>) {
    let ours = own_traits(units);
    for u in units {
        let path = u.path.as_str();
        let secret = |t: &[String]| t.iter().any(|x| named(carriers, path, x));
        for i in &u.parsed.impls {
            let part = &i.trait_part;
            let takes = has(part, &["<"])
                && (secret(part)
                    || secret(&i.bounds)
                    || (has(part, &["Self"]) && secret(&i.target)));
            if !takes {
                continue;
            }
            let originals = original_names(units, trait_name(part));
            for from in originals.into_iter().filter(|x| ours.contains(x)) {
                for d in units.iter().map(|x| &x.parsed) {
                    let funcs = d
                        .funcs
                        .iter()
                        .filter(|f| f.implements.is_none() && f.owner == from && f.has_body)
                        .filter(|f| !judged_at_declaration(units, carriers, from, &f.name))
                        .map(|f| &f.name);
                    let consts = d
                        .consts
                        .iter()
                        .filter(|c| c.implements.is_none() && c.owner == from && c.has_body)
                        .filter(|c| !const_judged_at_declaration(units, carriers, from, &c.name))
                        .map(|c| &c.name);
                    for name in funcs.chain(consts) {
                        bad.push(format!("G8 {path} {from} default {name}"));
                    }
                }
            }
        }
    }
}

/// trait の実装のメソッド。本番に宣言の無い trait は受け手と名前も見る。
fn foreign_methods(units: &[&Unit], carriers: &[Named], bad: &mut Vec<String>) {
    let ours = own_traits(units);
    for u in units {
        let path = u.path.as_str();
        let secret = |t: &[String]| t.iter().any(|x| named(carriers, path, x));
        for f in &u.parsed.funcs {
            let Func {
                name, owner, input, ..
            } = f;
            let Some(part) = &f.implements else {
                continue;
            };
            let from = trait_name(part);
            if HARMLESS.contains(&(from, name.as_str())) {
                continue;
            }
            let takes = secret(input) || secret(&f.outer) || (has(part, &["<"]) && secret(part));
            let violates = if ours.contains(&from) {
                takes && !judged_at_declaration(units, carriers, from, name)
            } else {
                takes || (f.receiver && secret(&f.self_ty)) || is_verb(name)
            };
            if violates {
                bad.push(format!("G8 {path} {from} for {owner}::{name}"));
            }
        }
    }
}

/// ルートの `Cargo.toml` の `members` の crate 名。`crates/<1 段の名前>` でない形と読めない形は `Err`。
fn members(manifest: &str) -> Result<Vec<String>, String> {
    let text: Vec<&str> = manifest
        .lines()
        .map(|l| l.split('#').next().unwrap_or_default().trim())
        .collect();
    let text = text.join("\n");
    let mut found = text
        .match_indices("members")
        .filter(|(i, _)| *i == 0 || text[..*i].ends_with('\n'));
    let (Some((at, word)), None) = (found.next(), found.next()) else {
        return Err("`members` の行が 1 つでない".into());
    };
    let list = text[at + word.len()..]
        .trim_start()
        .strip_prefix('=')
        .and_then(|x| x.trim_start().strip_prefix('['))
        .and_then(|x| x.split_once(']'))
        .ok_or("`members` の並びが読めない")?
        .0;
    let mut out = Vec::new();
    for entry in list.split(',').map(str::trim).filter(|x| !x.is_empty()) {
        let name = entry
            .strip_prefix("\"crates/")
            .and_then(|x| x.strip_suffix('"'))
            .filter(|n| {
                !n.is_empty()
                    && n.chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            })
            .ok_or_else(|| format!("`crates/<名前>` でないメンバー {entry}"))?;
        out.push(name.to_owned());
    }
    out.sort_unstable();
    Ok(out)
}

/// 走査する本番の crate と、試験専用の一覧。
fn listed() -> Vec<String> {
    let mut out = script_list("TEST_ONLY_DIRS");
    out.extend(PRODUCTION.map(str::to_owned));
    out.sort_unstable();
    out
}

#[test]
fn host26_workspace_members_are_the_scanned_crates() {
    let manifest = fs::read_to_string(crates_dir().join("../Cargo.toml")).expect("Cargo.toml");
    assert_eq!(members(&manifest), Ok(listed()));
    for entry in ["crates/a/b", "plugins/x", "crates/*", "crates/", "."] {
        let src = format!("[workspace]\nmembers = [\n  \"crates/core\",\n  \"{entry}\",\n]\n");
        assert!(members(&src).is_err(), "{entry}");
    }
    for src in [
        "[workspace]\n",
        "members = \"crates/core\"\n",
        "members = [\n",
        "members = [\"crates/core\"]\nmembers = [\"crates/secret\"]\n",
    ] {
        assert!(members(src).is_err(), "{src}");
    }
    let added = manifest.replacen("\"crates/core\",", "\"crates/core\",\n  \"crates/zz\",", 1);
    assert_ne!(members(&added), Ok(listed()));
}

/// 試験が作る合成の workspace。作った木だけを消す。
struct Tree(PathBuf);

impl Tree {
    fn new(name: &str, files: &[(&str, &str)]) -> Self {
        let id = format!("host26_later_{name}_{}", std::process::id());
        let tree = Tree(Path::new(env!("CARGO_TARGET_TMPDIR")).join(id));
        let _ = fs::remove_dir_all(&tree.0);
        for (path, src) in files {
            let path = tree.0.join(path);
            fs::create_dir_all(path.parent().expect("親")).expect("ディレクトリ");
            fs::write(path, src).expect("書き込み");
        }
        tree
    }

    /// 合成の crate をディスクから読み、実物に足したときの違反。
    fn judged(&self, test_only: &[String]) -> Vec<String> {
        let new = read_crates(&self.0.join("crates"), test_only).expect("合成の crate");
        let mut all: Vec<&Unit> = real().iter().collect();
        all.extend(&new);
        judge(&all).bad
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn host26_scan_reads_a_new_crate_from_disk() {
    let at = "zz-method/src/totp/verify.rs";
    let method = |name: &str, body: &str| {
        Tree::new(
            name,
            &[
                ("crates/zz-method/src/lib.rs", "pub mod totp;"),
                ("crates/zz-method/src/totp/mod.rs", "pub mod verify;"),
                ("crates/zz-method/src/totp/verify.rs", body),
            ],
        )
    };
    let open = method("open", "pub fn verify_totp(code: &str) -> bool {}");
    assert_eq!(open.judged(&[]), [format!("G1 {at} ::verify_totp")]);
    // 試験専用の一覧にある crate は読まない（対照）。
    assert!(open.judged(&["zz-method".to_owned()]).is_empty());
    // 口を取る形は、固定の一覧（`GATED`）に無いことだけが出る。
    let gated = method(
        "gated",
        "pub async fn verify_totp<G: AttemptGate + ?Sized>(gate: &G, code: &str) -> bool {}",
    );
    assert_eq!(gated.judged(&[]), [format!("G3 {at} gated verify_totp")]);
    let port = method("port", "pub struct S; impl AttemptGate for S {}");
    assert_eq!(
        port.judged(&[]),
        [format!("G5 {at} impl AttemptGate for S")]
    );
    let bare = Tree::new("bare", &[("crates/zz-method/verify.rs", "")]);
    assert!(read_crates(&bare.0.join("crates"), &[]).is_err());
}

#[test]
fn host26_scan_detects_unclassified_secret_holders() {
    for src in [
        // 動詞で始まらない関数が受けても、型の側で出る。
        "pub struct TotpCode(SecretString); pub fn enter(c: &TotpCode) -> bool {}",
        "pub struct A { v: Option<SecretString> }",
        "pub enum A { B(SecretString) }",
        "pub struct A<T: Into<SecretString>>(T);",
        "pub struct A(Inner); struct Inner(SecretString);",
        "pub struct A(Inner); pub(crate) struct Inner(SecretString);",
        "type Raw = SecretString; pub struct A(Raw);",
        "use a::SecretString as Raw; pub struct A(Raw);",
        "macro_rules! m { ($n:ident) => { pub struct $n(SecretString); }; }",
    ] {
        expect(src, "G7");
    }
    for src in [
        "pub(crate) struct A(SecretString);",
        "struct A(SecretString);",
        "#[cfg(test)] pub struct A(SecretString);",
        "pub struct A(PresentedRefresh);",
    ] {
        let bad = added("zz-new/src/lib.rs", src);
        assert!(bad.iter().all(|b| !b.starts_with("G7")), "{src} {bad:?}");
    }
    // 公開の型に届いたら、そこから先へは広げない。
    let bad = added(
        "zz-new/src/lib.rs",
        "pub struct A(B); pub struct B(SecretString);",
    );
    assert_eq!(bad, ["G7 zz-new/src/lib.rs B"]);
    // 非公開の型の名前は、別の crate の同じ綴りに当てない。
    let hidden = unit("zz-a/src/lib.rs", "pub(crate) struct Word(SecretString);").expect("a");
    let other = unit("zz-b/src/lib.rs", "pub enum E { Word }").expect("b");
    let mut all: Vec<&Unit> = real().iter().collect();
    all.extend([&hidden, &other]);
    assert!(judge(&all).bad.is_empty());
}

#[test]
fn host26_scan_detects_foreign_trait_methods() {
    for src in [
        "impl Service for X { fn call(&self, c: PresentedRecoveryCode) {} }",
        "impl TryFrom<PresentedRefresh> for X { fn try_from(v: PresentedRefresh) {} }",
        "impl From<PresentedRefresh> for X { fn from(v: Other) -> Self {} }",
        "impl PartialEq for PresentedRecoveryCode { fn eq(&self, o: &Self) -> bool {} }",
        "impl<T: Into<SecretString>> Sink for X<T> { fn send(&self, v: T) {} }",
        "impl a::Validator for X { fn validate(&self, v: &str) -> bool {} }",
        // 秘密の型を受け手の `self` だけで受ける形。
        "impl Display for PresentedRefresh { fn fmt(&self, f: &mut F) -> R {} }",
        // 指す型がタプル・配列。
        "impl ext::Service<L> for (PresentedRefresh, u8) { fn call(self) {} }",
        "impl ext::Service<L> for [PresentedRefresh; 4] { fn call(self) {} }",
        "macro_rules! m { () => { impl Service for X { fn call(v: PresentedRefresh) {} } }; }",
    ] {
        expect(src, "G8");
    }
    for src in [
        "impl fmt::Debug for PresentedRecoveryCode { fn fmt(&self, f: &mut F) -> R {} }",
        "impl Drop for PresentedRefresh { fn drop(&mut self) {} }",
        "pub trait Own { fn run(&self); } impl Own for X { fn run(&self) {} }",
        "impl PartialEq for X { fn eq(&self, o: &Self) -> bool {} }",
    ] {
        let bad = added("zz-new/src/lib.rs", src);
        assert!(bad.is_empty(), "{src} {bad:?}");
    }
}

#[test]
fn host26_scan_detects_secrets_through_own_generic_traits() {
    const SINK: &str = "pub trait Sink<T> { fn send(&self, v: T); }";
    for imp in [
        "impl Sink<PresentedRefresh> for X { fn send(&self, v: PresentedRefresh) {} }",
        "impl Sink<SecretString> for X { fn send(&self, v: SecretString) {} }",
        "impl<U: Into<SecretString>> Sink<U> for X { fn send(&self, v: U) {} }",
    ] {
        expect(&format!("{SINK} {imp}"), "G8");
    }
    for src in [
        // 同じ綴りの宣言は、片方が G1 の側で見えても足りない。
        "mod a { pub trait Own { fn run(&self, v: PresentedRefresh); } } mod b { pub trait Own<T> { fn run(&self, v: T); } } impl Own<PresentedRefresh> for X { fn run(&self, v: PresentedRefresh) {} }",
        // 宣言に無いメソッド。
        "pub trait Own { fn run(&self); } impl Own for X { fn send(&self, v: PresentedRefresh) {} }",
    ] {
        expect(src, "G8");
    }
    // 宣言の側が G1 の候補になる形と、非公開の trait は、実装の側で数えない。
    for src in [
        "pub trait Own { fn run(&self, v: PresentedRefresh); } impl Own for X { fn run(&self, v: PresentedRefresh) {} }",
        "pub trait Own<T> { fn verify(&self, v: T); } impl Own<PresentedRefresh> for X { fn verify(&self, v: PresentedRefresh) {} }",
        "trait Own<T> { fn send(&self, v: T); } impl Own<PresentedRefresh> for X { fn send(&self, v: PresentedRefresh) {} }",
    ] {
        let bad = added("zz-new/src/lib.rs", src);
        assert!(bad.iter().all(|b| !b.starts_with("G8")), "{src} {bad:?}");
    }
}

#[test]
fn host26_scan_detects_secrets_through_trait_consts() {
    const V: &str = "pub trait V<T> { const C: fn(T) -> bool; }";
    let g8 = |src: &str, want: &[&str]| {
        let bad = added("zz-new/src/lib.rs", src);
        let got: Vec<&String> = bad.iter().filter(|b| b.starts_with("G8")).collect();
        let want: Vec<String> = want
            .iter()
            .map(|w| format!("G8 zz-new/src/lib.rs {w}"))
            .collect();
        assert_eq!(got, want.iter().collect::<Vec<_>>(), "{src}");
    };
    for imp in [
        "impl V<PresentedRefresh> for X { const C: fn(PresentedRefresh) -> bool = f; }",
        "impl V<SecretString> for X { const C: fn(SecretString) -> bool = f; }",
        "type ZzR = PresentedRefresh; impl V<ZzR> for X { const C: fn(ZzR) -> bool = f; }",
        "impl V<PresentedRefresh> for X { const C: fn(&PresentedRefresh) -> bool = f; }",
        "impl V<PresentedRefresh> for X { const C: Option<fn(PresentedRefresh) -> bool> = None; }",
        "impl<U: Into<SecretString>> V<U> for X { const C: fn(U) -> bool = f; }",
        "impl<U> V<U> for X where U: Into<SecretString> { const C: fn(U) -> bool = f; }",
        "impl<Q: B> V<PresentedRefresh> for Q { const C: fn(PresentedRefresh) -> bool = f; }",
        "macro_rules! m { () => { impl V<PresentedRefresh> for X { const C: fn(PresentedRefresh) -> bool = f; } }; }",
    ] {
        let owner = if imp.contains("for Q ") { "Q" } else { "X" };
        g8(&format!("{V} {imp}"), &[&format!("V for {owner}::C")]);
    }
    g8(
        "impl ext::V for X { const C: fn(PresentedRefresh) -> bool = f; }",
        &["V for X::C"],
    );
    // 本体の trait と同じ名前の型の固有の定数は、外部の trait の宣言として読まない。
    g8(
        "struct W; impl W { const C: u8 = 1; } impl ext::W for X { const C: fn(PresentedRefresh) -> bool = f; }",
        &["W for X::C"],
    );
    // 宣言に本体の無い項目は継がれないので、実装の側の 1 件だけ。
    g8(
        "pub trait W<T> { fn send(&self, v: T); } impl W<PresentedRefresh> for X { fn send(&self, v: PresentedRefresh) {} }",
        &["W for X::send"],
    );
    // 宣言の型に秘密の型が無ければ、型引数の境界に秘密の型があっても G1 に掛からない。
    g8(
        "pub trait W<T: Into<SecretString>> { const C: fn(T) -> bool; } impl W<PresentedRefresh> for X { const C: fn(PresentedRefresh) -> bool = f; }",
        &["W for X::C"],
    );
    for src in [
        "pub trait W { const C: u8; } impl W for X { const C: u8 = 1; }",
        "impl ext::W for X { const C: u8 = 1; }",
        // 生の値を受ける関数ポインタは出ない（記録の限界）。
        "impl ext::W for X { const C: fn(&str) -> bool = f; }",
        // trait の型引数だけが秘密で、定数の型には現れない。
        "pub trait W<T> { const N: u8; } impl W<PresentedRefresh> for X { const N: u8 = 1; }",
        // 宣言の型が秘密の型を名指す（G1 の側で見る）。非公開の trait。
        "pub trait W { const C: fn(PresentedRefresh) -> bool; } impl W for X { const C: fn(PresentedRefresh) -> bool = f; }",
        "trait W<T> { const C: fn(T) -> bool; } impl W<PresentedRefresh> for X { const C: fn(PresentedRefresh) -> bool = f; }",
    ] {
        g8(src, &[]);
    }
    // 実装に書かず、既定の項目を継ぐ形。
    let inherited =
        "pub trait W<T> { const C: Option<fn(T) -> bool> = None; fn send(&self, v: T) {} }";
    for imp in [
        "impl W<PresentedRefresh> for X {}",
        "impl<U: Into<SecretString>> W<U> for X {}",
        "impl W<Self> for PresentedRefresh {}",
    ] {
        g8(
            &format!("{inherited} {imp}"),
            &["W default C", "W default send"],
        );
    }
    g8(&format!("{inherited} impl W<u8> for X {{}}"), &[]);
    // `use .. as ..` の別名（波括弧・2 段）で取り込んで実装する形。
    for imp in [
        "use self::W as ZzW2; impl ZzW2<PresentedRefresh> for X {}",
        "use a::{W as ZzW2}; impl ZzW2<PresentedRefresh> for X {}",
        "use self::W as ZzW2; use self::ZzW2 as ZzW3; impl ZzW3<PresentedRefresh> for X {}",
    ] {
        g8(
            &format!("{inherited} {imp}"),
            &["W default C", "W default send"],
        );
    }
    g8(
        "pub trait W<T> { fn verify(&self, v: T) {} } impl W<PresentedRefresh> for X {}",
        &[],
    );
}

/// 宣言が戻り値の秘密の型で G1 の候補になる項目は、実装の側で数えない（表の行で通る。記録の限界）。
#[test]
fn host26_scan_leaves_declared_candidates_to_the_table() {
    for (decl, imp) in [
        (
            "fn issue(&self, v: T) -> SecretString;",
            "fn issue(&self, v: PresentedRefresh) -> SecretString {}",
        ),
        (
            "const issue: fn(T) -> SecretString;",
            "const issue: fn(PresentedRefresh) -> SecretString = f;",
        ),
    ] {
        let src =
            format!("pub trait Own<T> {{ {decl} }} impl Own<PresentedRefresh> for X {{ {imp} }}");
        let bad = added("zz-new/src/lib.rs", &src);
        assert!(
            bad.iter().all(|b| b.starts_with("G1")) && bad.len() == 1,
            "{bad:?}"
        );
    }
}

#[test]
fn host26_scan_detects_later_additions_to_the_real_sources() {
    let file = "core/src/invitation.rs";
    let at = "impl VerifiedInvitation {";
    let has = |bad: Vec<String>, want: &str| {
        assert!(bad.iter().any(|b| b == want), "{want} {bad:?}");
    };
    let holder = format!("pub struct ZzCode(SecretString);\n{at}");
    has(
        mutated(file, at, &holder),
        "G7 core/src/invitation.rs ZzCode",
    );
    let foreign = format!("impl Service for X {{ fn call(c: PresentedRecoveryCode) {{}} }}\n{at}");
    has(
        mutated(file, at, &foreign),
        "G8 core/src/invitation.rs Service for X::call",
    );
    let call = "opaque_secret!(\n    /// 認可要求の `state`";
    let bad = mutated(
        MACRO_FILE,
        call,
        &format!("opaque_secret!(ZzExtra);\n{call}"),
    );
    assert!(bad.iter().any(|b| b.starts_with("G7")), "{bad:?}");
    // 定義と別のファイルの呼び出しは、違反の文にそのファイルが出る。
    let bad = mutated(file, at, &format!("opaque_secret!(ZzExtra);\n{at}"));
    let want = "core/src/invitation.rs ZzExtra";
    assert!(
        bad.iter().any(|b| b.starts_with("G7") && b.contains(want)),
        "{bad:?}"
    );
    // 表にだけ残る行は、改名・削除として落ちる。
    has(
        mutated(
            "core/src/external_login.rs",
            "pub struct StateToken",
            "pub(crate) struct StateToken",
        ),
        "G7 core/src/external_login.rs -StateToken",
    );
}
