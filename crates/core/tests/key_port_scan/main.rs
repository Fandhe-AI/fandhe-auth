//! 鍵に関わる口（trait）の固定の表と、表に無い口が足されたら落ちる走査（`TASK-509` 5/8。`SECR-9`）。Docker 不要。
//!
//! 範囲は本番の crate の `src`（`#[cfg(test)]` を除く）。K1 だけは `db-tests` を除く。`db-tests` は契約テストの部品で、
//! 試験環境の trait が当たるため。外す引数・環境変数は置かない（`DPOL-30`〜`DPOL-32`）。
//! K1 名前・メソッド名・戻り値の型に鍵の語がある trait は、固定の表と過不足なく一致する。
//! K2 passkey の鍵と読める名前の宣言は 0 件。
//!
//! 限界: 鍵の語を含まない名前で `Vec<u8>` などを返す口、引数の型だけに鍵が出る口、固有の関数（K2 に当たらないもの）、
//! マクロが作る項目は見えない。〔仮想〕の静的な走査で、本物の主体の確認・人のレビュー（`TASK-83`）の代わりに
//! ならない。規則 ID と語の一覧は案で人の確認待ち（`docs/records/task-509-secret-store.md` の 9 章）。

#[expect(
    dead_code,
    reason = "字句と項目の解析を共有し、この走査は一部だけを使う"
)]
#[path = "../attempt_gate_scan/lex.rs"]
mod lex;
#[path = "../attempt_gate_scan/production.rs"]
mod production;
#[expect(dead_code, reason = "読み込みの部品を共有し、この走査は一部だけを使う")]
#[path = "../attempt_gate_scan/units.rs"]
mod units;

mod table;

use std::fs;

use table::TABLE;
use units::{Unit, crate_dirs, crates_dir, production_units, script_list, unit};

/// 走査する crate。
const SCANNED: [&str; 6] = [
    "backend",
    "client",
    "core",
    "db-tests",
    "plugin-oidc",
    "secret",
];
/// K1 だけから除くファイルの接頭辞。K2 は除かない。
const K1_EXCLUDED: &str = "db-tests/";
/// 鍵の語。名前を `_` と大文字の境目で分けた語の単位で照合する。
const KEY_WORDS: [&str; 22] = [
    "key",
    "keys",
    "mac",
    "hmac",
    "kek",
    "secret",
    "secrets",
    "sign",
    "signer",
    "signing",
    "seal",
    "cipher",
    "passkey",
    "passkeys",
    "authenticator",
    "authenticators",
    "vault",
    "keystore",
    "password",
    "private",
    "pkcs8",
    "pem",
];

/// trait 1 つ。メソッド名は整列する。
type Port = (String, String, Vec<String>);

fn has_word(name: &str, words: &[&str]) -> bool {
    lex::words(name).iter().any(|w| words.contains(&w.as_str()))
}

/// K1 の対象のファイル。
fn k1_units<'a>(units: &[&'a Unit]) -> Vec<&'a Unit> {
    units
        .iter()
        .copied()
        .filter(|u| !u.path.starts_with(K1_EXCLUDED))
        .collect()
}

/// 鍵の語が、trait の名前・メソッドの名前・戻り値の型のどれかにある trait。
fn key_ports(units: &[&Unit]) -> Vec<Port> {
    let mut out = Vec::new();
    for u in units {
        for (name, ..) in &u.parsed.traits {
            let methods: Vec<_> = u
                .parsed
                .funcs
                .iter()
                .filter(|f| f.owner == *name && f.self_ty.is_empty() && f.implements.is_none())
                .collect();
            let hit = has_word(name, &KEY_WORDS)
                || methods.iter().any(|f| {
                    has_word(&f.name, &KEY_WORDS)
                        || f.output.iter().any(|t| has_word(t, &KEY_WORDS))
                });
            if hit {
                let mut names: Vec<String> = methods.iter().map(|f| f.name.clone()).collect();
                names.sort_unstable();
                out.push((u.path.clone(), name.clone(), names));
            }
        }
    }
    out.sort();
    out
}

/// passkey の鍵と読める名前。passkey(s)・authenticator(s) の語と、key(s)・private・secret(s) の語の両方を持つ。
fn names_passkey_key(name: &str) -> bool {
    has_word(
        name,
        &["passkey", "passkeys", "authenticator", "authenticators"],
    ) && has_word(name, &["key", "keys", "private", "secret", "secrets"])
}

fn judge(all: &[&Unit], table: &[(&str, &str, &[&str])]) -> Vec<String> {
    let units = production_units(all);
    let mut bad = Vec::new();
    let mut rows: Vec<Port> = table
        .iter()
        .map(|(file, name, methods)| {
            let methods = methods.iter().map(|m| (*m).to_owned()).collect();
            ((*file).to_owned(), (*name).to_owned(), methods)
        })
        .collect();
    for port in key_ports(&k1_units(&units)) {
        match rows.iter().position(|r| *r == port) {
            Some(i) => {
                rows.remove(i);
            }
            None => bad.push(format!("K1 {} +{} {:?}", port.0, port.1, port.2)),
        }
    }
    // 表の行だけが残るのも違反（削除・改名・移動の検知）。
    bad.extend(
        rows.iter()
            .map(|r| format!("K1 {} -{} {:?}", r.0, r.1, r.2)),
    );
    for u in &units {
        let p = &u.parsed;
        let names = (p.funcs.iter().map(|f| &f.name))
            .chain(p.types.iter().map(|t| &t.name))
            .chain(p.traits.iter().map(|t| &t.0))
            .chain(p.consts.iter().map(|c| &c.name))
            .chain(p.decls.iter().map(|d| &d.name));
        for name in names.filter(|n| names_passkey_key(n)) {
            bad.push(format!("K2 {} {name}", u.path));
        }
    }
    bad.sort_unstable();
    bad.dedup();
    bad
}

/// 走査する crate の本番のソース。読めなければ検査不能として落とす。
fn real() -> &'static [Unit] {
    let skip = script_list("TEST_ONLY_DIRS");
    assert_eq!(crate_dirs(&crates_dir(), &skip), SCANNED);
    units::real()
}

#[test]
fn secr9_key_ports_match_the_fixed_table() {
    let real = real();
    let all: Vec<&Unit> = real.iter().collect();
    let bad = judge(&all, &TABLE);
    assert!(bad.is_empty(), "{bad:#?}");
    // 空振りの防止（書いた時点の数の約 9 割）。
    let scanned = production_units(&all);
    let units = k1_units(&scanned);
    assert!(scanned.len() > units.len(), "db-tests を走査していない");
    assert!(units.len() >= 270, "走査したファイルが少ない");
    let traits: usize = units.iter().map(|u| u.parsed.traits.len()).sum();
    assert!(traits >= 75, "走査した trait が少ない");
    println!(
        "k2_files={} files={} traits={traits} ports={}",
        scanned.len(),
        units.len(),
        key_ports(&units).len()
    );
}

/// 実物に合成のファイルを 1 つ足して判定する。
fn with_added(src: &str) -> Vec<String> {
    with_added_at("core/src/zz_added.rs", src)
}

fn with_added_at(path: &str, src: &str) -> Vec<String> {
    let added = unit(path, src).expect("合成のソース");
    let real = real();
    let mut all: Vec<&Unit> = real.iter().collect();
    all.push(&added);
    judge(&all, &TABLE)
}

fn assert_only(bad: &[String], prefix: &str) {
    assert!(
        bad.len() == 1 && bad[0].starts_with(prefix),
        "{prefix}: {bad:#?}"
    );
}

#[test]
fn a_new_key_port_is_rejected() {
    for src in [
        "pub trait ZzKeyPort { fn run(&self) -> u8; }",
        "trait ZzPort { fn load_secret(&self) -> u8; }",
        "pub trait ZzPort { fn fetch(&self) -> Result<SecretString, ()>; }",
        // 複数形と authenticator の語（名前・メソッド名・戻り値の型）。
        "pub trait ZzPasskeysPort { fn load(&self) -> Vec<u8>; }",
        "pub trait ZzPort { fn load_passkeys(&self) -> Vec<u8>; }",
        "pub trait ZzPort { fn fetch(&self) -> Passkeys; }",
        "pub trait ZzAuthenticatorPort { fn load(&self) -> Vec<u8>; }",
        "pub trait ZzPort { fn load_authenticators(&self) -> Vec<u8>; }",
        "pub trait ZzPort { fn load_private(&self) -> Vec<u8>; }",
    ] {
        assert_only(&with_added(src), "K1 core/src/zz_added.rs +Zz");
    }
}

#[test]
fn a_test_only_port_is_not_counted() {
    let bad = with_added("#[cfg(test)] mod t { pub trait ZzKeyPort { fn run(&self); } }");
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn a_method_added_to_an_existing_port_is_rejected() {
    const FILE: &str = "core/src/secret_provider.rs";
    let src = fs::read_to_string(crates_dir().join("core/src/secret_provider.rs")).expect("source");
    let head = src.find("pub trait SecretProvider").expect("trait");
    let open = head + src[head..].find('{').expect("body") + 1;
    let mutated = format!("{} fn zz_extra(&self); {}", &src[..open], &src[open..]);
    let mutated = unit(FILE, &mutated).expect("変異のソース");
    let real = real();
    let all: Vec<&Unit> = real
        .iter()
        .map(|u| if u.path == FILE { &mutated } else { u })
        .collect();
    let bad = judge(&all, &TABLE);
    // 増えた形と、表の行が残る形の 2 件。
    assert!(bad.len() == 2, "{bad:#?}");
    assert!(bad.iter().all(|b| b.contains("SecretProvider")), "{bad:#?}");
}

#[test]
fn a_removed_or_unlisted_port_is_rejected() {
    let real = real();
    let all: Vec<&Unit> = real.iter().collect();
    let without: Vec<&Unit> = all
        .iter()
        .copied()
        .filter(|u| u.path != "core/src/secret_provider.rs")
        .collect();
    assert_only(&judge(&without, &TABLE), "K1 core/src/secret_provider.rs -");
    let short: Vec<_> = TABLE
        .iter()
        .copied()
        .filter(|r| r.1 != "SecretProvider")
        .collect();
    assert_only(&judge(&all, &short), "K1 core/src/secret_provider.rs +");
}

#[test]
fn a_passkey_key_declaration_is_rejected() {
    for src in [
        "pub fn synthetic_passkey_private_key() -> Vec<u8> { Vec::new() }",
        "pub struct PasskeyPrivateKey;",
        "const AUTHENTICATOR_SECRET: u8 = 0;",
        "type PasskeyKey = Vec<u8>;",
        "pub struct PasskeySecrets;",
        "pub fn passkey_secrets() {}",
        "const AUTHENTICATORS_PRIVATE: u8 = 0;",
    ] {
        assert_only(&with_added(src), "K2 core/src/zz_added.rs ");
    }
}

#[test]
fn db_tests_is_scanned_for_passkey_names_only() {
    const FILE: &str = "db-tests/src/zz_added.rs";
    let bad = with_added_at(FILE, "pub struct PasskeyPrivateKey;");
    assert_only(&bad, "K2 db-tests/src/zz_added.rs ");
    let bad = with_added_at(FILE, "pub trait ZzKeyPort { fn run(&self); }");
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn field_and_variant_names_are_not_seen() {
    // 限界の固定（記録の 9.4）。見えるようになったら記録を直す。
    let bad = with_added(
        "pub struct Zz { passkey_private_key: Vec<u8> } pub enum Yy { PasskeyPrivateKey }",
    );
    assert!(bad.is_empty(), "{bad:#?}");
}
