//! `extension_point_scan` の対照（検出する形・誤って検出しない形・見えない形）。

use super::*;

const FILE: &str = "x/src/a.rs";
const LISTED: [Row<'static>; 1] = [(FILE, "RequestGate", "S")];

fn run(src: &str, table: &[Row]) -> Vec<String> {
    let u = unit(FILE, src).expect("合成のソース");
    judge(&[&u], table)
}

/// 表に載せた `RequestGate` の実装の本体に `body` を置く。
fn gate(head: &str, body: &str) -> Vec<String> {
    run(
        &format!("{head} impl RequestGate for S {{ fn check(&self) {{ {body} }} }}"),
        &LISTED,
    )
}

fn hit(rule: &str, word: &str) -> String {
    format!("{rule} {FILE} RequestGate S {word}")
}

#[test]
fn an_unlisted_impl_is_rejected() {
    for name in TRAITS {
        let bad = run(&format!("impl {name} for S {{}}"), &[]);
        assert_eq!(bad, [format!("X0 +{FILE} {name} S")]);
    }
    assert_eq!(run("", &LISTED), [format!("X0 -{FILE} RequestGate S")]);
    assert!(run("impl RequestGate for S {}", &LISTED).is_empty());
}

#[test]
fn each_rule_rejects_its_words() {
    for (body, rule, word) in [
        ("sqlx::query(q);", "X1", "sqlx"),
        ("TcpStream::connect(a);", "X1", "TcpStream"),
        ("std::fs::read(p);", "X1", "fs"),
        ("File::open(p);", "X1", "File"),
        ("self.port.load_ring();", "X2", "load_ring"),
        (
            "SigningKeyStore::register_signing_key();",
            "X2",
            "SigningKeyStore",
        ),
        ("self.port.load();", "X2", "load"),
        ("self.port.save(b, a);", "X2", "save"),
        ("self.port.sign_es256(m);", "X3", "sign_es256"),
        ("self.port.public_modulus();", "X3", "public_modulus"),
        ("issue_compact(c);", "X3", "issue_compact"),
        ("self.port.load[SeqCst];", "X2", "load"),
        ("self.port.load_ring(Ordering::SeqCst);", "X2", "load_ring"),
        ("accept_rs256_key(p);", "X3", "accept_rs256_key"),
        ("block_on(f);", "X4", "block_on"),
        ("f.now_or_never();", "X4", "now_or_never"),
        ("pool.run_until(f);", "X4", "run_until"),
        ("rx.recv();", "X4", "recv"),
        ("rx.recv_timeout(d);", "X4", "recv_timeout"),
        ("rx.blocking_recv();", "X4", "blocking_recv"),
        ("tx.blocking_send(v);", "X4", "blocking_send"),
        ("m.blocking_lock();", "X4", "blocking_lock"),
        ("std::thread::sleep(d);", "X4", "sleep"),
        ("std::thread::park();", "X4", "park"),
        ("async { f.await };", "X4", "await"),
    ] {
        let bad = gate("", body);
        assert!(bad.contains(&hit(rule, word)), "{body}: {bad:#?}");
        assert!(bad.iter().all(|b| b.starts_with(rule)), "{body}: {bad:#?}");
    }
    let table = [(FILE, "Middleware", "S")];
    let bad = run(
        "impl Middleware for S { fn run(&self) { sqlx::query(q); } }",
        &table,
    );
    assert_eq!(bad, [format!("X1 {FILE} Middleware S sqlx")]);
}

#[test]
fn every_impl_shape_is_seen() {
    for src in [
        "impl a::b::RequestGate for S { fn c() { block_on(f) } }",
        "unsafe impl<T: Fn() -> u8> RequestGate for S<T> { fn c() { block_on(f) } }",
        "impl<const N: usize> RequestGate for S<[u8; N]> { fn c() { block_on(f) } }",
        "impl<T> RequestGate for S<T> where T: for<'a> Fn(&'a u8) { fn c() { block_on(f) } }",
        "#[cfg(unix)] impl RequestGate for a::S { fn c() { block_on(f) } }",
        "mod m { impl RequestGate for S { fn c() { block_on(f) } } }",
    ] {
        assert_eq!(run(src, &LISTED), [hit("X4", "block_on")], "{src}");
    }
}

#[test]
fn a_renamed_trait_is_followed() {
    let first = unit("x/src/b.rs", "pub use fandhe_backend::RequestGate as Gate;").expect("b");
    let second = unit("x/src/c.rs", "pub use crate::b::Gate as Door;").expect("c");
    let third = unit(FILE, "impl Door for S { fn c() { block_on(f) } }").expect("a");
    let bad = judge(&[&third, &second, &first], &LISTED);
    assert_eq!(bad, [hit("X4", "block_on")]);
}

#[test]
fn imported_io_is_not_hidden() {
    for (head, body, rule, word) in [
        ("use sqlx::query;", "query(q);", "X1", "query"),
        ("use sqlx::{self, query as q};", "q(x);", "X1", "q"),
        (
            "use ::tokio::net::{self};",
            "net::lookup_host(h);",
            "X1",
            "net",
        ),
        ("use {core::fmt, sqlx::query};", "query(q);", "X1", "query"),
        (
            "use std::fs::read_to_string;",
            "read_to_string(p);",
            "X1",
            "read_to_string",
        ),
        ("use std::fs as disk;", "disk::read(p);", "X1", "disk"),
        (
            "use std::net::TcpStream as Stream;",
            "Stream::connect(a);",
            "X1",
            "Stream",
        ),
        ("use crate::k::sign_rs256 as s;", "s(m);", "X3", "s"),
        (
            "use {sqlx::query, crate::X, tokio::spawn};",
            "spawn(f);",
            "X1",
            "spawn",
        ),
        ("use sqlx::{a::{b as c}, d};", "c(q);", "X1", "c"),
        ("use sqlx::{a::{b as c}, d};", "d(q);", "X1", "d"),
    ] {
        assert_eq!(gate(head, body), [hit(rule, word)], "{head}");
    }
    assert_eq!(gate("use sqlx::*;", ""), [format!("X1 {FILE} use *")]);
}

#[test]
fn same_file_aliases_are_followed() {
    for (head, body, rule, word) in [
        (
            "type Conn = sqlx::PgConnection;",
            "Conn::connect(url);",
            "X1",
            "Conn",
        ),
        ("extern crate sqlx as db;", "db::query(q);", "X1", "db"),
        // 別名の別名。宣言の順にはよらない。
        (
            "type B = A; type A = sqlx::PgPool;",
            "B::connect(u);",
            "X1",
            "B",
        ),
        (
            "use sqlx::PgPool as P; type Q = P;",
            "Q::connect(u);",
            "X1",
            "Q",
        ),
        (
            "type C = db::Conn; extern crate sqlx as db;",
            "C::open();",
            "X1",
            "C",
        ),
        (
            "extern crate sqlx as db; use db::query;",
            "query(q);",
            "X1",
            "query",
        ),
        (
            "extern crate sqlx as db; use self::db::query;",
            "query(q);",
            "X1",
            "query",
        ),
        (
            "type Conn = sqlx::PgConnection; use self::Conn as D;",
            "D::connect(u);",
            "X1",
            "D",
        ),
        (
            "extern crate sqlx as db; use super::db::query;",
            "query(q);",
            "X1",
            "query",
        ),
        // 別名が道の途中にある形。
        (
            "type Conn = sqlx::PgConnection; use m::Conn as E;",
            "E::connect(u);",
            "X1",
            "E",
        ),
        (
            "type K = dyn SigningKeyStore; use m::K as L;",
            "L::get(k);",
            "X2",
            "L",
        ),
        ("type F = std::fs::File;", "F::open(p);", "X1", "F"),
        ("type E = reqwest::Client;", "E::new();", "X1", "E"),
        ("use crate::k::load_ring as l;", "l(p);", "X2", "l"),
        (
            "use crate::k::load_ring as load;",
            "load(Ordering::SeqCst);",
            "X2",
            "load",
        ),
        ("use crate::k::block_on as run;", "run(f);", "X4", "run"),
        ("type K = dyn SigningKeyStore;", "K::get(k);", "X2", "K"),
        ("type R = dyn SigningKeyRingPort;", "R::get(k);", "X2", "R"),
        ("type P = Box<dyn Es256SignPort>;", "P::get(k);", "X3", "P"),
        (
            "type G = dyn Rs256SignPort; type H = G;",
            "H::get(k);",
            "X3",
            "H",
        ),
    ] {
        assert_eq!(gate(head, body), [hit(rule, word)], "{head}");
    }
    assert_eq!(
        gate("extern crate sqlx as db; use db::*;", ""),
        [format!("X1 {FILE} use *")]
    );
}

#[test]
fn harmless_or_unused_aliases_are_not_rejected() {
    for (head, body) in [
        ("type Name = String;", "Name::new();"),
        ("extern crate serde as s;", "s::to(v);"),
        ("use std::net::IpAddr; type Ip = IpAddr;", "Ip::from(a);"),
        // 宣言だけで本体が使わない。
        ("type Conn = sqlx::PgConnection;", "deny();"),
        ("extern crate sqlx as db;", "deny();"),
        ("extern crate sqlx as _;", "let _ = 1;"),
        // 取り込んだ名前と同じ綴りが途中にあるだけの道。
        (
            "use sqlx::query; use other::query::Decision;",
            "Decision::Allow;",
        ),
    ] {
        let bad = gate(head, body);
        assert!(bad.is_empty(), "{head}: {bad:#?}");
    }
}

#[test]
fn names_beside_an_io_branch_are_not_imports_of_io() {
    // I/O の根が先の順と後の順の両方。
    for (head, body) in [
        (
            "use std::{fs, collections::HashMap};",
            "HashMap::<u8, u8>::new();",
        ),
        (
            "use std::{collections::HashMap, fs};",
            "HashMap::<u8, u8>::new();",
        ),
        ("use std::{fs::File, sync::Arc};", "Arc::clone(a);"),
        ("use std::{sync::Arc, fs::File};", "Arc::clone(a);"),
        ("use {sqlx::query, crate::Decision};", "Decision::Allow;"),
        ("use {crate::Decision, sqlx::query};", "Decision::Allow;"),
    ] {
        let bad = gate(head, body);
        assert!(bad.is_empty(), "{head}: {bad:#?}");
    }
}

#[test]
fn a_synthetic_violation_in_the_real_tree_fails() {
    let bad = with_added("impl RequestGate for Zz { fn c(&self) { self.p.load_ring(); } }");
    assert_eq!(
        bad,
        [
            "X0 +core/src/zz_added.rs RequestGate Zz",
            "X2 core/src/zz_added.rs RequestGate Zz load_ring",
        ]
    );
}

#[test]
fn a_db_contract_call_is_rejected() {
    let bad = with_added(
        "impl RequestGate for Zz { fn c(&self) { self.rt.spawn(self.a.append_audit_entry(e)); } }",
    );
    assert_eq!(
        bad,
        [
            "X0 +core/src/zz_added.rs RequestGate Zz",
            "X1 core/src/zz_added.rs RequestGate Zz append_audit_entry",
        ]
    );
    let contract = unit(
        "core/src/db_contract/zz.rs",
        "pub trait ZzStore { fn fetch_zz(&self); fn load_ring(&self); } \
            impl Other for dyn ZzStore { fn tidy(&self) {} }",
    )
    .expect("契約");
    let outside = unit(
        "core/src/zz.rs",
        "pub trait Outside { fn outside_zz(&self); }",
    )
    .expect("外");
    let with_contract = |head: &str, body: &str| {
        let src = format!("{head} impl RequestGate for S {{ fn check(&self) {{ {body} }} }}");
        let u = unit(FILE, &src).expect("合成のソース");
        judge(&[&contract, &outside, &u], &LISTED)
    };
    for (head, body, rule, word) in [
        ("", "self.s.fetch_zz();", "X1", "fetch_zz"),
        ("", "ZzStore::get(s);", "X1", "ZzStore"),
        (
            "use crate::db_contract::ZzStore as Z;",
            "Z::get(s);",
            "X1",
            "Z",
        ),
        ("type D = dyn ZzStore;", "D::get(s);", "X1", "D"),
        // 鍵の口の語は X2 だけにする。
        ("", "self.s.load_ring();", "X2", "load_ring"),
    ] {
        assert_eq!(
            with_contract(head, body),
            [hit(rule, word)],
            "{head} {body}"
        );
    }
    for (head, body) in [
        ("", "self.s.tidy(); self.s.outside_zz();"),
        // 契約の語は、`use` の道の根にしない。
        ("use fetch_zz::Decision;", "Decision::Allow;"),
    ] {
        let bad = with_contract(head, body);
        assert!(bad.is_empty(), "{head} {body}: {bad:#?}");
    }
}

#[test]
fn a_body_the_parser_does_not_see_is_unreadable() {
    let bad = run("default impl RequestGate for S {}", &[]);
    assert_eq!(bad, [format!("検査不能 {FILE} 実装の本体が決まらない")]);
}

#[test]
fn harmless_forms_are_not_rejected() {
    assert!(gate("", "if self.cached.is_none() { deny() }").is_empty());
    assert!(gate("use std::net::IpAddr;", "let ip: IpAddr = self.ip;").is_empty());
    // アトミックの旗を読むだけの形。
    for order in ["Relaxed", "Acquire", "SeqCst"] {
        let bad = gate("", &format!("self.open.load(Ordering::{order});"));
        assert!(bad.is_empty(), "{order}: {bad:#?}");
    }
    assert!(gate("", "// sqlx::query\n let m = \"block_on await\";").is_empty());
    for src in [
        "impl Handler for S { async fn run(&self) { self.p.load_ring().await } }",
        "#[cfg(test)] mod t { impl RequestGate for S { fn c() { block_on(f) } } }",
        "fn f() -> impl RequestGate { for x in y { block_on(x) } todo!() }",
        "fn f(g: impl RequestGate) { for x in y { block_on(x) } }",
        "fn f<G: RequestGate>(g: Vec<impl RequestGate>) { block_on(g) }",
    ] {
        let bad = run(src, &[]);
        assert!(bad.is_empty(), "{src}: {bad:#?}");
    }
}

#[test]
fn indirect_io_and_macro_traits_are_not_seen() {
    // 限界の固定（記録の 4 章）。見えるようになったら記録を直す。
    assert!(gate("fn helper() { sqlx::query(q); }", "helper();").is_empty());
    assert!(gate("struct S { pool: PgPool }", "self.pool.acquire();").is_empty());
    assert!(gate("", "Path::new(p).exists();").is_empty());
    let macros = concat!(
        "macro_rules! m { ($t:path) => { impl $t for S { fn c() { block_on(f) } } } }",
        "m!(RequestGate);",
    );
    assert!(run(macros, &[]).is_empty());
}
