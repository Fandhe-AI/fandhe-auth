//! メモリ実装が保存する行の形と値の走査（TASK-757 4/6。`IDLK-19`・`AUDB-74` の操作 (6)）。
//!
//! M1 保存の欄が許可の形だけ、M2 `store.rs` のコードに外部のトークン・claims の語が 0 件、
//! M3 保存した中身に外部の値（実行時に作る目印）が生・16 進・base64・base64url のどの形でも無い。
//! 連結の口は鍵だけを受けるので M3 は空振りしうる。陽性対照（漏れる組み立ての模擬）を必ず置く。
//! 〔モック〕の確認で、`IDLK-19` の充足・確定の根拠にしない（`ACPT-7`・`CG-2`）。失敗の文言は値を出さない。

use super::{key, link, store::MemoryIdentityLinkStore};
use fandhe_auth_secret::SecretString;
use std::hash::{BuildHasher, Hasher, RandomState};

const STORE_SRC: &str = include_str!("store.rs");
const WORDS: [&str; 8] = [
    "token", "claim", "json", "jwt", "bearer", "refresh", "payload", "secret",
];
const FORMS: [&str; 5] = ["raw", "hex", "HEX", "b64", "b64url"];
const MIN_NEEDLE: usize = 16;

fn code_part(src: &str) -> String {
    src.lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .filter(|l| !l.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn struct_fields(code: &str, head: &str) -> Option<Vec<String>> {
    let a = code.find(head)?;
    let open = a + code[a..].find('{')?;
    let close = open + code[open..].find('}')?;
    let mut v: Vec<String> = code[open + 1..close]
        .lines()
        .map(|l| l.trim().trim_end_matches(',').replace(' ', ""))
        .filter(|l| !l.is_empty())
        .collect();
    v.sort();
    Some(v)
}

/// M1: 保存の欄の形（名前と型）が許可と一致する。違反の件数を返す（見出しが無い形も違反）。
fn m1(code: &str, state: &[&str], holder: &[&str]) -> usize {
    let mut n = 0;
    for (head, want) in [
        ("struct State", state),
        ("pub struct MemoryIdentityLinkStore", holder),
    ] {
        let mut w: Vec<String> = want.iter().map(|s| (*s).to_owned()).collect();
        w.sort();
        if struct_fields(code, head) != Some(w) {
            n += 1;
        }
    }
    n
}

// passkeys・enabled_connections・disabled_connections・inactive_principals は連結の行の列ではなく、解除の判定材料（別の表の模擬）を同じ単位で読むための欄
// （意図した更新。検査は緩めない。AUDB-6・IDLK-8）。
const STATE_FIELDS: [&str; 6] = [
    "links:Vec<(PrincipalId,ExternalIdentityKey)>",
    "records:Vec<ChangeKind>",
    "passkeys:Vec<PrincipalId>",
    "enabled_connections:Vec<ConnectionId>",
    "disabled_connections:Vec<ConnectionId>",
    "inactive_principals:Vec<PrincipalId>",
];
const HOLDER_FIELDS: [&str; 1] = ["state:Mutex<State>"];

#[test]
fn idlk19_memory_row_shape_is_limited() {
    let code = code_part(STORE_SRC);
    assert_eq!(
        m1(&code, &STATE_FIELDS, &HOLDER_FIELDS),
        0,
        "M1 保存の欄が許可と違う"
    );
    let hits: Vec<&str> = WORDS
        .iter()
        .copied()
        .filter(|w| code.to_lowercase().contains(w))
        .collect();
    assert_eq!(hits.len(), 0, "M2 語の当たり {} 件", hits.len());
}

#[test]
fn idlk19_row_shape_scan_flags_extra_fields() {
    let code = code_part(STORE_SRC);
    let added = code.replacen(
        "records: Vec<ChangeKind>,",
        "records: Vec<ChangeKind>,\n    extra: Vec<String>,",
        1,
    );
    assert_ne!(added, code);
    assert_eq!(m1(&added, &STATE_FIELDS, &HOLDER_FIELDS), 1);
    let holder = code.replacen(
        "state: Mutex<State>,",
        "state: Mutex<State>,\n    extra: String,",
        1,
    );
    assert_ne!(holder, code);
    assert_eq!(m1(&holder, &STATE_FIELDS, &HOLDER_FIELDS), 1);
    assert_eq!(
        m1("", &STATE_FIELDS, &HOLDER_FIELDS),
        2,
        "空は違反として数える"
    );
}

fn hex(b: &[u8], upper: bool) -> String {
    b.iter()
        .map(|x| {
            if upper {
                format!("{x:02X}")
            } else {
                format!("{x:02x}")
            }
        })
        .collect()
}

fn b64(b: &[u8], alphabet: &[u8; 64]) -> String {
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        let keep = c.len() + 1;
        for i in 0..keep {
            out.push(char::from(alphabet[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    // 末尾の文字は後続のバイトに依存しうるので落とす。
    if !b.len().is_multiple_of(3) {
        out.pop();
    }
    out
}

const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn forms(needle: &str) -> [Vec<u8>; 5] {
    let b = needle.as_bytes();
    [
        b.to_vec(),
        hex(b, false).into_bytes(),
        hex(b, true).into_bytes(),
        b64(b, STD).into_bytes(),
        b64(b, URL).into_bytes(),
    ]
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// M3: ダンプに針が各形で含まれるかを調べる。`(針の番号, 形)` の当たりを返す。
/// 空のダンプ・空の針・短すぎる針は検査不能で `Err`。
fn dump_scan(dump: &[Vec<u8>], needles: &[&str]) -> Result<Vec<(usize, &'static str)>, String> {
    if dump.iter().all(Vec::is_empty) {
        return Err("ダンプが空".into());
    }
    if needles.is_empty() || needles.iter().any(|n| n.len() < MIN_NEEDLE) {
        return Err("針が無いか短すぎる".into());
    }
    let hay: Vec<u8> = dump
        .iter()
        .flat_map(|c| c.iter().copied().chain([0u8]))
        .collect();
    let mut hits = Vec::new();
    for (i, n) in needles.iter().enumerate() {
        for (f, enc) in FORMS.iter().zip(forms(n)) {
            if contains(&hay, &enc) {
                hits.push((i, *f));
            }
        }
    }
    Ok(hits)
}

fn random_hex() -> String {
    let mut h = RandomState::new().build_hasher();
    h.write_u8(1);
    let a = h.finish();
    let mut h = RandomState::new().build_hasher();
    h.write_u8(2);
    format!("{a:016x}{:016x}", h.finish())
}

/// 外部から届く値（種類ごとの接頭辞つき）と、その目印の部分。
fn external_values() -> [(&'static str, SecretString, String); 4] {
    ["idv", "acv", "rfv", "clv"].map(|k| {
        let m = random_hex();
        (k, SecretString::new(format!("{k}.{m}")), m)
    })
}

fn needles(vals: &[(&str, SecretString, String)]) -> Vec<String> {
    vals.iter()
        .flat_map(|(_, s, m)| [s.expose().to_owned(), m.clone()])
        .collect()
}

fn as_refs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

#[test]
fn idlk19_dump_has_no_external_values() {
    let vals = external_values();
    let ns = needles(&vals);
    let s = MemoryIdentityLinkStore::new();
    // 連結の口は鍵だけを受ける。複数の接続・本人・再連結で流す。
    for (p, c, sub) in [
        (1, "c1", "u1"),
        (1, "c2", "u2"),
        (2, "c1", "u3"),
        (2, "c3", "u4"),
    ] {
        link(&s, p, &key(c, "iss-a", sub)).unwrap();
    }
    link(&s, 1, &key("c1", "iss-a", "u1")).unwrap();
    let hits = dump_scan(&s.dump_for_test(), &as_refs(&ns)).expect("検査不能");
    assert_eq!(hits.len(), 0, "外部の値の当たり {} 件", hits.len());
}

#[test]
fn idlk19_dump_scan_sees_the_subject() {
    let m = random_hex();
    let s = MemoryIdentityLinkStore::new();
    link(&s, 1, &key("c", "i", &m)).unwrap();
    assert!(
        !dump_scan(&s.dump_for_test(), &[&m])
            .expect("検査不能")
            .is_empty()
    );
    assert!(!s.dump_for_test().is_empty());
}

#[test]
fn idlk19_leaky_mapping_is_detected() {
    let vals = external_values();
    for (i, (_, v, _)) in vals.iter().enumerate() {
        // 外部の値を subject に写す組み立て（漏れる形の模擬）は、値ごとに検出される。
        let s = MemoryIdentityLinkStore::new();
        link(&s, 1, &key("c", "i", v.expose())).unwrap();
        let ns = needles(&vals);
        let hits = dump_scan(&s.dump_for_test(), &as_refs(&ns)).expect("検査不能");
        assert!(
            hits.iter().any(|(n, _)| *n / 2 == i),
            "値 {i} が検出されない"
        );
    }
}

#[test]
fn idlk19_every_value_and_form_is_detected() {
    let vals = external_values();
    let ns = needles(&vals);
    for (i, n) in ns.iter().enumerate() {
        for (fi, enc) in forms(n).into_iter().enumerate() {
            let hits = dump_scan(&[b"filler".to_vec(), enc], &as_refs(&ns)).expect("検査不能");
            assert!(
                hits.iter().any(|(a, f)| *a == i && *f == FORMS[fi]),
                "針 {i} の形 {} が検出されない",
                FORMS[fi]
            );
        }
    }
}

#[test]
fn idlk19_empty_dump_or_needle_is_an_error() {
    let n = random_hex();
    assert!(dump_scan(&[], &[&n]).is_err());
    assert!(dump_scan(&[Vec::new()], &[&n]).is_err());
    assert!(dump_scan(&[b"x".to_vec()], &[]).is_err());
    assert!(dump_scan(&[b"x".to_vec()], &["short"]).is_err());
    assert!(dump_scan(&[b"x".to_vec()], &[""]).is_err());
}
