//! 読み込んだ全登録の全項目を書き出したダンプを、client secret の平文で走査する試験（`SECR-8`・`OCL-18`・`OCL-19`・`SECR-23`。TASK-507 4/4）。
//! 「全表のダンプ」は core が持つ登録の集合の全項目の書き出しと読む（DB の実物の表・バックアップの走査は組込み先の担当。`D-2026-10-30-1`）。
//! 針の形は `SECR-2` の走査（生・base64 標準・base64 URL 安全・16 進）に沿う。PHC 値は平文から計算した値ではない。
//! 〔モック〕相当の単体の試験で、`SECR-8` の充足・確定の根拠にしない（`ACPT-7`・`CG-2`）。

use fandhe_auth_secret::SecretString;

use super::phc_fixture;
use crate::client_registry::lifetime_limit::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, StatelessExceptionLifetimeMax,
};
use crate::client_registry::load::{
    LoadedRegistrations, RegistrationEntry, RegistrationValue as V,
};
use crate::client_registry::tests::base;
use crate::client_registry::unbound::load_registrations;
use crate::client_registry::{ClientRegistration, ClientType, TokenEndpointAuthMethod};
use crate::dpop::base64url;
use crate::provider_profile::ProviderProfile;
use crate::signing_alg::SigningAlg;

const PER_KIND: usize = 100;
const FIELDS: usize = 19;
/// これ未満の針は偶然の一致を招くので、走査を成立させない（`AUDB-6`）。
const MIN_NEEDLE: usize = 16;
const SEP: &str = "--";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    Raw,
    B64Std,
    B64Url,
    HexLower,
    HexUpper,
}
const SHAPES: [Shape; 5] = [
    Shape::Raw,
    Shape::B64Std,
    Shape::B64Url,
    Shape::HexLower,
    Shape::HexUpper,
];

/// 走査の結果。件数だけを持ち、値・位置・本文を持たない。
#[derive(Debug, PartialEq, Eq)]
struct ScanOutcome {
    per_shape: [usize; 5],
    blocks_hit: usize,
}

impl ScanOutcome {
    fn total(&self) -> usize {
        self.per_shape.iter().sum()
    }
    fn count(&self, s: Shape) -> usize {
        self.per_shape[SHAPES.iter().position(|x| *x == s).unwrap()]
    }
}

/// 走査が成立しない（fail-closed）。
#[derive(Debug, PartialEq, Eq)]
struct ScanBlind;

fn plain_secret(i: usize) -> SecretString {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let s: String = (0..32)
        .map(|k| {
            A[(i * 37 + k * 11 + 3 * k * k + i * k + (i / 64) * (k + 1) * 5) % A.len()] as char
        })
        .collect();
    SecretString::new(s.as_str())
}

/// 末尾の 3 バイトの組の 3 つ目が `>`・`?` になる平文（base64 の標準と URL 安全で別の列になる）。
fn wide_probe(i: usize) -> SecretString {
    let mut s = plain_secret(i).expose().to_owned().into_bytes();
    s[2] = b'>';
    s[5] = b'?';
    SecretString::new(String::from_utf8(s).unwrap().as_str())
}

/// 平文から 5 形の針を作る（同じ列になる形は 1 つにまとめる）。
fn needles_for(plain: &SecretString) -> Vec<(Shape, Vec<u8>)> {
    let b = plain.expose().as_bytes();
    let url = base64url::encode(b);
    let std_form = url.replace('-', "+").replace('_', "/");
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    let forms = [
        (Shape::Raw, b.to_vec()),
        (Shape::B64Std, std_form.into_bytes()),
        (Shape::B64Url, url.into_bytes()),
        (Shape::HexLower, hex.clone().into_bytes()),
        (Shape::HexUpper, hex.to_uppercase().into_bytes()),
    ];
    let mut out: Vec<(Shape, Vec<u8>)> = Vec::new();
    for f in forms {
        if !out.iter().any(|o| o.1 == f.1) {
            out.push(f);
        }
    }
    out
}

fn count_in(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len()).filter(|w| *w == needle).count()
}

/// ダンプを針で走査する。空のダンプ・針が無い・短すぎる針は `ScanBlind`。
fn scan(dump: &[u8], needles: &[(Shape, Vec<u8>)]) -> Result<ScanOutcome, ScanBlind> {
    if dump.is_empty() || needles.is_empty() || needles.iter().any(|n| n.1.len() < MIN_NEEDLE) {
        return Err(ScanBlind);
    }
    let mut per_shape = [0usize; 5];
    for (s, n) in needles {
        per_shape[SHAPES.iter().position(|x| x == s).unwrap()] += count_in(dump, n);
    }
    let sep = format!("{SEP}\n");
    let blocks_hit = split_blocks(dump, sep.as_bytes())
        .into_iter()
        .filter(|blk| needles.iter().any(|n| count_in(blk, &n.1) > 0))
        .count();
    Ok(ScanOutcome {
        per_shape,
        blocks_hit,
    })
}

fn split_blocks<'a>(d: &'a [u8], sep: &[u8]) -> Vec<&'a [u8]> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i + sep.len() <= d.len() {
        // 区切りは行頭の `--` の行だけ。値の末尾の `--` を区切りと取り違えない。
        if (i == 0 || d[i - 1] == b'\n') && &d[i..i + sep.len()] == sep {
            out.push(&d[start..i]);
            i += sep.len();
            start = i;
        } else {
            i += 1;
        }
    }
    if start < d.len() {
        out.push(&d[start..]);
    }
    out
}

fn join<'a>(it: impl Iterator<Item = &'a str>) -> String {
    it.collect::<Vec<_>>().join(",")
}

/// 全登録の全項目を `<欄名>=<値>\n` で書き出す。欄は `..` なしで分解し、増えたらコンパイルが失敗する。`Debug` は使わない。
fn dump_registrations<'a>(regs: impl Iterator<Item = &'a ClientRegistration>) -> Vec<u8> {
    let mut out = String::new();
    for reg in regs {
        let ClientRegistration {
            client_id,
            client_type,
            redirect_uris,
            default_scopes,
            grantable_scopes,
            token_lifetime_secs,
            declared_max_lifetime_secs,
            dpop_required,
            backchannel_logout_uri,
            id_token_alg,
            token_endpoint_auth_method,
            verification_keys,
            client_secret_hash,
            sector_identifier,
            first_party_rp,
            introspect_audiences,
            client_name,
            stateless_verification_only,
            allow_post,
        } = reg;
        let ty = match client_type {
            ClientType::Public => "public",
            ClientType::Confidential => "confidential",
        };
        let alg = match id_token_alg {
            None => "",
            Some(SigningAlg::Es256) => "ES256",
            Some(SigningAlg::Rs256) => "RS256",
        };
        let method = match token_endpoint_auth_method {
            None => "",
            Some(TokenEndpointAuthMethod::PrivateKeyJwt) => "private_key_jwt",
            Some(TokenEndpointAuthMethod::ClientSecretBasic) => "client_secret_basic",
        };
        let lines = [
            ("client_id", client_id.as_str().to_owned()),
            ("client_type", ty.to_owned()),
            (
                "redirect_uris",
                join(redirect_uris.iter().map(|u| u.as_str())),
            ),
            (
                "default_scopes",
                join(default_scopes.iter().map(String::as_str)),
            ),
            (
                "grantable_scopes",
                join(grantable_scopes.iter().map(String::as_str)),
            ),
            ("token_lifetime_secs", token_lifetime_secs.get().to_string()),
            (
                "declared_max_lifetime_secs",
                declared_max_lifetime_secs.get().to_string(),
            ),
            ("dpop_required", dpop_required.to_string()),
            (
                "backchannel_logout_uri",
                backchannel_logout_uri.clone().unwrap_or_default(),
            ),
            ("id_token_alg", alg.to_owned()),
            ("token_endpoint_auth_method", method.to_owned()),
            (
                "verification_keys",
                join(verification_keys.iter().map(|k| k.as_str())),
            ),
            (
                "client_secret_hash",
                client_secret_hash
                    .as_ref()
                    .map(|s| s.expose().to_owned())
                    .unwrap_or_default(),
            ),
            (
                "sector_identifier",
                sector_identifier
                    .as_ref()
                    .map(|s| s.as_str().to_owned())
                    .unwrap_or_default(),
            ),
            ("first_party_rp", first_party_rp.to_string()),
            (
                "introspect_audiences",
                join(introspect_audiences.iter().map(String::as_str)),
            ),
            ("client_name", client_name.as_str().to_owned()),
            (
                "stateless_verification_only",
                stateless_verification_only.to_string(),
            ),
            ("allow_post", allow_post.to_string()),
        ];
        assert_eq!(lines.len(), FIELDS);
        for (k, v) in lines {
            out.push_str(k);
            out.push('=');
            out.push_str(&v);
            out.push('\n');
        }
        out.push_str(SEP);
        out.push('\n');
    }
    out.into_bytes()
}

fn t(s: &str) -> V {
    V::Text(s.to_owned())
}

fn l(items: &[&str]) -> V {
    V::TextList(items.iter().map(|s| (*s).to_owned()).collect())
}

fn kind_of(i: usize) -> usize {
    i % 3
}

/// 混在の登録の項目。種別 0 public、1 private_key_jwt、2 client_secret_basic（PHC は平文の添字 j に対応づけた値）。
fn items_for(i: usize) -> Vec<(&'static str, V)> {
    let id = format!("c{i}");
    let mut items: Vec<(&'static str, V)> = vec![
        ("client_id", t(&id)),
        ("client_name", t("n")),
        ("redirect_uris", l(&["https://x.example/cb"])),
        ("default_scopes", l(&["openid"])),
        ("grantable_scopes", l(&["openid", "profile"])),
        ("token_lifetime_secs", V::Integer(11)),
        ("declared_max_lifetime_secs", V::Integer(22)),
        ("dpop_required", V::Flag(false)),
        ("first_party_rp", V::Flag(true)),
        ("stateless_verification_only", V::Flag(false)),
    ];
    match kind_of(i) {
        0 => items.push(("client_type", t("public"))),
        1 => {
            items.push(("client_type", t("confidential")));
            items.push(("token_endpoint_auth_method", t("private_key_jwt")));
            items.push(("verification_keys", l(&["jwk"])));
        }
        _ => {
            items.push(("client_type", t("confidential")));
            items.push(("token_endpoint_auth_method", t("client_secret_basic")));
            items.push((
                "client_secret_hash",
                V::Secret(SecretString::new(phc_fixture(i / 3).as_str())),
            ));
        }
    }
    items
}

fn load_set(rename: Option<(usize, &SecretString)>) -> LoadedRegistrations {
    let entries = (0..PER_KIND * 3)
        .map(|i| {
            let mut items = items_for(i);
            if let Some((at, name)) = rename.filter(|(at, _)| *at == i) {
                let _ = at;
                for it in &mut items {
                    if it.0 == "client_name" {
                        it.1 = V::Text(name.expose().to_owned());
                    }
                }
            }
            RegistrationEntry::new(items.into_iter().map(|(n, v)| (n.to_owned(), v)).collect())
        })
        .collect();
    load_registrations(
        entries,
        ProviderProfile::Production,
        CommonLifetimeMax::new(u64::MAX),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
    .unwrap_or_else(|_| panic!("mixed set was rejected"))
}

fn all_needles(plains: &[SecretString]) -> Vec<(Shape, Vec<u8>)> {
    plains.iter().flat_map(needles_for).collect()
}

fn plains() -> Vec<SecretString> {
    let v: Vec<SecretString> = (0..PER_KIND).map(plain_secret).collect();
    // 前提: 平文は互いに異なる。
    for a in 0..v.len() {
        for b in a + 1..v.len() {
            assert!(v[a].expose() != v[b].expose(), "plaintexts collide");
        }
    }
    v
}

#[test]
fn secr8_dump_of_all_registrations_has_no_plaintext() {
    let loaded = load_set(None);
    let dump = dump_registrations(loaded.iter());
    let out = scan(&dump, &all_needles(&plains())).unwrap();
    assert_eq!(out.total(), 0, "scan found plaintext matches");
    assert_eq!(out.blocks_hit, 0);
}

#[test]
fn secr8_dump_covers_every_field_of_every_registration() {
    let loaded = load_set(None);
    assert_eq!(loaded.len(), PER_KIND * 3);
    let dump = dump_registrations(loaded.iter());
    let text = String::from_utf8(dump).unwrap();
    assert_eq!(text.lines().count(), PER_KIND * 3 * (FIELDS + 1));
    for i in 0..PER_KIND * 3 {
        assert!(text.contains(&format!("client_id=c{i}\n")), "id missing");
    }
    for j in 0..PER_KIND {
        assert!(
            text.contains(&format!("client_secret_hash={}\n", phc_fixture(j))),
            "phc value missing"
        );
    }
    let filled = text
        .lines()
        .filter(|x| x.starts_with("client_secret_hash=") && *x != "client_secret_hash=")
        .count();
    let empty = text.lines().filter(|x| *x == "client_secret_hash=").count();
    assert_eq!((filled, empty), (PER_KIND, PER_KIND * 2));
}

#[test]
fn secr8_scan_detects_plaintext_in_another_item() {
    let ps = plains();
    let at = 23; // client_secret_basic の登録（j = 7）。
    assert_eq!(kind_of(at), 2);
    let loaded = load_set(Some((at, &ps[7])));
    let dump = dump_registrations(loaded.iter());
    let out = scan(&dump, &all_needles(&ps)).unwrap();
    assert_eq!(out.count(Shape::Raw), 1, "raw match count differs");
    assert_eq!(out.total(), 1, "unexpected extra matches");
    assert_eq!(out.blocks_hit, 1);
}

#[test]
fn secr8_scan_detects_plaintext_in_the_secret_column_bypassing_load() {
    let ps = plains();
    let needles = needles_for(&ps[0]);
    let mut reg = base("x", ClientType::Confidential);
    reg.token_endpoint_auth_method = Some(TokenEndpointAuthMethod::ClientSecretBasic);
    reg.client_secret_hash = Some(SecretString::new(ps[0].expose()));
    let out = scan(&dump_registrations([&reg].into_iter()), &needles).unwrap();
    assert_eq!((out.count(Shape::Raw), out.blocks_hit), (1, 1));

    reg.client_secret_hash = Some(SecretString::new(phc_fixture(0).as_str()));
    let out = scan(&dump_registrations([&reg].into_iter()), &needles).unwrap();
    assert_eq!(out.total(), 0, "phc value matched a plaintext needle");
}

#[test]
fn secr8_scan_detects_each_shape() {
    let probe = wide_probe(1);
    let needles = needles_for(&probe);
    assert_eq!(needles.len(), 5, "shapes must be distinct for the probe");
    let clean = dump_registrations(load_set(None).iter());
    assert_eq!(scan(&clean, &needles).unwrap().total(), 0);
    for (shape, form) in &needles {
        let mut dump = clean.clone();
        dump.extend_from_slice(b"extra=");
        dump.extend_from_slice(form);
        dump.push(b'\n');
        let out = scan(&dump, &needles).unwrap();
        assert_eq!(out.count(*shape), 1, "shape was not detected");
        assert_eq!(out.total(), 1, "other shapes matched");
    }
}

#[test]
fn secr8_scan_fails_closed_when_blind() {
    let ps = plains();
    let dump = dump_registrations(load_set(None).iter());
    let needles = all_needles(&ps);
    assert_eq!(scan(&[], &needles), Err(ScanBlind));
    assert_eq!(scan(&dump, &[]), Err(ScanBlind));
    let short = vec![(Shape::Raw, b"short".to_vec())];
    assert_eq!(scan(&dump, &short), Err(ScanBlind));
}

#[test]
fn secr8_scan_output_never_shows_values() {
    let ps = plains();
    let at = 23;
    let loaded = load_set(Some((at, &ps[7])));
    let dump = dump_registrations(loaded.iter());
    let needles = all_needles(&ps);
    let hit = scan(&dump, &needles).unwrap();
    let blind = scan(&[], &needles).unwrap_err();
    let shown = [
        format!("{hit:?}"),
        format!("{blind:?}"),
        format!("{:?}", scan(&dump, &[])),
    ];
    for s in &shown {
        for (_, n) in &needles {
            let n = String::from_utf8_lossy(n);
            assert!(!s.contains(n.as_ref()), "scan output shows a value");
        }
        for j in 0..PER_KIND {
            assert!(!s.contains(&phc_fixture(j)), "scan output shows a hash");
        }
    }
}
