//! D1・D2 の試験（AGCR-11・AGCR-12）。生成は決定的で、依存を足さない。
//!
//! 長さの上限 4096 は AGCR-26・D-2026-10-17-33 の (2) の初期値を試験側で渡すもので、本番の定数ではない（TASK-428）。
//! 陽性対照は D1・D2 を通るところまで。proof の受理の通しは #524・TASK-427 の持ち分。

use super::compact::{check_compact_jwt, check_header_count};
use super::{DpopCheck, DpopError};

const MAX: usize = 4096;
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn enc(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk.iter().fold(0u32, |a, b| (a << 8) | u32::from(*b)) << (8 * (3 - chunk.len()));
        for k in 0..=chunk.len() {
            out.push(char::from(ALPHABET[((n >> (18 - 6 * k)) & 63) as usize]));
        }
    }
    out
}

const OBJECTS: [&str; 8] = [
    r#"{"typ":"dpop+jwt","alg":"ES256"}"#,
    r#"{"jti":"abc","htm":"POST","htu":"https://example.test/token","iat":1}"#,
    "{}",
    r#" {"a" : [1, -2.5e+3, true, null, {"b": "x"}]} "#,
    r#"{"a":"\ud83d\ude00\u0000\n"}"#,
    r#"{"é":"é","b":{"c":1,"c":2}}"#,
    r#"{"a":""}"#,
    r#"{"n":0}"#,
];

fn sig(i: usize) -> Vec<u8> {
    (0..1 + i % 64)
        .map(|k| ((i * 31 + k * 7) % 256) as u8)
        .collect()
}

fn jwt(h: &[u8], p: &[u8], s: &[u8]) -> String {
    format!("{}.{}.{}", enc(h), enc(p), enc(s))
}

fn valid(i: usize) -> String {
    jwt(
        OBJECTS[i % OBJECTS.len()].as_bytes(),
        OBJECTS[(i / 3 + 1) % OBJECTS.len()].as_bytes(),
        &sig(i),
    )
}

fn assert_d2_rejected(v: &[u8]) {
    assert_d2_rejected_with(v, MAX);
}

fn assert_d2_rejected_with(v: &[u8], max: usize) {
    let err = check_compact_jwt(v, max).map(|_| ()).unwrap_err();
    assert_eq!(err, DpopError::MalformedJwt);
    assert_eq!(err.check(), DpopCheck::SingleJwt);
}

#[test]
fn agcr_11_zero_headers_are_rejected_100_times() {
    for _ in 0..100 {
        let err = check_header_count(&[]).unwrap_err();
        assert_eq!(err, DpopError::HeaderCount);
        assert_eq!(err.check(), DpopCheck::HeaderCount);
    }
}

#[test]
fn agcr_11_two_or_more_headers_are_rejected_100_times() {
    for i in 0..100 {
        let a = valid(i);
        let b = if i % 2 == 0 { a.clone() } else { valid(i + 1) };
        let c = valid(i + 2);
        let all: [&[u8]; 3] = [a.as_bytes(), b.as_bytes(), c.as_bytes()];
        let values = &all[..2 + i % 2];
        assert_eq!(
            check_header_count(values).unwrap_err(),
            DpopError::HeaderCount
        );
    }
}

#[test]
fn agcr_11_exactly_one_header_is_passed_through() {
    for i in 0..100 {
        let v = valid(i);
        assert_eq!(check_header_count(&[v.as_bytes()]).unwrap(), v.as_bytes());
    }
}

#[test]
fn agcr_12_wrong_part_count_is_rejected_100_times() {
    for i in 0..100 {
        let seg = enc(OBJECTS[i % OBJECTS.len()].as_bytes());
        let sg = enc(&sig(i));
        let v = match i % 6 {
            0 => seg.clone(),
            1 => format!("{seg}.{sg}"),
            2 => format!("{seg}.{seg}.{sg}.{sg}"),
            3 => format!("{seg}.{seg}.{sg}.{sg}.{sg}"),
            4 => format!("{seg}..{sg}"),
            _ => ".".repeat(1 + i % 4),
        };
        assert_d2_rejected(v.as_bytes());
    }
    for v in [
        format!("{}.{}.", enc(b"{}"), enc(b"{}")),
        format!(".{}.{}", enc(b"{}"), enc(b"A")),
    ] {
        assert_d2_rejected(v.as_bytes());
    }
}

#[test]
fn agcr_12_non_base64url_parts_are_rejected_100_times() {
    let bad_chars = ['+', '/', '~', '=', '!', '*', '%', ' '];
    for i in 0..100 {
        let mut parts = [
            enc(OBJECTS[0].as_bytes()),
            enc(OBJECTS[1].as_bytes()),
            enc(&sig(i)),
        ];
        let target = i % 3;
        match (i / 3) % 3 {
            0 => parts[target].push(bad_chars[(i / 9) % bad_chars.len()]),
            1 => parts[target].insert(1, bad_chars[(i / 9) % bad_chars.len()]),
            _ => {
                // 長さを 4 で割った余りが 1 になる形。
                parts[target] = "A".repeat(4 * (1 + i % 5) + 1);
            }
        }
        assert_d2_rejected(parts.join(".").as_bytes());
    }
}

#[test]
fn agcr_12_non_canonical_trailing_bits_are_rejected_100_times() {
    for i in 0..100 {
        // `{"a":1}` は 7 バイトで、末尾の 1 文字が余りの 4 ビットを持つ。0 でない値に替える。
        let mut part = enc(br#"{"a":1}"#).into_bytes();
        let last = part.len() - 1;
        part[last] = ALPHABET[1 + i % 15];
        let good = enc(br#"{"a":1}"#);
        let part = String::from_utf8(part).unwrap();
        assert_ne!(part, good);
        let s = enc(&sig(i));
        let v = match i % 3 {
            0 => format!("{part}.{good}.{s}"),
            1 => format!("{good}.{part}.{s}"),
            _ => format!("{good}.{good}.QR"),
        };
        assert_d2_rejected(v.as_bytes());
    }
}

#[test]
fn agcr_12_non_object_or_malformed_json_is_rejected_100_times() {
    let bad: [&[u8]; 26] = [
        b"[]",
        b"\"s\"",
        b"1",
        b"true",
        b"null",
        b"{",
        b"{\"a\":1}x",
        b"{\"a\":1,}",
        b"{\"a\" 1}",
        b"{\"a\":1}{\"b\":2}",
        b"[{\"a\":1}]",
        b"{\"a\":\"\\ud800\"}",
        b"{\"a\":\"\\x\"}",
        b"{\"a\":\"\x01\"}",
        b"{\"a\":01}",
        b"{\"a\":1.}",
        b"{\"a\":+1}",
        b"{\"a\":tru}",
        b"{\"a\":1,\"a\":2}",
        b"{\"a\":1,\"\\u0061\":2}",
        b"\xef\xbb\xbf{}",
        b"{\"a\":\"\xff\"}",
        b"",
        b"   ",
        b"{'a':1}",
        b"{\"a\":[1,]}",
    ];
    for i in 0..100 {
        let item = bad[i % bad.len()];
        let good = OBJECTS[i % OBJECTS.len()].as_bytes();
        let v = if (i / bad.len()).is_multiple_of(2) {
            jwt(item, good, &sig(i))
        } else {
            jwt(good, item, &sig(i))
        };
        // 空のテキストは空の部になり、3 部の検査で落ちる。どちらも D2 の拒否。
        assert_d2_rejected(v.as_bytes());
    }
}

#[test]
fn agcr_12_over_length_limit_is_rejected_100_times() {
    let head = format!(
        "{}.{}.",
        enc(OBJECTS[0].as_bytes()),
        enc(OBJECTS[1].as_bytes())
    );
    for i in 0..100 {
        let n = MAX + 1 + i;
        let v = format!("{head}{}", "A".repeat(n - head.len()));
        assert_eq!(v.len(), n);
        assert_d2_rejected(v.as_bytes());
        // 上限だけが拒否の理由であることの確かめ（余りが 1 の長さは別の理由で落ちる）。
        if (n - head.len()) % 4 != 1 {
            assert!(check_compact_jwt(v.as_bytes(), n).is_ok());
        }
    }
}

#[test]
fn agcr_12_token68_violations_are_rejected_100_times() {
    assert_d2_rejected(b"");
    assert_d2_rejected(b"===");
    let injected: [&[u8]; 11] = [
        b" ",
        b",",
        b"\"",
        b"\t",
        b"\n",
        b"\0",
        b"\x7f",
        b"\xc3\xa9",
        b"\xff",
        b"=",
        b"\\",
    ];
    for i in 1..100 {
        let base = valid(i).into_bytes();
        let at = i % (base.len() + 1);
        let mut v = base[..at].to_vec();
        v.extend_from_slice(injected[i % injected.len()]);
        v.extend_from_slice(&base[at..]);
        assert_d2_rejected(&v);
    }
}

#[test]
fn agcr_12_positive_control_passes_d1_and_d2_100_times() {
    for i in 0..100 {
        let v = valid(i);
        let one = check_header_count(&[v.as_bytes()]).unwrap();
        let proof = check_compact_jwt(one, MAX).unwrap();
        assert_eq!(proof.header_json(), OBJECTS[i % OBJECTS.len()]);
        assert_eq!(proof.payload_json(), OBJECTS[(i / 3 + 1) % OBJECTS.len()]);
        assert_eq!(proof.signature(), sig(i).as_slice());
        let last_dot = v.rfind('.').unwrap();
        assert_eq!(proof.signing_input(), &v.as_bytes()[..last_dot]);
    }
}

#[test]
fn agcr_12_length_limit_boundary() {
    // ちょうど上限の値は通り、上限を 1 下げると拒否される。
    let mut found = None;
    'outer: for slen in 1..=3 {
        for pad in 0..4000 {
            let payload = format!("{{}}{}", " ".repeat(pad));
            let v = jwt(OBJECTS[0].as_bytes(), payload.as_bytes(), &vec![1u8; slen]);
            if v.len() == MAX {
                found = Some(v);
                break 'outer;
            }
        }
    }
    let v = found.expect("a value of exactly the limit exists");
    assert!(check_compact_jwt(v.as_bytes(), MAX).is_ok());
    assert_d2_rejected_with(v.as_bytes(), MAX - 1);
}

#[test]
fn agcr_27_proof_debug_and_errors_carry_no_input() {
    let v = valid(1);
    let proof = check_compact_jwt(v.as_bytes(), MAX).unwrap();
    assert_eq!(format!("{proof:?}"), "CompactProof(..)");
    let bad = b"secret-looking-value.x.y";
    let err = check_compact_jwt(bad, MAX).map(|_| ()).unwrap_err();
    for text in [format!("{err}"), format!("{err:?}")] {
        assert!(!text.contains("secret"), "{text}");
    }
}

#[test]
fn agcr_12_unicode_escape_accepts_only_ascii_hex_digits() {
    let ok = |t: &str| check_compact_jwt(jwt(t.as_bytes(), b"{}", b"s").as_bytes(), MAX).is_ok();
    assert!(ok(r#"{"a":"\u00aF\u09Ab"}"#));
    // 全角の数字・アラビア数字・G・空白は 16 進の数字ではない。
    for bad in [
        "\\u００４１",
        "\\u004G",
        "\\u 041",
        "\\u004\u{0663}",
        "\\u+041",
    ] {
        assert!(!ok(&format!("{{\"a\":\"{bad}\"}}")), "{bad}");
    }
}
